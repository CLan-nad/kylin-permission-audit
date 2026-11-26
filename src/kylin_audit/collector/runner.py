from __future__ import annotations

import subprocess
import sys
import time
from dataclasses import dataclass

from kylin_audit.models import Evidence


class Runner:
    def run(self, command: str, input_text: str | None = None) -> Evidence:
        raise NotImplementedError


@dataclass
class LocalRunner(Runner):
    timeout: int = 120

    def run(self, command: str, input_text: str | None = None) -> Evidence:
        started = time.monotonic()
        if command.startswith("python3 -"):
            process = subprocess.run(
                [sys.executable, "-"],
                input=input_text,
                text=True,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        else:
            process = subprocess.run(
                ["bash", "-lc", command],
                input=input_text,
                text=True,
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        duration = int((time.monotonic() - started) * 1000)
        return Evidence(
            command=command,
            exit_code=process.returncode,
            stdout=process.stdout,
            stderr=process.stderr,
            duration_ms=duration,
        )


@dataclass
class SSHRunner(Runner):
    host: str
    user: str
    password: str | None = None
    key_path: str | None = None
    port: int = 22
    timeout: int = 120

    def run(self, command: str, input_text: str | None = None) -> Evidence:
        try:
            from paramiko import AutoAddPolicy, SSHClient
        except ImportError as exc:  # pragma: no cover - depends on install extra
            raise RuntimeError(
                "SSH mode needs paramiko; install the 'ssh' extra or run inside the target system with --local"
            ) from exc
        client = SSHClient()
        client.set_missing_host_key_policy(AutoAddPolicy())
        connect_kwargs = {
            "hostname": self.host,
            "port": self.port,
            "username": self.user,
            "timeout": self.timeout,
            "allow_agent": False,
            "look_for_keys": False,
        }
        if self.password:
            connect_kwargs["password"] = self.password
        elif self.key_path:
            connect_kwargs["key_filename"] = self.key_path
        else:
            connect_kwargs["look_for_keys"] = True
            connect_kwargs["allow_agent"] = True
        client.connect(**connect_kwargs)
        started = time.monotonic()
        try:
            transport = client.get_transport()
            if transport is None:
                raise RuntimeError("SSH transport was not established")
            channel = transport.open_session()
            channel.settimeout(self.timeout)
            channel.exec_command(command)
            if input_text is not None:
                channel.sendall(input_text.encode("utf-8"))
                channel.shutdown_write()
            stdout_bytes, stderr_bytes = _read_channel_output(
                channel,
                timeout=self.timeout,
                started=started,
            )
            exit_code = channel.recv_exit_status()
            duration = int((time.monotonic() - started) * 1000)
            return Evidence(
                command=command,
                exit_code=exit_code,
                stdout=stdout_bytes.decode("utf-8", errors="replace"),
                stderr=stderr_bytes.decode("utf-8", errors="replace"),
                duration_ms=duration,
            )
        finally:
            client.close()


def _read_channel_output(channel: object, *, timeout: int, started: float) -> tuple[bytes, bytes]:
    """Read stdout and stderr until the remote side sends EOF.

    ``exit_status_ready()`` only reports that the exit-status packet has
    arrived. Large command outputs can still be queued in the SSH channel at
    that point, so stopping there truncates otherwise valid JSON evidence.
    """
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    deadline = started + timeout
    while True:
        made_progress = False
        if channel.recv_ready():  # type: ignore[attr-defined]
            chunk = channel.recv(65536)  # type: ignore[attr-defined]
            if chunk:
                stdout_chunks.append(chunk)
                made_progress = True
        if channel.recv_stderr_ready():  # type: ignore[attr-defined]
            chunk = channel.recv_stderr(65536)  # type: ignore[attr-defined]
            if chunk:
                stderr_chunks.append(chunk)
                made_progress = True

        eof_received = bool(getattr(channel, "eof_received", False))
        closed = bool(getattr(channel, "closed", False))
        if (eof_received or closed) and not channel.recv_ready() and not channel.recv_stderr_ready():  # type: ignore[attr-defined]
            break
        if time.monotonic() >= deadline:
            raise TimeoutError(f"SSH command timed out after {timeout}s")
        if not made_progress:
            time.sleep(0.02)
    return b"".join(stdout_chunks), b"".join(stderr_chunks)
