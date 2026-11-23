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
        started = time.monotonic()
        client.connect(**connect_kwargs)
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
            stdout_chunks = []
            stderr_chunks = []
            while not channel.exit_status_ready():
                if channel.recv_ready():
                    stdout_chunks.append(channel.recv(65536))
                if channel.recv_stderr_ready():
                    stderr_chunks.append(channel.recv_stderr(65536))
                time.sleep(0.02)
            while channel.recv_ready():
                stdout_chunks.append(channel.recv(65536))
            while channel.recv_stderr_ready():
                stderr_chunks.append(channel.recv_stderr(65536))
            exit_code = channel.recv_exit_status()
            duration = int((time.monotonic() - started) * 1000)
            return Evidence(
                command=command,
                exit_code=exit_code,
                stdout=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
                stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
                duration_ms=duration,
            )
        finally:
            client.close()
