import time

from kylin_audit.collector.runner import _read_channel_output


class FakeChannel:
    def __init__(self, stdout: bytes, stderr: bytes = b"") -> None:
        self._stdout = [stdout[i : i + 65536] for i in range(0, len(stdout), 65536)]
        self._stderr = [stderr[i : i + 65536] for i in range(0, len(stderr), 65536)]
        self.eof_received = False
        self.closed = False

    def recv_ready(self) -> bool:
        return bool(self._stdout)

    def recv(self, _size: int) -> bytes:
        chunk = self._stdout.pop(0) if self._stdout else b""
        self._mark_eof_if_empty()
        return chunk

    def recv_stderr_ready(self) -> bool:
        return bool(self._stderr)

    def recv_stderr(self, _size: int) -> bytes:
        chunk = self._stderr.pop(0) if self._stderr else b""
        self._mark_eof_if_empty()
        return chunk

    def _mark_eof_if_empty(self) -> None:
        if not self._stdout and not self._stderr:
            self.eof_received = True
            self.closed = True


def test_read_channel_output_keeps_data_larger_than_old_truncation_point() -> None:
    payload = b"x" * 1_200_000
    stderr = b"warning\n"
    channel = FakeChannel(payload, stderr)

    stdout, captured_stderr = _read_channel_output(
        channel,
        timeout=5,
        started=time.monotonic(),
    )

    assert stdout == payload
    assert captured_stderr == stderr
