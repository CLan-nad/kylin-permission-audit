from __future__ import annotations

import time

import kylin_audit.cli as cli_module
import kylin_audit.collector.collect as collect_module
from kylin_audit.collector.collect import collect
from kylin_audit.collector.runner import Runner
from kylin_audit.models import Evidence


class SlowRunner(Runner):
    def run(self, command: str, input_text: str | None = None) -> Evidence:
        time.sleep(0.08)
        return Evidence(
            command=command,
            exit_code=0,
            stdout="",
            stderr="",
            duration_ms=80,
        )


def test_collect_reports_progress_and_heartbeat(monkeypatch) -> None:
    monkeypatch.setattr(collect_module, "_PROGRESS_HEARTBEAT_SECONDS", 0.01)
    updates: list[tuple[str, bool]] = []

    def progress(message: str, heartbeat: bool = False) -> None:
        updates.append((message, heartbeat))

    system_evidence = Evidence(
        command="system",
        exit_code=0,
        stdout="hostname=test\n",
        stderr="",
        duration_ms=0,
    )

    collect(
        SlowRunner(),
        applicable_rules=[],
        system_evidence=system_evidence,
        content_rules=(),
        progress=progress,
    )

    assert any(
        "采集 1/3" in message and "处理中" in message and heartbeat
        for message, heartbeat in updates
    )
    assert any(
        "扫描 SUID/SGID 文件完成" in message and not heartbeat
        for message, heartbeat in updates
    )
    assert any(
        "读取账号和用户组上下文完成" in message and not heartbeat
        for message, heartbeat in updates
    )


class FakeStream:
    def __init__(self, tty: bool) -> None:
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_scan_progress_hides_heartbeat_without_tty(monkeypatch) -> None:
    monkeypatch.setattr(
        cli_module.sys, "stdout", FakeStream(False)
    )
    emitted: list[tuple[tuple[object, ...], dict[str, object]]] = []
    monkeypatch.setattr(
        cli_module.click,
        "echo",
        lambda *args, **kwargs: emitted.append((args, kwargs)),
    )

    cli_module._emit_scan_progress("扫描中... 处理中 1 秒", heartbeat=True)

    assert emitted == []


def test_scan_progress_refreshes_heartbeat_in_place_on_tty(monkeypatch) -> None:
    monkeypatch.setattr(
        cli_module.sys, "stdout", FakeStream(True)
    )
    emitted: list[tuple[tuple[object, ...], dict[str, object]]] = []
    monkeypatch.setattr(
        cli_module.click,
        "echo",
        lambda *args, **kwargs: emitted.append((args, kwargs)),
    )

    cli_module._emit_scan_progress("扫描中... 处理中 1 秒", heartbeat=True)

    assert emitted == [
        (("\r\033[2K      扫描中... 处理中 1 秒",), {"nl": False, "color": True})
    ]
