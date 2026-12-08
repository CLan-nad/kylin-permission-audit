from __future__ import annotations

import time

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
    messages: list[str] = []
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
        progress=messages.append,
    )

    assert any("采集 1/3" in message and "仍在进行" in message for message in messages)
    assert any("扫描 SUID/SGID 文件完成" in message for message in messages)
    assert any("读取账号和用户组上下文完成" in message for message in messages)
    assert any("仍在进行" in message for message in messages)