from kylin_audit.report.json_report import build_summary


def test_summary_keeps_actionable_findings_and_deduplicates_baseline() -> None:
    baseline = {
        "id": "systemd-0001",
        "checker": "systemd_service",
        "check": "exec_target",
        "reference": "common",
        "row_number": 4,
        "sheet": "systemd 服务配置基线",
        "description": "test description",
        "services": ["demo.service", "other.service"],
    }
    result = {
        "schema_version": "1",
        "scan_time": "2026-11-26T00:00:00+00:00",
        "host": {"hostname": "demo"},
        "baseline": {"version": "test"},
        "reference": "common",
        "profile": {"reference": "common"},
        "summary": {
            "PASS": 1,
            "FAIL": 1,
            "NOT_APPLICABLE": 1,
        },
        "findings": [
            {
                "checker": "dac",
                "status": "PASS",
                "message": "ok",
                "baseline": {"id": "dac-0001", "checker": "dac"},
            },
            {
                "checker": "systemd_service",
                "reference": "common",
                "resource": "demo.service",
                "status": "FAIL",
                "message": "bad",
                "baseline": baseline,
                "actual": {
                    "unit": "demo.service",
                    "services": ["demo.service", "other.service"],
                },
            },
            {
                "checker": "systemd_service",
                "resource": "other.service",
                "status": "NOT_APPLICABLE",
                "message": "n/a",
                "baseline": baseline,
                "actual": {"unit": "other.service"},
            },
        ],
        "evidence": [
            {
                "command": "find /",
                "exit_code": 0,
                "stdout": "x" * 1000,
                "stderr": "",
                "duration_ms": 10,
            },
            {
                "command": "bad",
                "exit_code": 1,
                "stdout": "y" * 100,
                "stderr": "boom",
                "duration_ms": 20,
            },
        ],
    }

    summary = build_summary(result)

    assert len(summary["findings"]) == 1
    finding = summary["findings"][0]
    assert finding["status"] == "FAIL"
    assert finding["actual"] == {"unit": "demo.service"}
    assert finding["baseline"] == {
        "id": "systemd-0001",
        "checker": "systemd_service",
        "check": "exec_target",
        "reference": "common",
        "row_number": 4,
    }
    assert "services" not in finding["baseline"]
    assert summary["baseline_rules"]["systemd-0001"]["services"] == [
        "demo.service",
        "other.service",
    ]
    assert summary["by_baseline"]["systemd-0001"] == {
        "FAIL": 1,
        "NOT_APPLICABLE": 1,
    }
    assert summary["by_checker"] == {
        "dac": {"PASS": 1},
        "systemd_service": {"FAIL": 1, "NOT_APPLICABLE": 1},
    }
    assert summary["detail_policy"]["counted_only_statuses"] == [
        "PASS",
        "NOT_APPLICABLE",
    ]
    assert "stdout" not in summary["evidence"][0]
    assert summary["evidence"][0]["stdout_chars"] == 1000
    assert summary["evidence"][1]["stderr"] == "boom"


def test_summary_truncates_long_stderr() -> None:
    result = {
        "findings": [],
        "evidence": [
            {
                "command": "bad",
                "exit_code": 1,
                "stdout": "",
                "stderr": "e" * 5000,
                "duration_ms": 1,
            }
        ],
    }

    summary = build_summary(result)

    assert len(summary["evidence"][0]["stderr"]) == 4000
    assert summary["evidence"][0]["stderr_truncated"] is True
