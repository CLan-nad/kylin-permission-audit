from kylin_audit.report.json_report import (
    build_summary,
    compact_result,
    read_json,
    split_evidence,
    write_gzip_json,
)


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


def _pass_fail_result() -> dict:
    return {
        "summary": {"PASS": 2, "FAIL": 1},
        "findings": [
            {"checker": "dac", "status": "PASS", "baseline": {"id": "a"}},
            {"checker": "dac", "status": "PASS", "baseline": {"id": "a"}},
            {"checker": "dac", "status": "FAIL", "baseline": {"id": "b"}},
        ],
        "evidence": [{"command": "x", "exit_code": 0, "stdout": "ok", "stderr": "", "duration_ms": 1}],
    }


def test_compact_result_drops_pass_but_keeps_counts() -> None:
    result = _pass_fail_result()
    compacted = compact_result(result)
    assert [f["status"] for f in compacted["findings"]] == ["FAIL"]
    assert compacted["aggregates"]["by_checker"] == {"dac": {"PASS": 2, "FAIL": 1}}
    assert compacted["aggregates"]["by_baseline"]["a"] == {"PASS": 2}
    assert compacted["detail_policy"]["counted_only_statuses"] == ["PASS"]
    assert compacted["evidence"] == result["evidence"]
    assert len(result["findings"]) == 3


def test_compact_result_keep_pass_preserves_every_record() -> None:
    result = _pass_fail_result()
    compacted = compact_result(result, keep_pass=True)
    assert len(compacted["findings"]) == 3
    assert "detail_policy" not in compacted
    assert compacted["aggregates"]["by_checker"] == {"dac": {"PASS": 2, "FAIL": 1}}


def test_compacted_result_still_renders_actionable_summary() -> None:
    result = _pass_fail_result()
    summary = build_summary(compact_result(result))
    assert summary["summary"] == {"PASS": 2, "FAIL": 1}
    assert [f["status"] for f in summary["findings"]] == ["FAIL"]


def _evidence_result() -> dict:
    return {
        "schema_version": "1",
        "scan_time": "t",
        "host": {"ip": "h"},
        "findings": [],
        "evidence": [
            {
                "command": "stat",
                "exit_code": 0,
                "duration_ms": 5,
                "stdout": "x" * 100,
                "stderr": "",
            },
            {
                "command": "bad",
                "exit_code": 1,
                "duration_ms": 2,
                "stdout": "",
                "stderr": "e" * 5000,
            },
        ],
    }


def test_split_evidence_keeps_index_and_hands_out_raw_output() -> None:
    result = _evidence_result()
    split, payload = split_evidence(result)
    first = split["evidence"][0]
    assert first["stdout_chars"] == 100
    assert "stdout" not in first
    assert len(first["stdout_sha256"]) == 64
    assert split["evidence_count"] == 2
    assert split["evidence_file"] == "evidence.json.gz"
    assert split["evidence"][1]["stderr_truncated"] is True
    assert payload["items"][0]["stdout"] == "x" * 100
    assert result["evidence"][0]["stdout"] == "x" * 100


def test_gzip_json_is_deterministic_and_readable(tmp_path) -> None:
    payload = {"a": 1, "b": ["中文"]}
    first = write_gzip_json(payload, tmp_path / "e1.json.gz")
    second = write_gzip_json(payload, tmp_path / "e2.json.gz")
    assert first.read_bytes() == second.read_bytes()
    assert read_json(first) == payload


def test_summary_accepts_indexed_evidence_without_raw_stdout() -> None:
    result = _evidence_result()
    split, _ = split_evidence(result)
    summary = build_summary(split)
    assert summary["evidence"][0]["stdout_chars"] == 100
    assert "stdout" not in summary["evidence"][0]
    assert summary["evidence"][1]["stderr"] == "e" * 4000
