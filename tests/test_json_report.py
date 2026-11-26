from kylin_audit.report.json_report import (
    compact_result,
    read_json,
    split_evidence,
    write_gzip_json,
)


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
