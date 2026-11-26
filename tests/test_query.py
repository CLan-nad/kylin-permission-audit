import json

from click.testing import CliRunner

from kylin_audit.cli import cli
from kylin_audit.report.query import (
    build_stats,
    count_findings,
    format_text,
    normalize_filters,
    select_findings,
)


def _finding(status: str, checker: str, resource: str, **actual: object) -> dict:
    return {
        "checker": checker,
        "resource": resource,
        "status": status,
        "message": f"{status} on {resource}",
        "actual": actual,
    }


FINDINGS = [
    _finding("PASS", "dac", "/etc/passwd", path="/etc/passwd", mode="0644"),
    _finding("FAIL", "dac", "/usr/lib/libx.so", mode="0777"),
    _finding("NEED_REVIEW", "systemd_service", "foo.service", unit="foo.service"),
    _finding("FAIL", "capabilities", "/usr/bin/find", capabilities=["cap_sys_rawio+ep"]),
    _finding("STRICTER", "dac", "/etc/shadow", mode="0600"),
]


def test_normalize_filters_splits_and_dedupes() -> None:
    assert normalize_filters(["FAIL, NEED_REVIEW", "FAIL", ""]) == ["FAIL", "NEED_REVIEW"]


def test_select_orders_actionable_statuses_first() -> None:
    rows = select_findings(FINDINGS)
    assert [row["status"] for row in rows] == [
        "FAIL",
        "FAIL",
        "NEED_REVIEW",
        "STRICTER",
        "PASS",
    ]


def test_select_filters_by_status_checker_and_offset() -> None:
    assert len(select_findings(FINDINGS, statuses=["fail"])) == 2
    assert [row["resource"] for row in select_findings(FINDINGS, checkers=["DAC"])] == [
        "/usr/lib/libx.so",
        "/etc/shadow",
        "/etc/passwd",
    ]
    page = select_findings(FINDINGS, statuses=["FAIL"], limit=1, offset=1)
    assert [row["resource"] for row in page] == ["/usr/lib/libx.so"]


def test_select_matches_message_and_actual_value() -> None:
    assert [row["resource"] for row in select_findings(FINDINGS, match="CAP_SYS_RAWIO")] == [
        "/usr/bin/find"
    ]
    assert len(select_findings(FINDINGS, match="need_review")) == 1


def test_count_findings_ignores_paging() -> None:
    assert count_findings(FINDINGS, statuses=["FAIL"]) == 2


def test_format_text_is_single_compact_line() -> None:
    line = format_text(FINDINGS[1])
    assert line.startswith("FAIL")
    assert "mode=0777" in line
    assert "\n" not in line


def test_build_stats_uses_aggregates_and_caps_output() -> None:
    result = {
        "host": {"hostname": "host-a", "ip": "10.0.0.1"},
        "profile": {"reference_label": "CentOS 8.2"},
        "summary": {"PASS": 10, "FAIL": 2, "NEED_REVIEW": 1},
        "aggregates": {
            "by_checker": {
                "dac": {"PASS": 8, "FAIL": 1},
                "capabilities": {"FAIL": 1},
                "systemd_service": {"NEED_REVIEW": 1},
            }
        },
        "findings": [
            _finding("FAIL", "dac", "/a"),
            _finding("FAIL", "capabilities", "/b"),
            _finding("NEED_REVIEW", "systemd_service", "c.service"),
        ],
    }
    lines = build_stats(result, top=2)
    text = "\n".join(lines)
    assert "host-a" in lines[0]
    assert "PASS=10" in text
    assert text.count("  dac") <= 1
    assert len([line for line in lines if line.startswith("  ")]) <= 4


def test_query_command_emits_bounded_text(tmp_path) -> None:
    source = tmp_path / "result.json"
    source.write_text(json.dumps({"findings": FINDINGS}), encoding="utf-8")
    result = CliRunner().invoke(
        cli, ["query", "--result", str(source), "--status", "FAIL", "--limit", "1"]
    )
    assert result.exit_code == 0
    assert "FAIL" in result.output
    assert "# shown=1 matched=2 offset=0" in result.output
