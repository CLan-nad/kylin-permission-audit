from pathlib import Path

from kylin_audit.report.html_report import write_html


def make_result() -> dict:
    return {
        "scan_time": "2026-11-18T00:00:00+00:00",
        "host": {"hostname": "kylin-test", "ip": "127.0.0.1", "NAME": "Kylin", "VERSION_ID": "V11"},
        "baseline": {
            "path": "baseline.json",
            "sha256": "abc",
            "version": "2026.11.19",
        },
        "reference": "ubuntu",
        "profile": {
            "system_type": "desktop",
            "system_type_label": "桌面",
            "reference": "ubuntu",
            "reference_label": "Ubuntu 26.04",
        },
        "summary": {
            "PASS": 1,
            "STRICTER": 0,
            "FAIL": 1,
            "NOT_APPLICABLE": 0,
            "NEED_REVIEW": 0,
            "COLLECT_ERROR": 0,
        },
        "findings": [
            {
                "checker": "dac",
                "reference": "common",
                "resource": "/usr/bin/passwd",
                "baseline": {"mode": "0755"},
                "actual": {"mode": "0755"},
                "status": "PASS",
                "message": "ok",
                "evidence": None,
            },
            {
                "checker": "dac",
                "reference": "common",
                "resource": "/etc/shadow",
                "baseline": {"mode": "0640"},
                "actual": {"mode": "0644"},
                "status": "FAIL",
                "message": "mode too wide",
                "evidence": None,
            },
        ],
        "evidence": [
            {
                "command": "stat -c %a /etc/shadow",
                "exit_code": 0,
                "stdout": "x" * 5000,
                "stderr": "",
                "duration_ms": 3,
            }
        ],
    }


def test_html_skips_passed_findings(tmp_path: Path) -> None:
    path = write_html(make_result(), tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "/etc/shadow" in html
    assert "mode too wide" in html
    assert "/usr/bin/passwd" not in html
    assert "共检查 2 项" in html
    assert "1 项通过" in html
    assert "不合规" in html
    assert "明细从略" in html
    assert "系统类型：桌面" in html
    assert "参考基线：Ubuntu 26.04" in html
    assert "基线版本：2026.11.19" in html
    assert '<details class="status-group" data-status="FAIL" open>' in html
    assert "全部展开" in html
    assert "全部收起" in html


def test_html_groups_non_actionable_statuses_collapsed(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["NOT_APPLICABLE"] = 1
    result["findings"].append(
        {
            "checker": "dac",
            "reference": "centos",
            "resource": "/etc/dnf",
            "baseline": {"mode": "0755"},
            "actual": {},
            "status": "NOT_APPLICABLE",
            "message": "目标系统未匹配到该基线资源。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert '<details class="status-group" data-status="NOT_APPLICABLE">' in html
    assert "不适用 1 项" not in html
    assert ">1 项</span>" in html


def test_html_omits_evidence_table(tmp_path: Path) -> None:
    path = write_html(make_result(), tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "采集证据" not in html
    assert "stat -c %a /etc/shadow" not in html
    assert len(html) < 12000
