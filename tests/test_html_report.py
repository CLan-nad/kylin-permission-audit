from pathlib import Path

from kylin_audit.models import ContentRule
from kylin_audit.report.html_report import _actual_text, _baseline_text, write_html


def make_result() -> dict:
    return {
        "scan_time": "2026-11-18T00:00:00+00:00",
        "host": {"hostname": "kylin-test", "ip": "127.0.0.1", "NAME": "Kylin", "VERSION_ID": "V11"},
        "baseline": {
            "path": "baseline.json",
            "sha256": "abc",
            "version": "2026.11.20",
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
                "baseline": {
                    "id": "dac-0010",
                    "mode": "0640",
                    "note": "口令散列可被读取时，可离线爆破或伪造账户凭据，导致提权。",
                },
                "actual": {"mode": "0644"},
                "status": "FAIL",
                "message": "mode too wide。；owner mismatch",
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
    assert "。；" not in html
    assert "判定与影响" in html
    assert "影响（基线 dac-0010）" in html
    assert "口令散列可被读取时" in html
    assert "/usr/bin/passwd" not in html
    assert "共检查 2 项" in html
    assert "1 项通过" in html
    assert "1 项需要关注或人工复核" in html
    assert "不合规" in html
    assert "其他检查记录" not in html
    assert "系统类型：桌面" in html
    assert "参考基线：Ubuntu 26.04" in html
    assert "基线版本：2026.11.20" in html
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
            "baseline": {"mode": "0755", "note": "该危害不应出现在无此项结果中。"},
            "actual": {},
            "status": "NOT_APPLICABLE",
            "message": "目标系统未匹配到该基线资源。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert '<details class="status-group" data-status="NOT_APPLICABLE">' in html
    assert "无此项 1 项" not in html
    assert ">1 项</span>" in html
    assert "该危害不应出现在无此项结果中" not in html
    assert "其他检查记录" in html
    assert "不计入需关注项" in html


def test_html_separates_actionable_findings_from_other_records(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["STRICTER"] = 1
    result["summary"]["NOT_APPLICABLE"] = 1
    result["findings"].extend(
        [
            {
                "checker": "dac",
                "reference": "common",
                "resource": "/usr/bin/stricter",
                "baseline": {"mode": "0755"},
                "actual": {"mode": "0700", "kind": "file"},
                "status": "STRICTER",
                "message": "权限位比基线更严格。",
                "evidence": None,
            },
            {
                "checker": "dac",
                "reference": "centos",
                "resource": "/etc/dnf",
                "baseline": {"mode": "0755"},
                "actual": {},
                "status": "NOT_APPLICABLE",
                "message": "目标系统未匹配到该基线资源。",
                "evidence": None,
            },
        ]
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    actionable = html.split("其他检查记录", 1)[0]
    other = html.split("其他检查记录", 1)[1]
    assert "/etc/shadow" in actionable
    assert "/usr/bin/stricter" not in actionable
    assert "/etc/dnf" not in actionable
    assert "<details class=\"status-group\" data-status=\"STRICTER\">" in other
    assert "<details class=\"status-group\" data-status=\"NOT_APPLICABLE\">" in other
    assert "共检查 4 项" in html
    assert "1 项通过" in html
    assert "1 项需要关注或人工复核" in html


def test_html_uses_low_exposure_impact_for_ownership_only_dac_failure(
    tmp_path: Path,
) -> None:
    result = make_result()
    result["summary"]["FAIL"] = 2
    result["findings"].append(
        {
            "checker": "dac",
            "reference": "common",
            "resource": "/usr/lib/example.so",
            "baseline": {
                "id": "dac-0006",
                "owner": "root",
                "group": "root",
                "mode": "0644",
                "note": "不应直接引用这条基线说明。",
            },
            "actual": {
                "owner": "kylin",
                "group": "kylin",
                "mode": "0644",
                "kind": "file",
            },
            "status": "FAIL",
            "message": "属主不符合基线；属组不符合基线。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "归属错误，但当前不能据此认定可篡改或提权" in html
    assert "不应直接引用这条基线说明" not in html


def test_html_keeps_baseline_impact_for_managed_target_mismatch(
    tmp_path: Path,
) -> None:
    result = make_result()
    result["summary"]["FAIL"] = 2
    result["findings"].append(
        {
            "checker": "dac",
            "reference": "common",
            "resource": "/etc/resolv.conf",
            "baseline": {
                "id": "dac-0062",
                "owner": "root",
                "group": "root",
                "mode": "0644",
                "note": "链接目标错误时可被替换，导致解析劫持或提权。",
                "managed_targets": [
                    {"path": "/run/systemd/resolve/resolv.conf"}
                ],
            },
            "actual": {
                "owner": "root",
                "group": "root",
                "mode": "0644",
                "kind": "file",
                "target": "/home/kylin/resolv.conf",
            },
            "status": "FAIL",
            "message": "属组不符合基线。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "链接目标错误时可被替换" in html
    assert "归属错误，但当前不能据此认定可篡改或提权" not in html


def test_html_uses_generic_impact_for_unlisted_special_bits(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["PASS"] = 2
    result["findings"].append(
        {
            "checker": "suid_sgid",
            "reference": "ubuntu",
            "resource": "/usr/bin/example",
            "baseline": {},
            "actual": {"mode": "4755", "kind": "file"},
            "status": "FAIL",
            "message": "存在 SUID/SGID 位，但不在白名单内。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "影响（通用规则）" in html
    assert "白名单外的 SUID/SGID 权限" in html


def test_html_explains_collection_error(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["COLLECT_ERROR"] = 1
    result["findings"].append(
        {
            "checker": "capabilities",
            "reference": "ubuntu",
            "resource": "文件 capability 全盘扫描",
            "baseline": {},
            "actual": {},
            "status": "COLLECT_ERROR",
            "message": "采集失败；/etc/kyexectl 无法访问。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "采集失败" in html
    assert "当前状态未知" in html
    assert "需补齐采集" in html


def test_html_omits_evidence_table(tmp_path: Path) -> None:
    path = write_html(make_result(), tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "采集证据" not in html
    assert "stat -c %a /etc/shadow" not in html
    assert len(html) < 12000


def test_baseline_text_explains_relaxed_dac_semantics() -> None:
    text = _baseline_text(
        {
            "owner": "root",
            "group": "root",
            "group_policy": "no_write",
            "modes": [
                {"kind": "file", "mode": "0644", "allow_extra_exec": True}
            ],
        }
    )

    assert "允许只读差异" in text
    assert "允许额外 x 位" in text


def test_baseline_text_shows_managed_target_ownership() -> None:
    text = _baseline_text(
        {
            "owner": "root",
            "group": "root",
            "managed_targets": [
                {
                    "path": "/run/systemd/resolve/resolv.conf",
                    "owner": "systemd-resolve",
                    "group": "systemd-resolve",
                }
            ],
            "modes": [{"kind": "file", "mode": "0644"}],
        }
    )

    assert "托管目标" in text
    assert "/run/systemd/resolve/resolv.conf" in text
    assert "systemd-resolve:systemd-resolve" in text


def test_actual_text_shows_symlink_target() -> None:
    text = _actual_text(
        {
            "owner": "root",
            "group": "root",
            "mode": "0777",
            "kind": "symlink",
            "target": "/opt/example.service",
        }
    )

    assert "符号链接" in text
    assert "/opt/example.service" in text
    assert "\n" in text


def test_actual_text_shows_target_for_followed_symlink() -> None:
    text = _actual_text(
        {
            "owner": "systemd-resolve",
            "group": "systemd-resolve",
            "mode": "0644",
            "kind": "file",
            "target": "/run/systemd/resolve/resolv.conf",
        }
    )

    assert "文件" in text
    assert "/run/systemd/resolve/resolv.conf" in text
    assert "\n" in text


def test_baseline_text_shows_content_requirement_not_impact() -> None:
    text = _baseline_text(
        {
            "id": "systemd-0001",
            "checker": "systemd_service",
            "check": "exec_target",
            "description": "执行目标被替换后可直接提权。",
            "services": ["*"],
        }
    )

    assert "执行目标、解释器、脚本及祖先目录" in text
    assert "范围：全部 service" in text
    assert "\n" in text
    assert "；" not in text
    assert "执行目标被替换后可直接提权" not in text
    assert "检查项" not in text


def test_baseline_text_shows_cron_scope() -> None:
    text = _baseline_text(
        {
            "id": "cron-0003",
            "checker": "cron",
            "check": "cron_environment",
            "description": "PATH 可被劫持时会提权。",
            "params": {
                "files": ["/etc/crontab", "/etc/cron.d/*"],
                "run_parts_dirs": ["/etc/cron.daily"],
            },
        }
    )

    assert "PATH 和加载器变量" in text
    assert "范围：2 个 cron 文件模式" in text
    assert "run-parts：1 个目录" in text
    assert "\n" in text
    assert "PATH 可被劫持时会提权" not in text


def test_baseline_text_shows_polkit_expected_values() -> None:
    text = _baseline_text(
        {
            "id": "polkit-0001",
            "checker": "polkit",
            "check": "polkit_action_defaults",
            "description": "授权过宽可导致拒绝服务。",
            "params": {
                "component": "tuned",
                "actions": [
                    {
                        "id": "com.redhat.tuned.start",
                        "expected": {
                            "any": "auth_admin",
                            "inactive": "auth_admin",
                            "active": "yes",
                        },
                    }
                ],
            },
        }
    )

    assert "action 默认授权不得宽于审批值" in text
    assert "组件：tuned" in text
    assert "审批：1 个 action" in text
    assert "期望：\nany=auth_admin\ninactive=auth_admin\nactive=yes" in text
    assert "\n" in text
    assert "授权过宽可导致拒绝服务" not in text


def test_html_attaches_content_rule_baseline_scope(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["NEED_REVIEW"] = 1
    result["findings"].append(
        {
            "checker": "polkit",
            "reference": "common",
            "resource": "polkit action defaults",
            "baseline": {
                "id": "polkit-0001",
                "checker": "polkit",
                "check": "polkit_action_defaults",
                "description": "授权过宽会导致拒绝服务。",
            },
            "actual": {"component": "tuned"},
            "status": "NEED_REVIEW",
            "message": "需复核",
            "evidence": None,
        }
    )
    rule = ContentRule(
        id="polkit-0001",
        checker="polkit",
        sheet="polkit 策略基线",
        category="polkit",
        reference="common",
        check="polkit_action_defaults",
        description="授权过宽会导致拒绝服务。",
        services=("*",),
        row_number=1,
        params={
            "component": "tuned",
            "actions": [
                {
                    "id": "com.redhat.tuned.start",
                    "expected": {
                        "any": "auth_admin",
                        "inactive": "auth_admin",
                        "active": "yes",
                    },
                }
            ],
        },
    )

    path = write_html(result, tmp_path / "report.html", content_rules=[rule])
    html = path.read_text(encoding="utf-8")

    assert "组件：tuned" in html
    assert "审批：1 个 action" in html
    assert "期望：\nany=auth_admin\ninactive=auth_admin\nactive=yes" in html


def test_baseline_text_summarizes_large_service_whitelist() -> None:
    text = _baseline_text(
        {
            "check": "root_service_whitelist",
            "description": "白名单",
            "services": [f"demo-{index}.service" for index in range(10)],
        }
    )

    assert "服务白名单：10 项" in text


def test_actual_text_shows_systemd_issue_details() -> None:
    text = _actual_text(
        {
            "unit": "demo.service",
            "field": "ExecStart",
            "path": "/usr/bin/demo",
            "issue": "script_writable",
            "user": "root",
            "group": "root",
            "capabilities": ["cap_sys_admin"],
            "umask": "0000",
            "issues": ["script_writable", "environment_file_writable"],
        }
    )

    assert "服务：demo.service" in text
    assert "字段：ExecStart" in text
    assert "路径：/usr/bin/demo" in text
    assert "问题：script_writable" in text
    assert "运行身份：root:root" in text
    assert "能力：cap_sys_admin" in text
    assert "UMask：0000" in text
    assert "共 2 项问题" in text


def test_html_explains_systemd_collection_error(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["COLLECT_ERROR"] = 1
    result["findings"].append(
        {
            "checker": "systemd_service",
            "reference": "common",
            "resource": "systemd 服务配置采集",
            "baseline": {},
            "actual": {},
            "status": "COLLECT_ERROR",
            "message": "采集失败（退出码 1）：systemctl: command not found",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "systemd 服务配置采集" in html
    assert "systemctl: command not found" in html
    assert "当前状态未知" in html


def test_html_uses_systemd_impact_fallback(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["FAIL"] = 2
    result["findings"].append(
        {
            "checker": "systemd_service",
            "reference": "common",
            "resource": "demo.service",
            "baseline": {"id": "systemd-0001", "check": "exec_target"},
            "actual": {
                "unit": "demo.service",
                "field": "ExecStart",
                "path": "/opt/demo",
                "issue": "executable_writable",
            },
            "status": "FAIL",
            "message": "执行目标可被普通用户替换。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert (
        "systemd 服务配置可能引入 root 代码执行、配置篡改或权限提升风险"
        in html
    )
