from pathlib import Path

from kylin_audit.models import ContentRule
from kylin_audit.report.html_report import (
    _account_summary,
    _actual_text,
    _baseline_text,
    _build_risk_groups,
    _display_finding,
    _rule_title,
    write_html,
)


def make_result() -> dict:
    return {
        "scan_time": "2026-11-18T00:00:00+00:00",
        "host": {"hostname": "kylin-test", "ip": "127.0.0.1", "NAME": "Kylin", "VERSION": "V11", "VERSION_ID": "V11"},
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
    assert "权限：0644" in html
    assert "。；" not in html
    assert "<th>影响</th>" in html
    assert "影响（基线表）：判定：" not in html
    assert "影响（基线规则）" in html
    assert '<span class="risk-rule">文件属主与权限位</span>' in html
    assert "文件属主与权限位 · dac-0010" not in html
    assert "口令散列可被读取时" in html
    assert "/usr/bin/passwd" not in html
    assert "V11权限基线检查报告" in html
    assert "扫描时间" in html
    assert "未发现明确可直接利用的权限配置项" in html
    assert "存在以下明确为安全风险的配置不当项，判定为门禁阻断" in html
    assert "仅当问题可被已确认的普通登录账号直接利用" not in html
    assert "基线文件" not in html
    assert "baseline.json" not in html
    assert "127.0.0.1" not in html
    assert "系统类型" not in html
    assert "参考基线" not in html
    assert "基线版本" not in html
    assert "基线 SHA256" not in html
    assert "direct-privilege-v2" not in html
    assert "共 2 项" in html
    assert "通过率 50%" in html
    assert "风险提示" in html
    assert '<h3 class="risk-section-title">风险提示 <span>1 项 · 1 类</span></h3>' in html
    assert "不合规" not in html
    assert '<details class="risk-group notice" data-risk-type="notice">' in html
    assert "<code>01</code>" in html
    assert "采集异常" in html
    assert "无采集异常" in html
    assert "其他核查记录" in html
    assert "无其他核查记录" in html
    assert "账号上下文" not in html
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
            "baseline": {"mode": "0755", "note": "该危害不应出现在未涉及结果中。"},
            "actual": {},
            "status": "NOT_APPLICABLE",
            "message": "目标系统未匹配到该基线资源。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert '<details class="status-group" data-status="NOT_APPLICABLE">' in html
    assert "未涉及 1 项" not in html
    assert ">1 项</span>" in html
    assert "该危害不应出现在未涉及结果中" not in html
    assert "其他核查记录" in html
    assert "不计入风险项" in html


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

    actionable = html.split("<h2>其他核查记录</h2>", 1)[0]
    other = html.split("<h2>其他核查记录</h2>", 1)[1]
    assert "/etc/shadow" in actionable
    assert "/usr/bin/stricter" not in actionable
    assert "/etc/dnf" not in actionable
    assert "<details class=\"status-group\" data-status=\"STRICTER\">" in other
    assert "<details class=\"status-group\" data-status=\"NOT_APPLICABLE\">" in other
    assert "1 项，归并为 1 类" in other
    assert "代表资源" in other
    assert "共 4 项" in html
    assert "通过率 25%" in html
    assert "风险提示" in html


def test_html_numbers_gate_reasons_without_exposing_policy_id(tmp_path: Path) -> None:
    result = make_result()
    result["account_context"] = {
        "users": {
            "alice": {
                "class": "interactive_unprivileged",
                "is_login": True,
                "groups": ["alice"],
            }
        },
        "groups": {"alice": {"members": ["alice"]}},
    }
    result["gate"] = {
        "decision": "FAIL",
        "policy_version": "direct-privilege-v2",
        "reason_count": 1,
        "reasons": [
            {
                "checker": "dac",
                "rule": "dac-0010",
                "resource": "/etc/shadow",
                "explanation": "mode too wide。；owner mismatch",
            }
        ],
        "truncated": False,
    }

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "B01" not in html
    assert '<span class="reason-index">R01-01</span>' in html
    assert '<td><code>R01-01</code></td>' in html
    assert "阻断项：1 条" in html
    assert "门禁阻断" in html
    assert '<h3 class="risk-section-title">门禁阻断 <span>1 项</span></h3>' in html
    assert '<details class="risk-group gate" data-risk-type="gate" open>' in html
    assert '<span class="row-badge gate">门禁阻断</span>' in html
    assert "direct-privilege-v2" not in html
    assert "账号上下文" not in html


def test_html_title_uses_os_release_version_field(tmp_path: Path) -> None:
    result = make_result()
    result["host"]["VERSION"] = "V12 (Test)"
    result["host"]["PRETTY_NAME"] = "Kylin Linux Advanced Server V99 (Wrong)"
    result["profile"]["system_type"] = "server"

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "V12 (Test)权限基线检查报告" in html
    assert "V99" not in html


def test_html_uses_account_context_for_admin_ownership_impact(
    tmp_path: Path,
) -> None:
    result = make_result()
    result["summary"]["FAIL"] = 2
    result["account_context"] = {
        "users": {
            "kylin": {
                "class": "admin",
                "is_login": True,
                "groups": ["kylin"],
            }
        },
        "groups": {"kylin": {"members": []}},
    }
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

    assert "该资源应由 root 管理" in html
    assert "当前属主 kylin 非 root 且拥有写权限" in html
    assert "普通用户可直接替换或篡改" in html
    assert "不能因其具备 sudo/wheel 权限" not in html
    assert "属组 kylin 仅含" not in html
    assert "归属错误，但当前不能据此认定可篡改或提权" not in html
    assert "不应直接引用这条基线说明" not in html


def test_html_uses_account_context_for_service_group_ownership_impact(
    tmp_path: Path,
) -> None:
    result = make_result()
    result["summary"]["FAIL"] = 2
    result["account_context"] = {
        "users": {
            "daemon": {
                "class": "service",
                "is_login": False,
                "groups": ["daemon"],
            }
        },
        "groups": {"daemon": {"members": []}},
    }
    result["findings"].append(
        {
            "checker": "dac",
            "reference": "common",
            "resource": "/etc/at.deny",
            "baseline": {
                "id": "dac-0028",
                "owner": "root",
                "group": "root",
                "mode": "0644",
                "note": "不应直接引用这条基线说明。",
            },
            "actual": {
                "owner": "root",
                "group": "daemon",
                "mode": "0640",
                "kind": "file",
            },
            "status": "FAIL",
            "message": "属组不符合基线。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "未形成普通用户写入路径" in html
    assert "系统服务组" not in html
    assert "归属错误，但当前不能据此认定可篡改或提权" not in html


def test_html_uses_account_context_for_interactive_group_read_exposure(
    tmp_path: Path,
) -> None:
    result = make_result()
    result["summary"]["FAIL"] = 2
    result["account_context"] = {
        "users": {
            "alice": {
                "class": "interactive_unprivileged",
                "is_login": True,
                "groups": ["staff"],
            }
        },
        "groups": {"staff": {"members": ["alice"]}},
    }
    result["findings"].append(
        {
            "checker": "dac",
            "reference": "common",
            "resource": "/var/lib/example/status",
            "baseline": {
                "id": "dac-0100",
                "owner": "root",
                "group": "root",
                "mode": "0644",
                "note": "不应直接引用这条基线说明。",
            },
            "actual": {
                "owner": "root",
                "group": "staff",
                "mode": "0640",
                "kind": "file",
            },
            "status": "FAIL",
            "message": "属组不符合基线。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "普通用户可通过属组 staff 读取该资源" in html
    assert "未形成直接篡改路径" in html
    assert "属组 staff 含普通交互用户" not in html
    assert "归属错误，但当前不能据此认定可篡改或提权" not in html


def test_html_marks_unknown_ownership_group_for_review(tmp_path: Path) -> None:
    result = make_result()
    result["summary"]["FAIL"] = 2
    result["account_context"] = {
        "users": {
            "root": {
                "class": "root",
                "is_login": True,
                "groups": ["root"],
            }
        },
        "groups": {"root": {"members": []}},
    }
    result["findings"].append(
        {
            "checker": "dac",
            "reference": "common",
            "resource": "/etc/example.conf",
            "baseline": {
                "id": "dac-0101",
                "owner": "root",
                "group": "root",
                "mode": "0644",
                "note": "不应直接引用这条基线说明。",
            },
            "actual": {
                "owner": "root",
                "group": "mystery",
                "mode": "0640",
                "kind": "file",
            },
            "status": "FAIL",
            "message": "属组不符合基线。",
            "evidence": None,
        }
    )

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "账号身份未完全确认，无法排除普通用户可利用性，需人工核实" in html
    assert "账号上下文中未识别属组" not in html
    assert "归属错误，但当前不能据此认定可篡改或提权" not in html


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


def test_actual_text_summarizes_aggregated_udev_entries() -> None:
    text = _actual_text(
        {
            "count": 23,
            "file_count": 6,
            "risk_file_count": 2,
            "problem_count": 2,
            "review_count": 21,
            "files": [
                {"path": "/usr/lib/udev/rules.d/50-demo.rules", "count": 18, "problem_count": 2, "review_count": 16},
                {"path": "/etc/udev/rules.d/99-local.rules", "count": 5, "problem_count": 0, "review_count": 5},
            ],
            "entries": [{} for _ in range(2)],
        }
    )

    assert text.splitlines() == [
        "命中：23 条，涉及 6 个文件",
        "可判定问题：2 条；潜在风险：21 条",
        "/usr/lib/udev/rules.d/50-demo.rules：18 条（问题 2，潜在风险 16）",
        "/etc/udev/rules.d/99-local.rules：5 条（问题 0，潜在风险 5）",
    ]


def test_actual_text_lists_udev_rule_file_issues() -> None:
    text = _actual_text(
        {
            "path": "/etc/udev/rules.d/99-test.rules",
            "issues": [
                {
                    "line": "8",
                    "directive": 'RUN+="/opt/helper --arg"',
                    "problem": "parent directory is writable",
                }
            ],
        }
    )

    assert 'RUN+="/opt/helper --arg"' in text
    assert "parent directory is writable" in text
    assert len(text.splitlines()) == 2


def test_udev_finding_renders_rule_file_and_issue(tmp_path: Path) -> None:
    result = make_result()
    result["findings"] = [
        {
            "checker": "udev",
            "reference": "common",
            "resource": "/etc/udev/rules.d/99-demo.rules",
            "baseline": {
                "id": "udev-0003",
                "checker": "udev",
                "directives": ["RUN+=external"],
            },
            "actual": {
                "path": "/etc/udev/rules.d/99-demo.rules",
                "issues": [
                    {
                        "line": "8",
                        "directive": 'RUN+="/opt/helper --arg"',
                        "problem": "parent directory is writable",
                    }
                ],
            },
            "status": "FAIL",
            "message": "replaceable helper",
            "evidence": None,
        }
    ]

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "/etc/udev/rules.d/99-demo.rules" in html
    assert "RUN+=" in html
    assert "parent directory is writable" in html


def test_actual_text_summarizes_clean_udev_rules() -> None:
    text = _actual_text(
        {"checked_count": 4, "file_count": 2, "issues": []}
    )

    assert "4" in text
    assert "2" in text


def test_actual_text_uses_full_risk_file_count_when_files_are_truncated() -> None:
    files = [
        {
            "path": f"/etc/udev/rules.d/{index:02d}-test.rules",
            "count": 1,
            "problem_count": 0,
            "review_count": 1,
        }
        for index in range(20)
    ]
    text = _actual_text(
        {
            "count": 25,
            "file_count": 25,
            "risk_file_count": 25,
            "problem_count": 0,
            "review_count": 25,
            "files": files,
            "entries": [{} for _ in range(10)],
        }
    )

    assert "...另有 20 个文件存在问题" in text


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
    assert "范围：全部 service" not in text
    assert "\n" in text
    assert "；" not in text
    assert "执行目标被替换后可直接提权" not in text
    assert "检查项" not in text


def test_baseline_text_explains_udev_directives() -> None:
    run_text = _baseline_text({"checker": "udev", "directives": ["RUN+=external"]})
    import_text = _baseline_text({"checker": "udev", "directives": ["IMPORT{program}=external"]})

    assert "RUN+=" in run_text
    assert "IMPORT{program}" in import_text
    assert "root" in run_text
    assert "root" in import_text
    assert "RUN+=external" not in run_text
    assert "IMPORT{program}=external" not in import_text
    title = _rule_title({"baseline": {"id": "udev-0004", "checker": "udev"}})
    assert "udev" in title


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


def test_baseline_text_for_polkit_action_inventory_is_concise() -> None:
    baseline = {
        "id": "polkit-0044",
        "checker": "polkit",
        "check": "polkit_action_inventory",
        "description": "盘点所有 action。",
    }

    text = _baseline_text(baseline)

    assert text == "未列入基线的 action，默认免认证需有审批依据"
    assert "范围：" not in text
    assert "不得无需认证" not in text


def test_actual_text_shows_permissive_action_facts() -> None:
    actual = {
        "action": "org.vendor.helper",
        "any": "yes",
        "inactive": "yes",
        "active": "auth_admin",
        "exec_path": "/usr/bin/vendor-helper",
        "exec_argv": [],
        "policy_path": "/usr/share/polkit-1/actions/org.vendor.helper.policy",
    }

    text = _actual_text(actual)

    assert text == (
        "any=yes\n"
        "inactive=yes\n"
        "active=auth_admin\n"
        "exec.path=/usr/bin/vendor-helper\n"
        "exec.argv=未配置"
    )
    assert "Action 总数" not in text
    assert "示例" not in text


def test_actual_text_shows_permissive_action_arguments_when_declared() -> None:
    text = _actual_text(
        {
            "action": "org.vendor.narrow",
            "any": "yes",
            "inactive": "no",
            "active": "no",
            "exec_path": "/usr/bin/vendor-helper",
            "exec_argv": ["--status", "--quiet"],
        }
    )

    assert "exec.argv=--status、--quiet" in text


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


def test_baseline_text_summarizes_large_service_scope() -> None:
    text = _baseline_text(
        {
            "check": "exec_target",
            "description": "白名单",
            "services": [f"demo-{index}.service" for index in range(10)],
        }
    )

    assert "服务白名单：10 项" in text


def test_actual_text_shows_systemd_issue_details() -> None:
    text = _actual_text(
        {
            "unit": "accounts-daemon.service",
            "field": "StateDirectory",
            "path": "/var/lib/AccountsService",
            "issue": "权限位 0775 允许属组写入",
            "owner": "root",
            "group": "root",
            "mode": "0775",
        }
    )

    assert text.splitlines() == [
        "StateDirectory：/var/lib/AccountsService",
        "权限：0775 root:root",
        "问题：权限位 0775 允许属组写入",
    ]
    assert "服务：" not in text


def test_actual_text_shows_multiple_systemd_issues() -> None:
    text = _actual_text(
        {
            "unit": "systemd-journald@.service",
            "issues": [
                {
                    "field": "RuntimeDirectory",
                    "issue": "服务生成目录名含说明符或通配符，无法静态确认",
                },
                {
                    "field": "LogsDirectory",
                    "issue": "服务生成目录名含说明符或通配符，无法静态确认",
                },
            ],
        }
    )

    assert "RuntimeDirectory：服务生成目录名含说明符或通配符，无法静态确认" in text
    assert "LogsDirectory：服务生成目录名含说明符或通配符，无法静态确认" in text
    assert "共 2 项问题" not in text


def test_actual_text_shows_umask_and_identity_facts() -> None:
    umask_text = _actual_text(
        {
            "unit": "demo.service",
            "field": "UMask",
            "value": "0002",
            "issue": "未同时屏蔽属组和其他用户的写权限",
            "umask": "0002",
        }
    )
    assert umask_text.splitlines() == [
        "UMask：0002",
        "问题：未同时屏蔽属组和其他用户的写权限",
    ]

    identity_text = _actual_text(
        {
            "unit": "demo.service",
            "field": "AmbientCapabilities",
            "value": "cap_sys_admin, cap_sys_rawio",
            "issue": "含高风险能力，需确认必要性",
            "user": "nobody",
            "group": "",
            "dynamic_user": "no",
            "capabilities": ["cap_sys_admin", "cap_sys_rawio"],
        }
    )
    assert identity_text.splitlines() == [
        "运行身份：nobody",
        "AmbientCapabilities：cap_sys_admin, cap_sys_rawio",
        "问题：含高风险能力，需确认必要性",
    ]


def test_baseline_text_shows_only_hit_directories_requirement() -> None:
    baseline = {
        "id": "systemd-0005",
        "checker": "systemd_service",
        "check": "directories_umask",
        "services": ["*"],
    }
    actual = {
        "unit": "accounts-daemon.service",
        "field": "StateDirectory",
        "path": "/var/lib/AccountsService",
        "issue": "权限位 0775 允许属组写入",
    }

    text = _baseline_text(baseline, actual)

    assert "RuntimeDirectory、StateDirectory、CacheDirectory、LogsDirectory、ReadWritePaths" in text
    assert "ReadWritePaths 目录不得被非特权用户写入" in text
    assert "UMask 必须" not in text
    assert "范围：全部 service" not in text


def test_baseline_text_shows_only_hit_umask_requirement() -> None:
    baseline = {
        "id": "systemd-0005",
        "checker": "systemd_service",
        "check": "directories_umask",
        "services": ["*"],
    }
    actual = {
        "unit": "demo.service",
        "field": "UMask",
        "value": "0002",
        "issue": "未同时屏蔽属组和其他用户的写权限",
    }

    text = _baseline_text(baseline, actual)

    assert "UMask 必须同时屏蔽属组和其他用户的写权限" in text
    assert "RuntimeDirectory" not in text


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


def test_account_summary_excludes_nologin_from_interactive_users() -> None:
    summary = _account_summary({
        "users": {
            "nobody": {
                "class": "interactive_unprivileged",
                "is_login": False,
                "groups": [],
            },
            "alice": {
                "class": "interactive_unprivileged",
                "is_login": True,
                "groups": [],
            },
        },
        "groups": {},
    })
    assert summary["counts"]["interactive_unprivileged"] == 1
    assert summary["counts"]["service"] == 1
    assert summary["unprivileged_users"] == ["alice"]


def test_unbaselined_device_finding_does_not_claim_baseline_deviation() -> None:
    finding = {
        "checker": "device_nodes",
        "reference": "common",
        "resource": "/dev/vendor-debug",
        "baseline": {},
        "actual": {"owner": "root", "group": "root", "mode": "0666", "kind": "char"},
        "status": "NEED_REVIEW",
        "message": "待评估设备节点：当前权限允许普通用户写入。",
    }

    display = _display_finding(finding)

    assert display["baseline_text"] == "待评估设备节点"
    assert "偏离基线" not in display["impact_text"]
    assert "补充基线" not in display["impact_text"]


def test_unbaselined_device_group_uses_evaluable_label() -> None:
    groups = _build_risk_groups(
        [
            {
                "checker": "device_nodes",
                "status": "NEED_REVIEW",
                "baseline": {},
                "resource": "/dev/nvidiactl",
                "actual": {},
                "message": "待评估设备节点：当前权限允许普通用户写入。",
            }
        ]
    )

    assert len(groups) == 1
    assert groups[0]["checker_label"] == "设备节点权限"
    assert groups[0]["rule_label"] == ""
    assert groups[0]["baseline_id"] == ""


def test_unbaselined_generic_group_uses_neutral_label() -> None:
    groups = _build_risk_groups(
        [
            {
                "checker": "udev",
                "status": "NEED_REVIEW",
                "baseline": {},
                "resource": "/etc/udev/rules.d/99-vendor.rules",
                "actual": {},
                "message": "基线外规则文件需确认来源。",
            }
        ]
    )

    assert len(groups) == 1
    assert groups[0]["checker_label"] == "udev 规则"
    assert groups[0]["rule_label"] == ""
    assert groups[0]["baseline_id"] == ""


def test_content_rule_impact_overrides_judgement_description() -> None:
    impact = (
        "未审批 action 若默认免认证授权，普通用户可直接调用该组件提供的特权操作，"
        "可能造成配置篡改、服务中断或权限边界被绕过。"
    )
    finding = {
        "checker": "polkit",
        "reference": "common",
        "resource": "polkit action inventory",
        "baseline": {
            "id": "polkit-0044",
            "checker": "polkit",
            "check": "polkit_action_inventory",
            "description": (
                "盘点 pkaction 输出的全部 action；"
                "auth_self/auth_self_keep 仅计数，其他认证要求或默认拒绝不报。"
            ),
            "params": {"impact": impact},
        },
        "actual": {},
        "status": "NEED_REVIEW",
        "message": "发现未审批 action",
    }

    display = _display_finding(finding)

    assert display["impact_text"] == impact
    assert "仅计数" not in display["impact_text"]
    assert display["impact_label"] == "影响（基线规则）"


def test_risk_group_labels_for_unbaselined_and_collect_error_findings() -> None:
    groups = _build_risk_groups(
        [
            {
                "checker": "suid_sgid",
                "status": "NEED_REVIEW",
                "baseline": {},
                "resource": "/opt/qax/qaxbrowser-sandbox",
                "actual": {},
                "message": "",
            },
            {
                "checker": "suid_sgid",
                "status": "FAIL",
                "baseline": {"id": "suid_sgid-0024"},
                "resource": "/usr/bin/at",
                "actual": {},
                "message": "",
            },
            {
                "checker": "polkit",
                "status": "COLLECT_ERROR",
                "baseline": {},
                "resource": "/usr/share/polkit-1/actions/broken.policy",
                "actual": {},
                "message": "",
            },
            {
                "checker": "dac",
                "status": "FAIL",
                "baseline": {
                    "id": "dac-0001",
                    "category": "一、系统与程序资源",
                    "note": "系统账户文件可被普通用户篡改时，可替换账户记录。",
                },
                "resource": "/etc/passwd",
                "actual": {},
                "message": "",
            },
        ]
    )

    labels = {group["checker"]: group["rule_label"] for group in groups}
    assert labels == {
        "suid_sgid": "",
        "polkit": "采集异常",
        "dac": "",
    }
    suid_groups = [group for group in groups if group["checker"] == "suid_sgid"]
    assert len(suid_groups) == 1
    assert suid_groups[0]["count"] == 2
    dac_group = next(group for group in groups if group["checker"] == "dac")
    assert dac_group["baseline_id"] == ""
    assert dac_group["count"] == 1


def test_rule_title_uses_concise_baseline_text() -> None:
    assert _rule_title(
        {
            "checker": "polkit",
            "baseline": {"id": "polkit-0044"},
        }
    ) == "未列入 action 默认免认证需有审批依据"
    assert _rule_title(
        {
            "checker": "systemd_service",
            "baseline": {"id": "systemd-0001"},
        }
    ) == "服务执行目标不可被普通用户替换"
    assert _rule_title(
        {
            "checker": "dac",
            "baseline": {
                "id": "dac-0010",
                "category": "二、账户、认证与凭据",
                "note": "口令散列可被读取时，可离线爆破或伪造账户凭据，导致提权。",
            },
        }
    ) == "口令散列可被读取"


def test_html_hides_polkit_inventory_notice_but_keeps_permission_failure(
    tmp_path: Path,
) -> None:
    result = make_result()
    result["summary"].update({"PASS": 0, "FAIL": 1, "NEED_REVIEW": 1})
    result["findings"] = [
        {
            "checker": "polkit",
            "reference": "common",
            "resource": "inventory-notice-resource",
            "baseline": {
                "id": "polkit-0043",
                "checker": "polkit",
                "check": "polkit_rule_files",
                "description": "未列入基线的规则文件需确认授权范围。",
            },
            "actual": {"additional_count": 3},
            "status": "NEED_REVIEW",
            "message": "发现基线范围外的规则文件。",
            "evidence": None,
        },
        {
            "checker": "polkit",
            "reference": "common",
            "resource": "permission-failure-resource",
            "baseline": {
                "id": "polkit-0043",
                "checker": "polkit",
                "check": "polkit_rule_files",
                "description": "规则文件权限不安全。",
            },
            "actual": {"owner": "cl", "group": "cl", "mode": "0666", "kind": "file"},
            "status": "FAIL",
            "message": "规则文件可被普通用户写入。",
            "evidence": None,
        },
    ]

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")

    assert "inventory-notice-resource" not in html
    assert "permission-failure-resource" in html
def _asset_finding(
    path: str,
    *,
    checker: str = "suid_sgid",
    status: str = "NEED_REVIEW",
    gate_blocked: bool = False,
) -> dict:
    return {
        "checker": checker,
        "status": status,
        "baseline": {},
        "baseline_text": "基线外核查项",
        "resource": path,
        "actual": {},
        "actual_text": "",
        "message": "",
        "message_text": "",
        "impact_text": "",
        "impact_label": "影响（本次判定）",
        "gate_blocked": gate_blocked,
    }


def test_notice_assets_collapse_inside_one_checker_group() -> None:
    findings = [
        _asset_finding(f"/var/lib/docker/overlay2/{index}/merged/usr/bin/demo")
        for index in range(22)
    ]
    findings.extend(
        _asset_finding(f"/var/opt/kaiming/layers/{index}/bin/demo")
        for index in range(13)
    )
    findings.extend(
        _asset_finding(f"/home/cl/.backup/{index}/bin/demo")
        for index in range(2)
    )
    findings.append(_asset_finding("/usr/local/bin/host-tool"))

    groups = _build_risk_groups(findings)

    assert len(groups) == 1
    group = groups[0]
    assert group["checker"] == "suid_sgid"
    assert group["is_gate"] is False
    assert group["rule_label"] == ""
    assert group["count"] == 38
    assert len(group["findings"]) == 4
    by_resource = {finding["resource"]: finding for finding in group["findings"]}
    assert "容器镜像层资产（22 项）" in by_resource
    assert "自研组件层资产（13 项）" in by_resource
    assert "备份资产（2 项）" in by_resource
    assert "/usr/local/bin/host-tool" in by_resource
    summary = by_resource["容器镜像层资产（22 项）"]
    assert "命中：22 项" in summary["actual_text"]
    assert "样本：" in summary["actual_text"]
    assert "另有 17 项" in summary["actual_text"]
    assert summary["actual_text"].count("/var/lib/docker/overlay2/") == 5

def test_asset_aggregation_does_not_hide_gate_items() -> None:
    findings = [
        _asset_finding("/var/lib/docker/overlay2/demo/merged/usr/bin/demo"),
        _asset_finding("/usr/bin/at", status="FAIL", gate_blocked=True),
    ]

    groups = _build_risk_groups(findings)
    suid_groups = [group for group in groups if group["checker"] == "suid_sgid"]

    assert len(suid_groups) == 2
    assert {group["is_gate"] for group in suid_groups} == {True, False}
    assert sum(group["count"] for group in suid_groups) == 2


def test_actual_text_renders_cron_root_jobs_and_reviews() -> None:
    text = _actual_text(
        {
            "root_jobs": 9,
            "review_count": 1,
            "reviews": ["/etc/cron.d/vhlg-pwn: /usr/bin/gcc -shared -o /tmp/x.so"],
        }
    )

    assert "Root 任务：9" in text
    assert "潜在风险：1 条" in text
    assert "/etc/cron.d/vhlg-pwn" in text
    assert "/usr/bin/gcc" in text


def test_actual_text_renders_polkit_local_error_path_and_issue() -> None:
    text = _actual_text(
        {
            "kind": "file_read",
            "path": "/etc/polkit-1/rules.d/50-demo.rules",
            "issue": "permission denied",
        }
    )

    assert "路径：/etc/polkit-1/rules.d/50-demo.rules" in text
    assert "问题：permission denied" in text

def test_cron_unlisted_entries_render_as_separate_rows(tmp_path: Path) -> None:
    result = make_result()
    result["summary"] = {
        "PASS": 0,
        "STRICTER": 0,
        "FAIL": 0,
        "NOT_APPLICABLE": 0,
        "NEED_REVIEW": 1,
        "COLLECT_ERROR": 0,
    }
    result["findings"] = [
        {
            "checker": "cron",
            "reference": "common",
            "resource": "root 定时任务白名单",
            "baseline": {
                "id": "cron-0004",
                "checker": "cron",
                "check": "cron_root_whitelist",
                "description": "root 定时任务入口应纳入审批白名单。",
            },
            "actual": {
                "entries": 14,
                "unlisted_count": 2,
                "unlisted": [
                    {
                        "identifier": "/bin/bash",
                        "command": "/bin/bash -c 'sleep 58 && /opt/kingsoft/wtool/wpsupdate /from:task'",
                        "source": "/etc/cron.d/wpsupdatetask",
                        "line": "1",
                    },
                    {
                        "identifier": "/opt/kingsoft/wtool/wpsupdateserver",
                        "command": "/opt/kingsoft/wtool/wpsupdateserver",
                        "source": "/etc/cron.d/wpsupdatetask",
                        "line": "2",
                    },
                ],
            },
            "status": "NEED_REVIEW",
            "message": "存在未纳入审批白名单的 root 定时任务。",
            "evidence": None,
        }
    ]

    path = write_html(result, tmp_path / "report.html")
    html = path.read_text(encoding="utf-8")
    rows = [
        chunk
        for chunk in html.split("<tr>")
        if "sleep 58" in chunk or "wpsupdateserver" in chunk
    ]

    assert len(rows) == 2
    first = next(row for row in rows if "sleep 58" in row)
    second = next(row for row in rows if "wpsupdateserver" in row)
    assert first != second
    assert ">01</code>" in first
    assert ">02</code>" in second
    assert "/etc/cron.d/wpsupdatetask:1" in first
    assert "/etc/cron.d/wpsupdatetask:2" in second
    assert "入口：" not in first
    assert "入口：" not in second
    assert "来源：" not in first
    assert "来源：" not in second
    assert "可能存在风险，需核实" in first
    assert "需核实命令来源" in first
