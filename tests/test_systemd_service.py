import json

import pytest

from kylin_audit.checkers.systemd_service import check_systemd_service
from kylin_audit.models import BaselineRule, ContentRule, ModeSpec, Status


def make_content_rule(
    check: str = "exec_target",
    services=("*",),
    **kwargs,
) -> ContentRule:
    values = {
        "id": "systemd-test",
        "checker": "systemd_service",
        "sheet": "systemd 服务配置基线",
        "category": "test",
        "reference": "common",
        "check": check,
        "description": "test description",
        "services": tuple(services),
        "row_number": 4,
    }
    values.update(kwargs)
    return ContentRule(**values)


def make_unit(unit_id: str = "demo.service", **kwargs) -> dict:
    unit = {
        "id": unit_id,
        "canonical": unit_id,
        "names": [unit_id],
        "masked": False,
        "root": True,
        "fields": {"User": ["root"], "UMask": ["0022"]},
        "exec": [],
        "issues": [],
        "path_refs": [],
    }
    unit.update(kwargs)
    return unit


def make_resource(
    path: str = "/usr/bin/demo",
    owner: str = "root",
    group: str = "root",
    mode=0o755,
    kind: str = "file",
    refs=None,
    target=None,
) -> dict:
    return {
        "path": path,
        "owner": owner,
        "group": group,
        "mode": mode,
        "kind": kind,
        "target": target,
        "refs": refs
        if refs is not None
        else [
            {
                "unit": "demo.service",
                "field": "ExecStart",
                "role": "executable",
                "scope": "main",
            }
        ],
    }


def run_check(rule, units, resources=None, errors=None):
    return check_systemd_service(
        [rule],
        {
            "units": units,
            "resources": resources or [],
            "errors": errors or [],
        },
    )


def test_exec_target_passes_for_normal_service() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/bin/demo",
            }
        ]
    )

    findings = run_check(make_content_rule(), [unit], [make_resource()])

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status is Status.PASS
    assert finding.actual["unit"] == "demo.service"
    assert finding.actual["field"] is None
    assert finding.actual["path"] is None


def test_template_instance_matches_template_rule() -> None:
    unit = make_unit(
        "demo@blue.service",
        canonical="demo@.service",
        names=["demo@blue.service", "demo@.service"],
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/bin/demo",
            }
        ],
    )

    findings = run_check(make_content_rule(services=("demo@.service",)), [unit])

    assert findings[0].status is Status.PASS
    assert findings[0].actual["unit"] == "demo@blue.service"


def test_alias_matches_rule() -> None:
    unit = make_unit(
        names=["demo.service", "demo-alias.service"],
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/bin/demo",
            }
        ],
    )

    findings = run_check(
        make_content_rule(services=("demo-alias.service",)),
        [unit],
    )

    assert findings[0].status is Status.PASS


def test_non_matching_service_is_not_applicable() -> None:
    unit = make_unit(
        "other.service",
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/bin/other",
            }
        ],
    )

    findings = run_check(make_content_rule(services=("demo.service",)), [unit])

    assert len(findings) == 1
    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].resource == "systemd 服务"
    assert findings[0].actual["unit"] is None


def test_rule_level_not_applicable_is_aggregated() -> None:
    units = [make_unit("one.service"), make_unit("two.service")]

    findings = run_check(make_content_rule(), units)

    assert len(findings) == 1
    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].actual["applicable_units"] == 2
    assert findings[0].actual["not_applicable_units"] == 2


def test_rule_level_not_applicable_is_suppressed_by_passing_service() -> None:
    units = [
        make_unit(
            "pass.service",
            exec=[
                {
                    "field": "ExecStart",
                    "scope": "main",
                    "value": "/usr/bin/pass",
                }
            ],
        ),
        make_unit("empty.service"),
    ]

    findings = run_check(make_content_rule("shell_interpolation"), units)

    assert len(findings) == 1
    assert findings[0].status is Status.PASS
    assert findings[0].actual["unit"] == "pass.service"


def test_masked_service_is_skipped() -> None:
    unit = make_unit(
        masked=True,
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/bin/demo",
            }
        ],
    )

    findings = run_check(make_content_rule(), [unit])

    assert findings[0].status is Status.NOT_APPLICABLE


def test_root_whitelist_accepts_exact_and_wildcard_services() -> None:
    rule = make_content_rule(
        "root_service_whitelist",
        services=("systemd-journald.service", "lvm2-*.service"),
    )
    units = [
        make_unit("systemd-journald.service", active_state="active"),
        make_unit("lvm2-lvmetad.service", active_state="active"),
    ]

    findings = run_check(rule, units)

    assert [finding.status for finding in findings] == [Status.PASS, Status.PASS]
    assert [finding.resource for finding in findings] == [
        "systemd-journald.service",
        "lvm2-lvmetad.service",
    ]


def test_root_whitelist_aggregates_unknown_root_service() -> None:
    rule = make_content_rule(
        "root_service_whitelist",
        services=("systemd-journald.service",),
    )

    findings = run_check(
        rule,
        [make_unit("demo.service", active_state="active", sub_state="running")],
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status is Status.NEED_REVIEW
    assert "未列入 systemd 服务审批白名单" in finding.message
    assert "其中 1 个当前处于运行状态" in finding.message
    assert finding.actual["root_service_count"] == 1
    assert finding.actual["approved_count"] == 0
    assert finding.actual["unapproved_count"] == 1
    assert finding.actual["exposure_counts"] == {"active": 1}
    assert finding.actual["unapproved_services"] == [
        {
            "unit": "demo.service",
            "exposure": "active",
            "active_state": "active",
            "sub_state": "running",
            "unit_file_state": "",
        }
    ]
    assert finding.actual["unapproved_total"] == 1
    assert finding.actual["truncated"] is False


def test_root_whitelist_aggregates_only_exposed_unit_states() -> None:
    rule = make_content_rule("root_service_whitelist", services=())
    units = [
        make_unit(
            "active.service",
            active_state="active",
            sub_state="running",
            unit_file_state="enabled",
        ),
        make_unit(
            "enabled.service",
            active_state="inactive",
            sub_state="dead",
            unit_file_state="enabled",
        ),
        make_unit(
            "static.service",
            active_state="inactive",
            sub_state="dead",
            unit_file_state="static",
        ),
        make_unit(
            "generated.service",
            active_state="inactive",
            sub_state="dead",
            unit_file_state="generated",
        ),
    ]

    findings = run_check(rule, units)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status is Status.NEED_REVIEW
    assert finding.actual["root_service_count"] == 3
    assert finding.actual["exposure_counts"] == {
        "active": 1,
        "enabled_not_running": 1,
        "generated": 1,
    }
    assert [
        item["exposure"] for item in finding.actual["unapproved_services"]
    ] == ["active", "enabled_not_running", "generated"]
    assert all(
        item["unit"] != "static.service"
        for item in finding.actual["unapproved_services"]
    )
    assert "其中 1 个当前处于运行状态" in finding.message


def test_root_whitelist_caps_aggregate_details() -> None:
    rule = make_content_rule("root_service_whitelist", services=())
    units = [
        make_unit(
            f"demo-{index:02d}.service",
            active_state="active",
            sub_state="running",
        )
        for index in range(35)
    ]

    findings = run_check(rule, units)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.actual["unapproved_count"] == 35
    assert finding.actual["unapproved_total"] == 35
    assert len(finding.actual["unapproved_services"]) == 30
    assert finding.actual["truncated"] is True


def test_root_whitelist_reports_approved_and_unapproved_counts() -> None:
    rule = make_content_rule(
        "root_service_whitelist",
        services=("approved.service",),
    )
    units = [
        make_unit("approved.service", active_state="active"),
        make_unit("unknown-a.service", active_state="active"),
        make_unit(
            "unknown-b.service",
            active_state="inactive",
            unit_file_state="enabled",
        ),
    ]

    findings = run_check(rule, units)

    assert [finding.status for finding in findings] == [
        Status.PASS,
        Status.NEED_REVIEW,
    ]
    aggregate = findings[1]
    assert aggregate.actual["root_service_count"] == 3
    assert aggregate.actual["approved_count"] == 1
    assert aggregate.actual["unapproved_count"] == 2


def test_root_whitelist_ignores_installed_not_running_units() -> None:
    rule = make_content_rule("root_service_whitelist", services=())
    unit = make_unit(
        "static.service",
        active_state="inactive",
        sub_state="dead",
        unit_file_state="static",
    )

    findings = run_check(rule, [unit])

    assert len(findings) == 1
    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].actual["unit"] is None
    assert "实际暴露" in findings[0].message


def test_root_whitelist_skips_masked_and_non_root_units() -> None:
    rule = make_content_rule(
        "root_service_whitelist",
        services=("systemd-journald.service",),
    )
    units = [
        make_unit("masked.service", masked=True),
        make_unit("user.service", root=False),
    ]

    findings = run_check(rule, units)

    assert len(findings) == 1
    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].resource == "root systemd 服务"
    assert "未发现实际暴露的 root systemd 服务" in findings[0].message


def test_root_whitelist_without_root_units_is_not_applicable() -> None:
    rule = make_content_rule("root_service_whitelist")

    findings = run_check(rule, [])

    assert len(findings) == 1
    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].actual["unit"] is None


@pytest.mark.parametrize(
    "kind",
    ["shell_interpolation", "dynamic_script", "dynamic_interpreter"],
)
def test_shell_dynamic_issue_kinds_need_review(kind: str) -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/bin/sh -c 'echo $HOME'",
            }
        ],
        issues=[
            {
                "field": "ExecStart",
                "kind": kind,
                "value": "/bin/sh -c 'echo $HOME'",
                "message": f"{kind} 需要人工确认",
                "role": "shell",
            }
        ],
    )

    findings = run_check(make_content_rule("shell_interpolation"), [unit])

    assert findings[0].status is Status.NEED_REVIEW
    assert kind in findings[0].message


@pytest.mark.parametrize(
    "kind",
    ["shell_interpolation", "dynamic_script", "dynamic_interpreter"],
)
@pytest.mark.parametrize(
    ("check", "field", "scope"),
    [
        ("exec_target", "ExecStart", "main"),
        ("auxiliary_exec", "ExecStartPre", "auxiliary"),
    ],
)
def test_dynamic_exec_issue_is_only_owned_by_shell_rule(
    kind: str,
    check: str,
    field: str,
    scope: str,
) -> None:
    unit = make_unit(
        exec=[
            {
                "field": field,
                "scope": scope,
                "value": "/bin/sh -c 'echo $HOME'",
            }
        ],
        issues=[
            {
                "field": field,
                "kind": kind,
                "value": "/bin/sh -c 'echo $HOME'",
                "message": f"{kind} 需要人工确认",
                "role": "shell",
            }
        ],
    )

    permission_findings = run_check(make_content_rule(check), [unit])
    shell_findings = run_check(make_content_rule("shell_interpolation"), [unit])

    assert permission_findings[0].status is Status.PASS
    assert shell_findings[0].status is Status.NEED_REVIEW


def test_plain_variable_arguments_do_not_trigger_shell_check() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/sbin/sshd -D $SSHD_OPTS",
            }
        ]
    )

    findings = run_check(make_content_rule("shell_interpolation"), [unit])

    assert findings[0].status is Status.PASS


def test_exec_target_dynamic_path_needs_review() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "$BIN --daemon",
            }
        ],
        issues=[
            {
                "field": "ExecStart",
                "kind": "dynamic_path",
                "value": "$BIN",
                "message": "可执行文件路径含变量、说明符或命令替换，无法静态确认",
                "role": "executable",
            }
        ],
    )

    findings = run_check(make_content_rule(), [unit])

    assert findings[0].status is Status.NEED_REVIEW
    assert "无法静态确认" in findings[0].message


def test_missing_exec_path_is_not_applicable() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/opt/demo/bin/demo",
            }
        ],
        issues=[
            {
                "field": "ExecStart",
                "kind": "path_missing",
                "value": "/opt/demo/bin/demo",
                "message": "路径当前不存在；未据此判定权限失败",
                "role": "executable",
            }
        ],
        path_refs=[
            {
                "path": "/opt/demo/bin/demo",
                "field": "ExecStart",
                "role": "executable",
                "scope": "main",
                "optional": False,
            }
        ],
    )

    findings = run_check(make_content_rule(), [unit])

    assert len(findings) == 1
    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].actual["applicable_units"] == 1
    assert "未发现可静态判定的配置项" in findings[0].message


def test_missing_path_does_not_suppress_other_issues() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "$BIN --daemon",
            }
        ],
        issues=[
            {
                "field": "ExecStart",
                "kind": "path_missing",
                "value": "/opt/demo/bin/demo",
                "message": "路径当前不存在；未据此判定权限失败",
                "role": "executable",
            },
            {
                "field": "ExecStart",
                "kind": "dynamic_path",
                "value": "$BIN",
                "message": "可执行文件路径含变量、说明符或命令替换，无法静态确认",
                "role": "executable",
            },
        ],
    )

    findings = run_check(make_content_rule(), [unit])

    assert len(findings) == 1
    assert findings[0].status is Status.NEED_REVIEW
    assert "无法静态确认" in findings[0].message
    assert "路径当前不存在" not in findings[0].message


def test_optional_missing_exec_path_is_ignored() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/opt/demo/bin/demo",
            }
        ],
        issues=[
            {
                "field": "ExecStart",
                "kind": "path_missing",
                "value": "/opt/demo/bin/demo",
                "message": "路径当前不存在；未据此判定权限失败",
                "role": "executable",
            }
        ],
        path_refs=[
            {
                "path": "/opt/demo/bin/demo",
                "field": "ExecStart",
                "role": "executable",
                "scope": "main",
                "optional": True,
            }
        ],
    )

    findings = run_check(make_content_rule(), [unit])

    assert findings[0].status is Status.PASS


def test_missing_environment_file_is_not_applicable() -> None:
    unit = make_unit(
        issues=[
            {
                "field": "EnvironmentFile",
                "kind": "path_missing",
                "value": "/etc/demo.env",
                "message": "环境文件不存在",
                "role": "environment_file",
            }
        ]
    )

    findings = run_check(make_content_rule("environment"), [unit])

    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].actual["applicable_units"] == 1


def test_missing_auxiliary_exec_is_not_applicable() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStartPre",
                "scope": "auxiliary",
                "value": "/usr/bin/prepare",
            }
        ],
        issues=[
            {
                "field": "ExecStartPre",
                "kind": "path_missing",
                "value": "/usr/bin/prepare",
                "message": "辅助执行项不存在",
                "role": "executable",
            }
        ],
    )

    findings = run_check(make_content_rule("auxiliary_exec"), [unit])

    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].actual["applicable_units"] == 1


@pytest.mark.parametrize(
    ("mode", "owner", "expected", "message"),
    [
        (0o755, "root", Status.PASS, ""),
        (0o775, "root", Status.PASS, ""),
        (0o757, "root", Status.FAIL, "允许其他用户写入"),
        (0o755, "kylin", Status.FAIL, "不是 root"),
        (0o755, "", Status.FAIL, "属主信息缺失"),
        ("not-octal", "root", Status.NEED_REVIEW, "无法解析"),
    ],
)
def test_directory_resource_permissions(
    mode,
    owner: str,
    expected: Status,
    message: str,
) -> None:
    unit = make_unit(fields={"User": ["root"]})
    resource = make_resource(
        path="/var/lib/demo",
        owner=owner,
        group="root",
        mode=mode,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "StateDirectory",
                "role": "directory",
                "scope": "directories_umask",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    assert findings[0].status is expected
    if message:
        assert message in findings[0].message


def test_directory_matching_dac_baseline_is_not_failed() -> None:
    unit = make_unit()
    resource = make_resource(
        path="/var/log",
        owner="root",
        group="syslog",
        mode=0o775,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "LogsDirectory",
                "role": "directory",
                "scope": "directories_umask",
            }
        ],
    )
    dac_rule = BaselineRule(
        id="dac-test",
        checker="dac",
        sheet="文件属主与基础权限位",
        category="test",
        reference="ubuntu",
        patterns=("/var/log",),
        owner="root",
        group="syslog",
        modes=(ModeSpec("any", 0o775),),
        capabilities=(),
        note="",
        row_number=46,
    )

    findings = check_systemd_service(
        [make_content_rule("directories_umask")],
        {"units": [unit], "resources": [resource], "errors": []},
        [dac_rule],
    )

    assert findings[0].status is Status.PASS


def test_directory_wider_than_dac_baseline_still_fails() -> None:
    unit = make_unit()
    resource = make_resource(
        path="/var/log",
        owner="root",
        group="syslog",
        mode=0o777,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "LogsDirectory",
                "role": "directory",
                "scope": "directories_umask",
            }
        ],
    )
    dac_rule = BaselineRule(
        id="dac-test",
        checker="dac",
        sheet="文件属主与基础权限位",
        category="test",
        reference="ubuntu",
        patterns=("/var/log",),
        owner="root",
        group="syslog",
        modes=(ModeSpec("any", 0o775),),
        capabilities=(),
        note="",
        row_number=46,
    )

    findings = check_systemd_service(
        [make_content_rule("directories_umask")],
        {"units": [unit], "resources": [resource], "errors": []},
        [dac_rule],
    )

    assert findings[0].status is Status.FAIL


def test_service_owned_runtime_directory_is_not_a_root_owner_failure() -> None:
    unit = make_unit(fields={"User": ["systemd-resolve"], "UMask": ["0022"]})
    resource = make_resource(
        path="/run/systemd/resolve",
        owner="systemd-resolve",
        group="systemd-resolve",
        mode=0o755,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "RuntimeDirectory",
                "role": "directory",
                "scope": "directories_umask",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.PASS


def test_environment_file_owned_by_service_user_still_fails() -> None:
    unit = make_unit(fields={"User": ["demo"], "UMask": ["0022"]})
    resource = make_resource(
        path="/etc/demo.env",
        owner="demo",
        group="demo",
        mode=0o644,
        kind="file",
        refs=[
            {
                "unit": "demo.service",
                "field": "EnvironmentFile",
                "role": "environment_file",
                "scope": "environment",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("environment"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.FAIL
    assert "属主为 demo，不是 root" in findings[0].message


def test_root_ancestor_permission_is_not_repeated_for_every_resource() -> None:
    unit = make_unit(
        exec=[{"field": "ExecStart", "scope": "main", "command": "/bin/demo"}]
    )
    resources = [
        make_resource(
            path="/bin/demo",
            refs=[
                {
                    "unit": "demo.service",
                    "field": "ExecStart",
                    "role": "executable",
                    "scope": "main",
                    "relation": "self",
                }
            ],
        ),
        make_resource(
            path="/",
            mode=0o775,
            kind="dir",
            refs=[
                {
                    "unit": "demo.service",
                    "field": "ExecStart",
                    "role": "executable",
                    "scope": "main",
                    "relation": "ancestor",
                }
            ],
        ),
    ]

    findings = run_check(make_content_rule("exec_target"), [unit], resources)

    assert findings[0].status is Status.PASS
    assert "/" not in findings[0].message


def test_explicit_root_path_is_left_to_dac() -> None:
    unit = make_unit(fields={"User": ["root"], "UMask": ["0022"]})
    resource = make_resource(
        path="/",
        owner="root",
        group="root",
        mode=0o775,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "ReadWritePaths",
                "role": "read_write_path",
                "scope": "directories_umask",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.PASS
    assert "/ 权限位 0775" not in findings[0].message


def test_directory_group_writable_by_explicit_service_group_needs_review() -> None:
    unit = make_unit(
        "uuidd.service",
        fields={"User": ["uuidd"], "Group": ["uuidd"], "UMask": ["0022"]},
    )
    resource = make_resource(
        path="/var/lib/libuuid",
        owner="uuidd",
        group="uuidd",
        mode=0o2775,
        kind="dir",
        refs=[
            {
                "unit": "uuidd.service",
                "field": "ReadWritePaths",
                "role": "read_write_path",
                "scope": "directories_umask",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.NEED_REVIEW
    assert "服务专用组 uuidd" in findings[0].message


def test_directory_group_writable_by_inferred_service_group_needs_review() -> None:
    unit = make_unit(
        "maodou.service",
        fields={"User": ["maodou"], "UMask": ["0022"]},
    )
    resource = make_resource(
        path="/opt/maodou/.venv",
        owner="maodou",
        group="maodou",
        mode=0o775,
        kind="dir",
        refs=[
            {
                "unit": "maodou.service",
                "field": "WorkingDirectory",
                "role": "working_directory",
                "scope": "environment",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("environment"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.NEED_REVIEW
    assert "服务专用组 maodou" in findings[0].message


def test_directory_group_writable_by_unrelated_group_fails() -> None:
    unit = make_unit(
        "chrony.service",
        fields={"User": ["_chrony"], "UMask": ["0022"]},
    )
    resource = make_resource(
        path="/var/log",
        owner="root",
        group="syslog",
        mode=0o775,
        kind="dir",
        refs=[
            {
                "unit": "chrony.service",
                "field": "LogsDirectory",
                "role": "directory",
                "scope": "directories_umask",
                "relation": "ancestor",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.FAIL
    assert "允许属组写入" in findings[0].message
    assert "其他用户写入" not in findings[0].message


def test_directory_other_writable_still_fails_for_service_user() -> None:
    unit = make_unit(
        "demo.service",
        fields={"User": ["demo"], "Group": ["demo"], "UMask": ["0022"]},
    )
    resource = make_resource(
        path="/var/crash",
        owner="demo",
        group="demo",
        mode=0o3777,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "ReadWritePaths",
                "role": "read_write_path",
                "scope": "directories_umask",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.FAIL
    assert "允许其他用户写入" in findings[0].message


def test_symlink_mode_is_not_checked_directly() -> None:
    unit = make_unit(fields={"User": ["root"]})
    resource = make_resource(
        path="/var/lib/demo",
        mode=0o777,
        kind="symlink",
        target="/srv/demo",
        refs=[
            {
                "unit": "demo.service",
                "field": "StateDirectory",
                "role": "directory",
                "scope": "directories_umask",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    assert findings[0].status is Status.PASS


def test_dynamic_directory_issue_needs_review() -> None:
    unit = make_unit(
        fields={"User": ["root"]},
        issues=[
            {
                "field": "ReadWritePaths",
                "kind": "dynamic_path",
                "value": "/srv/%i",
                "message": "可写路径含变量或通配符，无法静态确认",
                "role": "read_write_path",
            }
        ],
    )

    findings = run_check(make_content_rule("directories_umask"), [unit])

    assert findings[0].status is Status.NEED_REVIEW
    assert "可写路径" in findings[0].message


@pytest.mark.parametrize(
    ("umask", "expected", "expected_actual"),
    [
        (None, Status.PASS, "0022"),
        ("0022", Status.PASS, "0022"),
        ("0027", Status.PASS, "0027"),
        ("0077", Status.PASS, "0077"),
        ("0002", Status.FAIL, "0002"),
        ("0777", Status.PASS, "0777"),
        ("abc", Status.NEED_REVIEW, None),
    ],
)
def test_umask_policy(umask, expected: Status, expected_actual) -> None:
    fields = {"User": ["root"]}
    if umask is not None:
        fields["UMask"] = [umask]
    unit = make_unit(fields=fields)

    findings = run_check(make_content_rule("directories_umask"), [unit])

    assert findings[0].status is expected
    assert findings[0].actual.get("umask") == expected_actual
    if expected is Status.FAIL:
        assert "未同时屏蔽属组和其他用户的写权限" in findings[0].message


@pytest.mark.parametrize(
    ("capabilities", "expected"),
    [
        (None, Status.PASS),
        ("cap_net_bind_service", Status.NEED_REVIEW),
        ("cap_chown cap_net_raw", Status.NEED_REVIEW),
        ("cap_sys_admin", Status.NEED_REVIEW),
        ("+CAP_DAC_OVERRIDE", Status.NEED_REVIEW),
        ("cap_sys_ptrace", Status.NEED_REVIEW),
    ],
)
def test_identity_capabilities(capabilities, expected: Status) -> None:
    fields = {"User": ["demo"], "Group": ["demo"], "DynamicUser": ["no"]}
    if capabilities:
        fields["AmbientCapabilities"] = [capabilities]
    unit = make_unit(fields=fields, root=False)

    findings = run_check(make_content_rule("identity_capabilities"), [unit])

    finding = findings[0]
    assert finding.status is expected
    assert finding.actual["user"] == "demo"
    assert finding.actual["group"] == "demo"
    assert finding.actual["dynamic_user"] == "no"
    if capabilities:
        assert finding.actual["capabilities"] == [
            token.lower().lstrip("+-~") for token in capabilities.split()
        ]
    else:
        assert finding.actual["capabilities"] == []


def test_identity_capabilities_root_service_records_only() -> None:
    unit = make_unit(
        fields={
            "User": ["root"],
            "AmbientCapabilities": ["cap_sys_admin cap_sys_rawio"],
        },
        root=True,
    )

    findings = run_check(make_content_rule("identity_capabilities"), [unit])

    finding = findings[0]
    assert finding.status is Status.PASS
    assert finding.actual["user"] == "root"
    assert finding.actual["capabilities"] == ["cap_sys_admin", "cap_sys_rawio"]


def test_identity_capabilities_dynamic_user_high_risk_needs_review() -> None:
    unit = make_unit(
        fields={
            "User": ["root"],
            "DynamicUser": ["yes"],
            "AmbientCapabilities": ["cap_sys_admin"],
        },
        root=False,
    )

    findings = run_check(make_content_rule("identity_capabilities"), [unit])

    finding = findings[0]
    assert finding.status is Status.NEED_REVIEW
    assert finding.actual["dynamic_user"] == "yes"
    assert "含高风险能力，需确认必要性" in finding.message


def test_directory_root_group_write_is_not_a_non_root_write_path() -> None:
    unit = make_unit(fields={"User": ["root"], "UMask": ["0022"]})
    resource = make_resource(
        path="/var/lib/AccountsService",
        owner="root",
        group="root",
        mode=0o775,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "StateDirectory",
                "role": "directory",
                "scope": "directories_umask",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    finding = findings[0]
    assert finding.status is Status.PASS
    assert finding.actual["path"] is None
    assert "/var/lib/AccountsService" not in finding.message


def test_directory_world_writable_still_fails_for_root_group() -> None:
    unit = make_unit(fields={"User": ["root"], "UMask": ["0022"]})
    resource = make_resource(
        path="/var/lib/demo",
        owner="root",
        group="root",
        mode=0o1777,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "StateDirectory",
                "role": "directory",
                "scope": "directories_umask",
                "relation": "self",
            }
        ],
    )

    findings = run_check(
        make_content_rule("directories_umask"),
        [unit],
        [resource],
    )

    finding = findings[0]
    assert finding.status is Status.FAIL
    assert finding.message.count("权限位 1777") == 1
    assert "允许其他用户写入" in finding.message
    assert "属组和其他用户" not in finding.message


def test_environment_path_matching_dac_baseline_is_not_failed() -> None:
    unit = make_unit(fields={"User": ["root"], "UMask": ["0022"]})
    resource = make_resource(
        path="/tmp",
        owner="root",
        group="root",
        mode=0o1777,
        kind="dir",
        refs=[
            {
                "unit": "demo.service",
                "field": "WorkingDirectory",
                "role": "working_directory",
                "scope": "environment",
                "relation": "self",
            }
        ],
    )
    dac_rule = BaselineRule(
        id="dac-tmp",
        checker="dac",
        sheet="文件属主与基础权限位",
        category="test",
        reference="common",
        patterns=("/tmp",),
        owner="root",
        group="root",
        modes=(ModeSpec("any", 0o1777),),
        capabilities=(),
        note="",
        row_number=1,
    )

    findings = check_systemd_service(
        [make_content_rule("environment")],
        {"units": [unit], "resources": [resource], "errors": []},
        [dac_rule],
    )

    assert findings[0].status is Status.PASS


def test_excluded_service_is_not_checked_by_content_rule() -> None:
    unit = make_unit(
        "demo.service",
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/bin/sh -c 'echo $HOME'",
            }
        ],
        issues=[
            {
                "field": "ExecStart",
                "kind": "shell_interpolation",
                "value": "/bin/sh -c 'echo $HOME'",
                "message": "shell interpolation",
                "role": "shell",
            }
        ],
    )
    rule = make_content_rule(
        "shell_interpolation",
        params={"excluded_services": ["demo.service"]},
    )

    findings = run_check(rule, [unit])

    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].actual["excluded_units"] == 1


def test_issue_and_resource_failures_use_highest_status() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "$BIN --daemon",
            }
        ],
        issues=[
            {
                "field": "ExecStart",
                "kind": "dynamic_path",
                "value": "$BIN",
                "message": "可执行文件路径含变量、说明符或命令替换，无法静态确认",
                "role": "executable",
            }
        ],
    )

    findings = run_check(
        make_content_rule(),
        [unit],
        [make_resource(group="users", mode=0o775)],
    )

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status is Status.FAIL
    assert "无法静态确认" in finding.message
    assert "允许属组写入" in finding.message
    assert "其他用户写入" not in finding.message
    assert len(finding.actual["issues"]) == 2


def test_collection_error_outranks_rule_results() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/bin/demo",
            }
        ]
    )

    findings = run_check(
        make_content_rule(),
        [unit],
        errors=[
            {
                "unit": "demo.service",
                "kind": "metadata",
                "message": "读取 unit 属性失败",
            }
        ],
    )

    assert findings[0].status is Status.COLLECT_ERROR
    assert findings[0].resource == "demo.service"
    assert "读取 unit 属性失败" in findings[0].message
    assert findings[1].status is Status.PASS


def test_duplicate_rules_are_merged_per_unit_and_check() -> None:
    unit = make_unit(
        exec=[
            {
                "field": "ExecStart",
                "scope": "main",
                "value": "/usr/bin/demo",
            }
        ]
    )

    findings = check_systemd_service(
        [
            make_content_rule(id="systemd-a"),
            make_content_rule(id="systemd-b"),
        ],
        {
            "units": [unit],
            "resources": [make_resource(group="users", mode=0o775)],
            "errors": [],
        },
    )

    assert len(findings) == 1
    assert findings[0].status is Status.FAIL
    assert findings[0].baseline["id"] == "systemd-a"


@pytest.mark.parametrize(
    ("inventory", "message"),
    [
        ([], "根节点不是对象"),
        ({"units": {}}, "字段 units 不是数组"),
        ({"units": ["bad"]}, "units[0] 不是对象"),
        ({"units": [{"id": ""}]}, "缺少有效 id"),
        ({"units": [{"id": "demo.service", "fields": []}]}, "fields 不是对象"),
        ({"resources": [{"path": ""}]}, "缺少有效 path"),
        ({"errors": {}}, "字段 errors 不是数组"),
        ({"errors": ["bad"]}, "采集错误条目不是对象"),
    ],
)
def test_invalid_inventory_payloads_become_collect_errors(inventory, message: str) -> None:
    findings = check_systemd_service([make_content_rule()], inventory)

    assert any(
        finding.status is Status.COLLECT_ERROR and message in finding.message
        for finding in findings
    )


def test_non_systemd_content_rule_is_ignored() -> None:
    rule = make_content_rule(checker="udev")

    findings = check_systemd_service(
        [rule],
        {"units": [], "resources": [], "errors": []},
    )

    assert findings == []


def test_unknown_check_is_rejected() -> None:
    rule = make_content_rule("unknown")

    with pytest.raises(ValueError, match="unsupported systemd content check"):
        check_systemd_service(
            [rule],
            {"units": [make_unit()], "resources": [], "errors": []},
        )


def test_json_baseline_payload_is_accepted_as_inventory() -> None:
    payload = json.dumps(
        {
            "units": [make_unit()],
            "resources": [],
            "errors": [],
        }
    )

    findings = check_systemd_service(
        [make_content_rule()],
        json.loads(payload),
    )

    assert findings[0].status is Status.NOT_APPLICABLE

def test_root_whitelist_ignores_bare_template_units() -> None:
    rule = make_content_rule(
        "root_service_whitelist",
        services=("systemd-journald.service",),
    )
    units = [
        make_unit("getty@.service", template=True),
        make_unit("systemd-journald.service", active_state="active"),
    ]

    findings = run_check(rule, units)

    assert len(findings) == 1
    assert findings[0].resource == "systemd-journald.service"
    assert findings[0].status is Status.PASS


def test_root_whitelist_recognizes_template_without_flag() -> None:
    rule = make_content_rule("root_service_whitelist")

    findings = run_check(rule, [make_unit("getty@.service")])

    assert len(findings) == 1
    assert findings[0].status is Status.NOT_APPLICABLE


def test_exec_target_owned_by_service_user_passes() -> None:
    unit = make_unit(
        fields={"User": ["demo"], "UMask": ["0022"]},
        exec=[{"field": "ExecStart", "scope": "main", "value": "/opt/demo/app"}],
    )
    resource = make_resource(
        path="/opt/demo/app",
        owner="demo",
        group="demo",
        mode=0o755,
    )

    findings = run_check(make_content_rule(), [unit], [resource])

    assert findings[0].status is Status.PASS


def test_privileged_exec_target_owned_by_service_user_fails() -> None:
    unit = make_unit(
        fields={"User": ["demo"], "UMask": ["0022"]},
        exec=[{"field": "ExecStart", "scope": "main", "value": "+/opt/demo/app"}],
    )
    resource = make_resource(
        path="/opt/demo/app",
        owner="demo",
        group="demo",
        mode=0o755,
        refs=[
            {
                "unit": "demo.service",
                "field": "ExecStart",
                "role": "executable",
                "scope": "main",
                "privileged": True,
            }
        ],
    )

    findings = run_check(make_content_rule(), [unit], [resource])

    assert findings[0].status is Status.FAIL
    assert "特权" in findings[0].message
