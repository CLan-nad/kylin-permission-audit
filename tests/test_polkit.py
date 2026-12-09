from __future__ import annotations

import pytest

from kylin_audit.checkers.polkit import check_polkit
from kylin_audit.models import ContentRule, Status


def _rule(
    check: str,
    params: dict | None = None,
    *,
    rule_id: str = "polkit-test",
) -> ContentRule:
    return ContentRule(
        id=rule_id,
        checker="polkit",
        sheet="polkit authorization baseline",
        category="polkit",
        reference="common",
        check=check,
        description="test",
        services=("*",),
        row_number=2,
        params=params,
    )


def _hop(
    path: str,
    kind: str = "file",
    uid: int | None = 0,
    mode: int | None = 0o644,
) -> dict:
    result = {"path": path, "type": kind}
    if uid is not None:
        result["uid"] = uid
    if mode is not None:
        result["mode"] = mode
    return result


def _rule_entry(
    path: str = "/etc/polkit-1/rules.d/50-test.rules",
    *,
    chain: list[dict] | None = None,
    error: str | None = None,
) -> dict:
    result = {
        "path": path,
        "kind": "rule_file",
        "chain": chain if chain is not None else [_hop(path)],
    }
    if error is not None:
        result["error"] = error
    return result


def _inventory(
    *,
    actions: dict | None = None,
    rules: list[dict] | None = None,
    errors: list[dict] | None = None,
) -> dict:
    return {
        "actions": actions or {},
        "rules": rules or [],
        "errors": errors or [],
    }


def _action_rule(
    expected: dict,
    *,
    action_id: str = "org.test.action",
    rule_id: str = "polkit-test",
) -> ContentRule:
    return _rule(
        "polkit_action_defaults",
        {
            "component": "test",
            "actions": [{"id": action_id, "expected": expected}],
        },
        rule_id=rule_id,
    )


def _check_action(rule: ContentRule, actual: dict | None) -> object:
    actions = {"org.test.action": actual} if actual is not None else {}
    return check_polkit([rule], _inventory(actions=actions))[0]


def test_action_defaults_pass() -> None:
    finding = _check_action(
        _action_rule(
            {"any": "auth_admin", "inactive": "auth_admin", "active": "auth_admin"}
        ),
        {"any": "auth_admin", "inactive": "auth_admin", "active": "auth_admin"},
    )

    assert finding.status is Status.PASS
    assert finding.actual["checked"] == 3
    assert finding.actual["violation_count"] == 0


def test_action_defaults_stricter() -> None:
    finding = _check_action(
        _action_rule({"any": "auth_admin"}),
        {"any": "no"},
    )

    assert finding.status is Status.STRICTER
    assert finding.actual["stricter_count"] == 1
    assert finding.actual["stricter"][0]["action"] == "org.test.action"


def test_action_defaults_fail_when_looser() -> None:
    finding = _check_action(
        _action_rule({"any": "auth_admin"}),
        {"any": "yes"},
    )

    assert finding.status is Status.FAIL
    assert finding.actual["violation_count"] == 1
    assert finding.actual["violations"][0]["context"] == "any"


def test_action_defaults_missing_field_fails() -> None:
    finding = _check_action(_action_rule({"any": "auth_admin"}), {})

    assert finding.status is Status.FAIL
    assert finding.actual["violations"][0]["issue"] == "字段缺失"


def test_action_defaults_all_actions_missing() -> None:
    finding = _check_action(_action_rule({"any": "auth_admin"}), None)

    assert finding.status is Status.NOT_APPLICABLE
    assert finding.actual["missing_count"] == 1


def test_action_defaults_partial_missing_passes_with_note() -> None:
    rule = _rule(
        "polkit_action_defaults",
        {
            "component": "test",
            "actions": [
                {"id": "org.test.present", "expected": {"any": "auth_admin"}},
                {"id": "org.test.missing", "expected": {"any": "auth_admin"}},
            ],
        },
    )

    finding = check_polkit(
        [rule],
        _inventory(actions={"org.test.present": {"any": "auth_admin"}}),
    )[0]

    assert finding.status is Status.PASS
    assert finding.actual["present"] == 1
    assert finding.actual["missing_count"] == 1
    assert "未安装" in finding.message


def test_action_defaults_optional_missing_does_not_need_review() -> None:
    rule = _rule(
        "polkit_action_defaults",
        {
            "component": "test",
            "actions": [
                {"id": "org.test.present", "expected": {"any": "auth_admin"}},
                {
                    "id": "org.test.optional",
                    "expected": {"any": "auth_admin"},
                    "optional": True,
                },
            ],
        },
    )

    finding = check_polkit(
        [rule],
        _inventory(actions={"org.test.present": {"any": "auth_admin"}}),
    )[0]

    assert finding.status is Status.PASS
    assert finding.actual["missing_count"] == 0
    assert finding.actual["optional_missing_count"] == 1
    assert finding.actual["optional_missing"] == ["org.test.optional"]


@pytest.mark.parametrize(
    ("actual", "expected_status"),
    [
        ("auth_admin", Status.PASS),
        ("auth_admin_keep", Status.PASS),
        ("no", Status.STRICTER),
        ("auth_self", Status.FAIL),
    ],
)
def test_auth_admin_star(actual: str, expected_status: Status) -> None:
    finding = _check_action(_action_rule({"any": "auth_admin*"}), {"any": actual})

    assert finding.status is expected_status


def test_rule_file_missing_is_not_applicable() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(),
    )[0]

    assert finding.status is Status.NOT_APPLICABLE
    assert finding.actual["exists"] is False


def test_rule_file_pass() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(rules=[_rule_entry(path)]),
    )[0]

    assert finding.status is Status.PASS
    assert finding.actual["resolved"] == path


def test_rule_file_symlink_mode_is_ignored() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(
            rules=[
                _rule_entry(
                    path,
                    chain=[
                        _hop(path, kind="symlink", mode=0o777),
                        _hop("/usr/share/polkit-1/rules.d/50-test.rules"),
                    ],
                )
            ]
        ),
    )[0]

    assert finding.status is Status.PASS
    assert finding.actual["problems"] == []


def test_rule_file_resolved_target_writable_fails() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(
            rules=[
                _rule_entry(
                    path,
                    chain=[
                        _hop(path, kind="symlink", mode=0o777),
                        _hop("/usr/share/polkit-1/rules.d/50-test.rules", mode=0o664),
                    ],
                )
            ]
        ),
    )[0]

    assert finding.status is Status.FAIL
    assert any(
        "/usr/share/polkit-1/rules.d/50-test.rules" in problem
        for problem in finding.actual["problems"]
    )


def test_rule_file_group_writable_fails() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(rules=[_rule_entry(path, chain=[_hop(path, mode=0o664)])]),
    )[0]

    assert finding.status is Status.FAIL
    assert finding.actual["problem_count"] == 1
    assert "可写" in finding.message


def test_rule_file_non_root_owner_fails() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(rules=[_rule_entry(path, chain=[_hop(path, uid=1000)])]),
    )[0]

    assert finding.status is Status.FAIL
    assert "uid=1000" in finding.message


def test_rule_file_not_regular_file_fails() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(rules=[_rule_entry(path, chain=[_hop(path, kind="dir", mode=0o755)])]),
    )[0]

    assert finding.status is Status.FAIL
    assert "不是普通文件" in finding.message


def test_rule_file_broken_chain_is_not_applicable() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    finding = check_polkit(
        [_rule("polkit_rule_files", {"component": "test", "paths": [path], "inventory": False})],
        _inventory(
            rules=[
                _rule_entry(
                    path,
                    chain=[_hop(path, kind="missing", uid=None, mode=None)],
                )
            ]
        ),
    )[0]

    assert finding.status is Status.NOT_APPLICABLE
    assert finding.actual["exists"] is False


def test_rule_inventory_pass() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    rule = _rule(
        "polkit_rule_files",
        {"component": "test", "paths": [path], "inventory": True},
        rule_id="polkit-inventory",
    )

    finding = check_polkit([rule], _inventory(rules=[_rule_entry(path)]))[0]

    assert finding.status is Status.PASS
    assert finding.actual["additional_count"] == 0
    assert finding.actual["unchecked_known_count"] == 1
    assert finding.actual["unchecked_known_problem_count"] == 0


def test_rule_inventory_unchecked_known_path_writable_fails() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    rule = _rule(
        "polkit_rule_files",
        {"component": "test", "paths": [path], "inventory": True},
        rule_id="polkit-inventory",
    )

    finding = check_polkit(
        [rule],
        _inventory(rules=[_rule_entry(path, chain=[_hop(path, mode=0o664)])]),
    )[0]

    assert finding.status is Status.FAIL
    assert finding.actual["unchecked_known_count"] == 1
    assert finding.actual["unchecked_known_problem_count"] == 1
    assert "可写" in finding.message


def test_rule_inventory_does_not_recheck_permission_path() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    permission = _rule(
        "polkit_rule_files",
        {"component": "test", "paths": [path], "inventory": False},
        rule_id="polkit-permission",
    )
    inventory = _rule(
        "polkit_rule_files",
        {"component": "test", "paths": [path], "inventory": True},
        rule_id="polkit-inventory",
    )

    findings = check_polkit(
        [permission, inventory],
        _inventory(rules=[_rule_entry(path)]),
    )
    finding = next(item for item in findings if item.baseline["id"] == "polkit-inventory")

    assert finding.status is Status.PASS
    assert finding.actual["unchecked_known_count"] == 0


def test_rule_inventory_extra_file_needs_review() -> None:
    known = "/etc/polkit-1/rules.d/50-known.rules"
    extra = "/etc/polkit-1/rules.d/60-extra.rules"
    rule = _rule(
        "polkit_rule_files",
        {"component": "test", "paths": [known], "inventory": True},
        rule_id="polkit-inventory",
    )

    finding = check_polkit(
        [rule],
        _inventory(rules=[_rule_entry(known), _rule_entry(extra)]),
    )[0]

    assert finding.status is Status.NEED_REVIEW
    assert finding.actual["additional"] == [extra]


def test_rule_inventory_empty_is_not_applicable() -> None:
    rule = _rule(
        "polkit_rule_files",
        {"component": "test", "paths": [], "inventory": True},
        rule_id="polkit-inventory",
    )

    finding = check_polkit([rule], _inventory())[0]

    assert finding.status is Status.NOT_APPLICABLE


def test_collect_error_becomes_collect_error_finding() -> None:
    rule = _action_rule({"any": "auth_admin"})
    finding = check_polkit(
        [rule],
        _inventory(
            errors=[
                {
                    "kind": "read_error",
                    "path": "/etc/polkit-1/rules.d",
                    "message": "permission denied",
                }
            ]
        ),
    )[0]

    assert finding.status is Status.COLLECT_ERROR
    assert finding.actual["kind"] == "read_error"
    assert "permission denied" in finding.message


def test_rule_file_read_error_becomes_local_review_finding() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    rule = _rule(
        "polkit_rule_files",
        {"component": "test", "paths": [path], "inventory": False},
    )

    finding = check_polkit(
        [rule],
        _inventory(rules=[_rule_entry(path, error="permission denied")]),
    )[0]

    assert finding.status is Status.NEED_REVIEW
    assert finding.actual["kind"] == "file_read"
    assert finding.actual["path"] == path
    assert "局部采集告警" in finding.message


def test_policy_parse_error_becomes_collection_error() -> None:
    path = "/usr/share/polkit-1/actions/broken.policy"
    rule = _action_rule({"any": "auth_admin"})

    finding = check_polkit(
        [rule],
        _inventory(
            errors=[
                {
                    "kind": "policy_parse",
                    "path": path,
                    "message": "malformed XML",
                }
            ]
        ),
    )[0]

    assert finding.status is Status.COLLECT_ERROR
    assert finding.actual["kind"] == "policy_parse"
    assert finding.actual["path"] == path
    assert "polkit 采集错误" in finding.message


def test_ignores_non_polkit_rules() -> None:
    cron_rule = ContentRule(
        id="cron-test",
        checker="cron",
        sheet="cron baseline",
        category="cron",
        reference="common",
        check="cron_environment",
        description="test",
        services=("*",),
        row_number=2,
        params={
            "files": ["/etc/crontab"],
            "run_parts_dirs": ["/etc/cron.daily"],
        },
    )

    assert check_polkit([cron_rule], _inventory()) == []

def _action_inventory_rule(**params: object) -> ContentRule:
    payload: dict[str, object] = {"component": "test"}
    payload.update(params)
    return _rule("polkit_action_inventory", payload, rule_id="polkit-inventory-actions")


def test_action_inventory_known_action_passes() -> None:
    rule = _action_inventory_rule(known_actions=["org.test.action"])
    actions = {"org.test.action": {"any": "yes", "inactive": "yes", "active": "yes"}}

    finding = check_polkit([rule], _inventory(actions=actions))[0]

    assert finding.status is Status.PASS
    assert finding.actual["unlisted"] == 0


def test_action_inventory_uses_action_defaults_as_known() -> None:
    defaults = _action_rule({"any": "yes"})
    inventory_rule = _action_inventory_rule()
    actions = {"org.test.action": {"any": "yes", "inactive": "yes", "active": "yes"}}

    findings = check_polkit([defaults, inventory_rule], _inventory(actions=actions))

    assert findings[0].status is Status.PASS
    assert findings[1].status is Status.PASS
    assert findings[1].actual["known"] == 1


def test_action_inventory_flags_unlisted_allow_any_yes() -> None:
    rule = _action_inventory_rule()
    actions = {"org.vendor.new": {"any": "yes", "inactive": "no", "active": "yes"}}

    finding = check_polkit([rule], _inventory(actions=actions))[0]

    assert finding.status is Status.NEED_REVIEW
    assert finding.resource == "org.vendor.new"
    assert finding.actual["any"] == "yes"
    assert finding.actual["inactive"] == "no"
    assert finding.actual["active"] == "yes"
    assert "flagged_count" not in finding.actual


def test_action_inventory_reports_each_permissive_action_separately() -> None:
    rule = _action_inventory_rule()
    actions = {
        "org.vendor.alpha": {
            "any": "yes",
            "inactive": "auth_admin",
            "active": "auth_admin",
        },
        "org.vendor.beta": {
            "any": "yes",
            "inactive": "yes",
            "active": "yes",
            "exec_path": "/usr/bin/vendor-helper",
            "exec_argv": ["--status"],
            "policy_path": "/usr/share/polkit-1/actions/org.vendor.beta.policy",
        },
    }

    findings = check_polkit([rule], _inventory(actions=actions))

    assert [finding.status for finding in findings] == [
        Status.NEED_REVIEW,
        Status.NEED_REVIEW,
    ]
    assert [finding.resource for finding in findings] == [
        "org.vendor.alpha",
        "org.vendor.beta",
    ]
    assert findings[0].actual["inactive"] == "auth_admin"
    assert findings[1].actual["exec_path"] == "/usr/bin/vendor-helper"
    assert findings[1].actual["exec_argv"] == ["--status"]
    assert findings[1].actual["policy_path"].endswith("org.vendor.beta.policy")


@pytest.mark.parametrize("auth", ["auth_self", "auth_self_keep"])
def test_action_inventory_counts_but_does_not_flag_self_auth(auth: str) -> None:
    rule = _action_inventory_rule()
    actions = {"org.vendor.new": {"any": auth, "inactive": "no", "active": auth}}

    finding = check_polkit([rule], _inventory(actions=actions))[0]

    assert finding.status is Status.PASS
    assert finding.actual["flagged_count"] == 0
    assert finding.actual["auth_self_only"] == 1


@pytest.mark.parametrize("auth", ["no", "auth_admin", "auth_admin_keep"])
def test_action_inventory_unlisted_strict_any_passes(auth: str) -> None:
    rule = _action_inventory_rule()
    actions = {"org.vendor.new": {"any": auth, "inactive": "no", "active": "yes"}}

    finding = check_polkit([rule], _inventory(actions=actions))[0]

    assert finding.status is Status.PASS
    assert finding.actual["unlisted"] == 1
    assert finding.actual["flagged_count"] == 0


def test_action_inventory_empty_is_not_applicable() -> None:
    finding = check_polkit([_action_inventory_rule()], _inventory())[0]

    assert finding.status is Status.NOT_APPLICABLE

def test_action_inventory_reports_collection_failure() -> None:
    inventory = _inventory(errors=[{"kind": "pkaction", "message": "exit 1"}])

    findings = check_polkit([_action_inventory_rule()], inventory)
    finding = [
        item for item in findings
        if item.baseline.get("check") == "polkit_action_inventory"
    ][0]

    assert finding.status is Status.NOT_APPLICABLE
    assert "COLLECT_ERROR" in finding.message


def test_action_inventory_does_not_inherit_local_read_failure() -> None:
    path = "/etc/polkit-1/rules.d/50-test.rules"
    inventory = _inventory(
        rules=[_rule_entry(path, error="permission denied")],
    )

    findings = check_polkit([_action_inventory_rule()], inventory)
    finding = [
        item for item in findings
        if item.baseline.get("check") == "polkit_action_inventory"
    ][0]

    assert finding.status is Status.NOT_APPLICABLE
    assert "COLLECT_ERROR" not in finding.message
    assert "系统未提供任何 polkit action" in finding.message


def _permissive_exec_rule(**params: object) -> ContentRule:
    payload: dict[str, object] = {
        "component": "test",
        "dangerous_execs": ["rm", "sh"],
    }
    payload.update(params)
    return _rule(
        "polkit_permissive_exec",
        payload,
        rule_id="polkit-0045",
    )


def test_permissive_exec_rm_without_argv_is_fail() -> None:
    actions = {
        "org.kylin.uninstaller.action": {
            "any": "yes",
            "inactive": "yes",
            "active": "yes",
            "exec_path": "/usr/bin/rm",
            "exec_argv": [],
            "policy_path": "/usr/share/polkit-1/actions/org.kylin.uninstaller.policy",
        }
    }

    finding = check_polkit([_permissive_exec_rule()], _inventory(actions=actions))[0]

    assert finding.status is Status.FAIL
    assert finding.actual["gate_eligible"] is True
    assert finding.actual["match_count"] == 1
    assert finding.actual["matches"][0]["action"] == "org.kylin.uninstaller.action"
    assert finding.actual["matches"][0]["exec_path"] == "/usr/bin/rm"

def test_permissive_exec_is_excluded_from_generic_action_inventory() -> None:
    actions = {
        "org.kylin.uninstaller.action": {
            "any": "yes",
            "inactive": "yes",
            "active": "yes",
            "exec_path": "/usr/bin/rm",
            "exec_argv": [],
        }
    }
    inventory_rule = _action_inventory_rule()

    findings = check_polkit(
        [_permissive_exec_rule(), inventory_rule],
        _inventory(actions=actions),
    )
    by_id = {item.baseline["id"]: item for item in findings}

    assert by_id["polkit-0045"].status is Status.FAIL
    assert by_id["polkit-inventory-actions"].status is Status.PASS
    assert by_id["polkit-inventory-actions"].actual["excluded"] == 1
    assert by_id["polkit-inventory-actions"].actual["known"] == 0


def test_permissive_exec_dedicated_helper_does_not_fail() -> None:
    actions = {
        "org.vendor.helper": {
            "any": "yes",
            "inactive": "yes",
            "active": "yes",
            "exec_path": "/usr/bin/vendor-helper",
            "exec_argv": [],
        }
    }

    finding = check_polkit([_permissive_exec_rule()], _inventory(actions=actions))[0]

    assert finding.status is Status.PASS
    assert finding.actual["permissive_exec_count"] == 1
    assert finding.actual["match_count"] == 0
    assert finding.actual["gate_eligible"] is False


def test_exec_path_without_permissive_auth_does_not_fail() -> None:
    actions = {
        "org.vendor.helper": {
            "any": "auth_admin",
            "inactive": "auth_admin",
            "active": "auth_admin",
            "exec_path": "/usr/bin/rm",
            "exec_argv": [],
        }
    }

    finding = check_polkit([_permissive_exec_rule()], _inventory(actions=actions))[0]

    assert finding.status is Status.PASS
    assert finding.actual["permissive_exec_count"] == 0


def test_dangerous_exec_with_argv_annotation_is_not_gate_eligible() -> None:
    actions = {
        "org.vendor.narrow": {
            "any": "yes",
            "inactive": "yes",
            "active": "yes",
            "exec_path": "/usr/bin/rm",
            "exec_argv": ["--help"],
        }
    }

    finding = check_polkit([_permissive_exec_rule()], _inventory(actions=actions))[0]

    assert finding.status is Status.PASS
    assert finding.actual["permissive_exec_count"] == 1
    assert finding.actual["match_count"] == 0


def test_permissive_exec_empty_inventory_is_not_applicable() -> None:
    finding = check_polkit([_permissive_exec_rule()], _inventory())[0]

    assert finding.status is Status.NOT_APPLICABLE
