from typing import Any

from kylin_audit.report.gate import evaluate_gate


ACCOUNT_CONTEXT = {
    "users": {
        "root": {"class": "root", "groups": ["root"]},
        "alice": {"class": "interactive_unprivileged", "groups": ["alice", "shared"]},
        "bob": {"class": "interactive_unprivileged", "groups": ["bob"]},
        "admin": {"class": "admin", "is_login": True, "groups": ["admin", "wheel"]},
        "svc": {"class": "service", "groups": ["svc"]},
    },
    "groups": {
        "root": {"members": []},
        "alice": {"members": []},
        "bob": {"members": []},
        "shared": {"members": ["alice"]},
        "admin": {"members": ["admin"]},
        "wheel": {"members": ["admin"]},
        "svc": {"members": ["svc"]},
    },
}


def _finding(
    checker: str,
    rule: str,
    actual: dict[str, Any],
    status: str = "FAIL",
) -> dict[str, Any]:
    return {
        "checker": checker,
        "reference": "common",
        "resource": "test-resource",
        "baseline": {"id": rule},
        "actual": actual,
        "status": status,
        "message": "test finding",
    }


def test_gate_passes_with_non_direct_failure() -> None:
    finding = _finding("dac", "dac-0006", {
        "owner": "root", "group": "root", "mode": "0755",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"
    assert result["reason_count"] == 0


def test_dac_other_write_is_gated() -> None:
    finding = _finding("dac", "dac-0015", {
        "owner": "root", "group": "root", "mode": "0777",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"
    assert result["reasons"][0]["rule"] == "dac-0015"


def test_dac_group_write_uses_primary_group_membership() -> None:
    # alice's primary group is "alice"; it is absent from /etc/group gr_mem.
    finding = _finding("dac", "dac-0025", {
        "owner": "root", "group": "alice", "mode": "0775",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_dac_group_write_to_privileged_group_is_not_gated() -> None:
    finding = _finding("dac", "dac-0025", {
        "owner": "root", "group": "wheel", "mode": "0775",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_dac_owner_write_by_unprivileged_user_is_gated() -> None:
    finding = _finding("dac", "dac-0006", {
        "owner": "alice", "group": "root", "mode": "0644",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_dac_owner_write_by_sudo_user_is_gated() -> None:
    finding = _finding("dac", "dac-0006", {
        "owner": "admin", "group": "root", "mode": "0644",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_dac_writable_shared_library_is_not_gated() -> None:
    finding = _finding("dac", "dac-0006", {
        "path": "/usr/lib/libexample.so.1.0.0",
        "owner": "admin", "group": "root", "mode": "0644",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_loader_configuration_is_gated() -> None:
    finding = _finding("dac", "dac-0007", {
        "path": "/etc/ld.so.preload",
        "owner": "root", "group": "root", "mode": "0666",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"
    assert result["reasons"][0]["rule"] == "dac-0007"


def test_udev_external_program_rules_are_gated() -> None:
    for rule in ("udev-0003", "udev-0004"):
        finding = _finding("udev", rule, {
            "path": "/etc/udev/rules.d/99-vendor.rules",
            "owner": "root", "group": "root", "mode": "0666",
        })
        result = evaluate_gate([finding], ACCOUNT_CONTEXT)
        assert result["decision"] == "FAIL"
        assert result["reasons"][0]["rule"] == rule


def test_udev_uaccess_rule_is_not_gated() -> None:
    finding = _finding("udev", "udev-0001", {
        "path": "/etc/udev/rules.d/99-vendor.rules",
        "owner": "root", "group": "root", "mode": "0666",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_high_value_dac_rules_are_gated() -> None:
    for rule in (
        "dac-0004", "dac-0005", "dac-0010", "dac-0012", "dac-0021",
        "dac-0029", "dac-0031", "dac-0032", "dac-0034", "dac-0036",
        "dac-0065",
    ):
        finding = _finding("dac", rule, {
            "owner": "root", "group": "root", "mode": "0666",
        })
        result = evaluate_gate([finding], ACCOUNT_CONTEXT)
        assert result["decision"] == "FAIL", rule
        assert result["reasons"][0]["rule"] == rule


def test_suid_writable_by_ordinary_user_is_gated() -> None:
    finding = _finding("suid_sgid", "suid_sgid-0024", {
        "path": "/usr/bin/passwd",
        "owner": "alice", "group": "root", "mode": "4755",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_suid_world_writable_is_gated() -> None:
    finding = _finding("suid_sgid", "suid_sgid-0024", {
        "path": "/usr/bin/passwd",
        "owner": "root", "group": "root", "mode": "4777",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_unapproved_suid_without_write_path_is_not_gated() -> None:
    finding = _finding("suid_sgid", "suid_sgid-0024", {
        "path": "/opt/vendor/helper",
        "owner": "root", "group": "root", "mode": "4755",
    }, status="NEED_REVIEW")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_collection_error_does_not_fail_gate() -> None:
    finding = _finding("polkit", "polkit-0001", {"kind": "pkaction"}, "COLLECT_ERROR")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_systemd_non_root_service_is_not_gated() -> None:
    finding = _finding("systemd_service", "systemd-0001", {
        "root": False,
        "run_user": "alice",
        "field": "ExecStart",
        "owner": "root",
        "group": "root",
        "mode": "0777",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_systemd_root_environment_file_is_gated() -> None:
    finding = _finding("systemd_service", "systemd-0004", {
        "root": True,
        "run_user": "root",
        "field": "EnvironmentFile",
        "owner": "root",
        "group": "alice",
        "mode": "0775",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_systemd_working_directory_is_not_gated() -> None:
    finding = _finding("systemd_service", "systemd-0004", {
        "root": True,
        "run_user": "root",
        "field": "WorkingDirectory",
        "owner": "root",
        "group": "root",
        "mode": "0777",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_systemd_secondary_environment_file_issue_is_gated() -> None:
    finding = _finding("systemd_service", "systemd-0004", {
        "root": True,
        "run_user": "root",
        "field": "WorkingDirectory",
        "owner": "root",
        "group": "root",
        "mode": "0777",
        "issues": [
            {
                "field": "WorkingDirectory",
                "path": "/",
                "issue": "writable",
                "owner": "root",
                "group": "root",
                "mode": "0777",
            },
            {
                "field": "EnvironmentFile",
                "path": "/etc/default/service",
                "issue": "writable",
                "owner": "root",
                "group": "alice",
                "mode": "0775",
            },
        ],
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_polkit_yes_is_gated_for_any_action_rule() -> None:
    finding = _finding("polkit", "polkit-0018", {
        "violations": [{
            "action": "org.freedesktop.udisks2.encrypted-unlock-system",
            "context": "active",
            "expected": "auth_admin_keep",
            "actual": "yes",
        }],
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"
    assert result["reasons"][0]["rule"] == "polkit-0018"


def test_polkit_auth_self_is_gated() -> None:
    finding = _finding("polkit", "polkit-0020", {
        "violations": [{"actual": "auth_self"}],
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_polkit_auth_admin_violation_is_not_gated() -> None:
    finding = _finding("polkit", "polkit-0018", {
        "violations": [{"actual": "auth_admin"}],
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_polkit_0045_gate_eligible_is_gated() -> None:
    finding = _finding("polkit", "polkit-0045", {
        "gate_eligible": True,
        "match_count": 1,
        "matches": [{
            "action": "org.kylin.uninstaller.action",
            "exec_path": "/usr/bin/rm",
        }],
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"
    assert result["reasons"][0]["rule"] == "polkit-0045"


def test_polkit_0045_without_gate_eligible_is_not_gated() -> None:
    finding = _finding("polkit", "polkit-0045", {
        "gate_eligible": False,
        "match_count": 0,
        "matches": [],
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_polkit_rule_file_failure_without_action_defaults_is_not_gated() -> None:
    finding = _finding("polkit", "polkit-0033", {
        "exists": True,
        "problems": ["/etc/polkit-1/rules.d/50-test.rules 属主为 uid=1000"],
        "problem_count": 1,
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_gate_reports_policy_version() -> None:
    result = evaluate_gate([], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"
    assert result["policy_version"] == "direct-privilege-v7"


def test_dac_owner_nologin_user_is_not_gated() -> None:
    context = {
        "users": {
            "nobody": {
                "class": "interactive_unprivileged",
                "is_login": False,
                "groups": ["nobody"],
            },
        },
        "groups": {"nobody": {"members": []}},
    }
    finding = _finding("dac", "dac-0006", {
        "owner": "nobody", "group": "root", "mode": "0644",
    })
    result = evaluate_gate([finding], context)
    assert result["decision"] == "PASS"


def test_dac_group_with_only_nologin_member_is_not_gated() -> None:
    context = {
        "users": {
            "nobody": {
                "class": "interactive_unprivileged",
                "is_login": False,
                "groups": ["nobody"],
            },
        },
        "groups": {"nobody": {"members": ["nobody"]}},
    }
    finding = _finding("dac", "dac-0025", {
        "owner": "root", "group": "nobody", "mode": "0775",
    })
    result = evaluate_gate([finding], context)
    assert result["decision"] == "PASS"


def test_device_vhost_net_world_writable_is_gated() -> None:
    finding = _finding("device_nodes", "device_nodes-0018", {
        "path": "/dev/vhost-net", "owner": "root", "group": "root", "mode": "0666",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"
    assert result["reasons"][0]["rule"] == "device_nodes-0018"


def test_device_vhost_net_allowed_baseline_group_is_not_gated() -> None:
    finding = _finding("device_nodes", "device_nodes-0018", {
        "path": "/dev/vhost-net", "owner": "root", "group": "kvm", "mode": "0660",
    }, status="PASS")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_device_vhost_net_unapproved_group_with_user_is_gated() -> None:
    finding = _finding("device_nodes", "device_nodes-0018", {
        "path": "/dev/vhost-net", "owner": "root", "group": "shared", "mode": "0660",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_device_vfio_control_node_is_not_gated() -> None:
    finding = _finding("device_nodes", "device_nodes-0018", {
        "path": "/dev/vfio/vfio", "owner": "root", "group": "root", "mode": "0666",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_device_vfio_group_world_writable_is_gated() -> None:
    finding = _finding("device_nodes", "device_nodes-0018", {
        "path": "/dev/vfio/12", "owner": "root", "group": "root", "mode": "0666",
    })
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"


def test_missing_ksaf_node_is_not_gated() -> None:
    finding = _finding("device_nodes", "device_nodes-0018", {
        "path": "/dev/ksaf", "owner": None, "group": None, "mode": None,
    }, status="NOT_APPLICABLE")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_capability_on_general_purpose_find_is_gated() -> None:
    finding = _finding("capabilities", "", {
        "path": "/usr/bin/find", "owner": "root", "group": "root",
        "mode": "0755", "kind": "file",
        "capabilities": ["cap_dac_override+ep", "cap_sys_rawio+ep"],
    }, status="NEED_REVIEW")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "FAIL"
    assert "/usr/bin/find" in result["reasons"][0]["explanation"]


def test_capability_on_non_executable_find_is_not_gated() -> None:
    finding = _finding("capabilities", "", {
        "path": "/usr/bin/find", "owner": "root", "group": "root",
        "mode": "0644", "kind": "file",
        "capabilities": ["cap_dac_override+ep"],
    }, status="NEED_REVIEW")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_capability_on_dedicated_helper_is_not_gated() -> None:
    finding = _finding("capabilities", "", {
        "path": "/usr/bin/boxmount", "owner": "root", "group": "root",
        "mode": "0755", "kind": "file",
        "capabilities": ["cap_sys_admin+ep", "cap_dac_override+ep"],
    }, status="NEED_REVIEW")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_capability_on_backup_repository_object_is_not_gated() -> None:
    finding = _finding("capabilities", "", {
        "path": "/data/.backup/repo/objects/ab/cd.file",
        "owner": "root", "group": "root", "mode": "0644", "kind": "file",
        "capabilities": ["cap_chown+ep", "cap_sys_admin+ep"],
    }, status="NEED_REVIEW")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"


def test_baseline_approved_capability_is_not_gated() -> None:
    finding = _finding("capabilities", "capabilities-0001", {
        "path": "/usr/bin/find", "owner": "root", "group": "root",
        "mode": "0755", "kind": "file",
        "capabilities": ["cap_dac_override+ep"],
    }, status="PASS")
    result = evaluate_gate([finding], ACCOUNT_CONTEXT)
    assert result["decision"] == "PASS"
