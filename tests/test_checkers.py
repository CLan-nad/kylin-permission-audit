import json

import pytest

from kylin_audit.checkers.capabilities import check_capabilities
from kylin_audit.checkers.dac import check_dac
from kylin_audit.checkers.device_nodes import check_device_nodes, selector_matches
from kylin_audit.checkers.suid import check_suid
from kylin_audit.checkers.udev import check_udev
from kylin_audit.checkers.utils import (
    is_shared_object_path,
    mode_result,
    mode_specs_result,
    path_matches,
)
from kylin_audit.models import (
    ActualResource,
    BaselineRule,
    ContentRule,
    ManagedTarget,
    ModeSpec,
    Status,
)
from kylin_audit.checkers.utils import parse_capabilities
from kylin_audit.collector.collect import (
    CAPABILITY_COMMAND,
    DEVICE_COMMAND,
    SUID_COMMAND,
    SYSTEM_COMMAND,
    SYSTEMD_COMMAND,
    UDEV_COMMAND,
    _capability_resources,
    _dac_command,
    _dac_resources,
    _json_resources,
    _systemd_inventory,
    collect,
)
from kylin_audit.collector.runner import Runner
from kylin_audit.models import Evidence


def make_rule(**kwargs):
    values = {
        "id": "dac-test",
        "checker": "dac",
        "sheet": "文件属主与基础权限位",
        "category": "test",
        "reference": "common",
        "patterns": ("/usr/bin/test",),
        "owner": "root",
        "group": "root",
        "modes": (ModeSpec("file", 0o755),),
        "capabilities": (),
        "note": "",
        "row_number": 2,
        "group_policy": "exact",
        "managed_targets": (),
    }
    values.update(kwargs)
    return BaselineRule(**values)


def test_mode_result_basic() -> None:
    assert mode_result(0o755, 0o755) is Status.PASS
    assert mode_result(0o700, 0o755) is Status.STRICTER
    assert mode_result(0o777, 0o755) is Status.FAIL


def test_allow_extra_exec_only_relaxes_extra_execute_bits() -> None:
    assert mode_result(0o755, 0o644, allow_extra_exec=True) is Status.PASS
    assert mode_result(0o555, 0o644, allow_extra_exec=True) is Status.STRICTER
    assert mode_result(0o775, 0o644, allow_extra_exec=True) is Status.FAIL
    assert mode_result(0o675, 0o644, allow_extra_exec=True) is Status.FAIL


def test_mode_specs_accepts_documented_alternatives() -> None:
    specs = (ModeSpec("file", 0o644), ModeSpec("file", 0o755))
    assert mode_specs_result(0o755, "file", specs) is Status.PASS
    assert mode_specs_result(0o700, "file", specs) is Status.STRICTER
    assert mode_specs_result(0o777, "file", specs) is Status.FAIL


def test_mode_specs_distinguish_directory_and_file_rules() -> None:
    specs = (ModeSpec("dir", 0o755), ModeSpec("file", 0o644))
    assert mode_specs_result(0o755, "dir", specs) is Status.PASS
    assert mode_specs_result(0o644, "file", specs) is Status.PASS
    assert mode_specs_result(0o755, "file", specs) is Status.FAIL
    assert mode_specs_result(0o755, "other", specs) is Status.NOT_APPLICABLE


def test_dac_parser_supports_literal_stat_tabs() -> None:
    resources = _dac_resources("/usr\\troot\\troot\\t755\\t目录\n")
    assert resources == [ActualResource("/usr", "root", "root", 0o755, "dir")]


def test_dac_parser_supports_mixed_stat_separators() -> None:
    stdout = (
        "/usr/lib/systemd/system/example.service\\tkylin\\tkylin\\t666"
        "\\tcharacter special file\t/dev/null\tfollowed-symlink\n"
    )
    resources = _dac_resources(stdout)

    assert resources == [
        ActualResource(
            "/usr/lib/systemd/system/example.service",
            "kylin",
            "kylin",
            0o666,
            "other",
            target="/dev/null",
        )
    ]


def test_path_wildcard_does_not_cross_directory_boundary() -> None:
    assert path_matches("/home/kylin", ("/home/*",))
    assert not path_matches("/home/kylin/.ssh", ("/home/*",))


def test_path_double_star_matches_nested_paths() -> None:
    patterns = ("/usr/lib/**/*.so", "/usr/lib/**/*.so.*")
    assert path_matches("/usr/lib/libfoo.so", patterns)
    assert path_matches("/usr/lib/x86_64/libfoo.so.1", patterns)
    assert not path_matches("/usr/lib/systemd/httpd.socket.d", patterns)


def test_dac_parser_maps_empty_files_and_broken_links() -> None:
    stdout = (
        "/etc/motd\troot\troot\t644\tregular empty file\n"
        "/broken/link\troot\troot\t777\tsymbolic link\n"
    )
    resources = _dac_resources(stdout)
    assert resources[0].kind == "file"
    assert resources[1].kind == "symlink"


def test_dac_parser_extracts_symlink_target() -> None:
    stdout = (
        "/usr/lib/systemd/system/example.service\troot\troot\t777\tsymbolic link\t"
        "'/usr/lib/systemd/system/example.service' -> '/dev/null'\n"
    )
    resources = _dac_resources(stdout)

    assert resources[0].kind == "symlink"
    assert resources[0].target == "/dev/null"


def test_dac_parser_keeps_target_for_followed_symlink() -> None:
    stdout = (
        "/usr/lib/systemd/system/example.service\troot\troot\t644\tregular file\t"
        "/dev/null\tfollowed-symlink\n"
    )
    resources = _dac_resources(stdout)

    assert resources[0].kind == "file"
    assert resources[0].target == "/dev/null"


def test_dac_command_follows_existing_symlink_and_keeps_target() -> None:
    command = _dac_command(["/usr/lib/systemd/system/*"])

    assert "readlink --" in command
    assert "stat -Lc" in command
    assert "stat -c" in command


def test_collect_keeps_partial_dac_results() -> None:
    class PartialDacRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            if command == SYSTEM_COMMAND:
                return Evidence(command, 0, "hostname=host\n", "", 1)
            if command.startswith("LC_ALL=C; shopt -s globstar"):
                return Evidence(
                    command,
                    1,
                    "/usr/bin/test\troot\troot\t755\t普通文件\n",
                    "stat: cannot statx '/broken/link': No such file or directory\n",
                    2,
                )
            if command.startswith("LC_ALL=C find /"):
                return Evidence(
                    command,
                    1,
                    "/usr/bin/sudo\troot\troot\t4755\n",
                    "find: '/restricted': Permission denied\n",
                    2,
                )
            return Evidence(command, 0, "", "", 1)

    _, actual, evidence = collect(PartialDacRunner(), [make_rule()])

    assert actual["dac"] == [
        ActualResource("/usr/bin/test", "root", "root", 0o755, "file")
    ]
    assert actual["suid_sgid"] == [
        ActualResource("/usr/bin/sudo", "root", "root", 0o4755, "file")
    ]
    assert evidence[1].exit_code == 1
    assert "No such file or directory" in evidence[1].stderr


def test_capability_parser_ignores_assignment_marker() -> None:
    resources = _capability_resources("/usr/bin/ping = cap_net_raw+ep\n")
    assert resources[0].capabilities == ("cap_net_raw+ep",)


def test_capability_parser_reads_tsv_with_owner_and_mode() -> None:
    resources = _capability_resources(
        "/usr/lib/helper with space\troot\troot\t0755\tcap_net_raw+ep\n"
    )

    assert resources == [
        ActualResource(
            "/usr/lib/helper with space",
            "root",
            "root",
            0o755,
            "file",
            capabilities=("cap_net_raw+ep",),
        )
    ]


def test_collect_keeps_partial_capability_results() -> None:
    class PartialCapabilityRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            if command == SYSTEM_COMMAND:
                return Evidence(command, 0, "hostname=host\n", "", 1)
            if command == SUID_COMMAND:
                return Evidence(command, 0, "", "", 1)
            if command == CAPABILITY_COMMAND:
                return Evidence(
                    command,
                    1,
                    "/usr/bin/ping = cap_net_raw+ep\n",
                    "find: '/etc/kyexectl': Operation not permitted\n",
                    2,
                )
            return Evidence(command, 0, "", "", 1)

    _, actual, evidence = collect(PartialCapabilityRunner(), [])

    assert actual["capabilities"] == [
        ActualResource(
            "/usr/bin/ping",
            "",
            "",
            0,
            "file",
            capabilities=("cap_net_raw+ep",),
        )
    ]
    assert any(e.command == CAPABILITY_COMMAND and e.exit_code == 1 for e in evidence)
    cap_ev = next(e for e in evidence if e.command == CAPABILITY_COMMAND)
    assert "Operation not permitted" in cap_ev.stderr


def test_baseline_capability_syntax_is_normalized() -> None:
    assert parse_capabilities("cap_net_raw=ep") == ("cap_net_raw+ep",)
    assert parse_capabilities("cap_net_admin,cap_net_raw+p") == (
        "cap_net_admin+p",
        "cap_net_raw+p",
    )


def test_dac_checker_pass_and_fail() -> None:
    rule = make_rule()
    actual = [ActualResource("/usr/bin/test", "root", "root", 0o700, "file")]
    findings = check_dac([rule], actual)
    assert len(findings) == 1
    assert findings[0].status is Status.STRICTER


def test_dac_checker_marks_broken_link_not_applicable() -> None:
    rule = make_rule()
    actual = [ActualResource("/usr/bin/test", "root", "root", 0o777, "symlink")]
    findings = check_dac([rule], actual)
    assert findings[0].status is Status.NOT_APPLICABLE
    assert findings[0].message == "悬空符号链接，目标不存在，跳过权限判定。"


def test_dac_checker_accepts_masked_systemd_unit() -> None:
    rule = make_rule(
        patterns=("/usr/lib/systemd/system/*",),
        modes=(ModeSpec("dir", 0o755), ModeSpec("file", 0o644)),
    )
    actual = [
        ActualResource(
            "/usr/lib/systemd/system/example.service",
            "kylin",
            "kylin",
            0o666,
            "other",
            target="/dev/null",
        )
    ]

    findings = check_dac([rule], actual)

    assert findings[0].status is Status.PASS
    assert "已屏蔽系统单元" in findings[0].message


def test_dac_checker_marks_unresolved_symlink_target_not_applicable() -> None:
    rule = make_rule(patterns=("/usr/lib/systemd/system/*",))
    actual = [
        ActualResource(
            "/usr/lib/systemd/system/example.service",
            "root",
            "root",
            0o777,
            "symlink",
            target="/opt/example.service",
        )
    ]

    findings = check_dac([rule], actual)

    assert findings[0].status is Status.NOT_APPLICABLE
    assert "/opt/example.service" in findings[0].message
    assert "悬空符号链接" in findings[0].message
    assert "跳过权限判定" in findings[0].message


def test_dac_wildcard_does_not_require_review_for_unconfigured_kind() -> None:
    rule = make_rule(
        patterns=("/usr/lib/systemd/system/*",),
        modes=(ModeSpec("file", 0o644),),
    )
    actual = [
        ActualResource(
            "/usr/lib/systemd/system/example.service.d",
            "root",
            "root",
            0o755,
            "dir",
        )
    ]

    finding = check_dac([rule], actual)[0]

    assert finding.status is Status.NOT_APPLICABLE
    assert "基线未设置该文件类型的权限位" in finding.message


def test_dac_group_no_write_allows_read_only_group_difference() -> None:
    rule = make_rule(group_policy="no_write")
    actual = [ActualResource("/usr/bin/test", "root", "pegasus", 0o755, "file")]
    findings = check_dac([rule], actual)

    assert findings[0].status is Status.PASS
    assert findings[0].baseline["group_policy"] == "no_write"
    assert "属组不同于基线，但属组和其他用户均不可写" in findings[0].message


def test_dac_root_group_write_is_not_reported_as_looser() -> None:
    rule = make_rule(modes=(ModeSpec("file", 0o644),))
    actual = [ActualResource("/usr/bin/test", "root", "root", 0o664, "file")]
    findings = check_dac([rule], actual)

    assert findings[0].status is Status.PASS
    assert "仅 root 属组拥有写权限" in findings[0].message


def test_dac_non_root_group_write_remains_fail() -> None:
    rule = make_rule(modes=(ModeSpec("file", 0o644),))
    actual = [ActualResource("/usr/bin/test", "root", "kylin", 0o664, "file")]
    findings = check_dac([rule], actual)

    assert findings[0].status is Status.FAIL
    assert "属组不符合基线" in findings[0].message


def test_dac_group_no_write_rejects_writable_group() -> None:
    rule = make_rule(group_policy="no_write")
    actual = [ActualResource("/usr/bin/test", "root", "pegasus", 0o775, "file")]
    findings = check_dac([rule], actual)

    assert findings[0].status is Status.FAIL
    assert "非属主用户仍具有写权限" in findings[0].message


def test_dac_group_no_write_rejects_writable_other_users() -> None:
    rule = make_rule(group_policy="no_write")
    actual = [ActualResource("/usr/bin/test", "root", "pegasus", 0o757, "file")]
    findings = check_dac([rule], actual)

    assert findings[0].status is Status.FAIL
    assert "非属主用户仍具有写权限" in findings[0].message


def test_dac_group_no_write_still_requires_expected_owner() -> None:
    rule = make_rule(group_policy="no_write")
    actual = [ActualResource("/usr/bin/test", "kylin", "pegasus", 0o755, "file")]
    findings = check_dac([rule], actual)

    assert findings[0].status is Status.FAIL
    assert "属主不符合基线" in findings[0].message


def test_dac_keeps_owner_and_group_errors_in_message() -> None:
    rule = make_rule()
    actual = [ActualResource("/usr/bin/test", "kylin", "kylin", 0o755, "file")]
    findings = check_dac([rule], actual)

    assert findings[0].status is Status.FAIL
    assert "属主不符合基线" in findings[0].message
    assert "属组不符合基线" in findings[0].message
    assert not findings[0].message.startswith("符合基线。")


def _managed_resolv_rule() -> BaselineRule:
    return make_rule(
        patterns=("/etc/resolv.conf",),
        modes=(ModeSpec("file", 0o644),),
        managed_targets=(
            ManagedTarget(
                "/run/systemd/resolve/resolv.conf",
                "systemd-resolve",
                "systemd-resolve",
            ),
        ),
    )


def test_dac_managed_target_accepts_expected_ownership() -> None:
    actual = [
        ActualResource(
            "/etc/resolv.conf",
            "systemd-resolve",
            "systemd-resolve",
            0o644,
            "file",
            target="/run/systemd/resolve/resolv.conf",
        )
    ]

    findings = check_dac([_managed_resolv_rule()], actual)

    assert findings[0].status is Status.PASS
    assert findings[0].baseline["managed_targets"] == [
        {
            "path": "/run/systemd/resolve/resolv.conf",
            "owner": "systemd-resolve",
            "group": "systemd-resolve",
        }
    ]


def test_dac_managed_target_rejects_unexpected_link_target() -> None:
    actual = [
        ActualResource(
            "/etc/resolv.conf",
            "systemd-resolve",
            "systemd-resolve",
            0o644,
            "file",
            target="/tmp/resolv.conf",
        )
    ]

    findings = check_dac([_managed_resolv_rule()], actual)

    assert findings[0].status is Status.FAIL
    assert "属主不符合基线" in findings[0].message
    assert "属组不符合基线" in findings[0].message


def test_dac_managed_target_still_checks_group() -> None:
    actual = [
        ActualResource(
            "/etc/resolv.conf",
            "systemd-resolve",
            "kylin",
            0o644,
            "file",
            target="/run/systemd/resolve/resolv.conf",
        )
    ]

    findings = check_dac([_managed_resolv_rule()], actual)

    assert findings[0].status is Status.FAIL
    assert "属组不符合基线" in findings[0].message


def test_dac_managed_target_still_checks_mode() -> None:
    actual = [
        ActualResource(
            "/etc/resolv.conf",
            "systemd-resolve",
            "systemd-resolve",
            0o664,
            "file",
            target="/run/systemd/resolve/resolv.conf",
        )
    ]

    findings = check_dac([_managed_resolv_rule()], actual)

    assert findings[0].status is Status.FAIL
    assert "权限位比基线宽松" in findings[0].message


def test_dac_managed_rule_accepts_plain_root_owned_file() -> None:
    actual = [
        ActualResource("/etc/resolv.conf", "root", "root", 0o644, "file")
    ]

    findings = check_dac([_managed_resolv_rule()], actual)

    assert findings[0].status is Status.PASS


def test_dac_managed_target_resolves_relative_link() -> None:
    actual = [
        ActualResource(
            "/etc/resolv.conf",
            "systemd-resolve",
            "systemd-resolve",
            0o644,
            "file",
            target="../run/systemd/resolve/resolv.conf",
        )
    ]

    findings = check_dac([_managed_resolv_rule()], actual)

    assert findings[0].status is Status.PASS


def test_dac_link_alias_defers_to_target_checked_by_same_rule() -> None:
    rule = make_rule(patterns=("/usr/lib/libdemo.so*",))
    actual = [
        ActualResource(
            "/usr/lib/libdemo.so.1",
            "root",
            "root",
            0o777,
            "file",
            target="/usr/lib/libdemo.so.1.2.3",
        ),
        ActualResource(
            "/usr/lib/libdemo.so.1.2.3",
            "root",
            "root",
            0o666,
            "file",
        ),
    ]

    findings = check_dac([rule], actual)

    assert [finding.resource for finding in findings] == [
        "/usr/lib/libdemo.so.1.2.3"
    ]
    assert findings[0].status is Status.NEED_REVIEW
    assert "共享库可能被特权进程加载" in findings[0].message


def test_dac_link_alias_kept_when_target_missing() -> None:
    rule = make_rule(patterns=("/usr/lib/libdemo.so.1",))
    actual = [
        ActualResource(
            "/usr/lib/libdemo.so.1",
            "root",
            "root",
            0o666,
            "file",
            target="/usr/lib/libdemo.so.1.2.3",
        )
    ]

    findings = check_dac([rule], actual)

    assert findings[0].resource == "/usr/lib/libdemo.so.1"
    assert findings[0].status is Status.NEED_REVIEW
    assert "共享库可能被特权进程加载" in findings[0].message


def test_dac_link_alias_kept_when_target_is_outside_rule() -> None:
    rule = make_rule(patterns=("/usr/lib/libdemo.so.1",))
    actual = [
        ActualResource(
            "/usr/lib/libdemo.so.1",
            "root",
            "root",
            0o666,
            "file",
            target="/opt/libdemo.so.1.2.3",
        ),
        ActualResource("/opt/libdemo.so.1.2.3", "root", "root", 0o644, "file"),
    ]

    findings = check_dac([rule], actual)

    assert findings[0].resource == "/usr/lib/libdemo.so.1"
    assert findings[0].status is Status.NEED_REVIEW
    assert "共享库可能被特权进程加载" in findings[0].message


def test_shared_object_detection_excludes_loader_configuration() -> None:
    assert is_shared_object_path("/usr/lib/libdemo.so")
    assert is_shared_object_path("/usr/lib/libdemo.so.1")
    assert is_shared_object_path("/usr/lib/libdemo.so.1.2.3")
    assert not is_shared_object_path("/etc/ld.so.preload")
    assert not is_shared_object_path("/etc/ld.so.conf")
    assert not is_shared_object_path("/etc/ld.so.cache")


def test_dac_loader_configuration_is_not_downgraded_to_shared_object_review() -> None:
    rule = make_rule(patterns=("/etc/ld.so.preload",))
    actual = [
        ActualResource("/etc/ld.so.preload", "root", "root", 0o666, "file")
    ]

    finding = check_dac([rule], actual)[0]

    assert finding.status is Status.FAIL
    assert "共享库可能被特权进程加载" not in finding.message


def test_dac_non_shared_object_deviation_remains_fail() -> None:
    rule = make_rule(patterns=("/usr/lib/libdemo.conf",))
    actual = [
        ActualResource("/usr/lib/libdemo.conf", "kylin", "kylin", 0o664, "file")
    ]

    finding = check_dac([rule], actual)[0]

    assert finding.status is Status.FAIL
    assert "共享库可能被特权进程加载" not in finding.message


def test_dac_shared_object_deviation_is_potential_risk() -> None:
    rule = make_rule(patterns=("/usr/lib/libdemo.so.1",))
    actual = [
        ActualResource("/usr/lib/libdemo.so.1", "kylin", "kylin", 0o764, "file")
    ]

    finding = check_dac([rule], actual)[0]

    assert finding.status is Status.NEED_REVIEW
    assert "属主不符合基线" in finding.message
    assert "共享库可能被特权进程加载" in finding.message


def test_suid_checker_rejects_extra_resource() -> None:
    rule = make_rule(
        id="suid-test",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        modes=(ModeSpec("file", 0o4755),),
    )
    actual = [
        ActualResource("/usr/bin/unknown", "root", "root", 0o4755, "file"),
        ActualResource("/usr/bin/test", "root", "root", 0o4755, "file"),
    ]
    findings = check_suid([rule], actual, "ubuntu")
    assert findings[0].status is Status.NEED_REVIEW
    assert "需确认来源：发行版差异" in findings[0].message
    assert findings[0].reference == "ubuntu"
    assert findings[1].status is Status.PASS


def test_suid_checker_rejects_extra_special_bit_on_whitelisted_path() -> None:
    rule = make_rule(
        id="suid-test",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        modes=(ModeSpec("file", 0o4755),),
    )
    actual = [
        ActualResource("/usr/bin/test", "root", "root", 0o6755, "file"),
    ]

    finding = check_suid([rule], actual, "ubuntu")[0]

    assert finding.status is Status.FAIL
    assert "SUID/SGID 位与白名单不一致" in finding.message


def test_suid_checker_accepts_any_whitelisted_mode_spec() -> None:
    rule = make_rule(
        id="suid-test",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        modes=(ModeSpec("file", 0o4755), ModeSpec("file", 0o6755)),
    )
    actual = [
        ActualResource("/usr/bin/test", "root", "root", 0o6755, "file"),
    ]

    finding = check_suid([rule], actual, "ubuntu")[0]

    assert finding.status is Status.PASS
    assert "符合 SUID/SGID 白名单" in finding.message


def test_suid_checker_accepts_debian_ssh_group_alias() -> None:
    rule = make_rule(
        id="suid-ssh-agent",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        reference="ubuntu",
        patterns=("/usr/bin/ssh-agent",),
        group="ssh",
        modes=(ModeSpec("file", 0o2755),),
    )
    actual = [
        ActualResource("/usr/bin/ssh-agent", "root", "_ssh", 0o2755, "file"),
    ]

    finding = check_suid([rule], actual, "ubuntu")[0]

    assert finding.status is Status.PASS


def test_suid_checker_rejects_unrelated_group_for_ssh_agent() -> None:
    rule = make_rule(
        id="suid-ssh-agent",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        reference="ubuntu",
        patterns=("/usr/bin/ssh-agent",),
        group="ssh",
        modes=(ModeSpec("file", 0o2755),),
    )
    actual = [
        ActualResource("/usr/bin/ssh-agent", "root", "users", 0o2755, "file"),
    ]

    finding = check_suid([rule], actual, "ubuntu")[0]

    assert finding.status is Status.FAIL
    assert "属组不符合白名单" in finding.message


def test_suid_checker_accepts_a_matching_companion_whitelist() -> None:
    ubuntu_rule = make_rule(
        id="suid-ubuntu",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        reference="ubuntu",
        modes=(ModeSpec("file", 0o6755),),
    )
    centos_rule = make_rule(
        id="suid-centos",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        reference="centos",
        modes=(ModeSpec("file", 0o4755),),
    )
    actual = [
        ActualResource("/usr/bin/test", "root", "root", 0o4755, "file"),
    ]

    finding = check_suid([ubuntu_rule, centos_rule], actual, "ubuntu")[0]

    assert finding.status is Status.PASS
    assert finding.reference == "centos"
    assert finding.baseline["id"] == "suid-centos"


def test_suid_checker_keeps_failure_when_all_candidates_fail() -> None:
    ubuntu_rule = make_rule(
        id="suid-ubuntu",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        reference="ubuntu",
        modes=(ModeSpec("file", 0o4755),),
    )
    centos_rule = make_rule(
        id="suid-centos",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        reference="centos",
        modes=(ModeSpec("file", 0o2755),),
    )
    actual = [
        ActualResource("/usr/bin/test", "root", "root", 0o6755, "file"),
    ]

    finding = check_suid([ubuntu_rule, centos_rule], actual, "ubuntu")[0]

    assert finding.status is Status.FAIL
    assert finding.reference == "ubuntu"


def test_capability_checker_rejects_extra_capability() -> None:
    rule = make_rule(
        id="cap-test",
        checker="capabilities",
        sheet="Capabilities白名单",
        modes=(),
        capabilities=("cap_net_raw+ep",),
    )
    actual = [
        ActualResource(
            "/usr/bin/test",
            "root",
            "root",
            0,
            "file",
            ("cap_net_raw+ep", "cap_sys_admin+ep"),
        )
    ]
    findings = check_capabilities([rule], actual, "centos")
    assert findings[0].status is Status.FAIL


def test_capability_checker_compares_names_without_flags() -> None:
    rule = make_rule(
        id="cap-test",
        checker="capabilities",
        sheet="Capabilities白名单",
        modes=(),
        capabilities=("cap_net_raw+p",),
    )
    actual = [
        ActualResource(
            "/usr/bin/test",
            "root",
            "root",
            0,
            "file",
            ("cap_net_raw+ep",),
        )
    ]

    finding = check_capabilities([rule], actual, "centos")[0]

    assert finding.status is Status.PASS


@pytest.mark.parametrize(
    ("capability", "expected_priority"),
    [
        ("cap_net_bind_service+ep", None),
        ("cap_dac_override+ep", "high"),
    ],
)
def test_capability_checker_classifies_unlisted_capabilities(
    capability: str,
    expected_priority: object,
) -> None:
    actual = [
        ActualResource(
            "/usr/local/bin/helper",
            "root",
            "root",
            0o755,
            "file",
            (capability,),
        )
    ]

    finding = check_capabilities([], actual, "ubuntu")[0]

    assert finding.status is Status.NEED_REVIEW
    assert finding.actual.get("review_priority") == expected_priority


def test_capability_checker_rejects_extra_capability_on_whitelisted_path() -> None:
    rule = make_rule(
        id="cap-test",
        checker="capabilities",
        sheet="Capabilities白名单",
        modes=(),
        capabilities=("cap_net_raw+ep",),
    )
    actual = [
        ActualResource(
            "/usr/bin/test",
            "root",
            "root",
            0o755,
            "file",
            ("cap_net_raw+ep", "cap_sys_admin+ep"),
        )
    ]

    finding = check_capabilities([rule], actual, "ubuntu")[0]

    assert finding.status is Status.FAIL
    assert "cap_sys_admin" in finding.message


def test_capability_checker_accepts_a_matching_companion_whitelist() -> None:
    ubuntu_rule = make_rule(
        id="cap-ubuntu",
        checker="capabilities",
        sheet="Capabilities白名单",
        reference="ubuntu",
        modes=(),
        capabilities=("cap_net_admin+ep",),
    )
    centos_rule = make_rule(
        id="cap-centos",
        checker="capabilities",
        sheet="Capabilities白名单",
        reference="centos",
        modes=(),
        capabilities=("cap_net_raw+ep",),
    )
    actual = [
        ActualResource(
            "/usr/bin/test",
            "root",
            "root",
            0o755,
            "file",
            ("cap_net_raw+ep",),
        )
    ]

    finding = check_capabilities([ubuntu_rule, centos_rule], actual, "ubuntu")[0]

    assert finding.status is Status.PASS
    assert finding.reference == "centos"
    assert finding.baseline["id"] == "cap-centos"


def test_capability_checker_keeps_failure_when_all_candidates_fail() -> None:
    ubuntu_rule = make_rule(
        id="cap-ubuntu",
        checker="capabilities",
        sheet="Capabilities白名单",
        reference="ubuntu",
        modes=(),
        capabilities=("cap_net_admin+ep",),
    )
    centos_rule = make_rule(
        id="cap-centos",
        checker="capabilities",
        sheet="Capabilities白名单",
        reference="centos",
        modes=(),
        capabilities=("cap_net_raw+ep",),
    )
    actual = [
        ActualResource(
            "/usr/bin/test",
            "root",
            "root",
            0o755,
            "file",
            ("cap_net_raw+ep", "cap_sys_admin+ep"),
        )
    ]

    finding = check_capabilities([ubuntu_rule, centos_rule], actual, "ubuntu")[0]

    assert finding.status is Status.FAIL
    assert finding.reference == "ubuntu"


def _device_rule(**kwargs) -> BaselineRule:
    values = {
        "id": "device-test",
        "checker": "device_nodes",
        "sheet": "设备节点权限基线",
        "patterns": ("/dev/ttyS0",),
        "owner": "root",
        "group": "tty",
        "modes": (ModeSpec("char", 0o620),),
        "selector": {"paths": ["/dev/ttyS0"]},
    }
    values.update(kwargs)
    return make_rule(**values)


def test_device_selector_matches_udev_metadata_and_excludes_paths() -> None:
    resource = ActualResource(
        "/dev/some-device",
        "root",
        "root",
        0o600,
        "char",
        attributes={"subsystem": "misc", "kernel": "some-device"},
    )
    selector = {
        "subsystems": ["misc"],
        "kernel": ["some-*"],
        "exclude_paths": ["/dev/fuse"],
    }

    assert selector_matches(resource, selector)
    assert not selector_matches(
        ActualResource(
            "/dev/fuse",
            "root",
            "root",
            0o666,
            "char",
            attributes={"subsystem": "misc", "kernel": "fuse"},
        ),
        selector,
    )


def test_specific_device_rule_wins_before_fallback() -> None:
    fallback = _device_rule(
        id="device-fallback",
        owner="root",
        group="root",
        modes=(ModeSpec("char", 0o600),),
        selector={"fallback": True, "subsystems": ["tty"]},
    )
    specific = _device_rule(id="device-specific")
    resource = ActualResource(
        "/dev/ttyS0",
        "root",
        "tty",
        0o620,
        "char",
        attributes={"subsystem": "tty", "kernel": "ttyS0"},
    )

    findings = check_device_nodes([fallback, specific], [resource])

    assert findings[0].status is Status.PASS
    assert findings[0].baseline["id"] == "device-specific"


def test_device_outside_baseline_produces_no_finding() -> None:
    fallback = _device_rule(
        id="device-fallback",
        owner="root",
        group="root",
        modes=(ModeSpec("char", 0o600),),
        selector={
            "fallback": True,
            "subsystems": ["misc"],
            "exclude_paths": ["/dev/fuse"],
        },
    )
    resource = ActualResource(
        "/dev/fuse",
        "root",
        "root",
        0o666,
        "char",
        attributes={"subsystem": "misc", "kernel": "fuse"},
    )

    findings = check_device_nodes([fallback], [resource])

    # A node outside every baseline rule has no baseline to deviate from, so
    # it must not be reported as a potential risk.
    assert findings == []


def test_device_unmatched_root_only_node_produces_no_finding() -> None:
    rule = _device_rule()
    resource = ActualResource(
        "/dev/cuse",
        "root",
        "root",
        0o600,
        "char",
        attributes={"subsystem": "cuse", "kernel": "cuse"},
    )

    assert check_device_nodes([rule], [resource]) == []


def test_device_unmatched_writable_node_is_reported() -> None:
    rule = _device_rule()
    world_writable = ActualResource(
        "/dev/vendor-debug",
        "root",
        "root",
        0o666,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-debug"},
    )
    group_writable = ActualResource(
        "/dev/vendor-ctl",
        "root",
        "dialout",
        0o620,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-ctl"},
    )
    root_group = ActualResource(
        "/dev/vendor-ctl2",
        "root",
        "root",
        0o620,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-ctl2"},
    )

    findings = check_device_nodes(
        [rule], [world_writable, group_writable, root_group]
    )

    assert [finding.resource for finding in findings] == [
        "/dev/vendor-debug",
        "/dev/vendor-ctl",
    ]
    assert all(finding.status is Status.NEED_REVIEW for finding in findings)
    assert all(finding.baseline == {} for finding in findings)


def test_device_checker_checks_owner_group_and_mode() -> None:
    rule = _device_rule()
    good = ActualResource(
        "/dev/ttyS0",
        "root",
        "tty",
        0o620,
        "char",
        attributes={"subsystem": "tty", "kernel": "ttyS0"},
    )
    bad = ActualResource(
        "/dev/ttyS0",
        "kylin",
        "kylin",
        0o666,
        "char",
        attributes={"subsystem": "tty", "kernel": "ttyS0"},
    )

    good_finding = check_device_nodes([rule], [good])[0]
    bad_finding = check_device_nodes([rule], [bad])[0]

    assert good_finding.status is Status.PASS
    assert bad_finding.status is Status.FAIL
    assert "权限位比基线宽松" in bad_finding.message
    assert "属主不符合基线" in bad_finding.message
    assert "属组不符合基线" in bad_finding.message


def test_device_checker_accepts_stricter_mode_with_different_group() -> None:
    rule = _device_rule(modes=(ModeSpec("char", 0o660),))
    resource = ActualResource(
        "/dev/ttyS0",
        "root",
        "root",
        0o600,
        "char",
        attributes={"subsystem": "tty", "kernel": "ttyS0"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.STRICTER
    assert "权限位比基线更严格" in finding.message
    assert "实际属组为 root" in finding.message
    assert "符合基线" not in finding.message


def test_device_checker_accepts_narrower_group_bits_with_different_group() -> None:
    rule = _device_rule(
        group="dialout",
        modes=(ModeSpec("char", 0o660),),
    )
    resource = ActualResource(
        "/dev/ttyS0",
        "root",
        "tty",
        0o620,
        "char",
        attributes={"subsystem": "tty", "kernel": "ttyS0"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.STRICTER
    assert "权限位比基线更严格" in finding.message
    assert "属组不同于基线" in finding.message
    assert "需确认组成员范围" in finding.message


def test_device_checker_rejects_broader_group_bits_with_different_group() -> None:
    rule = _device_rule(
        group="dialout",
        modes=(ModeSpec("char", 0o620),),
    )
    resource = ActualResource(
        "/dev/ttyS0",
        "root",
        "tty",
        0o660,
        "char",
        attributes={"subsystem": "tty", "kernel": "ttyS0"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.FAIL
    assert "组权限超出基线允许的访问面" in finding.message


def test_device_owner_failure_survives_read_only_group_difference() -> None:
    rule = _device_rule(
        group="root",
        modes=(ModeSpec("char", 0o600),),
    )
    resource = ActualResource(
        "/dev/ttyS0",
        "kylin",
        "tty",
        0o600,
        "char",
        attributes={"subsystem": "tty", "kernel": "ttyS0"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.FAIL
    assert "属主不符合基线" in finding.message
    assert "属组不同于基线" in finding.message


def test_vfio_container_control_node_is_not_a_gate_failure() -> None:
    rule = _device_rule(
        id="device-vfio-control",
        patterns=("/dev/vfio/vfio",),
        group="kvm",
        modes=(ModeSpec("char", 0o660),),
        selector={"paths": ["/dev/vfio/vfio"]},
    )
    resource = ActualResource(
        "/dev/vfio/vfio",
        "root",
        "root",
        0o666,
        "char",
        attributes={"subsystem": "vfio", "kernel": "vfio"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.NEED_REVIEW
    assert "不直接授予 DMA" in finding.message
    assert "不纳入门禁" in finding.message


def test_vfio_device_node_remains_a_gate_failure() -> None:
    rule = _device_rule(
        id="device-vfio-device",
        patterns=("/dev/vfio/12",),
        group="kvm",
        modes=(ModeSpec("char", 0o660),),
        selector={"paths": ["/dev/vfio/12"]},
    )
    resource = ActualResource(
        "/dev/vfio/12",
        "root",
        "kvm",
        0o666,
        "char",
        attributes={"subsystem": "vfio", "kernel": "vfio"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.FAIL


def test_vhost_vsock_is_potential_risk_not_gate_failure() -> None:
    rule = _device_rule(
        id="device-vhost-vsock",
        patterns=("/dev/vhost-vsock",),
        group="kvm",
        modes=(ModeSpec("char", 0o660),),
        selector={"paths": ["/dev/vhost-vsock"]},
    )
    resource = ActualResource(
        "/dev/vhost-vsock",
        "root",
        "kvm",
        0o666,
        "char",
        attributes={"subsystem": "misc", "kernel": "vhost-vsock"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.NEED_REVIEW
    assert "不纳入门禁" in finding.message


def test_vhost_net_remains_a_gate_failure() -> None:
    rule = _device_rule(
        id="device-vhost-net",
        patterns=("/dev/vhost-net",),
        group="kvm",
        modes=(ModeSpec("char", 0o660),),
        selector={"paths": ["/dev/vhost-net"]},
    )
    resource = ActualResource(
        "/dev/vhost-net",
        "root",
        "kvm",
        0o666,
        "char",
        attributes={"subsystem": "misc", "kernel": "vhost-net"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.FAIL


def _udev_rule() -> BaselineRule:
    return make_rule(
        id="udev-test",
        checker="udev",
        sheet="设备节点权限基线",
        patterns=("RUN+=external",),
        owner=None,
        group=None,
        modes=(),
        directives=("RUN+=external",),
    )


def test_udev_checker_reports_external_program_problem_per_file() -> None:
    resource = ActualResource(
        "/etc/udev/rules.d/99-test.rules",
        "",
        "",
        0,
        "file",
        attributes={
            "kind": "run_external",
            "line": "8",
            "directive": 'RUN+="/opt/helper --arg"',
            "condition": 'KERNEL=="demo"',
            "problems": ["程序：父目录可被非 root 用户写入：/opt"],
            "reviews": [],
        },
    )

    finding = check_udev([_udev_rule()], [resource])[0]

    assert finding.status is Status.FAIL
    assert finding.resource == "/etc/udev/rules.d/99-test.rules"
    assert finding.actual["issues"] == [
        {
            "line": "8",
            "directive": 'RUN+="/opt/helper --arg"',
            "condition": 'KERNEL=="demo"',
            "program": None,
            "level": "problem",
            "problem": "程序：父目录可被非 root 用户写入：/opt",
        }
    ]
    assert "外部程序或依赖可被普通用户替换" in finding.message


def test_udev_checker_applies_same_program_checks_to_import_program() -> None:
    rule = make_rule(
        id="udev-import-test",
        checker="udev",
        sheet="设备节点权限基线",
        patterns=("IMPORT{program}=external",),
        owner=None,
        group=None,
        modes=(),
        directives=("IMPORT{program}=external",),
    )
    resource = ActualResource(
        "/etc/udev/rules.d/99-import.rules",
        "",
        "",
        0,
        "file",
        attributes={
            "kind": "import_program",
            "line": "4",
            "directive": 'IMPORT{program}="/usr/local/bin/helper"',
            "problems": ["程序：可被组或其他用户写入：/usr/local/bin/helper"],
            "reviews": [],
        },
    )

    finding = check_udev([rule], [resource])[0]

    assert finding.status is Status.FAIL
    assert finding.resource == "/etc/udev/rules.d/99-import.rules"
    assert finding.actual["issues"][0]["line"] == "4"
    assert "外部程序或依赖可被普通用户替换" in finding.message


def test_udev_checker_reports_broad_uaccess_condition_per_file() -> None:
    rule = make_rule(
        id="udev-uaccess-test",
        checker="udev",
        sheet="设备节点权限基线",
        patterns=("TAG+=uaccess",),
        owner=None,
        group=None,
        modes=(),
        directives=("TAG+=uaccess",),
    )
    resource = ActualResource(
        "/etc/udev/rules.d/50-test.rules",
        "",
        "",
        0,
        "file",
        attributes={
            "kind": "tag_uaccess",
            "line": "3",
            "directive": 'TAG+="uaccess"',
            "condition": 'SUBSYSTEM!="block"',
            "problems": [],
            "reviews": ["匹配条件仅限定子系统，可能覆盖整类设备"],
        },
    )

    finding = check_udev([rule], [resource])[0]

    assert finding.status is Status.NEED_REVIEW
    assert finding.resource == "/etc/udev/rules.d/50-test.rules"
    assert finding.actual["issues"][0]["level"] == "review"
    assert "需要结合设备暴露面复核" in finding.message


def test_udev_checker_aggregates_multiple_issues_in_one_file() -> None:
    resources = [
        ActualResource(
            "/etc/udev/rules.d/99-test.rules",
            "",
            "",
            0,
            "file",
            attributes={
                "kind": "run_external",
                "line": str(line),
                "directive": 'RUN+="/opt/helper%d"' % line,
                "problems": ["程序：属主不是 root：/opt/helper%d" % line],
                "reviews": [],
            },
        )
        for line in (1, 2)
    ]

    findings = check_udev([_udev_rule()], resources)

    assert len(findings) == 1
    assert findings[0].resource == "/etc/udev/rules.d/99-test.rules"
    assert [item["line"] for item in findings[0].actual["issues"]] == ["1", "2"]
    assert findings[0].actual["problem_count"] == 2


def test_udev_checker_emits_one_finding_per_rule_file() -> None:
    resources = [
        ActualResource(
            "/etc/udev/rules.d/%02d-test.rules" % index,
            "",
            "",
            0,
            "file",
            attributes={
                "kind": "run_external",
                "line": str(index),
                "directive": 'RUN+="/opt/helper%d"' % index,
                "problems": [],
                "reviews": ["匹配条件仅限定子系统，可能覆盖整类设备"],
            },
        )
        for index in range(25)
    ]

    findings = check_udev([_udev_rule()], resources)

    assert len(findings) == 25
    assert findings[0].resource == "/etc/udev/rules.d/00-test.rules"
    assert all(finding.status is Status.NEED_REVIEW for finding in findings)
    assert all(len(finding.actual["issues"]) == 1 for finding in findings)


def test_udev_clean_entries_produce_one_pass_finding() -> None:
    resources = [
        ActualResource(
            "/usr/lib/udev/rules.d/70-safe.rules",
            "",
            "",
            0,
            "file",
            attributes={
                "kind": "run_external",
                "line": "6",
                "directive": "RUN+=\"/bin/sh -c 'logger %k'\"",
                "problems": [],
                "reviews": [],
            },
        ),
        ActualResource(
            "/usr/lib/udev/rules.d/80-udisks2.rules",
            "",
            "",
            0,
            "file",
            attributes={
                "kind": "run_external",
                "line": "20",
                "directive": "RUN+=\"/usr/bin/logger %k\"",
                "problems": [],
                "reviews": [],
            },
        ),
    ]

    finding = check_udev([_udev_rule()], resources)[0]

    assert finding.status is Status.PASS
    assert "2" in finding.resource
    assert "udev" in finding.resource
    assert finding.actual["checked_count"] == 2
    assert finding.actual["issues"] == []


def test_json_resource_parser_skips_invalid_modes() -> None:
    resources = _json_resources(
        json.dumps(
            [
                {"path": "/dev/bad", "mode": "not-octal", "kind": "char"},
                {
                    "path": "/dev/good",
                    "mode": "660",
                    "kind": "char",
                    "attributes": {"subsystem": "misc"},
                },
            ]
        )
    )

    assert [resource.path for resource in resources] == ["/dev/good"]
    assert resources[0].mode == 0o660
    assert resources[0].attributes["subsystem"] == "misc"


def test_collect_routes_device_and_udev_inventories() -> None:
    class InventoryRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            if command == DEVICE_COMMAND:
                output = json.dumps(
                    [
                        {
                            "path": "/dev/ttyS0",
                            "owner": "root",
                            "group": "tty",
                            "mode": "620",
                            "kind": "char",
                            "attributes": {"subsystem": "tty", "kernel": "ttyS0"},
                        }
                    ]
                )
                return Evidence(command, 0, output, "", 1)
            if command == UDEV_COMMAND:
                output = json.dumps(
                    [
                        {
                            "path": "/etc/udev/rules.d/99-test.rules",
                            "line": 2,
                            "kind": "run_external",
                            "problems": [],
                            "reviews": [],
                        }
                    ]
                )
                return Evidence(command, 0, output, "", 1)
            return Evidence(command, 0, "", "", 1)

    rules = [_device_rule(), _udev_rule()]
    _, actual, _ = collect(InventoryRunner(), rules)

    assert actual["device_nodes"][0].path == "/dev/ttyS0"
    assert actual["udev"][0].attributes["kind"] == "run_external"


def _systemd_content_rule(check: str = "exec_target") -> ContentRule:
    return ContentRule(
        id="systemd-test",
        checker="systemd_service",
        sheet="systemd 服务配置基线",
        category="systemd",
        reference="common",
        check=check,
        description="test",
        services=("*",),
        row_number=2,
    )


def test_collect_routes_systemd_inventory() -> None:
    class SystemdRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            if command == SYSTEMD_COMMAND:
                output = json.dumps(
                    {
                        "units": [
                            {"id": "demo.service", "issues": [], "path_refs": []}
                        ],
                        "resources": [],
                        "errors": [],
                    }
                )
                return Evidence(command, 0, output, "", 1)
            return Evidence(command, 0, "", "", 1)

    _, actual, evidence = collect(
        SystemdRunner(),
        [],
        content_rules=[_systemd_content_rule()],
    )

    assert actual["systemd_service"]["units"][0]["id"] == "demo.service"
    assert any(item.command == SYSTEMD_COMMAND for item in evidence)


def test_systemd_inventory_tolerates_invalid_json() -> None:
    inventory = _systemd_inventory("not json")

    assert inventory["units"] == []
    assert inventory["resources"] == []
    assert inventory["errors"][0]["kind"] == "json_parse"


def test_systemd_inventory_rejects_non_object_root() -> None:
    inventory = _systemd_inventory(json.dumps(["unexpected"]))

    assert inventory["units"] == []
    assert inventory["errors"][0]["kind"] == "invalid_payload"


def test_systemd_inventory_keeps_partial_units() -> None:
    inventory = _systemd_inventory(
        json.dumps(
            {
                "units": [{"id": "demo.service"}, "garbage"],
                "resources": "not-a-list",
                "errors": ["bad-error", {"kind": "inventory", "message": "x"}],
            }
        )
    )

    assert inventory["units"] == [{"id": "demo.service"}]
    assert inventory["resources"] == []
    kinds = [item["kind"] for item in inventory["errors"]]
    assert "invalid_payload" in kinds
    assert "inventory" in kinds


def test_collect_default_systemd_inventory_shape() -> None:
    class MinimalRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            return Evidence(command, 0, "", "", 1)

    _, actual, _ = collect(MinimalRunner(), [])

    assert actual["systemd_service"] == {
        "units": [],
        "resources": [],
        "errors": [],
    }


def test_collect_skips_systemd_without_content_rules() -> None:
    commands: list[str] = []

    class RecordingRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            commands.append(command)
            return Evidence(command, 0, "", "", 1)

    collect(RecordingRunner(), [])

    assert SYSTEMD_COMMAND not in commands


def test_collect_ignores_non_systemd_content_rules() -> None:
    commands: list[str] = []
    rule = ContentRule(
        id="other-test",
        checker="other",
        sheet="systemd 服务配置基线",
        category="systemd",
        reference="common",
        check="exec_target",
        description="test",
        services=("*",),
        row_number=2,
    )

    class RecordingRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            commands.append(command)
            return Evidence(command, 0, "", "", 1)

    collect(RecordingRunner(), [], content_rules=[rule])

    assert SYSTEMD_COMMAND not in commands
def test_device_group_context_identifies_service_only_group() -> None:
    rule = _device_rule(
        patterns=("/dev/dmmidi",),
        group="audio",
        modes=(ModeSpec("char", 0o660),),
        selector={"paths": ["/dev/dmmidi"]},
    )
    resource = ActualResource(
        "/dev/dmmidi",
        "root",
        "audio",
        0o660,
        "char",
        attributes={"subsystem": "sound", "kernel": "dmmidi"},
    )
    account_context = {
        "users": {"pulse": {"class": "service", "groups": ["audio"]}},
        "groups": {"audio": {"members": ["pulse"]}},
    }

    finding = check_device_nodes([rule], [resource], account_context)[0]

    assert finding.status is Status.PASS
    assert "仅含系统服务账号" in finding.actual["group_context"]
    assert "pulse" in finding.actual["group_context"]


def test_device_group_context_reports_empty_and_interactive_members() -> None:
    rule = _device_rule(
        patterns=("/dev/btrfs-control",),
        group="disk",
        modes=(ModeSpec("char", 0o660),),
        selector={"paths": ["/dev/btrfs-control"]},
    )
    resource = ActualResource(
        "/dev/btrfs-control",
        "root",
        "disk",
        0o660,
        "char",
        attributes={"subsystem": "misc", "kernel": "btrfs-control"},
    )

    empty = check_device_nodes(
        [rule],
        [resource],
        {"users": {}, "groups": {"disk": {"members": []}}},
    )[0]
    interactive = check_device_nodes(
        [rule],
        [resource],
        {
            "users": {"cl": {"class": "admin", "groups": ["disk"]}},
            "groups": {"disk": {"members": []}},
        },
    )[0]

    assert "当前无成员" in empty.actual["group_context"]
    assert "含普通登录账号" in interactive.actual["group_context"]
    assert "cl" in interactive.actual["group_context"]


def test_unbaselined_group_writable_device_ignores_service_only_group() -> None:
    rule = _device_rule()
    resource = ActualResource(
        "/dev/vendor-ctl",
        "root",
        "vendor",
        0o620,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-ctl"},
    )
    account_context = {
        "users": {"vendor-svc": {"class": "service", "groups": ["vendor"]}},
        "groups": {"vendor": {"members": ["vendor-svc"]}},
    }

    assert check_device_nodes([rule], [resource], account_context) == []


def test_unbaselined_group_writable_device_reports_ordinary_member() -> None:
    rule = _device_rule()
    resource = ActualResource(
        "/dev/vendor-ctl",
        "root",
        "vendor",
        0o620,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-ctl"},
    )
    account_context = {
        "users": {"cl": {"class": "admin", "groups": ["vendor"]}},
        "groups": {"vendor": {"members": ["cl"]}},
    }

    finding = check_device_nodes([rule], [resource], account_context)[0]

    assert finding.status is Status.NEED_REVIEW
    assert "待评估设备节点" in finding.message
    assert "含普通登录账号" in finding.actual["group_context"]


def test_unbaselined_group_writable_device_reports_unknown_membership() -> None:
    rule = _device_rule()
    resource = ActualResource(
        "/dev/vendor-ctl",
        "root",
        "vendor",
        0o620,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-ctl"},
    )

    finding = check_device_nodes(
        [rule],
        [resource],
        {"users": {}, "groups": {}},
    )[0]

    assert finding.status is Status.NEED_REVIEW
    assert "成员信息未采集" in finding.message


def test_unbaselined_world_writable_device_is_reported_without_account_data() -> None:
    rule = _device_rule()
    resource = ActualResource(
        "/dev/vendor-debug",
        "root",
        "root",
        0o666,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-debug"},
    )

    finding = check_device_nodes([rule], [resource])[0]

    assert finding.status is Status.NEED_REVIEW
    assert finding.message == "待评估设备节点：当前权限允许普通用户写入。"


def test_unbaselined_owner_writable_device_reports_ordinary_owner() -> None:
    rule = _device_rule()
    resource = ActualResource(
        "/dev/vendor-ctl",
        "cl",
        "root",
        0o600,
        "char",
        attributes={"subsystem": "vendor", "kernel": "vendor-ctl"},
    )
    account_context = {
        "users": {"cl": {"class": "interactive_unprivileged", "groups": []}},
        "groups": {},
    }

    finding = check_device_nodes([rule], [resource], account_context)[0]

    assert finding.status is Status.NEED_REVIEW
    assert "属主 cl 为普通登录账号" in finding.message


def test_dac_ignores_group_mismatch_when_stricter_mode_hides_group() -> None:
    rule = make_rule(
        patterns=("/etc/ssl/private",),
        group="ssl-cert",
        modes=(ModeSpec("dir", 0o710),),
    )
    actual = [ActualResource("/etc/ssl/private", "root", "root", 0o700, "dir")]

    finding = check_dac([rule], actual)[0]

    assert finding.status is Status.STRICTER
    assert "属组无任何权限" in finding.message


def test_dac_owner_only_extra_bits_on_root_file_are_pass() -> None:
    rule = make_rule(modes=(ModeSpec("file", 0o555),))
    actual = [ActualResource("/usr/bin/test", "root", "root", 0o755, "file")]

    finding = check_dac([rule], actual)[0]

    assert finding.status is Status.PASS
    assert "仅属主 root 多出权限位" in finding.message


def test_suid_owner_only_extra_bits_on_root_binary_are_pass() -> None:
    rule = make_rule(
        id="suid-wall",
        checker="suid_sgid",
        sheet="SUID-SGID白名单",
        patterns=("/usr/bin/wall",),
        group="tty",
        modes=(ModeSpec("file", 0o2555),),
    )
    actual = [ActualResource("/usr/bin/wall", "root", "tty", 0o2755, "file")]

    finding = check_suid([rule], actual, "kylin")[0]

    assert finding.status is Status.PASS
    assert "仅属主 root 多出权限位" in finding.message


def test_capability_general_purpose_command_outside_whitelist_is_fail() -> None:
    actual = [
        ActualResource(
            "/usr/bin/find",
            "root",
            "root",
            0o755,
            "file",
            ("cap_dac_override+ep",),
        )
    ]

    finding = check_capabilities([], actual, "kylin")[0]

    assert finding.status is Status.FAIL
    assert "通用命令" in finding.message
    assert finding.actual["review_priority"] == "high"


def test_capability_non_general_binary_outside_whitelist_stays_review() -> None:
    actual = [
        ActualResource(
            "/opt/vendor/helper",
            "root",
            "root",
            0o755,
            "file",
            ("cap_net_admin+ep",),
        )
    ]

    finding = check_capabilities([], actual, "kylin")[0]

    assert finding.status is Status.NEED_REVIEW


def test_device_active_virtual_terminal_owner_is_pass() -> None:
    rule = _device_rule(
        id="device_nodes-0001b",
        patterns=("/dev/tty[0-9]*",),
        selector={"paths": ["/dev/tty[0-9]*"]},
        owner="root",
        group="tty",
        modes=(ModeSpec("char", 0o620),),
    )
    resource = ActualResource("/dev/tty7", "cl", "tty", 0o620, "char")
    account_context = {"users": {}, "groups": {"tty": {"members": []}}}

    finding = check_device_nodes([rule], [resource], account_context)[0]

    assert finding.status is Status.PASS
    assert "正常终端分配" in finding.message
