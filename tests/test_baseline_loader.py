import copy
import json
from pathlib import Path

import pytest

from kylin_audit.baseline import load_baseline, summarize
from kylin_audit.baseline.loader import iter_audit_rules, iter_content_rules, iter_rules
from kylin_audit.checkers.device_nodes import check_device_nodes
from kylin_audit.checkers.suid import check_suid
from kylin_audit.models import ActualResource, Status


BASELINE = Path(__file__).parents[1] / "baselines" / "kylin-permission-baseline.json"


def _payload() -> dict:
    return json.loads(BASELINE.read_text(encoding="utf-8"))


def _write_payload(tmp_path: Path, payload: dict) -> Path:
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def test_load_real_json_baseline() -> None:
    baseline = load_baseline(BASELINE)
    assert baseline.sha256
    assert baseline.schema_version == 2
    assert baseline.baseline_version == "2026.12.08"
    assert baseline.source_workbook == "kylin-permission-baseline.xlsx"
    assert len(baseline.rules) == 201
    assert len(baseline.content_rules) == 58
    assert baseline.profiles["desktop"].reference == "ubuntu"
    assert baseline.profiles["server"].reference == "centos"
    assert "设备节点权限基线" in baseline.implemented_sheets
    assert "systemd 服务配置基线" in baseline.implemented_sheets
    assert "cron 定时任务基线" in baseline.implemented_sheets
    assert "polkit 策略基线" in baseline.implemented_sheets
    assert not baseline.deferred_sheets
    assert summarize(baseline)


def test_systemd_content_rules_are_loaded() -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule
        for rule in iter_content_rules(baseline, {"ubuntu"})
        if rule.checker == "systemd_service"
    ]

    assert {rule.check for rule in rules} == {
        "exec_target",
        "auxiliary_exec",
        "shell_interpolation",
        "environment",
        "directories_umask",
        "identity_capabilities",
        "root_service_whitelist",
    }
    assert all(rule.checker == "systemd_service" for rule in rules)
    by_id = {rule.id: rule for rule in rules}
    assert len(by_id["systemd-0007"].services) == 181
    assert "ssh.service" in by_id["systemd-0007"].services
    assert "lightdm.service" in by_id["systemd-0007"].services
    assert "kysec-daemon.service" in by_id["systemd-0007"].services
    assert "*" in by_id["systemd-0001"].services
    assert "named.service" in by_id["systemd-0003"].params["excluded_services"]
    assert by_id["systemd-0004"].params["excluded_services"] == [
        "xfs_scrub@.service"
    ]
    assert by_id["systemd-0005"].params["excluded_services"] == [
        "systemd-journald@.service"
    ]
    assert by_id["systemd-0006"].params["excluded_services"] == [
        "dbus-org.freedesktop.resolve1.service",
        "systemd-networkd.service",
        "systemd-resolved.service",
        "xfs_scrub@.service",
    ]


def test_rule_counts_are_split_by_explicit_checker() -> None:
    baseline = load_baseline(BASELINE)
    counts = {
        checker: 0
        for checker in ("dac", "suid_sgid", "capabilities", "device_nodes", "udev")
    }
    for rule in baseline.rules:
        counts[rule.checker] += 1
    assert counts == {
        "dac": 68,
        "suid_sgid": 64,
        "capabilities": 31,
        "device_nodes": 34,
        "udev": 4,
    }


def test_noise_reduction_baseline_entries() -> None:
    baseline = load_baseline(BASELINE)
    by_id: dict[str, list] = {}
    for rule in baseline.rules:
        by_id.setdefault(rule.id, []).append(rule)

    ubuntu_root = next(
        rule for rule in by_id["dac-0003"] if rule.reference == "ubuntu"
    )
    assert {spec.mode for spec in ubuntu_root.modes} == {0o755, 0o775}

    at_deny = next(
        rule for rule in by_id["dac-0028"] if rule.reference == "common"
    )
    assert at_deny.group_policy == "no_write"

    ssl_private = by_id["dac-0066"][0]
    assert ssl_private.patterns == ("/etc/ssl/private",)
    assert (ssl_private.owner, ssl_private.group) == ("root", "ssl-cert")
    assert {spec.mode for spec in ssl_private.modes} == {0o710}

    ubuntu_grub = next(
        rule for rule in by_id["dac-0061"] if rule.reference == "ubuntu"
    )
    assert {spec.mode for spec in ubuntu_grub.modes} == {0o600, 0o644}

    ubuntu_at = next(
        rule
        for rule in by_id["suid_sgid-0024"]
        if rule.reference == "ubuntu"
    )
    assert (ubuntu_at.owner, ubuntu_at.group) == ("daemon", "daemon")
    assert {spec.mode for spec in ubuntu_at.modes} == {0o4755, 0o6755}

    i2c0 = by_id["device_nodes-0029"][0]
    assert i2c0.selector == {"paths": ["/dev/i2c-0"]}
    assert (i2c0.owner, i2c0.group) == ("root", "i2c")
    assert {spec.mode for spec in i2c0.modes} == {0o660}


def test_reference_variants_are_preserved() -> None:
    baseline = load_baseline(BASELINE)
    root_rules = [rule for rule in baseline.rules if rule.id == "dac-0003"]
    modes = {rule.reference: rule.modes[0].mode for rule in root_rules}
    assert modes == {"ubuntu": 0o755, "centos": 0o555}


def test_expanded_resource_lists_are_loaded_as_is() -> None:
    baseline = load_baseline(BASELINE)
    rule = next(rule for rule in baseline.rules if rule.id == "dac-0005" and rule.reference == "ubuntu")
    assert {"/usr/local/bin", "/usr/local/sbin", "/usr/local/lib"}.issubset(rule.patterns)


def test_suid_rule_keeps_paths_inside_parentheses() -> None:
    baseline = load_baseline(BASELINE)
    rule = next(
        rule
        for rule in baseline.rules
        if rule.id == "suid_sgid-0012" and rule.reference == "ubuntu"
    )
    assert "/usr/bin/sudo.ws" in rule.patterns
    assert "/usr/bin/sudo" in rule.patterns


def test_user_home_patterns_are_machine_matchable() -> None:
    baseline = load_baseline(BASELINE)
    rule = next(rule for rule in baseline.rules if rule.id == "dac-0058")
    assert {"/home/*", "/run/user/*"}.issubset(rule.patterns)
    assert all("<" not in pattern for pattern in rule.patterns)


def test_dac_rules_capture_type_and_ownership_semantics() -> None:
    baseline = load_baseline(BASELINE)

    library_rule = next(rule for rule in baseline.rules if rule.id == "dac-0006")
    assert library_rule.group_policy == "no_write"

    systemd_rule = next(rule for rule in baseline.rules if rule.id == "dac-0025")
    auth_rule = next(rule for rule in baseline.rules if rule.id == "dac-0015")
    assert auth_rule.group_policy == "no_write"
    assert systemd_rule.group_policy == "no_write"
    assert {(spec.kind, spec.mode) for spec in systemd_rule.modes} == {
        ("dir", 0o755),
        ("file", 0o644),
    }

    maintenance_rule = next(rule for rule in baseline.rules if rule.id == "dac-0031")
    assert "/etc/kernel/**" not in maintenance_rule.patterns

    kernel_rule = next(rule for rule in baseline.rules if rule.id == "dac-0032")
    file_mode = next(spec for spec in kernel_rule.modes if spec.kind == "file")
    assert file_mode.allow_extra_exec is True

    resolv_rule = next(rule for rule in baseline.rules if rule.id == "dac-0062")
    assert resolv_rule.patterns == ("/etc/resolv.conf",)
    assert resolv_rule.managed_targets[0].path == "/run/systemd/resolve/resolv.conf"
    assert resolv_rule.managed_targets[0].owner == "systemd-resolve"
    assert resolv_rule.managed_targets[0].group == "systemd-resolve"


def test_iter_rules_selects_common_and_one_reference() -> None:
    baseline = load_baseline(BASELINE)
    selected = list(iter_rules(baseline, {"ubuntu"}))
    assert {rule.reference for rule in selected} == {"common", "ubuntu"}
    assert len(selected) == 111


def test_audit_rules_only_merge_suid_and_capability_whitelists() -> None:
    baseline = load_baseline(BASELINE)
    selected = list(iter_audit_rules(baseline, "ubuntu"))

    assert any(
        rule.reference == "centos" and rule.checker == "suid_sgid"
        for rule in selected
    )
    assert any(
        rule.reference == "centos" and rule.checker == "capabilities"
        for rule in selected
    )
    assert all(
        rule.reference != "centos"
        for rule in selected
        if rule.checker in {"dac", "device_nodes", "udev"}
    )
    assert any(rule.reference == "kylin" for rule in selected)


def test_vendor_whitelist_applies_to_both_profiles() -> None:
    baseline = load_baseline(BASELINE)
    for reference in ("ubuntu", "centos"):
        selected = list(iter_audit_rules(baseline, reference))
        vendor = [rule for rule in selected if rule.reference == "kylin"]
        assert vendor, reference
        assert {rule.checker for rule in vendor} <= {"suid_sgid", "capabilities"}


def test_vendor_whitelist_clears_kylin_component_and_keeps_owner_check() -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule
        for rule in iter_audit_rules(baseline, "ubuntu")
        if rule.checker == "suid_sgid"
    ]
    accepted = check_suid(
        rules,
        [ActualResource("/usr/bin/changeuserpwd", "root", "root", 0o4755, "file")],
        "ubuntu",
    )[0]
    assert accepted.status is Status.PASS
    assert accepted.reference == "kylin"

    rejected = check_suid(
        rules,
        [ActualResource("/usr/bin/changeuserpwd", "kylin", "kylin", 0o4755, "file")],
        "ubuntu",
    )[0]
    assert rejected.status is Status.FAIL


@pytest.mark.parametrize(
    ("path", "mode", "kernel", "rule_id"),
    [
        ("/dev/console", 0o600, "console", "device_nodes-0001"),
        ("/dev/tty0", 0o620, "tty0", "device_nodes-0001b"),
    ],
)
def test_ubuntu_console_and_tty_have_distinct_modes(
    path: str,
    mode: int,
    kernel: str,
    rule_id: str,
) -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule
        for rule in iter_rules(baseline, {"ubuntu"})
        if rule.checker == "device_nodes"
    ]
    resource = ActualResource(
        path,
        "root",
        "tty",
        mode,
        "char",
        attributes={"subsystem": "tty", "kernel": kernel},
    )

    finding = check_device_nodes(rules, [resource])[0]

    assert finding.status is Status.PASS
    assert finding.baseline["id"] == rule_id
    assert finding.baseline["reference"] == "ubuntu"


def test_server_reference_includes_centos_specific_device_rules() -> None:
    baseline = load_baseline(BASELINE)
    selected = list(iter_rules(baseline, {"centos"}))

    assert len(selected) == 115
    assert any(
        rule.id == "device_nodes-0001" and rule.reference == "centos"
        for rule in selected
    )


@pytest.mark.parametrize(
    ("path", "group", "mode", "kernel", "rule_id"),
    [
        ("/dev/console", "tty", 0o620, "console", "device_nodes-0001"),
        ("/dev/rtc0", "root", 0o600, "rtc0", "device_nodes-0010"),
    ],
)
def test_centos_device_override_precedes_common_rule(
    path: str,
    group: str,
    mode: int,
    kernel: str,
    rule_id: str,
) -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule
        for rule in iter_rules(baseline, {"centos"})
        if rule.checker == "device_nodes"
    ]
    resource = ActualResource(
        path,
        "root",
        group,
        mode,
        "char",
        attributes={"subsystem": kernel.rstrip("0123456789"), "kernel": kernel},
    )

    finding = check_device_nodes(rules, [resource])[0]

    assert finding.status is Status.PASS
    assert finding.baseline["id"] == rule_id
    assert finding.baseline["reference"] == "centos"


@pytest.mark.parametrize(
    ("path", "kind", "group", "mode", "subsystem", "kernel", "rule_id"),
    [
        ("/dev/ttyS0", "char", "dialout", 0o660, "tty", "ttyS0", "device_nodes-0003"),
        (
            "/dev/btrfs-control",
            "char",
            "root",
            0o600,
            "misc",
            "btrfs-control",
            "device_nodes-0025",
        ),
        (
            "/dev/mapper/control",
            "char",
            "root",
            0o600,
            "misc",
            "device-mapper",
            "device_nodes-0025",
        ),
        ("/dev/autofs", "char", "root", 0o644, "misc", "autofs", "device_nodes-0006"),
        ("/dev/dm-0", "block", "disk", 0o660, "block", "dm-0", "device_nodes-0011"),
        (
            "/dev/input/mice",
            "char",
            "input",
            0o660,
            "input",
            "mice",
            "device_nodes-0014",
        ),
        (
            "/dev/bus/usb/001/001",
            "char",
            "root",
            0o664,
            "usb",
            "001",
            "device_nodes-0027",
        ),
        ("/dev/lp0", "char", "lp", 0o660, "usbmisc", "lp0", "device_nodes-0026"),
        (
            "/dev/cpu/0/msr",
            "char",
            "root",
            0o600,
            "misc",
            "msr",
            "device_nodes-0028",
        ),
        (
            "/dev/usbmon0",
            "char",
            "root",
            0o600,
            "usbmon",
            "usbmon0",
            "device_nodes-0028",
        ),
        (
            "/dev/hidraw0",
            "char",
            "root",
            0o600,
            "hidraw",
            "hidraw0",
            "device_nodes-0028",
        ),
        (
            "/dev/dma_heap/system",
            "char",
            "root",
            0o600,
            "dma_heap",
            "system",
            "device_nodes-0028",
        ),
        ("/dev/ppp", "char", "root", 0o600, "ppp", "ppp", "device_nodes-0028"),
        ("/dev/vhci", "char", "root", 0o600, "misc", "vhci", "device_nodes-0028"),
    ],
)
def test_common_device_rules_cover_serial_and_control_nodes(
    path: str,
    kind: str,
    group: str,
    mode: int,
    subsystem: str,
    kernel: str,
    rule_id: str,
) -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule
        for rule in iter_rules(baseline, {"centos"})
        if rule.checker == "device_nodes"
    ]
    attributes = {"subsystem": subsystem, "kernel": kernel}
    if path.startswith("/dev/bus/usb/"):
        attributes["devtype"] = "usb_device"
    resource = ActualResource(
        path,
        "root",
        group,
        mode,
        kind,
        attributes=attributes,
    )

    finding = check_device_nodes(rules, [resource])[0]

    assert finding.status is Status.PASS
    assert finding.baseline["id"] == rule_id
    assert finding.baseline["reference"] == "common"


def test_apple_usb_rule_precedes_generic_usb_rule() -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule
        for rule in iter_rules(baseline, {"centos"})
        if rule.checker == "device_nodes"
    ]
    generic, apple = check_device_nodes(
        rules,
        [
            ActualResource(
                "/dev/bus/usb/001/001",
                "root",
                "root",
                0o664,
                "char",
                attributes={
                    "subsystem": "usb",
                    "kernel": "001",
                    "devtype": "usb_device",
                    "product": "1234/5678/0100",
                },
            ),
            ActualResource(
                "/dev/bus/usb/001/002",
                "usbmux",
                "root",
                0o664,
                "char",
                attributes={
                    "subsystem": "usb",
                    "kernel": "002",
                    "devtype": "usb_device",
                    "product": "5ac/12a8/0100",
                },
            ),
        ],
    )

    assert generic.baseline["id"] == "device_nodes-0027"
    assert apple.baseline["id"] == "device_nodes-0023"


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda payload: payload["rules"].append(copy.deepcopy(payload["rules"][0])),
            "duplicate rule id/reference",
        ),
        (
            lambda payload: payload["rules"][0].update(checker="unknown"),
            "checker is not supported",
        ),
        (
            lambda payload: payload["rules"][0]["resources"].__setitem__(0, "/etc/<user>"),
            "unresolved placeholder",
        ),
        (
            lambda payload: payload["coverage"]["deferred_sheets"].append("文件属主与基础权限位"),
            "implemented and deferred sheets overlap",
        ),
    ],
)
def test_invalid_baseline_structures_are_rejected(tmp_path: Path, mutate, message: str) -> None:
    payload = _payload()
    mutate(payload)
    path = _write_payload(tmp_path, payload)
    with pytest.raises(ValueError, match=message):
        load_baseline(path)


def test_invalid_group_policy_is_rejected(tmp_path: Path) -> None:
    payload = _payload()
    next(rule for rule in payload["rules"] if rule["id"] == "dac-0006")[
        "group_policy"
    ] = "allow_any"
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match="group_policy is not supported"):
        load_baseline(path)


def test_allow_extra_exec_must_be_boolean(tmp_path: Path) -> None:
    payload = _payload()
    rule = next(rule for rule in payload["rules"] if rule["id"] == "dac-0032")
    rule["modes"][1]["allow_extra_exec"] = "yes"
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match="allow_extra_exec must be a boolean"):
        load_baseline(path)


def test_allow_extra_exec_is_limited_to_file_modes(tmp_path: Path) -> None:
    payload = _payload()
    rule = next(rule for rule in payload["rules"] if rule["id"] == "dac-0025")
    rule["modes"][0]["allow_extra_exec"] = True
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match="only supported for file modes"):
        load_baseline(path)


def test_non_dac_rule_cannot_use_no_write_group_policy(tmp_path: Path) -> None:
    payload = _payload()
    rule = next(rule for rule in payload["rules"] if rule["checker"] == "suid_sgid")
    rule["group_policy"] = "no_write"
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match="non-DAC rule cannot use group_policy"):
        load_baseline(path)


def test_non_dac_rule_cannot_define_managed_targets(tmp_path: Path) -> None:
    payload = _payload()
    rule = next(rule for rule in payload["rules"] if rule["checker"] == "suid_sgid")
    rule["managed_targets"] = [
        {"path": "/run/example", "owner": "root", "group": "root"}
    ]
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match="non-DAC rule cannot define managed_targets"):
        load_baseline(path)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("owner", "", "must not be empty"),
        ("group", "", "must not be empty"),
        ("path", "run/systemd/resolve/resolv.conf", "must be an absolute path"),
    ],
)
def test_managed_target_fields_are_validated(
    tmp_path: Path,
    field: str,
    value: str,
    message: str,
) -> None:
    payload = _payload()
    rule = next(rule for rule in payload["rules"] if rule["id"] == "dac-0062")
    rule["managed_targets"][0][field] = value
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match=message):
        load_baseline(path)


def test_managed_target_paths_must_be_unique(tmp_path: Path) -> None:
    payload = _payload()
    rule = next(rule for rule in payload["rules"] if rule["id"] == "dac-0062")
    rule["managed_targets"].append(copy.deepcopy(rule["managed_targets"][0]))
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match="duplicate paths"):
        load_baseline(path)


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda payload: payload["content_rules"][0].update(checker="unknown"),
            "checker is not supported",
        ),
        (
            lambda payload: payload["content_rules"][0].update(check="unknown"),
            "check is not supported",
        ),
        (
            lambda payload: payload["content_rules"].append(
                copy.deepcopy(payload["content_rules"][0])
            ),
            "duplicate content rule id",
        ),
        (
            lambda payload: payload["content_rules"][0].update(services=[]),
            "services must be a non-empty array",
        ),
        (
            lambda payload: payload["content_rules"][0].update(
                services=["ssh.service", "ssh.service"]
            ),
            "contains duplicate values",
        ),
    ],
)
def test_invalid_content_rule_structures_are_rejected(
    tmp_path: Path, mutate, message: str
) -> None:
    payload = _payload()
    mutate(payload)
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match=message):
        load_baseline(path)


def _content_rule_by_id(payload: dict, rule_id: str) -> dict:
    return next(
        rule for rule in payload["content_rules"] if rule["id"] == rule_id
    )


def test_cron_content_rules_are_loaded() -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule
        for rule in iter_content_rules(baseline, {"ubuntu"})
        if rule.checker == "cron"
    ]

    assert {rule.check for rule in rules} == {
        "cron_exec_chain",
        "cron_referenced_objects",
        "cron_environment",
        "cron_root_whitelist",
        "user_crontab_permissions",
    }
    assert all(rule.checker == "cron" for rule in rules)
    whitelist = next(
        rule for rule in rules if rule.check == "cron_root_whitelist"
    )
    assert whitelist.params["whitelist"]
    file_rules = [
        rule
        for rule in rules
        if rule.check in {"cron_exec_chain", "cron_referenced_objects", "cron_environment"}
    ]
    assert all(rule.params["files"] for rule in file_rules)
    assert all(rule.params["run_parts_dirs"] for rule in file_rules)
    crontab_rules = [
        rule for rule in rules if rule.check == "user_crontab_permissions"
    ]
    assert {rule.reference for rule in crontab_rules} == {"ubuntu"}
    assert all(rule.params["mode"] == "0600" for rule in crontab_rules)


def test_polkit_content_rules_are_loaded() -> None:
    baseline = load_baseline(BASELINE)
    rules = [
        rule for rule in baseline.content_rules if rule.checker == "polkit"
    ]

    assert len(rules) == 45
    assert {rule.check for rule in rules} == {
        "polkit_action_defaults",
        "polkit_action_inventory",
        "polkit_permissive_exec",
        "polkit_rule_files",
    }
    action_rules = [
        rule for rule in rules if rule.check == "polkit_action_defaults"
    ]
    assert len(action_rules) == 32
    assert all(rule.params["component"] for rule in action_rules)
    assert all(rule.params["actions"] for rule in action_rules)
    inventory_rules = [
        rule
        for rule in rules
        if rule.check == "polkit_rule_files" and rule.params["inventory"]
    ]
    assert [rule.id for rule in inventory_rules] == ["polkit-0043"]
    action_inventory = next(rule for rule in rules if rule.id == "polkit-0044")
    assert "org.libvirt.api.connect.read" in action_inventory.params["known_actions"]
    assert "org.kylin.uninstaller.action" not in action_inventory.params["known_actions"]
    assert "未列入基线" in action_inventory.description
    assert "allow_any=yes" in action_inventory.description
    assert action_inventory.params["impact"]
    assert "仅计数" not in action_inventory.params["impact"]


@pytest.mark.parametrize(
    ("rule_id", "mutate", "message"),
    [
        (
            "cron-0001",
            lambda params: params.update(files="not-a-list"),
            "files must be a non-empty array",
        ),
        (
            "cron-0001",
            lambda params: params.update(run_parts_dirs=[1]),
            "must be a string",
        ),
        (
            "cron-0004",
            lambda params: params.update(whitelist=[]),
            "whitelist must be a non-empty array",
        ),
        (
            "cron-0004",
            lambda params: params["whitelist"][0].update(path="relative"),
            "must be an absolute path",
        ),
        (
            "polkit-0001",
            lambda params: params.update(actions=[]),
            "actions must be a non-empty array",
        ),
        (
            "polkit-0001",
            lambda params: params["actions"][0]["expected"].update(any="always"),
            "is not a supported polkit authorization",
        ),
        (
            "polkit-0001",
            lambda params: params["actions"].append(
                copy.deepcopy(params["actions"][0])
            ),
            "contains duplicate ids",
        ),
        (
            "polkit-0001",
            lambda params: params["actions"][0].update(optional="yes"),
            "optional must be a boolean",
        ),
        (
            "polkit-0033",
            lambda params: params.update(paths=["relative.rules"]),
            "must be an absolute path",
        ),
        (
            "polkit-0033",
            lambda params: params.update(inventory="yes"),
            "must be a boolean",
        ),
        (
            "polkit-0043",
            lambda params: params.update(paths=[], inventory=False),
            "paths must not be empty",
        ),
        (
            "polkit-0045",
            lambda params: params.update(dangerous_execs=["/usr/bin/rm"]),
            "must be a command basename",
        ),
        (
            "systemd-0003",
            lambda params: params.update(excluded_services="not-a-list"),
            "must be an array",
        ),
        (
            "systemd-0003",
            lambda params: params.update(excluded_services=["demo*.service"]),
            "must not contain wildcards",
        ),
        (
            "systemd-0003",
            lambda params: params.update(excluded_services=["demo.timer"]),
            "must be an exact .service name",
        ),
    ],
)
def test_invalid_cron_and_polkit_params_are_rejected(
    tmp_path: Path, rule_id: str, mutate, message: str
) -> None:
    payload = _payload()
    params = _content_rule_by_id(payload, rule_id)["params"]
    mutate(params)
    path = _write_payload(tmp_path, payload)

    with pytest.raises(ValueError, match=message):
        load_baseline(path)
