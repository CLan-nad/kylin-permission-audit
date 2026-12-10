from __future__ import annotations

import json
import re
import shlex
import threading
import time
from typing import Callable, Iterable, Sequence

from kylin_audit.collector.runner import Runner
from kylin_audit.collector.scripts import (
    ACCOUNT_SCRIPT,
    CAPABILITY_SCRIPT,
    CRON_SCRIPT,
    DEVICE_SCRIPT,
    POLKIT_SCRIPT,
    SYSTEMD_SCRIPT,
    UDEV_SCRIPT,
)
from kylin_audit.checkers.utils import parse_capabilities
from kylin_audit.models import ActualResource, BaselineRule, ContentRule, Evidence

ProgressCallback = Callable[[str, bool], None]
_PROGRESS_HEARTBEAT_SECONDS = 1.0


SYSTEM_COMMAND = (
    "LC_ALL=C; . /etc/os-release 2>/dev/null || true; "
    "printf 'hostname=%s\\n' \"$(hostname)\"; "
    "printf 'platform=%s\\n' \"$(uname -o)\"; "
    "printf 'kernel=%s\\n' \"$(uname -r)\"; "
    "printf 'uid=%s\\n' \"$(id -u)\"; "
    "printf 'NAME=%s\\n' \"${NAME:-unknown}\"; "
    "printf 'ID=%s\\n' \"${ID:-unknown}\"; "
    "printf 'ID_LIKE=%s\\n' \"${ID_LIKE:-unknown}\"; "
    "printf 'VERSION=%s\\n' \"${VERSION:-unknown}\"; "
    "printf 'VERSION_US=%s\\n' \"${VERSION_US:-unknown}\"; "
    "printf 'VERSION_ID=%s\\n' \"${VERSION_ID:-unknown}\"; "
    "printf 'FULL_NAME=%s\\n' \"${FULL_NAME:-unknown}\"; "
    "printf 'PRETTY_NAME=%s\\n' \"${PRETTY_NAME:-unknown}\""
)


SUID_COMMAND = (
    "LC_ALL=C find / \\( -path /proc -o -path /sys -o -path /dev -o -path /run "
    "-o -path /sysroot \\) "
    "-prune -o -type f \\( -perm -4000 -o -perm -2000 \\) "
    "-printf '%p\\t%u\\t%g\\t%m\\n'"
)

CAPABILITY_COMMAND = "python3 - # kylin-capability-inventory"

DEVICE_COMMAND = "python3 - # kylin-device-inventory"
UDEV_COMMAND = "python3 - # kylin-udev-inventory"
SYSTEMD_COMMAND = "python3 - # kylin-systemd-inventory"
CRON_COMMAND = "python3 - # kylin-cron-inventory"
POLKIT_COMMAND = "python3 - # kylin-polkit-inventory"

ACCOUNT_COMMAND = "python3 - # kylin-account-inventory"


def _json_resources(stdout: str) -> list[ActualResource]:
    try:
        values = json.loads(stdout)
    except json.JSONDecodeError:
        return []
    if not isinstance(values, list):
        return []
    resources: list[ActualResource] = []
    for value in values:
        if not isinstance(value, dict) or "path" not in value:
            continue
        raw_mode = value.get("mode", "0000")
        try:
            mode = int(raw_mode, 8) if isinstance(raw_mode, str) else int(raw_mode)
        except (TypeError, ValueError):
            continue
        attributes = value.get("attributes")
        if not isinstance(attributes, dict):
            attributes = {}
        for key in (
            "line",
            "condition",
            "directive",
            "kind",
            "program",
            "problems",
            "reviews",
            "subsystem",
            "kernel",
            "devtype",
            "product",
            "major",
            "minor",
        ):
            if key in value and key not in attributes:
                attributes[key] = value[key]
        raw_capabilities = value.get("capabilities")
        capabilities = (
            tuple(str(item) for item in raw_capabilities)
            if isinstance(raw_capabilities, list)
            else ()
        )
        resources.append(
            ActualResource(
                path=str(value["path"]),
                owner=str(value.get("owner", "")),
                group=str(value.get("group", "")),
                mode=mode,
                kind=str(value.get("kind", "other")),
                capabilities=capabilities,
                target=(
                    str(value["target"])
                    if isinstance(value.get("target"), str)
                    else None
                ),
                attributes=attributes,
            )
        )
    return resources


def parse_system_info(stdout: str) -> dict[str, str]:
    info: dict[str, str] = {}
    for line in stdout.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        info[key] = value
    return info


def _dac_resources(stdout: str) -> list[ActualResource]:
    resources: list[ActualResource] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        # ``stat -c`` leaves the two-character ``\t`` in its format, while the
        # followed-symlink branch uses printf and emits real tabs. Support both.
        parts = re.split(r"\\t|\t", line)
        if len(parts) < 5:
            continue
        path, owner, group, mode, file_type = parts[:5]
        if path in seen:
            continue
        seen.add(path)
        try:
            mode_value = int(mode, 8)
        except ValueError:
            continue
        if file_type in {"directory", "目录"}:
            kind = "dir"
        elif file_type in {"regular file", "regular empty file", "普通文件", "普通空文件"}:
            kind = "file"
        elif file_type.startswith(("symbolic link", "符号链接")):
            kind = "symlink"
        else:
            kind = "other"
        marker = parts[6] if len(parts) > 6 else ""
        if marker == "followed-symlink":
            target = parts[5].strip() or None
        elif kind == "symlink" and len(parts) > 5:
            target = _stat_link_target(parts[5])
        else:
            target = None
        resources.append(
            ActualResource(
                path=path,
                owner=owner,
                group=group,
                mode=mode_value,
                kind=kind,
                target=target,
            )
        )
    return resources


def _stat_link_target(stat_name: str) -> str | None:
    """Extract the target from GNU stat's %N output."""
    marker = " -> "
    if marker not in stat_name:
        return None
    target = stat_name.split(marker, 1)[1].strip()
    if len(target) >= 2 and target[0] == target[-1] and target[0] in "'\"`":
        target = target[1:-1]
    return target or None


def _dac_command(patterns: list[str]) -> str:
    quoted_patterns = " ".join(shlex.quote(pattern) for pattern in patterns)
    return (
        "LC_ALL=C; shopt -s globstar dotglob 2>/dev/null || true; status=0; "
        f"for pattern in {quoted_patterns}; do "
        "for path in $pattern; do "
        "if [ -e \"$path\" ] || [ -L \"$path\" ]; then "
        "if [ -L \"$path\" ]; then "
        "target=$(readlink -- \"$path\" 2>/dev/null || true); "
        "if line=$(stat -Lc '%n\\t%U\\t%G\\t%a\\t%F' -- \"$path\" 2>/dev/null); then "
        "printf '%s\\t%s\\tfollowed-symlink\\n' \"$line\" \"$target\"; "
        "else stat -c '%n\\t%U\\t%G\\t%a\\t%F\\t%N' -- \"$path\" || status=1; fi; "
        "else stat -c '%n\\t%U\\t%G\\t%a\\t%F\\t%N' -- \"$path\" || status=1; fi; "
        "fi; done; done; exit $status"
    )


def _suid_resources(stdout: str) -> list[ActualResource]:
    resources: list[ActualResource] = []
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        path, owner, group, mode = parts[:4]
        try:
            mode_value = int(mode, 8)
        except ValueError:
            continue
        resources.append(
            ActualResource(
                path=path,
                owner=owner,
                group=group,
                mode=mode_value,
                kind="file",
            )
        )
    return resources


def _capability_resources(stdout: str) -> list[ActualResource]:
    resources: list[ActualResource] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) >= 5:
            path, owner, group, mode, capability = parts[:5]
            try:
                mode_value = int(mode, 8)
            except ValueError:
                continue
        else:
            if " = " in line:
                path, capability = line.rsplit(" = ", 1)
            else:
                fields = line.split(None, 1)
                if len(fields) != 2:
                    continue
                path, capability = fields
            owner, group, mode_value = "", "", 0
        capability = capability.strip().lstrip("=").strip()
        capabilities = parse_capabilities(capability)
        resources.append(
            ActualResource(
                path=path,
                owner=owner,
                group=group,
                mode=mode_value,
                kind="file",
                capabilities=capabilities,
            )
        )
    return resources


def _empty_systemd_inventory() -> dict[str, object]:
    return {"units": [], "resources": [], "errors": []}


def _systemd_inventory(stdout: str) -> dict[str, object]:
    """Parse the systemd inventory without making a malformed result fatal."""
    inventory = _empty_systemd_inventory()
    try:
        value = json.loads(stdout)
    except (json.JSONDecodeError, TypeError) as exc:
        inventory["errors"] = [
            {
                "kind": "json_parse",
                "message": f"systemd 采集结果不是合法 JSON：{exc}",
            }
        ]
        return inventory
    if not isinstance(value, dict):
        inventory["errors"] = [
            {
                "kind": "invalid_payload",
                "message": "systemd 采集结果根节点不是对象",
            }
        ]
        return inventory

    for key in ("units", "resources"):
        raw_items = value.get(key, [])
        if not isinstance(raw_items, list):
            inventory["errors"].append(
                {
                    "kind": "invalid_payload",
                    "message": f"systemd 采集结果字段 {key} 不是数组",
                }
            )
            continue
        items = [item for item in raw_items if isinstance(item, dict)]
        if len(items) != len(raw_items):
            inventory["errors"].append(
                {
                    "kind": "invalid_payload",
                    "message": f"systemd 采集结果字段 {key} 含非对象条目",
                }
            )
        inventory[key] = items

    raw_errors = value.get("errors", [])
    if not isinstance(raw_errors, list):
        inventory["errors"].append(
            {
                "kind": "invalid_payload",
                "message": "systemd 采集结果字段 errors 不是数组",
            }
        )
    else:
        for item in raw_errors:
            if isinstance(item, dict):
                inventory["errors"].append(item)
            else:
                inventory["errors"].append(
                    {
                        "kind": "invalid_payload",
                        "message": f"systemd 采集错误条目不是对象：{item}",
                    }
                )
    return inventory


def _empty_cron_inventory() -> dict[str, object]:
    return {"files": [], "path_dirs": [], "errors": []}


def _cron_inventory(stdout: str) -> dict[str, object]:
    """Parse the cron inventory without making a malformed result fatal."""
    inventory = _empty_cron_inventory()
    try:
        value = json.loads(stdout)
    except (json.JSONDecodeError, TypeError) as exc:
        inventory["errors"] = [
            {
                "kind": "json_parse",
                "message": f"cron 采集结果不是合法 JSON：{exc}",
            }
        ]
        return inventory
    if not isinstance(value, dict):
        inventory["errors"] = [
            {
                "kind": "invalid_payload",
                "message": "cron 采集结果根节点不是对象",
            }
        ]
        return inventory

    for key in ("files", "path_dirs"):
        raw_items = value.get(key, [])
        if not isinstance(raw_items, list):
            inventory["errors"].append(
                {
                    "kind": "invalid_payload",
                    "message": f"cron 采集结果字段 {key} 不是数组",
                }
            )
            continue
        items = [item for item in raw_items if isinstance(item, dict)]
        if len(items) != len(raw_items):
            inventory["errors"].append(
                {
                    "kind": "invalid_payload",
                    "message": f"cron 采集结果字段 {key} 含非对象条目",
                }
            )
        inventory[key] = items

    raw_errors = value.get("errors", [])
    if not isinstance(raw_errors, list):
        inventory["errors"].append(
            {
                "kind": "invalid_payload",
                "message": "cron 采集结果字段 errors 不是数组",
            }
        )
    else:
        for item in raw_errors:
            if isinstance(item, dict):
                inventory["errors"].append(item)
            else:
                inventory["errors"].append(
                    {
                        "kind": "invalid_payload",
                        "message": f"cron 采集错误条目不是对象：{item}",
                    }
                )
    return inventory


def _empty_polkit_inventory() -> dict[str, object]:
    return {"actions": {}, "rules": [], "errors": []}


def _polkit_inventory(stdout: str) -> dict[str, object]:
    """Parse the polkit inventory and never retain rule file contents."""
    inventory = _empty_polkit_inventory()
    try:
        value = json.loads(stdout)
    except (json.JSONDecodeError, TypeError) as exc:
        inventory["errors"] = [
            {
                "kind": "json_parse",
                "message": f"polkit 采集结果不是合法 JSON：{exc}",
            }
        ]
        return inventory
    if not isinstance(value, dict):
        inventory["errors"] = [
            {
                "kind": "invalid_payload",
                "message": "polkit 采集结果根节点不是对象",
            }
        ]
        return inventory

    raw_actions = value.get("actions", {})
    if not isinstance(raw_actions, dict):
        inventory["errors"].append(
            {
                "kind": "invalid_payload",
                "message": "polkit 采集结果字段 actions 不是对象",
            }
        )
    else:
        actions: dict[str, dict[str, object]] = {}
        for action_id, record in raw_actions.items():
            if not isinstance(action_id, str) or not action_id:
                continue
            if not isinstance(record, dict):
                inventory["errors"].append(
                    {
                        "kind": "invalid_payload",
                        "message": f"polkit action {action_id} 不是对象",
                    }
                )
                continue
            action: dict[str, object] = {
                field: record.get(field)
                for field in ("any", "inactive", "active")
                if field in record
            }
            exec_path = record.get("exec_path")
            if isinstance(exec_path, str) and exec_path:
                action["exec_path"] = exec_path
            raw_argv = record.get("exec_argv")
            if isinstance(raw_argv, list):
                action["exec_argv"] = [
                    str(item) for item in raw_argv if isinstance(item, str)
                ]
            policy_path = record.get("policy_path")
            if isinstance(policy_path, str) and policy_path:
                action["policy_path"] = policy_path
            actions[action_id] = action
        inventory["actions"] = actions

    raw_rules = value.get("rules", [])
    if not isinstance(raw_rules, list):
        inventory["errors"].append(
            {
                "kind": "invalid_payload",
                "message": "polkit 采集结果字段 rules 不是数组",
            }
        )
    else:
        rules: list[dict[str, object]] = []
        for item in raw_rules:
            if not isinstance(item, dict):
                inventory["errors"].append(
                    {
                        "kind": "invalid_payload",
                        "message": "polkit 规则条目不是对象",
                    }
                )
                continue
            entry: dict[str, object] = {"path": str(item.get("path") or "")}
            if item.get("kind"):
                entry["kind"] = str(item["kind"])
            raw_chain = item.get("chain")
            if isinstance(raw_chain, list):
                entry["chain"] = [
                    hop for hop in raw_chain if isinstance(hop, dict)
                ]
            if item.get("error"):
                entry["error"] = str(item["error"])
            if item.get("readable") is True:
                entry["readable"] = True
            # Rule file bodies are never needed for permission checks and must
            # not leak into result.json.
            rules.append(entry)
        inventory["rules"] = rules

    raw_errors = value.get("errors", [])
    if not isinstance(raw_errors, list):
        inventory["errors"].append(
            {
                "kind": "invalid_payload",
                "message": "polkit 采集结果字段 errors 不是数组",
            }
        )
    else:
        for item in raw_errors:
            if isinstance(item, dict):
                inventory["errors"].append(item)
            else:
                inventory["errors"].append(
                    {
                        "kind": "invalid_payload",
                        "message": f"polkit 采集错误条目不是对象：{item}",
                    }
                )
    return inventory


def _patterns(rules: Iterable[BaselineRule]) -> list[str]:
    patterns: list[str] = []
    for rule in rules:
        for pattern in rule.patterns:
            if pattern not in patterns:
                patterns.append(pattern)
    return patterns

def parse_account_context(stdout: str) -> dict[str, object]:
    """Parse the JSON output of the account inventory script."""
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return {"users": {}, "groups": {}, "errors": ["account inventory: invalid JSON"]}
    if not isinstance(data, dict):
        return {"users": {}, "groups": {}, "errors": ["account inventory: not a dict"]}
    result: dict[str, object] = {}
    for key in ("users", "groups", "errors"):
        value = data.get(key)
        if isinstance(value, (dict, list)):
            result[key] = value
        else:
            result[key] = {} if key != "errors" else [str(value)]
    return result



def collect(
    runner: Runner,
    applicable_rules: Sequence[BaselineRule],
    system_evidence: Evidence | None = None,
    content_rules: Sequence[ContentRule] = (),
    progress: ProgressCallback | None = None,
) -> tuple[dict[str, object], dict[str, object], list[Evidence]]:
    evidence: list[Evidence] = []
    if system_evidence is None:
        system_evidence = runner.run(SYSTEM_COMMAND)
    evidence.append(system_evidence)
    system_info = parse_system_info(system_evidence.stdout) if system_evidence.exit_code == 0 else {
        "collect_error": system_evidence.stderr
    }

    dac_rules = [rule for rule in applicable_rules if rule.checker == "dac"]
    device_rules = [rule for rule in applicable_rules if rule.checker == "device_nodes"]
    udev_rules = [rule for rule in applicable_rules if rule.checker == "udev"]
    has_systemd = any(rule.checker == "systemd_service" for rule in content_rules)
    has_cron = any(rule.checker == "cron" for rule in content_rules)
    has_polkit = any(rule.checker == "polkit" for rule in content_rules)

    total_steps = (
        2
        + int(bool(dac_rules))
        + int(bool(device_rules))
        + int(has_systemd)
        + int(has_cron)
        + int(has_polkit)
        + int(bool(udev_rules))
        + 1
    )
    current_step = 0

    def report(message: str, heartbeat: bool = False) -> None:
        if progress is not None:
            progress(message, heartbeat)

    def run_step(
        command: str,
        label: str,
        input_text: str | None = None,
    ) -> Evidence:
        nonlocal current_step
        current_step += 1
        step = current_step
        started = time.monotonic()
        prefix = f"[采集 {step}/{total_steps}]"
        report(f"{prefix} {label}...")

        stopped = threading.Event()

        def heartbeat() -> None:
            # Update one transient status line while a long scan is running.
            # The CLI writes heartbeat messages in place instead of appending
            # a new line every second.
            while not stopped.wait(_PROGRESS_HEARTBEAT_SECONDS):
                elapsed = time.monotonic() - started
                report(
                    f"{prefix} {label}... 处理中 {elapsed:.0f} 秒",
                    heartbeat=True,
                )

        heartbeat_thread = threading.Thread(
            target=heartbeat,
            name=f"kylin-audit-progress-{step}",
            daemon=True,
        )
        heartbeat_thread.start()
        try:
            item = runner.run(command, input_text=input_text)
        except Exception as exc:
            stopped.set()
            heartbeat_thread.join(timeout=1.0)
            elapsed = time.monotonic() - started
            report(f"{prefix} {label}失败，耗时 {elapsed:.1f} 秒")
            return Evidence(
                command=command,
                exit_code=124,
                stdout="",
                stderr=f"采集超时或执行失败：{exc}",
                duration_ms=int(elapsed * 1000),
            )

        stopped.set()
        heartbeat_thread.join(timeout=1.0)
        elapsed = time.monotonic() - started
        report(f"{prefix} {label}完成，耗时 {elapsed:.1f} 秒")
        return item

    if dac_rules:
        dac_evidence = run_step(
            _dac_command(_patterns(dac_rules)),
            "扫描文件权限与属主",
        )
        evidence.append(dac_evidence)
        # A non-zero exit can mean one pattern hit a broken symlink while the
        # rest of the DAC inventory was still collected successfully.
        dac = _dac_resources(dac_evidence.stdout)
    else:
        dac = []

    suid_evidence = run_step(SUID_COMMAND, "扫描 SUID/SGID 文件")
    evidence.append(suid_evidence)
    # find returns 1 when some directories are unreadable, even though the
    # already-discovered SUID/SGID files are still valid evidence.
    suid = _suid_resources(suid_evidence.stdout)

    capability_evidence = run_step(
        CAPABILITY_COMMAND,
        "读取文件 capability",
        input_text=CAPABILITY_SCRIPT,
    )
    evidence.append(capability_evidence)
    # find returns 1 when a protected directory cannot be traversed.  Its
    # stdout still contains every capability result discovered before that
    # error, so discarding it on a non-zero exit would create false negatives.
    capabilities = _capability_resources(capability_evidence.stdout)

    if device_rules:
        device_evidence = run_step(
            DEVICE_COMMAND,
            "扫描设备节点",
            input_text=DEVICE_SCRIPT,
        )
        evidence.append(device_evidence)
        devices = _json_resources(device_evidence.stdout)
    else:
        devices = []

    systemd = _empty_systemd_inventory()
    if has_systemd:
        systemd_evidence = run_step(
            SYSTEMD_COMMAND,
            "提取 systemd 服务配置",
            input_text=SYSTEMD_SCRIPT,
        )
        evidence.append(systemd_evidence)
        systemd = _systemd_inventory(systemd_evidence.stdout)

    cron = _empty_cron_inventory()
    if has_cron:
        cron_evidence = run_step(
            CRON_COMMAND,
            "扫描 cron 任务",
            input_text=CRON_SCRIPT,
        )
        evidence.append(cron_evidence)
        cron = _cron_inventory(cron_evidence.stdout)

    polkit = _empty_polkit_inventory()
    if has_polkit:
        polkit_evidence = run_step(
            POLKIT_COMMAND,
            "扫描 polkit 策略",
            input_text=POLKIT_SCRIPT,
        )
        evidence.append(polkit_evidence)
        polkit = _polkit_inventory(polkit_evidence.stdout)

    if udev_rules:
        udev_evidence = run_step(
            UDEV_COMMAND,
            "扫描 udev 规则",
            input_text=UDEV_SCRIPT,
        )
        evidence.append(udev_evidence)
        udev = _json_resources(udev_evidence.stdout)
    else:
        udev = []

    # Collect account/group context for privilege-aware gate decisions
    account_evidence = run_step(
        ACCOUNT_COMMAND,
        "读取账号和用户组上下文",
        input_text=ACCOUNT_SCRIPT,
    )
    evidence.append(account_evidence)
    account_context = parse_account_context(account_evidence.stdout) if account_evidence.exit_code == 0 else {"users": {}, "groups": {}, "errors": [f"account inventory exit {account_evidence.exit_code}"]}

    return (
        system_info,
        {
            "dac": dac,
            "suid_sgid": suid,
            "capabilities": capabilities,
            "device_nodes": devices,
            "udev": udev,
            "systemd_service": systemd,
            "cron": cron,
            "polkit": polkit,
            "account_context": account_context,
        },
        evidence,
    )
