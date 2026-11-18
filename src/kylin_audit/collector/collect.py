from __future__ import annotations

import json
import shlex
from typing import Iterable

from kylin_audit.collector.runner import Runner
from kylin_audit.checkers.utils import parse_capabilities
from kylin_audit.models import ActualResource, Baseline, BaselineRule, Evidence


SYSTEM_COMMAND = (
    "LC_ALL=C; . /etc/os-release 2>/dev/null || true; "
    "printf 'hostname=%s\\n' \"$(hostname)\"; "
    "printf 'platform=%s\\n' \"$(uname -o)\"; "
    "printf 'kernel=%s\\n' \"$(uname -r)\"; "
    "printf 'uid=%s\\n' \"$(id -u)\"; "
    "printf 'NAME=%s\\n' \"${NAME:-unknown}\"; "
    "printf 'VERSION_ID=%s\\n' \"${VERSION_ID:-unknown}\"; "
    "printf 'PRETTY_NAME=%s\\n' \"${PRETTY_NAME:-unknown}\""
)


SUID_COMMAND = (
    "LC_ALL=C find / \\( -path /proc -o -path /sys -o -path /dev -o -path /run "
    "-o -path /sysroot \\) "
    "-prune -o -type f \\( -perm -4000 -o -perm -2000 \\) "
    "-printf '%p\\t%u\\t%g\\t%m\\n'"
)

CAPABILITY_COMMAND = (
    "LC_ALL=C find / \\( -path /proc -o -path /sys -o -path /dev -o -path /run "
    "-o -path /sysroot \\) -prune -o -type f -exec getcap {} +"
)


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
        mode = value.get("mode", "0000")
        if isinstance(mode, str):
            mode = int(mode, 8)
        resources.append(
            ActualResource(
                path=str(value["path"]),
                owner=str(value.get("owner", "")),
                group=str(value.get("group", "")),
                mode=int(mode),
                kind=str(value.get("kind", "other")),
            )
        )
    return resources


def _system_info(stdout: str) -> dict[str, str]:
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
        parts = line.split("\t") if "\t" in line else line.split("\\t")
        if len(parts) != 5:
            continue
        path, owner, group, mode, file_type = parts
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
        resources.append(
            ActualResource(
                path=path,
                owner=owner,
                group=group,
                mode=mode_value,
                kind=kind,
            )
        )
    return resources


def _dac_command(patterns: list[str]) -> str:
    quoted_patterns = " ".join(shlex.quote(pattern) for pattern in patterns)
    return (
        "LC_ALL=C; shopt -s globstar dotglob 2>/dev/null || true; status=0; "
        f"for pattern in {quoted_patterns}; do "
        "for path in $pattern; do "
        "if [ -e \"$path\" ] || [ -L \"$path\" ]; then "
        "stat -Lc '%n\\t%U\\t%G\\t%a\\t%F' -- \"$path\" || "
        "stat -c '%n\\t%U\\t%G\\t%a\\t%F' -- \"$path\" || status=1; "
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
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        path, capability = parts
        capability = capability.strip().removeprefix("=").strip()
        capabilities = parse_capabilities(capability)
        resources.append(
            ActualResource(
                path=path,
                owner="",
                group="",
                mode=0,
                kind="file",
                capabilities=capabilities,
            )
        )
    return resources


def _patterns(rules: Iterable[BaselineRule]) -> list[str]:
    patterns: list[str] = []
    for rule in rules:
        for pattern in rule.patterns:
            if pattern not in patterns:
                patterns.append(pattern)
    return patterns


def collect(
    runner: Runner,
    baseline: Baseline,
    references: set[str],
) -> tuple[dict[str, object], dict[str, list[ActualResource]], list[Evidence]]:
    applicable_rules = [rule for rule in baseline.rules if rule.reference in references or rule.reference == "common"]
    evidence: list[Evidence] = []
    system_evidence = runner.run(SYSTEM_COMMAND)
    evidence.append(system_evidence)
    system_info = _system_info(system_evidence.stdout) if system_evidence.exit_code == 0 else {
        "collect_error": system_evidence.stderr
    }

    dac_evidence = runner.run(_dac_command(_patterns(applicable_rules)))
    evidence.append(dac_evidence)
    # A non-zero exit can mean one pattern hit a broken symlink while the rest
    # of the DAC inventory was collected successfully. Keep those results.
    dac = _dac_resources(dac_evidence.stdout)

    suid_evidence = runner.run(SUID_COMMAND)
    evidence.append(suid_evidence)
    # find returns 1 when some directories are unreadable, even though the
    # already-discovered SUID/SGID files are still valid evidence.
    suid = _suid_resources(suid_evidence.stdout)

    capability_evidence = runner.run(CAPABILITY_COMMAND)
    evidence.append(capability_evidence)
    capabilities = _capability_resources(capability_evidence.stdout) if capability_evidence.exit_code == 0 else []

    return (
        system_info,
        {
            "dac": dac,
            "suid_sgid": suid,
            "capabilities": capabilities,
        },
        evidence,
    )
