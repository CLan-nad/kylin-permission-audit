from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable

from kylin_audit.models import (
    Baseline,
    BaselineRule,
    ContentRule,
    ManagedTarget,
    ModeSpec,
    ProfileSpec,
)


SCHEMA_VERSION = 2
CHECKERS = frozenset({"dac", "suid_sgid", "capabilities", "device_nodes", "udev"})
CONTENT_CHECKERS = frozenset({"systemd_service", "cron", "polkit"})
CONTENT_CHECKS_BY_CHECKER = {
    "systemd_service": frozenset(
        {
            "root_service_whitelist",
            "exec_target",
            "auxiliary_exec",
            "shell_interpolation",
            "environment",
            "directories_umask",
            "identity_capabilities",
        }
    ),
    "cron": frozenset(
        {
            "cron_exec_chain",
            "cron_referenced_objects",
            "cron_environment",
            "cron_root_whitelist",
            "user_crontab_permissions",
        }
    ),
    "polkit": frozenset(
        {
            "polkit_action_defaults",
            "polkit_action_inventory",
            "polkit_permissive_exec",
            "polkit_rule_files",
        }
    ),
}
CONTENT_CHECKS = frozenset().union(*CONTENT_CHECKS_BY_CHECKER.values())
REFERENCES = frozenset({"common", "ubuntu", "centos", "kylin"})
MODE_KINDS = frozenset({"any", "file", "dir", "char", "block"})
GROUP_POLICIES = frozenset({"exact", "no_write"})
DIRECTIVES = frozenset(
    {
        "TAG+=uaccess",
        "RUN{builtin}+=uaccess",
        "RUN+=external",
        "IMPORT{program}=external",
    }
)

_TOP_LEVEL_KEYS = {
    "schema_version",
    "baseline_version",
    "source_workbook",
    "profiles",
    "coverage",
    "rules",
    "content_rules",
}
_PROFILE_KEYS = {"reference", "label"}
_COVERAGE_KEYS = {"implemented_sheets", "deferred_sheets"}
_RULE_KEYS = {
    "id",
    "checker",
    "reference",
    "category",
    "resources",
    "owner",
    "group",
    "modes",
    "capabilities",
    "description",
    "source",
}
_MODE_KEYS = {"kind", "mode"}
_MANAGED_TARGET_KEYS = {"path", "owner", "group"}
_SOURCE_KEYS = {"sheet", "row"}
_CONTENT_RULE_KEYS = {
    "id",
    "checker",
    "reference",
    "category",
    "check",
    "description",
    "source",
    "services",
    "params",
}
_SELECTOR_KEYS = {
    "subsystems",
    "kernel",
    "devtypes",
    "products",
    "paths",
    "exclude_paths",
    "fallback",
}
_MODE_PATTERN = re.compile(r"^[0-7]{3,4}$")
_CAPABILITY_PATTERN = re.compile(r"^cap_[a-z0-9_]+(?:\+[a-z]+)?$")
_SERVICE_PATTERN = re.compile(r"^[A-Za-z0-9:_.@*?\[\]!-]+\.service$")


def _invalid(message: str) -> ValueError:
    return ValueError(f"Invalid baseline JSON: {message}")


def _check_keys(
    value: dict[str, Any],
    required: set[str],
    context: str,
    optional: set[str] | None = None,
) -> None:
    allowed = required | (optional or set())
    missing = sorted(required - value.keys())
    unknown = sorted(value.keys() - allowed)
    if missing:
        raise _invalid(f"{context} is missing fields: {', '.join(missing)}")
    if unknown:
        raise _invalid(f"{context} has unknown fields: {', '.join(unknown)}")


def _object(value: Any, context: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise _invalid(f"{context} must be an object")
    return value


def _string(value: Any, context: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise _invalid(f"{context} must be a string")
    text = value.strip()
    if not allow_empty and not text:
        raise _invalid(f"{context} must not be empty")
    return text


def _optional_string(value: Any, context: str) -> str | None:
    if value is None:
        return None
    return _string(value, context)


def _string_list(value: Any, context: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise _invalid(f"{context} must be a non-empty array")
    values = tuple(_string(item, f"{context}[{index}]") for index, item in enumerate(value))
    if len(set(values)) != len(values):
        raise _invalid(f"{context} contains duplicate values")
    return values


def _profiles(value: Any) -> dict[str, ProfileSpec]:
    raw_profiles = _object(value, "profiles")
    if set(raw_profiles) != {"desktop", "server"}:
        raise _invalid("profiles must contain exactly 'desktop' and 'server'")
    profiles: dict[str, ProfileSpec] = {}
    used_references: set[str] = set()
    for name in ("desktop", "server"):
        profile = _object(raw_profiles[name], f"profiles.{name}")
        _check_keys(profile, _PROFILE_KEYS, f"profiles.{name}")
        reference = _string(profile["reference"], f"profiles.{name}.reference")
        if reference not in {"ubuntu", "centos"}:
            raise _invalid(f"profiles.{name}.reference is not supported: {reference}")
        if reference in used_references:
            raise _invalid(f"profiles.{name}.reference is duplicated: {reference}")
        used_references.add(reference)
        profiles[name] = ProfileSpec(
            reference=reference,
            label=_string(profile["label"], f"profiles.{name}.label"),
        )
    return profiles


def _coverage(value: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    coverage = _object(value, "coverage")
    _check_keys(coverage, _COVERAGE_KEYS, "coverage")
    implemented = _string_list(coverage["implemented_sheets"], "coverage.implemented_sheets")
    deferred_value = coverage["deferred_sheets"]
    if not isinstance(deferred_value, list):
        raise _invalid("coverage.deferred_sheets must be an array")
    deferred = tuple(
        _string(item, f"coverage.deferred_sheets[{index}]")
        for index, item in enumerate(deferred_value)
    )
    if len(set(deferred)) != len(deferred):
        raise _invalid("coverage.deferred_sheets contains duplicates")
    if set(implemented) & set(deferred):
        raise _invalid("implemented and deferred sheets overlap")
    return implemented, deferred


def _modes(value: Any, context: str) -> tuple[ModeSpec, ...]:
    if not isinstance(value, list):
        raise _invalid(f"{context} must be an array")
    modes: list[ModeSpec] = []
    for index, item in enumerate(value):
        item_context = f"{context}[{index}]"
        spec = _object(item, item_context)
        _check_keys(spec, _MODE_KEYS, item_context, {"allow_extra_exec"})
        kind = _string(spec["kind"], f"{item_context}.kind")
        if kind not in MODE_KINDS:
            raise _invalid(f"{item_context}.kind is not supported: {kind}")
        mode_text = _string(spec["mode"], f"{item_context}.mode")
        if not _MODE_PATTERN.fullmatch(mode_text):
            raise _invalid(f"{item_context}.mode must be a 3- or 4-digit octal string")
        allow_extra_exec = spec.get("allow_extra_exec", False)
        if type(allow_extra_exec) is not bool:
            raise _invalid(f"{item_context}.allow_extra_exec must be a boolean")
        if allow_extra_exec and kind != "file":
            raise _invalid(f"{item_context}.allow_extra_exec is only supported for file modes")
        modes.append(
            ModeSpec(
                kind=kind,
                mode=int(mode_text, 8),
                allow_extra_exec=allow_extra_exec,
            )
        )
    return tuple(modes)


def _selector(value: Any, context: str) -> dict[str, Any] | None:
    if value is None:
        return None
    selector = _object(value, context)
    _check_keys(selector, set(), context, _SELECTOR_KEYS)
    if not selector:
        raise _invalid(f"{context} must not be empty")
    parsed: dict[str, Any] = {}
    for key, item in selector.items():
        if key == "fallback":
            if type(item) is not bool:
                raise _invalid(f"{context}.fallback must be a boolean")
            parsed[key] = item
            continue
        parsed[key] = list(_string_list(item, f"{context}.{key}"))
    return parsed


def _directives(value: Any, context: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise _invalid(f"{context} must be an array")
    if not value:
        return ()
    directives = _string_list(value, context)
    for index, directive in enumerate(directives):
        if directive not in DIRECTIVES:
            raise _invalid(f"{context}[{index}] is not supported: {directive}")
    return directives


def _capabilities(value: Any, context: str) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise _invalid(f"{context} must be an array")
    values = tuple(
        _string(item, f"{context}[{index}]") for index, item in enumerate(value)
    )
    if len(set(values)) != len(values):
        raise _invalid(f"{context} contains duplicate values")
    for index, capability in enumerate(values):
        if not _CAPABILITY_PATTERN.fullmatch(capability):
            raise _invalid(f"{context}[{index}] is not a valid capability name")
    return values


def _services(value: Any, context: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise _invalid(f"{context} must be a non-empty array")
    services = tuple(
        _string(item, f"{context}[{index}]") for index, item in enumerate(value)
    )
    if len(set(services)) != len(services):
        raise _invalid(f"{context} contains duplicate values")
    for index, service in enumerate(services):
        if service != "*" and not _SERVICE_PATTERN.fullmatch(service):
            raise _invalid(f"{context}[{index}] must be a service unit name or '*'")
    return services


def _managed_targets(value: Any, context: str) -> tuple[ManagedTarget, ...]:
    if not isinstance(value, list):
        raise _invalid(f"{context} must be an array")
    targets: list[ManagedTarget] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        item_context = f"{context}[{index}]"
        target = _object(item, item_context)
        _check_keys(target, _MANAGED_TARGET_KEYS, item_context)
        path = _string(target["path"], f"{item_context}.path")
        if not path.startswith("/"):
            raise _invalid(f"{item_context}.path must be an absolute path")
        if path in seen:
            raise _invalid(f"{context} contains duplicate paths")
        seen.add(path)
        targets.append(
            ManagedTarget(
                path=path,
                owner=_string(target["owner"], f"{item_context}.owner"),
                group=_string(target["group"], f"{item_context}.group"),
            )
        )
    return tuple(targets)


def _source(value: Any, context: str, implemented_sheets: set[str]) -> tuple[str, int]:
    source = _object(value, context)
    _check_keys(source, _SOURCE_KEYS, context)
    sheet = _string(source["sheet"], f"{context}.sheet")
    if sheet not in implemented_sheets:
        raise _invalid(f"{context}.sheet is not an implemented sheet: {sheet}")
    row = source["row"]
    if type(row) is not int or row < 1:
        raise _invalid(f"{context}.row must be a positive integer")
    return sheet, row


def _rule(
    value: Any,
    index: int,
    implemented_sheets: set[str],
) -> BaselineRule:
    rule = _object(value, f"rules[{index}]")
    _check_keys(
        rule,
        _RULE_KEYS,
        f"rules[{index}]",
        {"group_policy", "managed_targets", "selector", "directives"},
    )
    rule_id = _string(rule["id"], f"rules[{index}].id")
    checker = _string(rule["checker"], f"rules[{index}].checker")
    if checker not in CHECKERS:
        raise _invalid(f"rules[{index}].checker is not supported: {checker}")
    reference = _string(rule["reference"], f"rules[{index}].reference")
    if reference not in REFERENCES:
        raise _invalid(f"rules[{index}].reference is not supported: {reference}")
    resources = _string_list(rule["resources"], f"rules[{index}].resources")
    if checker in {"dac", "suid_sgid", "capabilities"}:
        for resource in resources:
            if not resource.startswith("/"):
                raise _invalid(f"rules[{index}].resources must contain absolute paths")
            if any(marker in resource for marker in ("<", ">", "{", "}")):
                raise _invalid(f"rules[{index}].resources contains an unresolved placeholder")
    owner = _optional_string(rule["owner"], f"rules[{index}].owner")
    group = _optional_string(rule["group"], f"rules[{index}].group")
    modes = _modes(rule["modes"], f"rules[{index}].modes")
    capabilities = _capabilities(rule["capabilities"], f"rules[{index}].capabilities")
    selector = _selector(rule.get("selector"), f"rules[{index}].selector")
    directives = _directives(rule.get("directives", []), f"rules[{index}].directives")
    managed_targets = _managed_targets(
        rule.get("managed_targets", []),
        f"rules[{index}].managed_targets",
    )
    group_policy = _string(rule.get("group_policy", "exact"), f"rules[{index}].group_policy")
    if group_policy not in GROUP_POLICIES:
        raise _invalid(f"rules[{index}].group_policy is not supported: {group_policy}")
    description = _string(rule["description"], f"rules[{index}].description", allow_empty=True)
    source_sheet, source_row = _source(rule["source"], f"rules[{index}].source", implemented_sheets)

    if checker == "dac":
        if not modes:
            raise _invalid(f"rules[{index}] DAC rule must define modes")
        if capabilities:
            raise _invalid(f"rules[{index}] DAC rule must not define capabilities")
        if group_policy == "no_write" and not group:
            raise _invalid(f"rules[{index}] group_policy no_write requires group")
    elif checker == "suid_sgid":
        if not modes:
            raise _invalid(f"rules[{index}] SUID/SGID rule must define modes")
        if not owner or not group:
            raise _invalid(f"rules[{index}] SUID/SGID rule must define owner and group")
        if capabilities:
            raise _invalid(f"rules[{index}] SUID/SGID rule must not define capabilities")
        if group_policy != "exact":
            raise _invalid(f"rules[{index}] non-DAC rule cannot use group_policy {group_policy}")
    elif checker == "capabilities":
        if not capabilities:
            raise _invalid(f"rules[{index}] capability rule must define capabilities")
        if modes or owner or group:
            raise _invalid(f"rules[{index}] capability rule must only define capabilities")
        if group_policy != "exact":
            raise _invalid(f"rules[{index}] non-DAC rule cannot use group_policy {group_policy}")
    elif checker == "device_nodes":
        if not owner or not group:
            raise _invalid(f"rules[{index}] device rule must define owner and group")
        if not modes:
            raise _invalid(f"rules[{index}] device rule must define char/block modes")
        if any(spec.kind not in {"char", "block"} for spec in modes):
            raise _invalid(f"rules[{index}] device rule modes must use kind char or block")
        if capabilities:
            raise _invalid(f"rules[{index}] device rule must not define capabilities")
        if selector is None or (
            not selector.get("fallback")
            and not any(
                key in selector
                for key in ("subsystems", "kernel", "devtypes", "products", "paths")
            )
        ):
            raise _invalid(f"rules[{index}] device rule must define a matching selector")
        if group_policy != "exact":
            raise _invalid(f"rules[{index}] non-DAC rule cannot use group_policy {group_policy}")
    else:
        if not directives:
            raise _invalid(f"rules[{index}] udev rule must define directives")
        if modes or owner or group or capabilities:
            raise _invalid(f"rules[{index}] udev rule must only define directives")
        if selector is not None:
            raise _invalid(f"rules[{index}] udev rule must not define selector")
        if group_policy != "exact":
            raise _invalid(f"rules[{index}] non-DAC rule cannot use group_policy {group_policy}")

    if checker != "dac" and managed_targets:
        raise _invalid(f"rules[{index}] non-DAC rule cannot define managed_targets")

    if checker != "dac" and any(spec.allow_extra_exec for spec in modes):
        raise _invalid(f"rules[{index}] non-DAC rule cannot allow extra exec bits")

    return BaselineRule(
        id=rule_id,
        checker=checker,
        sheet=source_sheet,
        category=_string(rule["category"], f"rules[{index}].category", allow_empty=True),
        reference=reference,
        patterns=resources,
        owner=owner,
        group=group,
        modes=modes,
        capabilities=capabilities,
        note=description,
        row_number=source_row,
        group_policy=group_policy,
        managed_targets=managed_targets,
        selector=selector,
        directives=directives,
    )


def _rules(
    value: Any,
    implemented_sheets: tuple[str, ...],
) -> tuple[BaselineRule, ...]:
    if not isinstance(value, list) or not value:
        raise _invalid("rules must be a non-empty array")
    implemented = set(implemented_sheets)
    parsed = tuple(_rule(item, index, implemented) for index, item in enumerate(value))

    keys: set[tuple[str, str]] = set()
    id_checkers: dict[str, str] = {}
    for rule in parsed:
        key = (rule.id, rule.reference)
        if key in keys:
            raise _invalid(f"duplicate rule id/reference: {rule.id}/{rule.reference}")
        keys.add(key)
        previous_checker = id_checkers.setdefault(rule.id, rule.checker)
        if previous_checker != rule.checker:
            raise _invalid(f"rule id is reused by different checkers: {rule.id}")
    return parsed


_CRON_FILE_PARAM_CHECKS = frozenset(
    {"cron_exec_chain", "cron_referenced_objects", "cron_environment"}
)
_POLKIT_AUTH_FIELDS = ("any", "inactive", "active")
_POLKIT_AUTH_VALUES = frozenset(
    {
        "yes",
        "no",
        "auth_self",
        "auth_self_keep",
        "auth_admin",
        "auth_admin_keep",
        "auth_admin*",
    }
)


def _validate_cron_params(
    check: str,
    params: dict[str, Any],
    context: str,
) -> None:
    if check == "user_crontab_permissions":
        _check_keys(params, {"root", "group", "mode"}, context)
        root = _string(params["root"], f"{context}.root")
        if not root.startswith("/"):
            raise _invalid(f"{context}.root must be an absolute path")
        _string(params["group"], f"{context}.group")
        mode = _string(params["mode"], f"{context}.mode")
        if not re.fullmatch(r"[0-7]{3,4}", mode):
            raise _invalid(f"{context}.mode must be a 3-4 digit octal string")
        return

    if check == "cron_root_whitelist":
        _check_keys(params, {"whitelist"}, context)
        whitelist = params["whitelist"]
        if not isinstance(whitelist, list) or not whitelist:
            raise _invalid(f"{context}.whitelist must be a non-empty array")
        for index, item in enumerate(whitelist):
            item_context = f"{context}.whitelist[{index}]"
            entry = _object(item, item_context)
            _check_keys(entry, {"component", "path", "reason"}, item_context)
            for field in ("component", "path", "reason"):
                _string(entry[field], f"{item_context}.{field}")
            path = _string(entry["path"], f"{item_context}.path")
            if not path.startswith("/"):
                raise _invalid(f"{item_context}.path must be an absolute path")
        return

    if check not in _CRON_FILE_PARAM_CHECKS:
        raise _invalid(f"{context} is not valid for cron check {check}")
    _check_keys(params, {"files", "run_parts_dirs"}, context)
    _string_list(params["files"], f"{context}.files")
    _string_list(params["run_parts_dirs"], f"{context}.run_parts_dirs")


def _validate_polkit_params(
    check: str,
    params: dict[str, Any],
    context: str,
) -> None:
    if check == "polkit_action_defaults":
        _check_keys(params, {"component", "actions"}, context)
        _string(params["component"], f"{context}.component")
        actions = params["actions"]
        if not isinstance(actions, list) or not actions:
            raise _invalid(f"{context}.actions must be a non-empty array")
        seen: set[str] = set()
        for index, item in enumerate(actions):
            item_context = f"{context}.actions[{index}]"
            action = _object(item, item_context)
            _check_keys(action, {"id", "expected"}, item_context, optional={"optional"})
            action_id = _string(action["id"], f"{item_context}.id")
            if action_id in seen:
                raise _invalid(f"{context}.actions contains duplicate ids")
            seen.add(action_id)
            if "optional" in action and not isinstance(action["optional"], bool):
                raise _invalid(f"{item_context}.optional must be a boolean")
            expected = _object(action["expected"], f"{item_context}.expected")
            if not expected:
                raise _invalid(f"{item_context}.expected must not be empty")
            _check_keys(
                expected,
                set(),
                f"{item_context}.expected",
                optional=set(_POLKIT_AUTH_FIELDS),
            )
            for field, value in expected.items():
                if value is None:
                    continue
                auth = _string(value, f"{item_context}.expected.{field}")
                if auth not in _POLKIT_AUTH_VALUES:
                    raise _invalid(
                        f"{item_context}.expected.{field} is not a supported "
                        f"polkit authorization: {auth}"
                    )
        return

    if check == "polkit_action_inventory":
        _check_keys(
            params,
            {"component"},
            context,
            optional={"known_actions"},
        )
        _string(params["component"], f"{context}.component")
        known = params.get("known_actions", [])
        if not isinstance(known, list):
            raise _invalid(f"{context}.known_actions must be an array")
        for index, item in enumerate(known):
            _string(item, f"{context}.known_actions[{index}]")
        return

    if check == "polkit_permissive_exec":
        _check_keys(
            params,
            {"component"},
            context,
            optional={"dangerous_execs"},
        )
        _string(params["component"], f"{context}.component")
        commands = params.get("dangerous_execs", [])
        if not isinstance(commands, list):
            raise _invalid(f"{context}.dangerous_execs must be an array")
        for index, item in enumerate(commands):
            name = _string(item, f"{context}.dangerous_execs[{index}]")
            if "/" in name:
                raise _invalid(
                    f"{context}.dangerous_execs[{index}] must be a command basename"
                )
        return

    if check != "polkit_rule_files":
        raise _invalid(f"{context} is not valid for polkit check {check}")
    _check_keys(params, {"component", "paths", "inventory"}, context)
    _string(params["component"], f"{context}.component")
    inventory = params["inventory"]
    if not isinstance(inventory, bool):
        raise _invalid(f"{context}.inventory must be a boolean")
    raw_paths = params["paths"]
    if not isinstance(raw_paths, list):
        raise _invalid(f"{context}.paths must be an array")
    paths = tuple(
        _string(item, f"{context}.paths[{index}]")
        for index, item in enumerate(raw_paths)
    )
    if len(set(paths)) != len(paths):
        raise _invalid(f"{context}.paths contains duplicate values")
    for index, path in enumerate(paths):
        if not path.startswith("/"):
            raise _invalid(f"{context}.paths[{index}] must be an absolute path")
    if not inventory and not paths:
        raise _invalid(f"{context}.paths must not be empty unless inventory is true")


def _content_params(
    checker: str,
    check: str,
    params: dict[str, Any],
    context: str,
) -> None:
    params = dict(params)
    impact = params.pop("impact", None)
    if impact is not None:
        _string(impact, f"{context}.impact")
    if checker == "systemd_service":
        _check_keys(params, set(), context, optional={"excluded_services"})
        excluded = params.get("excluded_services", [])
        if not isinstance(excluded, list):
            raise _invalid(f"{context}.excluded_services must be an array")
        seen: set[str] = set()
        for index, item in enumerate(excluded):
            unit = _string(item, f"{context}.excluded_services[{index}]")
            if not unit.endswith(".service"):
                raise _invalid(
                    f"{context}.excluded_services[{index}] must be an exact .service name"
                )
            if any(marker in unit for marker in ("*", "?", "[", "]")):
                raise _invalid(
                    f"{context}.excluded_services[{index}] must not contain wildcards"
                )
            if unit in seen:
                raise _invalid(f"{context}.excluded_services contains duplicate values")
            seen.add(unit)
        return
    if checker == "cron":
        _validate_cron_params(check, params, context)
        return
    _validate_polkit_params(check, params, context)


def _content_rule(
    value: Any,
    index: int,
    implemented_sheets: set[str],
) -> ContentRule:
    rule = _object(value, f"content_rules[{index}]")
    context = f"content_rules[{index}]"
    _check_keys(rule, _CONTENT_RULE_KEYS - {"params"}, context, optional={"params"})
    checker = _string(rule["checker"], f"{context}.checker")
    if checker not in CONTENT_CHECKERS:
        raise _invalid(f"{context}.checker is not supported: {checker}")
    check = _string(rule["check"], f"{context}.check")
    if check not in CONTENT_CHECKS_BY_CHECKER[checker]:
        raise _invalid(
            f"{context}.check is not supported for checker {checker}: {check}"
        )
    reference = _string(rule["reference"], f"{context}.reference")
    if reference not in REFERENCES:
        raise _invalid(f"{context}.reference is not supported: {reference}")
    sheet, row = _source(rule["source"], f"{context}.source", implemented_sheets)
    params = (
        _object(rule["params"], f"{context}.params") if "params" in rule else None
    )
    if params is not None:
        _content_params(checker, check, params, f"{context}.params")
    return ContentRule(
        id=_string(rule["id"], f"{context}.id"),
        checker=checker,
        sheet=sheet,
        category=_string(rule["category"], f"{context}.category", allow_empty=True),
        reference=reference,
        check=check,
        description=_string(rule["description"], f"{context}.description"),
        services=_services(rule["services"], f"{context}.services"),
        row_number=row,
        params=params,
    )


def _content_rules(
    value: Any,
    implemented_sheets: tuple[str, ...],
) -> tuple[ContentRule, ...]:
    if not isinstance(value, list) or not value:
        raise _invalid("content_rules must be a non-empty array")
    implemented = set(implemented_sheets)
    parsed = tuple(
        _content_rule(item, index, implemented)
        for index, item in enumerate(value)
    )
    seen_ids: set[str] = set()
    for rule in parsed:
        if rule.id in seen_ids:
            raise _invalid(f"duplicate content rule id: {rule.id}")
        seen_ids.add(rule.id)
    return parsed


def _validate_sheet_coverage(
    rules: tuple[BaselineRule, ...],
    content_rules: tuple[ContentRule, ...],
    implemented_sheets: tuple[str, ...],
) -> None:
    seen_sheets = {rule.sheet for rule in rules}
    seen_sheets.update(rule.sheet for rule in content_rules)
    missing = sorted(set(implemented_sheets) - seen_sheets)
    if missing:
        raise _invalid(f"implemented sheets have no rules: {', '.join(missing)}")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _invalid(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def load_baseline(path: str | Path) -> Baseline:
    baseline_path = Path(path)
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")
    data = baseline_path.read_bytes()
    try:
        payload = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _invalid(str(exc)) from exc

    root = _object(payload, "root")
    _check_keys(root, _TOP_LEVEL_KEYS, "root")
    schema_version = root["schema_version"]
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise _invalid(f"schema_version must be {SCHEMA_VERSION}")
    profiles = _profiles(root["profiles"])
    implemented_sheets, deferred_sheets = _coverage(root["coverage"])
    rules = _rules(root["rules"], implemented_sheets)
    content_rules = _content_rules(root["content_rules"], implemented_sheets)
    _validate_sheet_coverage(rules, content_rules, implemented_sheets)

    return Baseline(
        path=baseline_path,
        sha256=hashlib.sha256(data).hexdigest(),
        schema_version=schema_version,
        baseline_version=_string(root["baseline_version"], "baseline_version"),
        source_workbook=_string(root["source_workbook"], "source_workbook"),
        profiles=profiles,
        rules=rules,
        content_rules=content_rules,
        implemented_sheets=implemented_sheets,
        deferred_sheets=deferred_sheets,
    )


def summarize(baseline: Baseline) -> dict[str, int]:
    summary: dict[str, int] = {}
    for rule in baseline.rules:
        key = f"{rule.sheet}:{rule.reference}"
        summary[key] = summary.get(key, 0) + 1
    for rule in baseline.content_rules:
        key = f"{rule.sheet}:{rule.reference}"
        summary[key] = summary.get(key, 0) + 1
    return dict(sorted(summary.items()))


def iter_rules(baseline: Baseline, references: Iterable[str]) -> Iterable[BaselineRule]:
    allowed = {reference.lower() for reference in references}
    for rule in baseline.rules:
        if rule.reference in allowed or rule.reference == "common":
            yield rule


def iter_content_rules(
    baseline: Baseline,
    references: Iterable[str],
) -> Iterable[ContentRule]:
    allowed = {reference.lower() for reference in references}
    for rule in baseline.content_rules:
        if rule.reference in allowed or rule.reference == "common":
            yield rule


_COMPANION_REFERENCES = {"ubuntu": "centos", "centos": "ubuntu"}
_CROSS_REFERENCE_CHECKERS = frozenset({"suid_sgid", "capabilities"})
# Vendor whitelist: entries verified on Kylin images (V10 SP1 desktop and V11
# server). It only carries exact-path allowlist entries, so a non-Kylin host
# gains nothing from it beyond what its own distribution reference provides.
_VENDOR_REFERENCE = "kylin"


def iter_audit_rules(baseline: Baseline, reference: str) -> Iterable[BaselineRule]:
    """Select rules used for scanning one Kylin profile.

    DAC, device and udev rules remain tied to the detected platform family.
    SUID/SGID and capability inventories are distribution-independent global
    scans, while Kylin installations can mix Ubuntu and CentOS layouts. Their
    whitelist rules therefore need both open-source references, plus the
    Kylin vendor reference for components shipped by Kylin itself.
    """
    primary = reference.lower()
    companion = _COMPANION_REFERENCES.get(primary)
    selected = list(iter_rules(baseline, {primary}))
    if companion:
        selected.extend(
            rule
            for rule in iter_rules(baseline, {companion})
            if rule.checker in _CROSS_REFERENCE_CHECKERS
        )
    selected.extend(
        rule
        for rule in iter_rules(baseline, {_VENDOR_REFERENCE})
        if rule.checker in _CROSS_REFERENCE_CHECKERS
    )

    seen: set[tuple[str, str]] = set()
    for rule in selected:
        key = (rule.id, rule.reference)
        if key in seen:
            continue
        seen.add(key)
        yield rule
