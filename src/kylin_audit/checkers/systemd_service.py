from __future__ import annotations

import json
import posixpath
import re
from fnmatch import fnmatchcase
from typing import Any, Iterable

from kylin_audit.checkers.utils import mode_specs_result, path_matches
from kylin_audit.models import BaselineRule, ContentRule, Finding, Status


_HIGH_RISK_CAPABILITIES = {
    "cap_dac_override",
    "cap_sys_admin",
    "cap_sys_ptrace",
    "cap_sys_rawio",
    "cap_sys_module",
}
_EXEC_ROLES = {"executable", "interpreter", "script"}
_SHELL_ISSUE_KINDS = {
    "shell_interpolation",
    "dynamic_script",
    "dynamic_interpreter",
}
_ENVIRONMENT_ISSUE_ROLES = {
    "environment_file",
    "working_directory",
    "filesystem",
}
_DIRECTORY_ISSUE_ROLES = {"directory", "read_write_path", "umask"}
_STATUS_RANK = {
    Status.NOT_APPLICABLE: 0,
    Status.PASS: 1,
    Status.NEED_REVIEW: 2,
    Status.FAIL: 3,
    Status.COLLECT_ERROR: 4,
}


def _status_rank(status: Status) -> int:
    return _STATUS_RANK.get(status, 0)


def _baseline_dict(rule: ContentRule) -> dict[str, object]:
    return {
        "id": rule.id,
        "checker": rule.checker,
        "sheet": rule.sheet,
        "category": rule.category,
        "check": rule.check,
        "reference": rule.reference,
        "description": rule.description,
        "services": list(rule.services),
        "row_number": rule.row_number,
    }


def _error_entry(
    message: str,
    *,
    unit: object = "",
    field: object = "",
    role: object = "",
    path: object = "",
    kind: object = "inventory",
) -> dict[str, str]:
    return {
        "unit": str(unit or ""),
        "field": str(field or ""),
        "role": str(role or ""),
        "path": str(path or ""),
        "kind": str(kind or "inventory"),
        "message": str(message or ""),
    }


def _normalize_field_values(value: object) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if item is not None]
    if isinstance(value, str):
        return [value]
    return []


def _normalize_inventory(
    inventory: object,
) -> tuple[list[dict[str, object]], list[dict[str, object]], list[dict[str, str]]]:
    errors: list[dict[str, str]] = []
    if not isinstance(inventory, dict):
        return (
            [],
            [],
            [_error_entry("systemd 采集结果根节点不是对象", kind="invalid_payload")],
        )

    raw_units = inventory.get("units", [])
    if not isinstance(raw_units, list):
        errors.append(_error_entry("systemd 采集结果字段 units 不是数组", kind="invalid_payload"))
        raw_units = []
    raw_resources = inventory.get("resources", [])
    if not isinstance(raw_resources, list):
        errors.append(
            _error_entry("systemd 采集结果字段 resources 不是数组", kind="invalid_payload")
        )
        raw_resources = []

    units: list[dict[str, object]] = []
    for index, raw_unit in enumerate(raw_units):
        if not isinstance(raw_unit, dict):
            errors.append(
                _error_entry(
                    f"systemd 采集结果 units[{index}] 不是对象",
                    kind="invalid_payload",
                )
            )
            continue
        unit_id = raw_unit.get("id")
        if not isinstance(unit_id, str) or not unit_id.strip():
            errors.append(
                _error_entry(
                    f"systemd 采集结果 units[{index}] 缺少有效 id",
                    kind="invalid_payload",
                )
            )
            continue
        unit_id = unit_id.strip()
        unit = dict(raw_unit)
        unit["id"] = unit_id

        names = raw_unit.get("names", [])
        if isinstance(names, list):
            unit["names"] = [str(item) for item in names if str(item).strip()]
        else:
            unit["names"] = []
            errors.append(
                _error_entry("unit 字段 names 不是数组", unit=unit_id, kind="invalid_payload")
            )

        fields = raw_unit.get("fields", {})
        if isinstance(fields, dict):
            unit["fields"] = {
                str(key): _normalize_field_values(value)
                for key, value in fields.items()
            }
        else:
            unit["fields"] = {}
            errors.append(
                _error_entry("unit 字段 fields 不是对象", unit=unit_id, kind="invalid_payload")
            )

        for key in ("exec", "issues", "path_refs"):
            value = raw_unit.get(key, [])
            if isinstance(value, list):
                unit[key] = [item for item in value if isinstance(item, dict)]
                if len(unit[key]) != len(value):
                    errors.append(
                        _error_entry(
                            f"unit 字段 {key} 含非对象条目",
                            unit=unit_id,
                            kind="invalid_payload",
                        )
                    )
            else:
                unit[key] = []
                errors.append(
                    _error_entry(
                        f"unit 字段 {key} 不是数组",
                        unit=unit_id,
                        kind="invalid_payload",
                    )
                )

        unit["canonical"] = str(raw_unit.get("canonical") or "")
        unit["fragment_path"] = str(raw_unit.get("fragment_path") or "")
        unit["dropin_paths"] = (
            [str(item) for item in raw_unit.get("dropin_paths", [])]
            if isinstance(raw_unit.get("dropin_paths", []), list)
            else []
        )
        unit["masked"] = raw_unit.get("masked") is True or unit["fragment_path"] == "/dev/null"
        unit["root"] = _unit_is_root(unit)
        units.append(unit)

    resources: list[dict[str, object]] = []
    for index, raw_resource in enumerate(raw_resources):
        if not isinstance(raw_resource, dict):
            errors.append(
                _error_entry(
                    f"systemd 采集结果 resources[{index}] 不是对象",
                    kind="invalid_payload",
                )
            )
            continue
        path = raw_resource.get("path")
        if not isinstance(path, str) or not path:
            errors.append(
                _error_entry(
                    f"systemd 采集结果 resources[{index}] 缺少有效 path",
                    kind="invalid_payload",
                )
            )
            continue
        resource = dict(raw_resource)
        resource["path"] = path
        resource["owner"] = str(raw_resource.get("owner") or "")
        resource["group"] = str(raw_resource.get("group") or "")
        resource["kind"] = str(raw_resource.get("kind") or "other")
        target = raw_resource.get("target")
        resource["target"] = str(target) if isinstance(target, str) else None
        refs = raw_resource.get("refs", [])
        if isinstance(refs, list):
            resource["refs"] = [item for item in refs if isinstance(item, dict)]
            if len(resource["refs"]) != len(refs):
                errors.append(
                    _error_entry(
                        "resource 字段 refs 含非对象条目",
                        path=path,
                        kind="invalid_payload",
                    )
                )
        else:
            resource["refs"] = []
            errors.append(
                _error_entry(
                    "resource 字段 refs 不是数组",
                    path=path,
                    kind="invalid_payload",
                )
            )
        resources.append(resource)

    raw_errors = inventory.get("errors", [])
    if isinstance(raw_errors, list):
        for index, raw_error in enumerate(raw_errors):
            if isinstance(raw_error, dict):
                errors.append(
                    _error_entry(
                        raw_error.get("message", ""),
                        unit=raw_error.get("unit", ""),
                        field=raw_error.get("field", ""),
                        role=raw_error.get("role", ""),
                        path=raw_error.get("path", ""),
                        kind=raw_error.get("kind", "inventory"),
                    )
                )
            else:
                errors.append(
                    _error_entry(
                        f"systemd 采集错误条目不是对象：{raw_error}",
                        kind="invalid_payload",
                    )
                )
    else:
        errors.append(_error_entry("systemd 采集结果字段 errors 不是数组", kind="invalid_payload"))

    unique_errors: list[dict[str, str]] = []
    seen_errors: set[str] = set()
    for error in errors:
        key = json.dumps(error, sort_keys=True, ensure_ascii=False)
        if key in seen_errors:
            continue
        seen_errors.add(key)
        unique_errors.append(error)
    return units, resources, unique_errors


def _last_field(unit: dict[str, object], name: str, default: str = "") -> str:
    fields = unit.get("fields")
    if not isinstance(fields, dict):
        return default
    values = fields.get(name)
    if isinstance(values, list) and values:
        return str(values[-1])
    return default


def _unit_is_root(unit: dict[str, object]) -> bool:
    root = unit.get("root")
    if isinstance(root, bool):
        return root
    user = _last_field(unit, "User").strip().lower()
    dynamic_user = _last_field(unit, "DynamicUser").strip().lower()
    return user in {"", "root", "0"} and dynamic_user not in {
        "1",
        "yes",
        "true",
        "on",
    }


def _unit_identifiers(unit: dict[str, object]) -> list[str]:
    values: list[str] = []
    for key in ("id", "canonical"):
        value = unit.get(key)
        if isinstance(value, str) and value:
            values.append(value)
    names = unit.get("names")
    if isinstance(names, list):
        values.extend(str(item) for item in names if str(item))
    unit_id = str(unit.get("id") or "")
    if "@" in unit_id:
        template = unit_id.split("@", 1)[0] + "@.service"
        values.append(template)
    return list(dict.fromkeys(values))


def _matches_services(unit: dict[str, object], services: Iterable[str]) -> bool:
    patterns = tuple(services)
    if "*" in patterns:
        return True
    identifiers = _unit_identifiers(unit)
    return any(
        fnmatchcase(identifier, pattern)
        for identifier in identifiers
        for pattern in patterns
    )


def _is_service_excluded(rule: ContentRule, unit: dict[str, object]) -> bool:
    """Apply an exact, package-unit-only exclusion for a content rule."""
    raw = (rule.params or {}).get("excluded_services")
    if not isinstance(raw, list):
        return False
    excluded = {str(item) for item in raw if isinstance(item, str)}
    return any(identifier in excluded for identifier in _unit_identifiers(unit))


def _issue_scope(unit: dict[str, object], field: str) -> str:
    exec_entries = unit.get("exec")
    if isinstance(exec_entries, list):
        for entry in exec_entries:
            if isinstance(entry, dict) and str(entry.get("field") or "") == field:
                scope = entry.get("scope")
                if isinstance(scope, str) and scope:
                    return scope
    if field in {"ExecStart", "ExecStartEx"}:
        return "main"
    if field.startswith("Exec"):
        return "auxiliary"
    return ""


def _issue_path(issue: dict[str, object]) -> str:
    path = issue.get("path")
    if isinstance(path, str) and path:
        return path
    value = issue.get("value")
    if isinstance(value, str) and value.startswith("/"):
        return value
    return ""


def _optional_missing(unit: dict[str, object], issue: dict[str, object]) -> bool:
    if issue.get("kind") != "path_missing":
        return False
    path = _issue_path(issue)
    field = str(issue.get("field") or "")
    refs = unit.get("path_refs")
    if not path or not isinstance(refs, list):
        return False
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if str(ref.get("path") or "") != path:
            continue
        if field and str(ref.get("field") or "") != field:
            continue
        if ref.get("optional") is True:
            return True
    return False


class _UnitResult:
    def __init__(self, rule: ContentRule, unit: dict[str, object]) -> None:
        self.rule = rule
        self.unit = unit
        self.statuses: list[Status] = []
        self.messages: list[str] = []
        self.details: list[dict[str, object]] = []
        self.extra: dict[str, object] = {}
        self.has_relevant_config = False
        self.unassessable_messages: list[str] = []

    def relevant(self) -> None:
        self.has_relevant_config = True

    def unassessable(self, message: str) -> None:
        if message and message not in self.unassessable_messages:
            self.unassessable_messages.append(message)

    def add(
        self,
        status: Status,
        message: str,
        *,
        field: object = "",
        path: object = "",
        issue: object = "",
        owner: object = "",
        group: object = "",
        mode: object = "",
        value: object = "",
    ) -> None:
        if not message:
            return
        self.statuses.append(status)
        if message not in self.messages:
            self.messages.append(message)
        detail: dict[str, object] = {
            "field": str(field or ""),
            "path": str(path or ""),
            "issue": str(issue or message),
        }
        for key, item in (
            ("owner", owner),
            ("group", group),
            ("mode", mode),
            ("value", value),
        ):
            if item not in ("", None):
                detail[key] = str(item)
        if detail not in self.details:
            self.details.append(detail)

    def finish(
        self,
        default_status: Status,
        default_message: str,
    ) -> Finding:
        if self.statuses:
            status = max(self.statuses, key=_status_rank)
            message = "；".join(self.messages)
        elif self.has_relevant_config and self.unassessable_messages:
            status = Status.NOT_APPLICABLE
            message = "；".join(self.unassessable_messages)
        else:
            status = default_status if self.has_relevant_config else Status.NOT_APPLICABLE
            message = default_message
        first = self.details[0] if self.details else {}
        actual: dict[str, object] = {
            "unit": str(self.unit.get("id") or ""),
            "field": first.get("field") or None,
            "path": first.get("path") or None,
            "issue": first.get("issue") or None,
        }
        for key in ("owner", "group", "mode", "value"):
            if first.get(key):
                actual[key] = first[key]
        if len(self.details) > 1:
            actual["issues"] = list(self.details[:30])
        actual.update(self.extra)
        # Add privilege context for gate decision
        actual["root"] = _unit_is_root(self.unit)
        actual["run_user"] = _unit_run_user(self.unit)
        run_group, _ = _unit_run_group(self.unit)
        actual["run_group"] = run_group

        return Finding(
            checker="systemd_service",
            reference=self.rule.reference,
            resource=str(self.unit.get("id") or "systemd 服务"),
            baseline=_baseline_dict(self.rule),
            actual=actual,
            status=status,
            message=message,
        )


def _add_unit_issue(
    result: _UnitResult,
    unit: dict[str, object],
    issue: dict[str, object],
) -> None:
    if _optional_missing(unit, issue):
        return
    kind = str(issue.get("kind") or "unknown")
    value = str(issue.get("value") or "")
    message = str(issue.get("message") or "").strip()
    if not message:
        message = f"{kind}：{value}" if value else f"systemd 配置存在未决问题：{kind}"
    if kind == "path_missing":
        # A missing path cannot be permission-checked.  Treat it as an
        # unassessable item instead of a review action; real issues on the
        # same unit still take precedence in _UnitResult.finish().
        result.unassessable(message)
        return
    result.add(
        Status.NEED_REVIEW,
        message,
        field=issue.get("field", ""),
        path=_issue_path(issue),
        issue=message,
    )


def _mode_value(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value & 0o7777
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 8) & 0o7777
        except ValueError:
            return None
    return None


def _matches_dac_baseline(
    path: str,
    kind: str,
    mode: int,
    owner: str,
    group: str,
    rules: list[BaselineRule],
) -> bool:
    """Return True when a path matches an approved DAC baseline entry.

    systemd resource checks and the DAC sheet sometimes inspect the same
    directory.  If the DAC baseline already approves the observed ownership
    and mode (for example Ubuntu's root:syslog 0775 /var/log), the systemd
    checker must not report the same baseline value as a new write risk.
    """
    for rule in rules:
        if not path_matches(path, rule.patterns):
            continue
        if rule.owner and owner != rule.owner:
            continue
        if rule.group and group != rule.group:
            if not (rule.group_policy == "no_write" and (mode & 0o022) == 0):
                continue
        status = mode_specs_result(mode, kind, rule.modes)
        if status in {Status.PASS, Status.STRICTER}:
            return True
    return False


def _resource_role_scope_matches(
    ref: dict[str, object],
    unit_id: str,
    roles: set[str],
    scopes: set[str],
) -> bool:
    if str(ref.get("unit") or "") != unit_id:
        return False
    if str(ref.get("role") or "") not in roles:
        return False
    ref_scope = str(ref.get("scope") or "")
    return not scopes or not ref_scope or ref_scope in scopes


_SERVICE_OWNED_RESOURCE_ROLES = {
    "directory",
    "read_write_path",
    "working_directory",
} | _EXEC_ROLES


def _unit_run_user(unit: dict[str, object]) -> str:
    user = _last_field(unit, "User").strip()
    if not user or user in {"root", "0"}:
        return "root"
    return user


def _unit_run_group(unit: dict[str, object]) -> tuple[str, bool]:
    group = _last_field(unit, "Group").strip()
    if group:
        return group, True
    user = _unit_run_user(unit)
    return (user if user != "root" else "root"), False


def _is_service_specific_group(unit: dict[str, object], group: str) -> bool:
    if not group or group in {"root", "0"}:
        return False
    run_group, _ = _unit_run_group(unit)
    return group == run_group


def _owner_allowed_for_role(
    unit: dict[str, object],
    role: str,
    owner: str,
    privileged: bool = False,
) -> bool:
    if owner in {"root", "0"}:
        return True
    if privileged:
        return False
    if role not in _SERVICE_OWNED_RESOURCE_ROLES:
        return False
    run_user = _unit_run_user(unit)
    return run_user != "root" and owner == run_user


def _check_resources(
    result: _UnitResult,
    unit: dict[str, object],
    resources: list[dict[str, object]],
    roles: set[str],
    scopes: set[str],
    dac_rules: list[BaselineRule] | None = None,
) -> None:
    unit_id = str(unit.get("id") or "")
    seen_paths: set[str] = set()
    for resource in resources:
        refs = resource.get("refs")
        if not isinstance(refs, list):
            continue
        matching_refs = [
            ref
            for ref in refs
            if isinstance(ref, dict)
            and _resource_role_scope_matches(ref, unit_id, roles, scopes)
        ]
        if not matching_refs:
            continue
        path = str(resource.get("path") or "")
        if not path or path in seen_paths:
            continue
        if path == "/":
            # The root directory is already a first-class DAC baseline item.
            # Checking it here duplicates the same failure for every service
            # that references "/" as an ancestor or as an explicit directive.
            continue
        seen_paths.add(path)
        result.relevant()
        kind = str(resource.get("kind") or "other")
        if kind == "symlink":
            # A symlink's own mode is normally 0777; the target and every
            # ancestor are separately inventoried and checked below.
            continue
        matching_ref = next(
            (
                ref
                for ref in matching_refs
                if str(ref.get("relation") or "") == "self"
            ),
            matching_refs[0],
        )
        field = str(matching_ref.get("field") or "")
        mode = _mode_value(resource.get("mode"))
        if mode is None:
            result.add(
                Status.NEED_REVIEW,
                f"无法解析资源 {path} 的权限位，需人工确认",
                field=field,
                path=path,
            )
            continue
        owner = str(resource.get("owner") or "")
        if dac_rules and _matches_dac_baseline(
            path,
            kind,
            mode,
            owner,
            str(resource.get("group") or ""),
            dac_rules,
        ):
            continue
        ref_roles = {str(ref.get("role") or "") for ref in matching_refs}
        privileged = any(bool(ref.get("privileged")) for ref in matching_refs)
        problems: list[str] = []
        if not owner:
            problems.append("属主信息缺失")
        else:
            rejected_roles = [
                role
                for role in ref_roles
                if not _owner_allowed_for_role(unit, role, owner, privileged)
            ]
            if not ref_roles or rejected_roles:
                run_user = _unit_run_user(unit)
                if privileged and owner == run_user:
                    problems.append(
                        f"属主为 {owner}，但执行项使用特权前缀以 root 运行，路径必须由 root 所有"
                    )
                elif (
                    ref_roles
                    and run_user != "root"
                    and all(role in _SERVICE_OWNED_RESOURCE_ROLES for role in rejected_roles)
                ):
                    problems.append(
                        f"属主为 {owner}，既不是 root，也不是服务运行用户 {run_user}"
                    )
                else:
                    problems.append(f"属主为 {owner}，不是 root")
        mode_text = format(mode, "04o")
        group_name = str(resource.get("group") or "")
        group_writable = bool(mode & 0o020)
        other_writable = bool(mode & 0o002)
        if group_writable and group_name in {"root", "0"}:
            # The root group contains only root (or explicitly added admin)
            # accounts.  Group write therefore does not create an ordinary
            # user -> root path and must not be treated like an unrelated
            # service group.
            group_writable = False
        if group_writable and _is_service_specific_group(unit, group_name):
            result.add(
                Status.NEED_REVIEW,
                f"{path} 权限位 {mode_text} 允许服务专用组 "
                f"{group_name} 写入；需确认组成员范围和服务对该路径的信任边界",
                field=field,
                path=path,
                issue=f"权限位 {mode_text} 允许服务专用组 {group_name} 写入，需确认信任边界",
                owner=owner,
                group=group_name,
                mode=mode_text,
            )
            group_writable = False
        if group_writable and other_writable:
            problems.append(f"权限位 {mode_text} 允许属组和其他用户写入")
        elif group_writable:
            problems.append(f"权限位 {mode_text} 允许属组写入")
        elif other_writable:
            problems.append(f"权限位 {mode_text} 允许其他用户写入")
        if problems:
            issue = "，".join(problems)
            result.add(
                Status.FAIL,
                f"{path} {issue}",
                field=field,
                path=path,
                issue=issue,
                owner=owner,
                group=group_name,
                mode=mode_text,
            )


def _exec_issues_for_scope(
    result: _UnitResult,
    unit: dict[str, object],
    scope: str,
) -> None:
    issues = unit.get("issues")
    if not isinstance(issues, list):
        return
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        kind = str(issue.get("kind") or "")
        if kind in _SHELL_ISSUE_KINDS:
            # Dynamic shell/script findings belong exclusively to systemd-0003.
            # Keeping them here would duplicate the same issue under the
            # execution-path permission rules (systemd-0001/0002).
            continue
        field = str(issue.get("field") or "")
        if not field.startswith("Exec"):
            continue
        if _issue_scope(unit, field) != scope:
            continue
        _add_unit_issue(result, unit, issue)


def _check_exec_target(
    rule: ContentRule,
    unit: dict[str, object],
    resources: list[dict[str, object]],
) -> Finding:
    result = _UnitResult(rule, unit)
    exec_entries = unit.get("exec")
    if isinstance(exec_entries, list) and any(
        isinstance(entry, dict) and entry.get("scope") == "main"
        for entry in exec_entries
    ):
        result.relevant()
    _exec_issues_for_scope(result, unit, "main")
    _check_resources(result, unit, resources, _EXEC_ROLES, {"main"})
    return result.finish(
        Status.PASS,
        "未发现主执行目标、解释器或脚本的权限风险。",
    )


def _check_auxiliary_exec(
    rule: ContentRule,
    unit: dict[str, object],
    resources: list[dict[str, object]],
    dac_rules: list[BaselineRule] | None = None,
) -> Finding:
    result = _UnitResult(rule, unit)
    exec_entries = unit.get("exec")
    if isinstance(exec_entries, list) and any(
        isinstance(entry, dict) and entry.get("scope") == "auxiliary"
        for entry in exec_entries
    ):
        result.relevant()
    _exec_issues_for_scope(result, unit, "auxiliary")

    issues = unit.get("issues")
    if isinstance(issues, list):
        for issue in issues:
            if not isinstance(issue, dict):
                continue
            if str(issue.get("role") or "") == "environment_file":
                result.relevant()
                _add_unit_issue(result, unit, issue)

    _check_resources(
        result,
        unit,
        resources,
        _EXEC_ROLES,
        {"auxiliary"},
        dac_rules=dac_rules,
    )
    _check_resources(
        result,
        unit,
        resources,
        {"environment_file"},
        {"environment"},
        dac_rules=dac_rules,
    )
    return result.finish(
        Status.PASS,
        "未发现辅助执行项或环境文件的权限风险。",
    )


def _check_shell_interpolation(
    rule: ContentRule,
    unit: dict[str, object],
) -> Finding:
    result = _UnitResult(rule, unit)
    exec_entries = unit.get("exec")
    if isinstance(exec_entries, list) and exec_entries:
        result.relevant()
    issues = unit.get("issues")
    if isinstance(issues, list):
        for issue in issues:
            if not isinstance(issue, dict):
                continue
            if str(issue.get("kind") or "") not in _SHELL_ISSUE_KINDS:
                continue
            result.relevant()
            _add_unit_issue(result, unit, issue)
    return result.finish(
        Status.PASS,
        "未发现 shell -c 动态插值、动态脚本或动态解释器。",
    )


def _check_environment(
    rule: ContentRule,
    unit: dict[str, object],
    resources: list[dict[str, object]],
    dac_rules: list[BaselineRule] | None = None,
) -> Finding:
    result = _UnitResult(rule, unit)
    issues = unit.get("issues")
    if isinstance(issues, list):
        for issue in issues:
            if not isinstance(issue, dict):
                continue
            if str(issue.get("role") or "") not in _ENVIRONMENT_ISSUE_ROLES:
                continue
            result.relevant()
            _add_unit_issue(result, unit, issue)
    _check_resources(
        result,
        unit,
        resources,
        {"environment_file", "working_directory"},
        {"environment"},
        dac_rules=dac_rules,
    )
    return result.finish(
        Status.PASS,
        "未发现环境文件、工作目录或文件系统视图的风险。",
    )


def _check_directories_umask(
    rule: ContentRule,
    unit: dict[str, object],
    resources: list[dict[str, object]],
    dac_rules: list[BaselineRule] | None = None,
) -> Finding:
    result = _UnitResult(rule, unit)
    issues = unit.get("issues")
    if isinstance(issues, list):
        for issue in issues:
            if not isinstance(issue, dict):
                continue
            role = str(issue.get("role") or "")
            if role == "umask":
                continue
            if role not in _DIRECTORY_ISSUE_ROLES:
                continue
            result.relevant()
            _add_unit_issue(result, unit, issue)
    _check_resources(
        result,
        unit,
        resources,
        {"directory", "read_write_path"},
        {"directories_umask"},
        dac_rules=dac_rules,
    )

    umask = _last_field(unit, "UMask")
    if umask:
        result.relevant()
        mode = _mode_value(umask)
        if mode is None:
            result.add(
                Status.NEED_REVIEW,
                f"UMask 无法解析为八进制值：{umask}",
                field="UMask",
                issue="无法解析为八进制值",
                value=umask,
            )
        else:
            result.extra["umask"] = format(mode, "04o")
            if (mode & 0o022) != 0o022:
                result.add(
                    Status.FAIL,
                    f"UMask {umask} 未同时屏蔽属组和其他用户的写权限",
                    field="UMask",
                    issue="未同时屏蔽属组和其他用户的写权限",
                    value=format(mode, "04o"),
                )
    else:
        result.relevant()
        result.extra["umask"] = "0022"
    return result.finish(
        Status.PASS,
        "目录、可写路径和 UMask 未发现权限风险。",
    )


def _parse_capabilities(unit: dict[str, object]) -> list[str]:
    fields = unit.get("fields")
    if not isinstance(fields, dict):
        return []
    values = fields.get("AmbientCapabilities")
    if not isinstance(values, list):
        return []
    capabilities: list[str] = []
    for value in values:
        for token in re.split(r"[\s,]+", str(value).strip()):
            capability = token.lower().lstrip("+-~")
            if capability and capability not in capabilities:
                capabilities.append(capability)
    return capabilities


def _check_identity_capabilities(rule: ContentRule, unit: dict[str, object]) -> Finding:
    result = _UnitResult(rule, unit)
    result.relevant()
    capabilities = _parse_capabilities(unit)
    result.extra.update(
        {
            "user": _last_field(unit, "User", "root") or "root",
            "group": _last_field(unit, "Group", "root") or "root",
            "dynamic_user": _last_field(unit, "DynamicUser") or "no",
            "capabilities": capabilities,
        }
    )
    if not _unit_is_root(unit):
        high_risk = [
            item for item in capabilities if item in _HIGH_RISK_CAPABILITIES
        ]
        if high_risk:
            result.add(
                Status.NEED_REVIEW,
                "AmbientCapabilities 含高风险能力，需确认必要性："
                + ", ".join(high_risk),
                field="AmbientCapabilities",
                issue="含高风险能力，需确认必要性",
                value=", ".join(capabilities),
            )
        elif capabilities:
            result.add(
                Status.NEED_REVIEW,
                "AmbientCapabilities 含非白名单能力，需确认必要性："
                + ", ".join(capabilities),
                field="AmbientCapabilities",
                issue="含非白名单能力，需确认必要性",
                value=", ".join(capabilities),
            )
    return result.finish(
        Status.PASS,
        "运行身份和 AmbientCapabilities 未发现高风险配置。",
    )


def _is_template_unit(unit: dict[str, object]) -> bool:
    if unit.get("template") is True:
        return True
    return str(unit.get("id") or "").endswith("@.service")


_EXPOSED_ROOT_UNIT_STATES = frozenset(
    {"active", "enabled_not_running", "generated"}
)


def _unit_exposure(unit: dict[str, object]) -> str:
    active_state = str(unit.get("active_state") or "").strip().lower()
    unit_file_state = str(unit.get("unit_file_state") or "").strip().lower()
    if active_state in {"active", "activating", "reloading", "deactivating"}:
        return "active"
    if unit_file_state.startswith("enabled"):
        return "enabled_not_running"
    if unit_file_state.startswith("generated"):
        return "generated"
    return "installed_not_running"


_EXPOSURE_ORDER = {
    "active": 0,
    "enabled_not_running": 1,
    "generated": 2,
}


def _root_unit_detail(unit: dict[str, object]) -> dict[str, object]:
    return {
        "unit": str(unit.get("id") or ""),
        "exposure": _unit_exposure(unit),
        "active_state": str(unit.get("active_state") or ""),
        "sub_state": str(unit.get("sub_state") or ""),
        "unit_file_state": str(unit.get("unit_file_state") or ""),
    }


def _check_root_whitelist(
    rule: ContentRule,
    units: list[dict[str, object]],
) -> list[Finding]:
    findings: list[Finding] = []
    root_units = [
        unit
        for unit in units
        if not unit.get("masked")
        and not _is_template_unit(unit)
        and _unit_is_root(unit)
        and _unit_exposure(unit) in _EXPOSED_ROOT_UNIT_STATES
    ]
    if not root_units:
        actual = {
            "unit": None,
            "field": None,
            "path": None,
            "issue": "未发现实际暴露的 root 服务",
        }
        findings.append(
            Finding(
                checker="systemd_service",
                reference=rule.reference,
                resource="root systemd 服务",
                baseline=_baseline_dict(rule),
                actual=actual,
                status=Status.NOT_APPLICABLE,
                message="未发现实际暴露的 root systemd 服务。",
            )
        )
        return findings

    approved_units: list[dict[str, object]] = []
    unapproved_units: list[dict[str, object]] = []
    for unit in root_units:
        if _matches_services(unit, rule.services):
            approved_units.append(unit)
        else:
            unapproved_units.append(unit)

    for unit in approved_units:
        result = _UnitResult(rule, unit)
        result.relevant()
        detail = _root_unit_detail(unit)
        result.extra.update(
            {
                "active_state": detail["active_state"],
                "sub_state": detail["sub_state"],
                "unit_file_state": detail["unit_file_state"],
                "exposure": detail["exposure"],
            }
        )
        findings.append(
            result.finish(
                Status.PASS,
                "root 服务在 systemd 服务审批白名单内。",
            )
        )

    if unapproved_units:
        unapproved_units.sort(
            key=lambda unit: (
                _EXPOSURE_ORDER.get(_unit_exposure(unit), 99),
                str(unit.get("id") or ""),
            )
        )
        exposure_counts: dict[str, int] = {}
        for unit in unapproved_units:
            exposure = _unit_exposure(unit)
            exposure_counts[exposure] = exposure_counts.get(exposure, 0) + 1
        details = [_root_unit_detail(unit) for unit in unapproved_units[:30]]
        total = len(unapproved_units)
        message = f"发现 {total} 个未列入 systemd 服务审批白名单的 root 服务，需确认来源和用途。"
        if exposure_counts.get("active"):
            message += f"其中 {exposure_counts['active']} 个当前处于运行状态。"
        findings.append(
            Finding(
                checker="systemd_service",
                reference=rule.reference,
                resource="未审批的 root systemd 服务",
                baseline=_baseline_dict(rule),
                actual={
                    "unit": None,
                    "field": None,
                    "path": None,
                    "issue": f"{total} 个 root 服务未列入白名单",
                    "root_service_count": len(root_units),
                    "approved_count": len(approved_units),
                    "unapproved_count": total,
                    "exposure_counts": exposure_counts,
                    "unapproved_services": details,
                    "unapproved_total": total,
                    "truncated": total > len(details),
                },
                status=Status.NEED_REVIEW,
                message=message,
            )
        )
    return findings


def _check_rule_for_unit(
    rule: ContentRule,
    unit: dict[str, object],
    resources: list[dict[str, object]],
    dac_rules: list[BaselineRule] | None = None,
) -> Finding:
    if rule.check == "exec_target":
        return _check_exec_target(rule, unit, resources)
    if rule.check == "auxiliary_exec":
        return _check_auxiliary_exec(rule, unit, resources, dac_rules)
    if rule.check == "shell_interpolation":
        return _check_shell_interpolation(rule, unit)
    if rule.check == "environment":
        return _check_environment(rule, unit, resources, dac_rules)
    if rule.check == "directories_umask":
        return _check_directories_umask(rule, unit, resources, dac_rules)
    if rule.check == "identity_capabilities":
        return _check_identity_capabilities(rule, unit)
    raise ValueError(f"unsupported systemd content check: {rule.check}")


def _not_applicable_finding(
    rule: ContentRule,
    message: str,
    *,
    extra: dict[str, object] | None = None,
) -> Finding:
    actual: dict[str, object] = {
        "unit": None,
        "field": None,
        "path": None,
        "issue": message,
    }
    if extra:
        actual.update(extra)
    return Finding(
        checker="systemd_service",
        reference=rule.reference,
        resource="systemd 服务",
        baseline=_baseline_dict(rule),
        actual=actual,
        status=Status.NOT_APPLICABLE,
        message=message,
    )


def _error_findings(
    errors: list[dict[str, str]],
    rules: list[ContentRule],
) -> list[Finding]:
    reference = rules[0].reference if rules else "common"
    findings: list[Finding] = []
    for error in errors:
        unit = error.get("unit", "")
        message = error.get("message", "") or "systemd 采集失败但未提供错误详情。"
        findings.append(
            Finding(
                checker="systemd_service",
                reference=reference,
                resource=unit or "systemd 服务配置采集",
                baseline={},
                actual={
                    "unit": unit or None,
                    "field": error.get("field") or None,
                    "path": error.get("path") or None,
                    "issue": message,
                    "kind": error.get("kind") or "inventory",
                    "role": error.get("role") or None,
                },
                status=Status.COLLECT_ERROR,
                message=f"systemd 采集错误：{message}",
            )
        )
    return findings


def _merge_issue_details(
    existing: dict[str, object],
    incoming: dict[str, object],
) -> list[dict[str, object]]:
    merged: list[dict[str, object]] = []
    for value in (existing.get("issues"), incoming.get("issues")):
        if isinstance(value, list):
            merged.extend(item for item in value if isinstance(item, dict))
    if not merged and incoming.get("issue"):
        merged.append(
            {
                "field": incoming.get("field") or "",
                "path": incoming.get("path") or "",
                "issue": incoming.get("issue"),
            }
        )
    unique: list[dict[str, object]] = []
    for item in merged:
        if item not in unique:
            unique.append(item)
    return unique


def _deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    result: list[Finding] = []
    indexes: dict[tuple[str, str], int] = {}
    for finding in findings:
        check = str(finding.baseline.get("check") or "")
        unit = str(finding.actual.get("unit") or "")
        if finding.status is Status.COLLECT_ERROR or not check or not unit:
            result.append(finding)
            continue
        key = (unit, check)
        if key not in indexes:
            indexes[key] = len(result)
            result.append(finding)
            continue
        index = indexes[key]
        previous = result[index]
        status = (
            finding.status
            if _status_rank(finding.status) > _status_rank(previous.status)
            else previous.status
        )
        message = previous.message
        if finding.message and finding.message not in message:
            message = f"{message}；{finding.message}" if message else finding.message
        actual = dict(previous.actual)
        details = _merge_issue_details(previous.actual, finding.actual)
        if details:
            actual["issues"] = details
            actual["issue"] = actual.get("issue") or details[0].get("issue")
            actual["field"] = actual.get("field") or details[0].get("field")
            actual["path"] = actual.get("path") or details[0].get("path")
        result[index] = Finding(
            checker=previous.checker,
            reference=previous.reference,
            resource=previous.resource,
            baseline=previous.baseline,
            actual=actual,
            status=status,
            message=message,
            evidence=previous.evidence,
        )
    return result


def check_systemd_service(
    content_rules: list[ContentRule],
    inventory: dict[str, object],
    dac_rules: list[BaselineRule] | None = None,
) -> list[Finding]:
    """Check systemd service facts against JSON content rules.

    The collector emits facts, not baseline decisions.  This checker therefore
    keeps all rule outcomes and collection failures in the normal Finding model
    so JSON and HTML reports require no special case.
    """
    rules = [
        rule
        for rule in content_rules
        if rule.checker == "systemd_service"
    ]
    units, resources, errors = _normalize_inventory(inventory)
    findings = _error_findings(errors, rules)

    for rule in rules:
        if rule.check == "root_service_whitelist":
            findings.extend(_check_root_whitelist(rule, units))
            continue

        matching_units = [
            unit
            for unit in units
            if not unit.get("masked") and _matches_services(unit, rule.services)
        ]
        applicable_units = [
            unit for unit in matching_units if not _is_service_excluded(rule, unit)
        ]
        if not applicable_units:
            message = "未采集到适用于该 systemd 检查项的服务。"
            if matching_units:
                message = "命中的服务均为已排除的发行版静态 unit。"
            findings.append(
                _not_applicable_finding(
                    rule,
                    message,
                    extra={
                        "applicable_units": 0,
                        "excluded_units": len(matching_units),
                    },
                )
            )
            continue
        checked = [
            _check_rule_for_unit(rule, unit, resources, dac_rules)
            for unit in applicable_units
        ]
        meaningful = [
            finding
            for finding in checked
            if finding.status is not Status.NOT_APPLICABLE
        ]
        if meaningful:
            findings.extend(meaningful)
            continue
        findings.append(
            _not_applicable_finding(
                rule,
                "适用于该检查项的服务中未发现可静态判定的配置项。",
                extra={
                    "applicable_units": len(applicable_units),
                    "not_applicable_units": len(checked),
                },
            )
        )

    return _deduplicate_findings(findings)
