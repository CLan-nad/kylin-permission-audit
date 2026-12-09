from __future__ import annotations

import posixpath

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
    extra_bits_owner_only,
    join_messages,
    mode_specs_result,
    path_matches,
)
from kylin_audit.models import ActualResource, BaselineRule, Finding, ManagedTarget, Status


def _resolved_target(path: str, target: str | None) -> str | None:
    if not target:
        return None
    if target.startswith("/"):
        return posixpath.normpath(target)
    return posixpath.normpath(posixpath.join(posixpath.dirname(path), target))


def _is_masked_systemd_unit(path: str, target: str | None) -> bool:
    resolved = _resolved_target(path, target)
    if resolved != "/dev/null":
        return False
    return path.startswith(
        ("/etc/systemd/", "/usr/lib/systemd/", "/lib/systemd/", "/run/systemd/")
    )


def _link_target_checked_by_rule(
    path: str,
    resource: ActualResource,
    actual_by_path: dict[str, ActualResource],
    rule: BaselineRule,
) -> bool:
    """Return True when a link alias repeats a target checked by the same rule."""
    current_path = path
    current = resource
    seen = {path}
    while current.target:
        resolved = _resolved_target(current_path, current.target)
        if not resolved or resolved in seen:
            return False
        target_resource = actual_by_path.get(resolved)
        if target_resource is None:
            return False
        seen.add(resolved)
        current_path = resolved
        current = target_resource
    return current_path != path and path_matches(current_path, rule.patterns)


def _is_shared_object(path: str) -> bool:
    name = posixpath.basename(path)
    return name.endswith(".so") or ".so." in name


def _managed_target(
    rule: BaselineRule,
    path: str,
    target: str | None,
) -> ManagedTarget | None:
    resolved = _resolved_target(path, target)
    if resolved is None:
        return None
    return next(
        (
            candidate
            for candidate in rule.managed_targets
            if posixpath.normpath(candidate.path) == resolved
        ),
        None,
    )


def _only_root_group_write(
    resource: ActualResource,
    expected_group: str | None,
    rule: BaselineRule,
) -> bool:
    """Return True when the only extra permission is write for group root.

    Members of group root are already root-equivalent.  A group-write bit on a
    root:root file therefore does not create a new path for an ordinary local
    user when all other permission bits still satisfy the baseline.
    """
    if expected_group != "root" or resource.group != "root":
        return False
    if not (resource.mode & 0o020) or (resource.mode & 0o002):
        return False
    return (
        mode_specs_result(
            resource.mode & ~0o020,
            resource.kind,
            rule.modes,
            allow_file_extra_exec=True,
        )
        is Status.PASS
    )


def check_dac(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
) -> list[Finding]:
    findings: list[Finding] = []
    actual_by_path = {resource.path: resource for resource in actual_resources}
    for rule in rules:
        matched_paths = {
            path
            for path, resource in actual_by_path.items()
            if path_matches(path, rule.patterns)
        }
        if not matched_paths:
            findings.append(
                Finding(
                    checker="dac",
                    reference=rule.reference,
                    resource=";".join(rule.patterns),
                    baseline=baseline_dict(rule),
                    actual={},
                    status=Status.NOT_APPLICABLE,
                    message="目标系统未匹配到该基线资源。",
                )
            )
            continue
        for path in sorted(matched_paths):
            resource = actual_by_path[path]
            if _link_target_checked_by_rule(
                path, resource, actual_by_path, rule
            ):
                # The followed target is inventoried and checked by this same
                # rule.  Reporting every versioned-library alias separately
                # duplicates one underlying permission defect.
                continue
            messages: list[str] = []
            managed_target = _managed_target(rule, path, resource.target)
            expected_owner = managed_target.owner if managed_target else rule.owner
            expected_group = managed_target.group if managed_target else rule.group
            group_policy = "exact" if managed_target else rule.group_policy
            if _is_masked_systemd_unit(path, resource.target):
                status = Status.PASS
                messages.append("符号链接指向 /dev/null，视为已屏蔽系统单元。")
            elif resource.kind == "symlink":
                status = Status.NOT_APPLICABLE
                if resource.target:
                    messages.append(
                        f"悬空符号链接，目标 {resource.target} 不存在或无法解析，跳过权限判定。"
                    )
                else:
                    messages.append("悬空符号链接，目标不存在，跳过权限判定。")
            else:
                status = mode_specs_result(
                    resource.mode,
                    resource.kind,
                    rule.modes,
                    allow_file_extra_exec=True,
                )
                if status is Status.NOT_APPLICABLE:
                    messages.append("基线未设置该文件类型的权限位，跳过权限位判定。")
                elif status is Status.PASS:
                    messages.append("符合基线。")
                elif status is Status.STRICTER:
                    messages.append("权限位比基线更严格。")
                elif _only_root_group_write(resource, expected_group, rule):
                    status = Status.PASS
                    messages.append("仅 root 属组拥有写权限，不构成普通用户新增写路径。")
                elif (
                    resource.owner == "root"
                    and (not expected_owner or expected_owner == "root")
                    and any(
                        extra_bits_owner_only(resource.mode, spec.mode)
                        for spec in rule.modes
                        if spec.kind in {"any", resource.kind}
                    )
                ):
                    status = Status.PASS
                    messages.append("仅属主 root 多出权限位，不构成普通用户访问路径。")
                else:
                    messages.append("权限位比基线宽松。")
                if expected_owner and resource.owner != expected_owner:
                    status = Status.FAIL
                    messages.append("属主不符合基线。")
                if expected_group and resource.group != expected_group:
                    if group_policy == "no_write" and (resource.mode & 0o022) == 0:
                        messages.append("属组不同于基线，但属组和其他用户均不可写。")
                    elif (
                        (resource.mode & 0o070) == 0
                        and status in {Status.PASS, Status.STRICTER}
                    ):
                        messages.append("属组不同于基线，但属组无任何权限。")
                    else:
                        status = Status.FAIL
                        if group_policy == "no_write":
                            messages.append(
                                "属组不同于默认值，且非属主用户仍具有写权限，不符合基线。"
                            )
                        else:
                            messages.append("属组不符合基线。")
            if status is Status.FAIL:
                messages = [message for message in messages if message != "符合基线。"]
                if _is_shared_object(path):
                    status = Status.NEED_REVIEW
                    messages.append(
                        "共享库可能被特权进程加载，实际加载关系未确认，按潜在风险处理。"
                    )
            findings.append(
                Finding(
                    checker="dac",
                    reference=rule.reference,
                    resource=path,
                    baseline=baseline_dict(rule),
                    actual=actual_dict(resource),
                    status=status,
                    message=join_messages(messages),
                )
            )
    return findings
