from __future__ import annotations

import posixpath

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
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
                else:
                    messages.append("权限位比基线宽松。")
                if expected_owner and resource.owner != expected_owner:
                    status = Status.FAIL
                    messages.append("属主不符合基线。")
                if expected_group and resource.group != expected_group:
                    if group_policy == "no_write" and (resource.mode & 0o022) == 0:
                        messages.append("属组不同于默认值，但非属主用户不具有写权限。")
                        if status is Status.PASS:
                            status = Status.STRICTER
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
