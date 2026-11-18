from __future__ import annotations

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
    mode_specs_result,
    path_matches,
)
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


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
            status = mode_specs_result(resource.mode, resource.kind, rule.modes)
            if status is Status.NEED_REVIEW:
                status = Status.NEED_REVIEW
                if resource.kind == "symlink":
                    message = "悬空符号链接，目标不存在，需人工确认。"
                else:
                    message = "基线权限位不适用于该文件类型。"
            else:
                if status is Status.PASS:
                    message = "符合基线。"
                elif status is Status.STRICTER:
                    message = "权限位比基线更严格。"
                else:
                    message = "权限位比基线宽松。"
            if rule.owner and resource.owner != rule.owner:
                status = Status.FAIL
                message = "属主不符合基线。"
            if rule.group and resource.group != rule.group:
                status = Status.FAIL
                message = "属组不符合基线。"
            findings.append(
                Finding(
                    checker="dac",
                    reference=rule.reference,
                    resource=path,
                    baseline=baseline_dict(rule),
                    actual=actual_dict(resource),
                    status=status,
                    message=message,
                )
            )
    return findings
