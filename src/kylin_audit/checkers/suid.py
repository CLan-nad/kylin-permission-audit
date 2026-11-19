from __future__ import annotations

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
    mode_result,
    path_matches,
)
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


def _special_bits(mode: int) -> int:
    return mode & 0o7000


def check_suid(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
    reference: str,
) -> list[Finding]:
    findings: list[Finding] = []
    for resource in actual_resources:
        candidates = [
            rule
            for rule in rules
            if path_matches(resource.path, rule.patterns)
        ]
        if not candidates:
            findings.append(
                Finding(
                    checker="suid_sgid",
                    reference=reference,
                    resource=resource.path,
                    baseline={},
                    actual=actual_dict(resource),
                    status=Status.FAIL,
                    message="存在 SUID/SGID 位，但不在白名单内。",
                )
            )
            continue
        rule = candidates[0]
        expected_spec = next((spec for spec in rule.modes if spec.kind in {"any", "file"}), None)
        if expected_spec is None:
            status = Status.NEED_REVIEW
            message = "白名单条目缺少可用的权限位。"
        else:
            expected_mode = expected_spec.mode
            actual_mode = resource.mode
            if _special_bits(actual_mode) != _special_bits(expected_mode):
                status = Status.FAIL
                message = "SUID/SGID 位与白名单不一致。"
            else:
                status = mode_result(actual_mode, expected_mode)
                if status is Status.PASS:
                    message = "符合 SUID/SGID 白名单。"
                elif status is Status.STRICTER:
                    message = "访问位比白名单更严格。"
                else:
                    message = "访问位比白名单宽松。"
        if rule.owner and resource.owner != rule.owner:
            status = Status.FAIL
            message = "属主不符合白名单。"
        if rule.group and resource.group != rule.group:
            status = Status.FAIL
            message = "属组不符合白名单。"
        findings.append(
            Finding(
                checker="suid_sgid",
                reference=rule.reference,
                resource=resource.path,
                baseline=baseline_dict(rule),
                actual=actual_dict(resource),
                status=status,
                message=message,
            )
        )
    return findings
