from __future__ import annotations

from kylin_audit.checkers.utils import actual_dict, baseline_dict, path_matches
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


def check_capabilities(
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
                    checker="capabilities",
                    reference=reference,
                    resource=resource.path,
                    baseline={},
                    actual=actual_dict(resource),
                    status=Status.FAIL,
                    message="存在文件权能，但不在白名单内。",
                )
            )
            continue
        rule = candidates[0]
        expected = set(rule.capabilities)
        actual = set(resource.capabilities)
        if not expected:
            status = Status.NEED_REVIEW
            message = "白名单条目缺少可解析的权能。"
        elif actual == expected:
            status = Status.PASS
            message = "权能符合白名单。"
        elif actual - expected:
            status = Status.FAIL
            message = "存在白名单外的权能。"
        else:
            status = Status.STRICTER
            message = "权能少于白名单。"
        findings.append(
            Finding(
                checker="capabilities",
                reference=rule.reference,
                resource=resource.path,
                baseline=baseline_dict(rule),
                actual=actual_dict(resource),
                status=status,
                message=message,
            )
        )
    return findings
