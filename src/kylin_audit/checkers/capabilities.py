from __future__ import annotations

from kylin_audit.checkers.utils import actual_dict, baseline_dict, path_matches
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


def check_capabilities(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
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
                    reference="baseline",
                    resource=resource.path,
                    baseline={},
                    actual=actual_dict(resource),
                    status=Status.FAIL,
                    message="Resource with capabilities is not in the whitelist.",
                )
            )
            continue
        rule = candidates[0]
        expected = set(rule.capabilities)
        actual = set(resource.capabilities)
        if not expected:
            status = Status.NEED_REVIEW
            message = "Whitelist entry does not contain parsed capabilities."
        elif actual == expected:
            status = Status.PASS
            message = "Resource capabilities match the whitelist."
        elif actual - expected:
            status = Status.FAIL
            message = "Resource has capabilities outside the whitelist."
        else:
            status = Status.STRICTER
            message = "Resource has fewer capabilities than the whitelist."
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
