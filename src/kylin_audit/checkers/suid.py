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
                    reference="baseline",
                    resource=resource.path,
                    baseline={},
                    actual=actual_dict(resource),
                    status=Status.FAIL,
                    message="Resource with SUID/SGID is not in the whitelist.",
                )
            )
            continue
        rule = candidates[0]
        expected_spec = next((spec for spec in rule.modes if spec.kind in {"any", "file"}), None)
        if expected_spec is None:
            status = Status.NEED_REVIEW
            message = "Whitelist entry does not contain a usable mode."
        else:
            expected_mode = expected_spec.mode
            actual_mode = resource.mode
            if _special_bits(actual_mode) != _special_bits(expected_mode):
                status = Status.FAIL
                message = "SUID/SGID bits do not match the whitelist."
            else:
                status = mode_result(actual_mode, expected_mode)
                if status is Status.PASS:
                    message = "Resource matches the SUID/SGID whitelist."
                elif status is Status.STRICTER:
                    message = "Resource access bits are stricter than the whitelist."
                else:
                    message = "Resource access bits are more permissive than the whitelist."
        if rule.owner and resource.owner != rule.owner:
            status = Status.FAIL
            message = "Owner does not match the whitelist."
        if rule.group and resource.group != rule.group:
            status = Status.FAIL
            message = "Group does not match the whitelist."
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
