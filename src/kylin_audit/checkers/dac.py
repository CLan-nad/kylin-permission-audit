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
                    message="No matching resource was found on the target system.",
                )
            )
            continue
        for path in sorted(matched_paths):
            resource = actual_by_path[path]
            status = mode_specs_result(resource.mode, resource.kind, rule.modes)
            if status is Status.NEED_REVIEW:
                status = Status.NEED_REVIEW
                message = "Baseline mode does not clearly apply to this file type."
            else:
                if status is Status.PASS:
                    message = "Resource matches the baseline."
                elif status is Status.STRICTER:
                    message = "Resource is more restrictive than the baseline."
                else:
                    message = "Resource is more permissive than the baseline."
            if rule.owner and resource.owner != rule.owner:
                status = Status.FAIL
                message = "Owner does not match the baseline."
            if rule.group and resource.group != rule.group:
                status = Status.FAIL
                message = "Group does not match the baseline."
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
