from __future__ import annotations

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
    join_messages,
    path_matches,
)
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


_HIGH_RISK_CAPABILITIES = {
    "cap_dac_override",
    "cap_sys_rawio",
    "cap_sys_admin",
    "cap_sys_ptrace",
    "cap_sys_module",
}


def _capability_names(capabilities: tuple[str, ...]) -> set[str]:
    return {capability.split("+", 1)[0] for capability in capabilities}


_CANDIDATE_PRIORITY = {
    Status.PASS: 4,
    Status.STRICTER: 3,
    Status.NEED_REVIEW: 2,
    Status.FAIL: 1,
}


def _evaluate_candidate(
    resource: ActualResource,
    rule: BaselineRule,
) -> tuple[Status, list[str]]:
    expected = _capability_names(rule.capabilities)
    actual = _capability_names(resource.capabilities)
    messages: list[str] = []
    if not expected:
        status = Status.NEED_REVIEW
        messages.append("白名单条目缺少可解析的权能。")
    elif actual == expected:
        status = Status.PASS
        messages.append("权能符合白名单。")
    elif actual - expected:
        status = Status.FAIL
        messages.append(
            "存在白名单外的权能：" + ", ".join(sorted(actual - expected)) + "。"
        )
    else:
        status = Status.STRICTER
        messages.append("权能少于白名单。")
    if rule.owner and resource.owner != rule.owner:
        status = Status.FAIL
        messages.append("属主不符合白名单。")
    if rule.group and resource.group != rule.group:
        status = Status.FAIL
        messages.append("属组不符合白名单。")
    if status is Status.FAIL:
        messages = [message for message in messages if message != "权能符合白名单。"]
    return status, messages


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
            actual_names = _capability_names(resource.capabilities)
            high_risk = sorted(actual_names & _HIGH_RISK_CAPABILITIES)
            actual = actual_dict(resource)
            if high_risk:
                actual["review_priority"] = "high"
                message = (
                    "【高优先级】文件权能不在白名单内且包含高风险权能："
                    + ", ".join(high_risk)
                    + "，需确认来源。"
                )
            else:
                message = (
                    "文件权能不在白名单内，需确认来源：发行版差异、镜像层或自研组件。"
                )
            findings.append(
                Finding(
                    checker="capabilities",
                    reference=reference,
                    resource=resource.path,
                    baseline={},
                    actual=actual,
                    status=Status.NEED_REVIEW,
                    message=message,
                )
            )
            continue
        evaluated = [
            (index, rule, *_evaluate_candidate(resource, rule))
            for index, rule in enumerate(candidates)
        ]
        # Evaluate every distribution candidate instead of letting the first
        # matching path hide a valid Ubuntu or CentOS whitelist entry.
        _, rule, status, messages = max(
            evaluated,
            key=lambda item: (
                _CANDIDATE_PRIORITY.get(item[2], 0),
                item[1].reference == reference,
                -item[0],
            ),
        )
        findings.append(
            Finding(
                checker="capabilities",
                reference=rule.reference,
                resource=resource.path,
                baseline=baseline_dict(rule),
                actual=actual_dict(resource),
                status=status,
                message=join_messages(messages),
            )
        )
    return findings
