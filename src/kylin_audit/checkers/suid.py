from __future__ import annotations

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
    extra_bits_owner_only,
    join_messages,
    mode_specs_result,
    path_matches,
)
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


def _special_bits(mode: int) -> int:
    return mode & 0o7000


# Debian/Ubuntu name the ssh-agent group `_ssh`; Kylin and Red Hat
# derivatives use `ssh`.  Both refer to the same package-private group.
_GROUP_ALIASES = {
    ("/usr/bin/ssh-agent", "ssh"): frozenset({"ssh", "_ssh"}),
}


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
    messages: list[str] = []
    mode_specs = tuple(
        spec for spec in rule.modes if spec.kind in {"any", "file"}
    )
    if not mode_specs:
        status = Status.NEED_REVIEW
        messages.append("白名单条目缺少可用的权限位。")
    else:
        actual_mode = resource.mode
        if any(
            _special_bits(actual_mode) == _special_bits(spec.mode)
            for spec in mode_specs
        ):
            status = mode_specs_result(actual_mode, "file", mode_specs)
            if status is Status.PASS:
                messages.append("符合 SUID/SGID 白名单。")
            elif status is Status.STRICTER:
                messages.append("访问位比白名单更严格。")
            elif (
                resource.owner == "root"
                and (not rule.owner or rule.owner == "root")
                and any(
                    extra_bits_owner_only(resource.mode, spec.mode)
                    for spec in mode_specs
                )
            ):
                status = Status.PASS
                messages.append("仅属主 root 多出权限位，不构成普通用户提权路径。")
            else:
                messages.append("访问位比白名单宽松。")
        else:
            status = Status.FAIL
            messages.append("SUID/SGID 位与白名单不一致。")
    if rule.owner and resource.owner != rule.owner:
        status = Status.FAIL
        messages.append("属主不符合白名单。")
    if rule.group and resource.group != rule.group:
        allowed_groups = _GROUP_ALIASES.get((resource.path, rule.group))
        if allowed_groups is None or resource.group not in allowed_groups:
            status = Status.FAIL
            messages.append("属组不符合白名单。")
    if status is Status.FAIL:
        messages = [message for message in messages if message != "符合 SUID/SGID 白名单。"]
    return status, messages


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
                    status=Status.NEED_REVIEW,
                    message=(
                        "SUID/SGID 资源不在白名单内，需确认来源：发行版差异、"
                        "镜像层或自研组件。"
                    ),
                )
            )
            continue
        evaluated = [
            (index, rule, *_evaluate_candidate(resource, rule))
            for index, rule in enumerate(candidates)
        ]
        # Kylin can combine Ubuntu and CentOS layouts. A resource is valid when
        # any matching distribution whitelist accepts it.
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
                checker="suid_sgid",
                reference=rule.reference,
                resource=resource.path,
                baseline=baseline_dict(rule),
                actual=actual_dict(resource),
                status=status,
                message=join_messages(messages),
            )
        )
    return findings
