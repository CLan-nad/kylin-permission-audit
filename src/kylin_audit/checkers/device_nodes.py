from __future__ import annotations

from fnmatch import fnmatchcase

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
    mode_specs_result,
    path_matches,
)
from kylin_audit.models import ActualResource, BaselineRule, Finding, ModeSpec, Status


def _string_any(value: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(value, pattern) for pattern in patterns)


def _product_matches(actual: str, patterns: list[str]) -> bool:
    values = [value for value in actual.split("|") if value]
    return any(
        fnmatchcase(value, pattern)
        for value in values
        for pattern in patterns
    )


def selector_matches(resource: ActualResource, selector: dict[str, object]) -> bool:
    paths = selector.get("paths")
    if isinstance(paths, list) and not path_matches(resource.path, tuple(paths)):
        return False
    excludes = selector.get("exclude_paths")
    if isinstance(excludes, list) and path_matches(resource.path, tuple(excludes)):
        return False

    attributes = resource.attributes
    subsystems = selector.get("subsystems")
    if isinstance(subsystems, list):
        if str(attributes.get("subsystem") or "") not in subsystems:
            return False

    kernel = selector.get("kernel")
    if isinstance(kernel, list):
        if not _string_any(str(attributes.get("kernel") or ""), kernel):
            return False

    devtypes = selector.get("devtypes")
    if isinstance(devtypes, list):
        if str(attributes.get("devtype") or "") not in devtypes:
            return False

    products = selector.get("products")
    if isinstance(products, list):
        if not _product_matches(str(attributes.get("product") or ""), products):
            return False
    return True


def _select_rule(
    resource: ActualResource,
    rules: list[BaselineRule],
) -> BaselineRule | None:
    for rule in rules:
        selector = rule.selector or {}
        if selector.get("fallback"):
            continue
        if selector_matches(resource, selector):
            return rule
    for rule in rules:
        selector = rule.selector or {}
        if not selector.get("fallback"):
            continue
        if selector_matches(resource, selector):
            return rule
    return None


def _mode_spec(rule: BaselineRule, kind: str) -> ModeSpec | None:
    return next((spec for spec in rule.modes if spec.kind == kind), None)


def check_device_nodes(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
) -> list[Finding]:
    findings: list[Finding] = []
    for resource in actual_resources:
        rule = _select_rule(resource, rules)
        if rule is None:
            findings.append(
                Finding(
                    checker="device_nodes",
                    reference="common",
                    resource=resource.path,
                    baseline={},
                    actual=actual_dict(resource),
                    status=Status.NEED_REVIEW,
                    message=(
                        "未匹配到设备节点基线规则，需人工确认设备用途与权限。"
                        if resource.attributes.get("subsystem")
                        else "缺少 udev 设备元数据，无法按基线判定，需人工确认。"
                    ),
                )
            )
            continue

        messages: list[str] = []
        spec = _mode_spec(rule, resource.kind)
        if spec is None:
            status = Status.NEED_REVIEW
            messages.append("基线未提供该设备类型的权限位。")
        else:
            status = mode_specs_result(resource.mode, resource.kind, rule.modes)
            if status is Status.PASS:
                messages.append("符合基线。")
            elif status is Status.STRICTER:
                messages.append("权限位比基线更严格。")
            elif status is Status.FAIL:
                messages.append("权限位比基线宽松。")
            else:
                messages.append("基线权限位不适用于该设备类型。")

        if rule.owner and resource.owner != rule.owner:
            status = Status.FAIL
            messages.append("属主不符合基线。")
        if rule.group and resource.group != rule.group:
            status = Status.FAIL
            messages.append("属组不符合基线。")
        if status is Status.FAIL:
            messages = [message for message in messages if message != "符合基线。"]
        findings.append(
            Finding(
                checker="device_nodes",
                reference=rule.reference,
                resource=resource.path,
                baseline=baseline_dict(rule),
                actual=actual_dict(resource),
                status=status,
                message="；".join(dict.fromkeys(messages)),
            )
        )
    return findings
