from __future__ import annotations

from fnmatch import fnmatchcase

from kylin_audit.checkers.utils import (
    actual_dict,
    baseline_dict,
    join_messages,
    mode_specs_result,
    path_matches,
)
from kylin_audit.models import ActualResource, BaselineRule, Finding, Status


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
    def matching_rule(allow_fallback: bool) -> BaselineRule | None:
        candidates = [
            (index, rule)
            for index, rule in enumerate(rules)
            if bool((rule.selector or {}).get("fallback")) is allow_fallback
            and selector_matches(resource, rule.selector or {})
        ]
        if not candidates:
            return None

        def specificity(item: tuple[int, BaselineRule]) -> int:
            selector = item[1].selector or {}
            return sum(
                1
                for key, value in selector.items()
                if key != "fallback" and value not in (None, "", [], {})
            )

        # A path, kernel, or product constraint makes a rule more specific than
        # a broad subsystem-only match. Python's max() keeps JSON order on ties.
        return max(candidates, key=specificity)[1]

    return matching_rule(False) or matching_rule(True)

def _group_bits_within_baseline(
    resource: ActualResource,
    rule: BaselineRule,
) -> bool:
    actual_group = resource.mode & 0o070
    candidates = [
        spec
        for spec in rule.modes
        if spec.kind in {"any", resource.kind}
    ]
    return any(
        (actual_group & ~(spec.mode & 0o070)) == 0
        for spec in candidates
    )


def _explicitly_excluded(
    resource: ActualResource,
    rules: list[BaselineRule],
) -> bool:
    for rule in rules:
        excludes = (rule.selector or {}).get("exclude_paths")
        if isinstance(excludes, list) and path_matches(
            resource.path, tuple(excludes)
        ):
            return True
    return False


def _writable_by_non_root(resource: ActualResource) -> bool:
    """Return True when the device node is writable by a non-root subject."""
    if resource.mode & 0o002:  # other write
        return True
    if resource.mode & 0o020 and resource.group != "root":  # group write
        return True
    if resource.mode & 0o200 and resource.owner != "root":  # owner write
        return True
    return False


def check_device_nodes(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
) -> list[Finding]:
    findings: list[Finding] = []
    for resource in actual_resources:
        rule = _select_rule(resource, rules)
        if rule is None:
            # A node outside the baseline has nothing to deviate from.
            # Explicit exclude_paths entries (for example /dev/fuse 0666) are
            # intentional and stay silent; other unmatched nodes are only
            # reported when non-root users can already write them.
            if _explicitly_excluded(resource, rules):
                continue
            if not _writable_by_non_root(resource):
                continue
            findings.append(
                Finding(
                    checker="device_nodes",
                    reference="common",
                    resource=resource.path,
                    baseline={},
                    actual=actual_dict(resource),
                    status=Status.NEED_REVIEW,
                    message="未纳入设备节点基线；当前权限允许非 root 写入。",
                )
            )
            continue

        messages: list[str] = []
        status = mode_specs_result(resource.mode, resource.kind, rule.modes)
        if status is Status.NOT_APPLICABLE:
            messages.append("基线未提供该设备类型的权限位，跳过权限位判定。")
        elif status is Status.PASS:
            messages.append("符合基线。")
        elif status is Status.STRICTER:
            messages.append("权限位比基线更严格。")
        else:
            messages.append("权限位比基线宽松。")

        owner_matches = not rule.owner or resource.owner == rule.owner
        group_matches = not rule.group or resource.group == rule.group
        if not owner_matches:
            status = Status.FAIL
            messages.append("属主不符合基线。")
        if rule.group and not group_matches:
            if (
                owner_matches
                and resource.group == "root"
                and rule.group != "root"
            ):
                narrowed_status = mode_specs_result(
                    resource.mode & ~0o070,
                    resource.kind,
                    rule.modes,
                )
                if narrowed_status is Status.FAIL:
                    status = Status.FAIL
                elif status is not Status.NOT_APPLICABLE:
                    status = Status.STRICTER
                messages.append(
                    "实际属组为 root，组权限仅对 root 可用，按更严格处理。"
                )
            elif _group_bits_within_baseline(resource, rule):
                messages.append(
                    "属组不同于基线（实际 %s，基线 %s），"
                    "实际组权限未超过基线组权限，需确认组成员范围。"
                    % (resource.group, rule.group)
                )
                if status in {Status.PASS, Status.STRICTER}:
                    status = Status.STRICTER
            else:
                status = Status.FAIL
                messages.append("属组不符合基线，且组权限超出基线允许的访问面。")
        if (
            resource.path == "/dev/vfio/vfio"
            and status is Status.FAIL
            and owner_matches
        ):
            status = Status.NEED_REVIEW
            messages.append(
                "VFIO 容器控制节点不直接授予 DMA；按潜在风险处理，不纳入门禁。"
            )
        if (
            resource.path == "/dev/vhost-vsock"
            and status is Status.FAIL
            and owner_matches
        ):
            status = Status.NEED_REVIEW
            messages.append(
                "vhost-vsock 是受限的虚拟机通信接口，当前权限宽松但未确认可直接利用；按潜在风险处理，不纳入门禁。"
            )
        if status is not Status.PASS:
            messages = [message for message in messages if message != "符合基线。"]
        findings.append(
            Finding(
                checker="device_nodes",
                reference=rule.reference,
                resource=resource.path,
                baseline=baseline_dict(rule),
                actual=actual_dict(resource),
                status=status,
                message=join_messages(messages),
            )
        )
    return findings
