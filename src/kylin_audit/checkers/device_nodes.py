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


def _owner_context_note(
    resource: ActualResource,
    account_context: dict[str, object] | None,
) -> str:
    owner = str(resource.owner or "")
    if not owner or owner == "root" or not resource.mode & 0o200:
        return ""
    if not isinstance(account_context, dict):
        return f"属主 {owner} 的账号信息未采集，无法确认是否为普通用户。"
    users = account_context.get("users")
    if not isinstance(users, dict):
        return f"属主 {owner} 的账号信息未采集，无法确认是否为普通用户。"
    info = users.get(owner)
    if not isinstance(info, dict):
        return f"属主 {owner} 的账号类型未识别，无法确认是否为普通用户。"
    role = str(info.get("class") or "")
    if role in {"admin", "interactive_unprivileged"}:
        return f"属主 {owner} 为普通登录账号。"
    if role in {"root", "service"}:
        return f"属主 {owner} 为系统账号。"
    return f"属主 {owner} 的账号类型未识别，无法确认是否为普通用户。"


def _group_context_note(
    resource: ActualResource,
    account_context: dict[str, object] | None,
) -> str:
    group_name = str(resource.group or "")
    if not group_name or group_name == "root" or not resource.mode & 0o020:
        return ""
    if not isinstance(account_context, dict):
        return f"属组 {group_name} 的成员信息未采集，无法确认是否含普通用户。"
    users = account_context.get("users")
    groups = account_context.get("groups")
    if not isinstance(users, dict) or not isinstance(groups, dict):
        return f"属组 {group_name} 的成员信息未采集，无法确认是否含普通用户。"

    group_info = groups.get(group_name)
    known = isinstance(group_info, dict)
    members: set[str] = set()
    if known:
        raw_members = group_info.get("members") or []
        if isinstance(raw_members, list):
            members.update(str(member) for member in raw_members)
    for member, user_info in users.items():
        if not isinstance(user_info, dict):
            continue
        user_groups = user_info.get("groups") or []
        if isinstance(user_groups, list) and group_name in user_groups:
            members.add(str(member))

    if not known and not members:
        return f"属组 {group_name} 的成员信息未采集，无法确认是否含普通用户。"
    if not members:
        return f"属组 {group_name} 当前无成员。"

    ordinary: list[str] = []
    service: list[str] = []
    unknown: list[str] = []
    for member in sorted(members):
        info = users.get(member)
        role = str(info.get("class") or "") if isinstance(info, dict) else ""
        if role in {"admin", "interactive_unprivileged"}:
            ordinary.append(member)
        elif role in {"root", "service"}:
            service.append(member)
        else:
            unknown.append(member)

    if ordinary:
        extra = f"；另有服务账号 {'、'.join(service[:3])}" if service else ""
        return f"属组 {group_name} 含普通登录账号：{'、'.join(ordinary[:3])}{extra}。"
    if service:
        return f"属组 {group_name} 仅含系统服务账号：{'、'.join(service[:3])}。"
    return f"属组 {group_name} 含未识别账号：{'、'.join(unknown[:3])}。"


def _group_has_no_ordinary_members(
    resource: ActualResource,
    account_context: dict[str, object] | None,
) -> bool:
    note = _group_context_note(resource, account_context)
    return "当前无成员" in note or "仅含系统服务账号" in note


def _writable_by_ordinary_user(
    resource: ActualResource,
    account_context: dict[str, object] | None,
) -> tuple[bool, str, str]:
    """Return whether an ordinary user has a writable path, plus context notes."""
    if resource.mode & 0o002:  # other write
        return True, "", ""

    confirmed = False
    unknown = False

    group_note = ""
    if resource.mode & 0o020 and resource.group != "root":  # group write
        group_note = _group_context_note(resource, account_context)
        if "含普通登录账号" in group_note:
            confirmed = True
        elif (
            "仅含系统服务账号" not in group_note
            and "当前无成员" not in group_note
        ):
            unknown = True

    owner_note = ""
    if resource.mode & 0o200 and resource.owner != "root":  # owner write
        owner_note = _owner_context_note(resource, account_context)
        if "为普通登录账号" in owner_note:
            confirmed = True
        elif "为系统账号" not in owner_note:
            unknown = True

    return confirmed or unknown, group_note, owner_note


def check_device_nodes(
    rules: list[BaselineRule],
    actual_resources: list[ActualResource],
    account_context: dict[str, object] | None = None,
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
            reportable, group_context, owner_context = _writable_by_ordinary_user(
                resource, account_context
            )
            if not reportable:
                continue
            actual = actual_dict(resource)
            if group_context:
                actual["group_context"] = group_context
            if owner_context:
                actual["owner_context"] = owner_context
            message = "待评估设备节点：当前权限允许普通用户写入。"
            if group_context:
                message += " " + group_context
            if owner_context:
                message += " " + owner_context
            findings.append(
                Finding(
                    checker="device_nodes",
                    reference="common",
                    resource=resource.path,
                    baseline={},
                    actual=actual,
                    status=Status.NEED_REVIEW,
                    message=message,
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

        active_vt_owner = (
            path_matches(resource.path, ("/dev/tty[0-9]*",))
            and resource.kind == "char"
            and resource.mode == 0o620
            and resource.group == "tty"
            and resource.owner != "root"
            and any(
                spec.kind in {"any", "char"}
                and (spec.mode & 0o7777) == 0o620
                for spec in rule.modes
            )
            and _group_has_no_ordinary_members(resource, account_context)
        )
        if active_vt_owner:
            status = Status.PASS
            messages = [
                "虚拟终端属主为当前登录会话用户，属组 tty 无普通成员，属正常终端分配。"
            ]

        owner_matches = not rule.owner or resource.owner == rule.owner
        group_matches = not rule.group or resource.group == rule.group
        if not owner_matches and not active_vt_owner:
            status = Status.FAIL
            messages.append("属主不符合基线。")
        if rule.group and not group_matches and not active_vt_owner:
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
        actual = actual_dict(resource)
        group_context = _group_context_note(resource, account_context)
        if group_context:
            messages.append(group_context)
            actual["group_context"] = group_context
        findings.append(
            Finding(
                checker="device_nodes",
                reference=rule.reference,
                resource=resource.path,
                baseline=baseline_dict(rule),
                actual=actual,
                status=status,
                message=join_messages(messages),
            )
        )
    return findings
