from __future__ import annotations

import pkgutil
import posixpath
import re
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from jinja2 import DictLoader, Environment, select_autoescape

from kylin_audit.models import ContentRule

PASS = "PASS"

STATUS_LABELS = {
    "PASS": "通过",
    "STRICTER": "更严格",
    "FAIL": "不合规",
    "NOT_APPLICABLE": "未涉及",
    "NEED_REVIEW": "潜在风险",
    "COLLECT_ERROR": "采集失败",
}

CHECKER_LABELS = {
    "dac": "文件属主与权限位",
    "suid_sgid": "SUID/SGID",
    "capabilities": "capability",
    "device_nodes": "设备节点权限",
    "udev": "udev 规则",
    "systemd_service": "systemd 服务配置",
    "cron": "cron 定时任务",
    "polkit": "polkit 策略",
    "system": "系统信息",
}

_KIND_LABELS = {
    "any": "任意",
    "file": "文件",
    "dir": "目录",
    "symlink": "符号链接",
    "char": "字符设备",
    "block": "块设备",
}

_STATUS_ORDER = {
    "FAIL": 0,
    "COLLECT_ERROR": 1,
    "NEED_REVIEW": 2,
    "STRICTER": 3,
    "NOT_APPLICABLE": 4,
}

_SUMMARY_ORDER = (
    "PASS",
    "FAIL",
    "COLLECT_ERROR",
    "NEED_REVIEW",
    "STRICTER",
    "NOT_APPLICABLE",
)

_EXPANDED_STATUSES = {"FAIL", "COLLECT_ERROR", "NEED_REVIEW"}
_ACTIONABLE_STATUSES = {"FAIL", "COLLECT_ERROR", "NEED_REVIEW"}
_OTHER_STATUSES = {"STRICTER", "NOT_APPLICABLE"}

_IMPACT_FALLBACKS = {
    "dac": "该资源的属主或权限偏离基线，可能导致未授权读取、篡改或替换；具体后果需结合资源用途评估。",
    "suid_sgid": "该文件带有白名单外的 SUID/SGID 权限；若程序存在缺陷或可被替换，可能被用于提升权限。",
    "capabilities": "该文件拥有白名单外的 capability；若程序可被利用，可能绕过文件权限限制或执行特权操作。",
    "device_nodes": "该设备节点的属主、属组或权限位偏离基线，可能让普通用户读写设备，造成数据泄露、系统篡改或提权。",
    "udev": "udev 特殊指令可能执行可被普通用户替换的程序，或以过宽条件授予设备访问权限，严重时可导致 root 代码执行。",
    "systemd_service": "systemd 服务配置可能引入 root 代码执行、配置篡改或权限提升风险；需结合服务用途和实际暴露面评估。",
    "cron": "cron 定时任务配置可能引入 root 代码执行或配置篡改风险；需结合任务用途和实际暴露面评估。",
    "polkit": "polkit 策略配置可能允许非特权用户获取系统管理权限；需结合 action 用途评估。",
}


_CONTENT_REQUIREMENTS = {
    ("systemd_service", "exec_target"): (
        "执行目标、解释器、脚本及祖先目录必须归属可信账户",
        "执行目标及执行链不得被非特权用户改写",
    ),
    ("systemd_service", "auxiliary_exec"): (
        "ExecStartPre/Post、ExecReload、ExecStop 等生命周期命令及其执行链必须不可被非特权用户改写",
    ),
    ("systemd_service", "shell_interpolation"): (
        "Exec* 不得通过 sh -c 执行外部可控的动态插值",
        "动态脚本或解释器必须确认输入边界",
    ),
    ("systemd_service", "environment"): (
        "EnvironmentFile、WorkingDirectory 不得指向非特权用户可写位置",
        "RootDirectory/RootImage 无法静态确认时必须复核",
    ),
    ("systemd_service", "directories_umask"): (
        "RuntimeDirectory、StateDirectory、CacheDirectory、LogsDirectory、ReadWritePaths 目录不得被非特权用户写入",
        "UMask 必须同时屏蔽属组和其他用户的写权限",
    ),
    ("systemd_service", "identity_capabilities"): (
        "非 root 运行的服务不得使用高风险 AmbientCapabilities",
        "其他 AmbientCapabilities 必须逐项审批",
    ),
    ("systemd_service", "root_service_whitelist"): (
        "仅 active、enabled_not_running、generated 的 root service 纳入审批",
        "未列入白名单的服务入口必须人工复核",
    ),
    ("cron", "cron_exec_chain"): (
        "cron 文件、run-parts 目录及调用脚本/解释器的执行链不得被非特权用户改写",
    ),
    ("cron", "cron_referenced_objects"): (
        "root 任务引用的配置、脚本和插件不得位于共享可写路径",
    ),
    ("cron", "cron_environment"): (
        "PATH 和加载器变量不得指向非特权用户可写目录、空项或相对目录",
    ),
    ("cron", "cron_root_whitelist"): (
        "root 定时任务入口必须属于已审批白名单",
        "未列入入口必须复核",
    ),
    ("polkit", "polkit_action_defaults"): (
        "action 默认授权不得宽于审批值",
    ),
    ("polkit", "polkit_rule_files"): (
        "规则文件及符号链接链必须由 root 拥有且非 root 不可写",
        "最终类型必须为普通文件",
    ),
    ("polkit", "polkit_action_inventory"): (
        "宽松的未审批 action 必须复核来源和默认授权",
    ),
    ("polkit", "polkit_permissive_exec"): (
        "宽松 action 不得直接执行可传任意参数的通用命令",
        "exec.argv1 及后续注解必须限定可执行参数",
    ),
}


def _preview_paths(values: list[str], limit: int = 2) -> str:
    if len(values) <= limit:
        return "、".join(values)
    return "、".join(values[:limit]) + f" 等 {len(values)} 个"


def _content_scope_parts(baseline: dict[str, Any]) -> list[str]:
    params = baseline.get("params")
    if not isinstance(params, dict):
        return []
    checker = str(baseline.get("checker") or "")
    check = str(baseline.get("check") or "")
    parts: list[str] = []

    if check == "polkit_action_defaults":
        component = str(params.get("component") or "").strip()
        actions = params.get("actions")
        actions = actions if isinstance(actions, list) else []
        if component:
            parts.append(f"组件：{component}")
        if actions:
            parts.append(f"审批：{len(actions)} 个 action")
        expected: list[str] = []
        for action in actions:
            if not isinstance(action, dict):
                continue
            values = action.get("expected")
            if not isinstance(values, dict):
                continue
            for name in ("any", "inactive", "active"):
                if values.get(name) is None:
                    continue
                rendered = f"{name}={values[name]}"
                if rendered not in expected:
                    expected.append(rendered)
        if expected:
            parts.append("期望：\n" + "\n".join(expected))
    elif check == "polkit_rule_files":
        component = str(params.get("component") or "").strip()
        raw_paths = params.get("paths")
        paths = [
            str(item) for item in raw_paths if isinstance(item, str)
        ] if isinstance(raw_paths, list) else []
        if component:
            parts.append(f"组件：{component}")
        if paths:
            parts.append(f"审批文件：{_preview_paths(paths)}")
        if params.get("inventory") is True:
            parts.append("同时盘点：基线外规则文件")
    elif check == "polkit_action_inventory":
        parts.append("范围：pkaction 全量 action")
    elif check == "polkit_permissive_exec":
        commands = params.get("dangerous_execs")
        if isinstance(commands, list) and commands:
            parts.append("通用命令：" + _preview_paths([str(item) for item in commands], 8))
    elif checker == "cron":
        files = params.get("files")
        run_parts_dirs = params.get("run_parts_dirs")
        if isinstance(files, list):
            parts.append(f"范围：{len(files)} 个 cron 文件模式")
        if isinstance(run_parts_dirs, list):
            parts.append(f"run-parts：{len(run_parts_dirs)} 个目录")
    return parts


def _kind_label(kind: Any) -> str:
    return _KIND_LABELS.get(str(kind), str(kind))


def _baseline_text(
    baseline: dict[str, Any],
    actual: dict[str, Any] | None = None,
) -> str:
    lines: list[str] = []
    owner = baseline.get("owner")
    group = baseline.get("group")
    if owner or group:
        group_text = group or '-'
        if baseline.get("group_policy") == "no_write":
            group_text = f"{group_text}（属组允许只读差异）"
        lines.append(f"属主：{owner or '-'}:{group_text}")
    modes = " / ".join(
        f"{_kind_label(item.get('kind'))} {item.get('mode')}"
        + ("（允许额外 x 位）" if item.get("allow_extra_exec") else "")
        for item in baseline.get("modes", [])
    )
    if modes:
        lines.append(f"权限：{modes}")
    managed_targets = baseline.get("managed_targets") or []
    if managed_targets:
        targets = " / ".join(
            f"{item.get('path')}（期望 {item.get('owner') or '-'}:{item.get('group') or '-'}）"
            for item in managed_targets
        )
        lines.append(f"托管目标：{targets}")
    capabilities = ", ".join(baseline.get("capabilities") or [])
    if capabilities:
        lines.append(f"权能：{capabilities}")
    directives = ", ".join(baseline.get("directives") or [])
    if directives:
        lines.append(f"指令：{directives}")

    requirements = _CONTENT_REQUIREMENTS.get(
        (
            str(baseline.get("checker") or ""),
            str(baseline.get("check") or ""),
        ),
        (),
    )
    if not requirements:
        raw_requirement = str(baseline.get("requirement") or "").strip()
        if raw_requirement:
            requirements = tuple(
                item.strip()
                for item in raw_requirement.replace("\n", "；").split("；")
                if item.strip()
            )
    if str(baseline.get("check") or "") == "directories_umask" and actual:
        directory_fields = {
            "RuntimeDirectory",
            "StateDirectory",
            "CacheDirectory",
            "LogsDirectory",
            "ReadWritePaths",
        }
        hit_fields: list[str] = []
        field = actual.get("field")
        if field:
            hit_fields.append(str(field))
        issues = actual.get("issues")
        if isinstance(issues, list):
            hit_fields.extend(
                str(item.get("field") or "")
                for item in issues
                if isinstance(item, dict)
            )
        directory_hit = any(item in directory_fields for item in hit_fields)
        umask_hit = any(item.lower() == "umask" for item in hit_fields)
        if directory_hit and not umask_hit:
            requirements = requirements[:1]
        elif umask_hit and not directory_hit:
            requirements = requirements[1:2]
    lines.extend(requirements)
    lines.extend(_content_scope_parts(baseline))

    services = baseline.get("services") or []
    if services and services != ["*"]:
        if len(services) <= 6:
            lines.append("服务白名单：" + "、".join(str(item) for item in services))
        else:
            lines.append(f"服务白名单：{len(services)} 项")
    return "\n".join(lines) or "-"


def _actual_text(actual: dict[str, Any]) -> str:
    if not actual:
        return "不存在"
    if "flagged_count" in actual and "actions" in actual:
        lines = [
            f"Action 总数：{actual['actions']}",
            f"已列入：{actual.get('known', 0)} 个",
            f"未列入：{actual.get('unlisted', 0)} 个",
            f"其中宽松：{actual['flagged_count']} 个",
        ]
        flagged = actual.get("flagged") or []
        if flagged:
            lines.append("示例：")
            show = flagged[:5]
            for f in show:
                aid = f.get("action", "?")
                av = f.get("any", "?")
                lines.append(f"  {aid}  any={av}")
            if len(flagged) > len(show):
                lines.append(f"  ...等 {len(flagged)} 个")
        return chr(10).join(lines)
    if "gate_eligible" in actual and "matches" in actual:
        lines = [
            f"Action 总数：{actual.get('actions', 0)}",
            f"宽松且配置 exec.path：{actual.get('permissive_exec_count', 0)} 个",
            f"其中执行通用命令：{actual.get('match_count', 0)} 个",
        ]
        matches = actual.get("matches") or []
        if matches:
            for item in matches[:5]:
                action = item.get("action", "?")
                contexts = "、".join(str(v) for v in (item.get("contexts") or []))
                lines.append(f"{action}：{contexts} 均为宽松授权")
                lines.append(f"执行：{item.get('exec_path', '?')}")
                argv = item.get("exec_argv") or []
                lines.append("参数注解：" + ("、".join(str(v) for v in argv) if argv else "无"))
        return chr(10).join(lines)
    if "violation_count" in actual and "actions" in actual:
        lines = [f"组件：{actual.get('component', '-')}"]
        lines.append(f"Action：{actual['actions']} 个")

        violations = actual.get("violations") or []
        vc = actual.get("violation_count", len(violations))
        if violations:
            lines.append(f"违规：{vc} 个")
            show = violations[:5]
            for v in show:
                aid = v.get("action", "?")
                ctx = v.get("context", "?")
                exp = v.get("expected", "?")
                act = v.get("actual", "?")
                lines.append(f"  {aid}/{ctx}  期望 {exp}  实际 {act}")
            if vc > len(show):
                lines.append(f"  ...等 {vc} 个")

        missing = actual.get("missing") or []
        mc = actual.get("missing_count", len(missing))
        if missing:
            lines.append(f"缺失：{mc} 个")
            show = missing[:5]
            for m in show:
                lines.append(f"  {m}")
            if mc > len(show):
                lines.append(f"  ...等 {mc} 个")

        sc = actual.get("stricter_count", 0)
        if sc:
            lines.append(f"更严格：{sc} 个（权限比基线紧，不构成风险）")
        return chr(10).join(lines)
    if "exists" in actual and "path" in actual:
        status = "存在" if actual.get("exists") else "不存在"
        chain = actual.get("chain") or []
        chain_text = f"（{len(chain)} 层链接）" if chain else ""
        lines = [f"路径：{actual['path']}", f"状态：{status}{chain_text}"]
        if actual.get("owner") or actual.get("group"):
            lines.append(f"属主：{actual.get('owner') or '-'}:{actual.get('group') or '-'}")
        if actual.get("mode"):
            lines.append(f"权限：{actual['mode']}（{_kind_label(actual.get('kind'))}）")
        problems = actual.get("problems") or []
        if problems:
            lines.append(f"问题：{'、'.join(problems)}")
        return chr(10).join(lines)
    if "root_service_count" in actual:
        lines = [
            f"Root 服务：{actual['root_service_count']} 个",
            f"已审批：{actual['approved_count']} 个",
            f"未审批：{actual['unapproved_count']} 个",
        ]
        exposure = actual.get("exposure_counts")
        if isinstance(exposure, dict):
            parts = [f"{k}：{v}" for k, v in exposure.items()]
            lines.append(f"暴露面：{' / '.join(parts)}")
        return chr(10).join(lines)
    if "unlisted_count" in actual:
        return chr(10).join([
            f"入口：{actual.get('entries', 0)} 个",
            f"未列入：{actual['unlisted_count']} 个",
        ])
    if "entries" in actual and "mode" not in actual:
        entries = actual.get("entries")
        count = len(entries) if isinstance(entries, list) else (actual.get("count") or 0)
        return f"命中：{count} 条"
    if "unit" in actual or "services" in actual:
        lines: list[str] = []
        issues = actual.get("issues")
        if isinstance(issues, list) and issues:
            for item in issues[:30]:
                if not isinstance(item, dict):
                    continue
                field = str(item.get("field") or "")
                path = str(item.get("path") or "")
                issue = str(item.get("issue") or "")
                value = str(item.get("value") or "")
                if field and path:
                    lines.append(f"{field}：{path}")
                    mode = str(item.get("mode") or "")
                    owner = str(item.get("owner") or "-")
                    group = str(item.get("group") or "-")
                    if mode:
                        lines.append(f"权限：{mode} {owner}:{group}")
                    if issue:
                        lines.append(f"问题：{issue}")
                elif field:
                    text = issue or value
                    if text:
                        lines.append(f"{field}：{text}")
                elif issue:
                    lines.append(f"问题：{issue}")
            return chr(10).join(lines) or "未提供细节"

        field = str(actual.get("field") or "")
        path = str(actual.get("path") or "")
        issue = str(actual.get("issue") or "")
        value = str(actual.get("value") or "")
        if field.lower() == "umask":
            umask = value or str(actual.get("umask") or "")
            if umask:
                lines.append(f"UMask：{umask}")
            if issue:
                lines.append(f"问题：{issue}")
            return chr(10).join(lines) or "未提供细节"
        if field == "AmbientCapabilities":
            user = str(actual.get("user") or "")
            group = str(actual.get("group") or "")
            if user:
                lines.append(f"运行身份：{user}" + (f":{group}" if group else ""))
            capabilities = ", ".join(actual.get("capabilities") or [])
            if capabilities:
                lines.append(f"AmbientCapabilities：{capabilities}")
            if issue:
                lines.append(f"问题：{issue}")
            return chr(10).join(lines) or "未提供细节"
        if path:
            lines.append(f"{field}：{path}" if field else f"路径：{path}")
            mode = str(actual.get("mode") or "")
            owner = str(actual.get("owner") or "-")
            group = str(actual.get("group") or "-")
            if mode:
                lines.append(f"权限：{mode} {owner}:{group}")
            elif owner != "-" or group != "-":
                lines.append(f"属主：{owner}:{group}")
            if issue:
                lines.append(f"问题：{issue}")
            return chr(10).join(lines)
        if field:
            return f"{field}：{issue or value or '-'}"
        if issue:
            return f"问题：{issue}"
        return "未提供细节"
    lines = [
        f"属主：{actual.get('owner') or '-'}:{actual.get('group') or '-'}",
        f"权限：{actual.get('mode', '-')}（{_kind_label(actual.get('kind'))}）",
    ]
    capabilities = ", ".join(actual.get("capabilities") or [])
    if capabilities:
        lines.append(f"权能：{capabilities}")
    if actual.get("target"):
        lines.append(f"链接目标：{actual['target']}")
    return chr(10).join(lines)

def _mode_has_group_or_other_write(actual: dict[str, Any]) -> bool:
    try:
        mode = int(str(actual.get("mode") or "0000"), 8)
    except ValueError:
        return True
    return bool(mode & 0o022)


_ACCOUNT_ROLE_LABELS = {
    "root": "root 账号",
    "admin": "具备 sudo/wheel 权限的普通登录账号",
    "interactive": "普通交互用户",
    "service": "系统服务账号",
    "unknown": "未识别账号",
}


def _account_context_available(account_context: dict[str, Any] | None) -> bool:
    if not isinstance(account_context, dict):
        return False
    return bool(account_context.get("users") or account_context.get("groups"))


def _format_account_names(names: set[str], limit: int = 4) -> str:
    ordered = sorted(name for name in names if name)
    if not ordered:
        return ""
    shown = "、".join(ordered[:limit])
    if len(ordered) > limit:
        shown += f" 等 {len(ordered)} 个"
    return shown


def _account_role(user_info: object) -> str:
    if not isinstance(user_info, dict):
        return "unknown"
    role = str(user_info.get("class") or "unknown")
    if role == "interactive_unprivileged":
        return "interactive" if _is_interactive_user(user_info) else "service"
    return role


def _group_member_roles(
    group_name: object,
    account_context: dict[str, Any] | None,
) -> tuple[bool, dict[str, set[str]]]:
    roles = {role: set() for role in _ACCOUNT_ROLE_LABELS}
    if not _account_context_available(account_context):
        return False, roles

    name = str(group_name or "")
    users = (account_context or {}).get("users") or {}
    groups = (account_context or {}).get("groups") or {}
    group_info = groups.get(name)
    known = isinstance(group_info, dict)
    members: set[str] = set()
    if known:
        raw_members = group_info.get("members") or []
        if isinstance(raw_members, list):
            members.update(str(member) for member in raw_members)
    # Primary-group users do not appear in /etc/group gr_mem, so merge the
    # per-user group lists before classifying membership.
    for member, user_info in users.items():
        if not isinstance(user_info, dict):
            continue
        user_groups = user_info.get("groups") or []
        if isinstance(user_groups, list) and name in user_groups:
            members.add(str(member))

    for member in members:
        role = _account_role(users.get(member))
        roles[role if role in roles else "unknown"].add(member)
    return known, roles


def _owner_identity_text(
    owner: object,
    account_context: dict[str, Any] | None,
) -> str:
    name = str(owner or "-")
    if not _account_context_available(account_context):
        return f"属主 {name} 的账号上下文不可用"
    user_info = ((account_context or {}).get("users") or {}).get(name)
    if not isinstance(user_info, dict):
        return f"属主 {name} 未在账号上下文中识别"
    role = _account_role(user_info)
    if role == "unknown":
        return f"属主 {name} 的账号类别未能识别"
    return f"属主 {name} 为{_ACCOUNT_ROLE_LABELS[role]}"


def _group_identity_text(
    group: object,
    account_context: dict[str, Any] | None,
) -> str:
    name = str(group or "-")
    if not _account_context_available(account_context):
        return f"账号上下文不可用，无法确认属组 {name} 的成员身份"
    known, roles = _group_member_roles(name, account_context)
    if not known:
        return f"账号上下文中未识别属组 {name}，无法确认其是否为普通用户组"

    if not set().union(*roles.values()):
        return f"属组 {name} 在账号清单中无成员，未识别到普通交互用户"

    if roles["interactive"]:
        text = (
            f"属组 {name} 含普通交互用户"
            f"（{_format_account_names(roles['interactive'])}）"
        )
        extras = [
            f"{_ACCOUNT_ROLE_LABELS[role]}（{_format_account_names(roles[role])}）"
            for role in ("admin", "service", "unknown")
            if roles[role]
        ]
        if extras:
            text += "；同时含" + "、".join(extras)
        return text

    role_parts = [
        f"{_ACCOUNT_ROLE_LABELS[role]}（{_format_account_names(roles[role])}）"
        for role in ("root", "admin", "service", "unknown")
        if roles[role]
    ]
    if len(role_parts) == 1 and roles["service"]:
        members = _format_account_names(roles["service"])
        return f"属组 {name} 为系统服务组（仅含系统服务账号 {members}），未发现普通交互用户"
    if len(role_parts) == 1 and roles["admin"]:
        members = _format_account_names(roles["admin"])
        return f"属组 {name} 仅含具备 sudo/wheel 权限的普通登录账号 {members}，未发现无特权的普通交互用户"
    return f"属组 {name} 未发现普通交互用户（成员：{'、'.join(role_parts)}）"


def _mode_access_text(actual: dict[str, Any]) -> str:
    mode_text = str(actual.get("mode") or "")
    try:
        mode = int(mode_text, 8)
    except (TypeError, ValueError):
        return f"权限 {mode_text or '未知'} 无法解析"

    writable = [
        label
        for bit, label in ((0o020, "属组可写"), (0o002, "其他用户可写"))
        if mode & bit
    ]
    if writable:
        return f"权限 {mode_text}：{'、'.join(writable)}"

    readable = [
        label
        for bit, label in ((0o040, "属组可读"), (0o004, "其他用户可读"))
        if mode & bit
    ]
    if readable:
        return f"权限 {mode_text}：{'、'.join(readable)}；不允许属组或其他用户写入"
    return f"权限 {mode_text}：不允许属组或其他用户写入"


def _ownership_impact_text(
    finding: dict[str, Any],
    account_context: dict[str, Any] | None,
) -> str:
    actual = finding.get("actual") or {}
    baseline = finding.get("baseline") or {}
    clauses: list[str] = []
    if str(actual.get("owner") or "") != str(baseline.get("owner") or ""):
        clauses.append(_owner_identity_text(actual.get("owner"), account_context))
    if str(actual.get("group") or "") != str(baseline.get("group") or ""):
        clauses.append(_group_identity_text(actual.get("group"), account_context))
    clauses.append(_mode_access_text(actual))

    users = (account_context or {}).get("users") or {}
    owner_role = _account_role(users.get(str(actual.get("owner") or "")))
    group_known, group_roles = _group_member_roles(
        actual.get("group"), account_context
    )
    group_interactive = bool(group_roles["interactive"])
    try:
        mode = int(str(actual.get("mode") or "0000"), 8)
    except (TypeError, ValueError):
        mode = 0

    if mode & 0o002:
        conclusion = "其他用户可写，任何本地用户均可直接篡改，需立即处置"
    elif mode & 0o020 and group_interactive:
        conclusion = "属组中的普通交互用户可写，存在直接篡改路径"
    elif mode & 0o020:
        conclusion = "属组可写，但账号清单未确认普通交互用户成员，需人工核实"
    elif group_interactive and mode & 0o040:
        conclusion = "普通交互用户可通过属组读取该资源，但当前无属组写权限，未形成直接篡改路径"
    elif group_interactive:
        conclusion = "属组含普通交互用户，但当前权限未向属组开放读取，未发现直接访问路径"
    elif owner_role == "interactive" and mode & 0o200:
        conclusion = "属主为普通交互用户且拥有写权限，可直接替换该资源"
    elif owner_role == "service" and mode & 0o200:
        conclusion = "属主为系统服务账号且拥有写权限，需结合该服务账号的可控性评估"
    elif owner_role == "admin" and mode & 0o200:
        conclusion = "属主为具备 sudo/wheel 权限的普通登录账号且拥有写权限；不能因其具备 sudo/wheel 权限而排除普通用户到 root 的提权路径，需按非 root 账号可写特权资源处置"
    elif not _account_context_available(account_context):
        conclusion = "账号上下文不可用，无法排除普通用户可利用性，需人工核实"
    elif (
        str(actual.get("owner") or "") != str(baseline.get("owner") or "")
        and owner_role == "unknown"
    ) or (
        str(actual.get("group") or "") != str(baseline.get("group") or "")
        and (not group_known or bool(group_roles["unknown"]))
    ):
        conclusion = "账号身份未完全确认，无法排除普通用户可利用性，需人工核实"
    else:
        conclusion = "未形成普通用户写入路径"

    return "；".join(clauses) + f"；{conclusion}。"


def _managed_target_mismatch(finding: dict[str, Any]) -> bool:
    baseline = finding.get("baseline") or {}
    targets = baseline.get("managed_targets") or []
    if not targets:
        return False
    actual_target = (finding.get("actual") or {}).get("target")
    if not actual_target:
        return True
    target = str(actual_target)
    if not target.startswith("/"):
        resource = str(finding.get("resource") or "")
        target = posixpath.join(posixpath.dirname(resource), target)
    resolved = posixpath.normpath(target)
    return all(
        posixpath.normpath(str(item.get("path") or "")) != resolved
        for item in targets
    )


def _impact_text(
    finding: dict[str, Any],
    account_context: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Return impact text and the source label used by the report."""
    status = finding.get("status", "")
    if status == "STRICTER":
        return "实测权限比基线更严格，不构成当前基线下的额外暴露。", "影响（本次判定）"
    if status == "NOT_APPLICABLE":
        return "目标系统未发现该资源，本次不形成实际暴露判断。", "影响（本次判定）"
    if status == "COLLECT_ERROR":
        return "采集未完成，当前状态未知；需补齐采集后再判断实际影响。", "影响（本次判定）"

    message = str(finding.get("message") or "")
    has_ownership_error = any(
        marker in message for marker in ("属主不符合", "属组不符合")
    )
    has_mode_error = "权限位比基线宽松" in message
    if (
        status == "FAIL"
        and finding.get("checker") in {"dac", "device_nodes"}
        and has_ownership_error
        and not has_mode_error
        and not _mode_has_group_or_other_write(finding.get("actual") or {})
        and not _managed_target_mismatch(finding)
    ):
        return (
            _ownership_impact_text(finding, account_context),
            "影响（本次判定）",
        )

    baseline = finding.get("baseline") or {}
    note = str(baseline.get("note") or baseline.get("description") or "").strip()
    if note:
        rule_id = baseline.get("id")
        source = f"影响（基线 {rule_id}）" if rule_id else "影响（基线表）"
        return note, source

    fallback = _IMPACT_FALLBACKS.get(str(finding.get("checker") or ""))
    if fallback:
        return fallback, "影响（通用规则）"
    return "基线未提供影响说明，需补充对应规则后评估。", "影响（基线表）"


def _normalised_message(value: Any) -> str:
    text = str(value or "")
    if "；" in text:
        text = text.replace("。；", "；").rstrip("。")
    return text


def _display_finding(
    finding: dict[str, Any],
    account_context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    impact_text, impact_label = _impact_text(finding, account_context)
    return {
        **finding,
        "checker_label": CHECKER_LABELS.get(
            finding.get("checker", ""), finding.get("checker", "")
        ),
        "status_label": STATUS_LABELS.get(
            finding.get("status", ""), finding.get("status", "")
        ),
        "baseline_text": _baseline_text(
            finding.get("baseline") or {},
            finding.get("actual") or {},
        ),
        "actual_text": _actual_text(finding.get("actual") or {}),
        "message_text": _normalised_message(finding.get("message")),
        "impact_text": impact_text,
        "impact_label": impact_label,
    }


def _findings_with_content_metadata(
    findings: Iterable[dict[str, Any]],
    content_rules: Iterable[ContentRule],
) -> list[dict[str, Any]]:
    """Attach report-only baseline scope without changing scan results."""
    index = {rule.id: rule for rule in content_rules}
    enriched: list[dict[str, Any]] = []
    for finding in findings:
        rule = index.get(str((finding.get("baseline") or {}).get("id") or ""))
        if rule is None:
            enriched.append(finding)
            continue
        baseline = dict(finding.get("baseline") or {})
        if rule.params is not None and "params" not in baseline:
            baseline["params"] = rule.params
        if rule.checker == "systemd_service" and not baseline.get("services"):
            baseline["services"] = list(rule.services)
        enriched.append({**finding, "baseline": baseline})
    return enriched


def _issue_groups(issues: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in issues:
        grouped.setdefault(finding.get("status", ""), []).append(finding)
    return [
        {
            "status": status,
            "label": STATUS_LABELS.get(status, status),
            "issues": grouped[status],
            "count": len(grouped[status]),
            "open": status in _EXPANDED_STATUSES,
        }
        for status in sorted(
            grouped,
            key=lambda value: (_STATUS_ORDER.get(value, 9), value),
        )
    ]


def _annotate_gate_findings(
    findings: list[dict[str, Any]],
    gate: dict[str, Any],
) -> int:
    """Mark displayed findings that correspond to a gate blocker."""
    remaining: Counter[tuple[str, str, str]] = Counter()
    reasons = gate.get("reasons") or []
    if isinstance(reasons, list):
        for reason in reasons:
            if not isinstance(reason, dict):
                continue
            key = (
                str(reason.get("checker") or ""),
                str(reason.get("rule") or ""),
                str(reason.get("resource") or ""),
            )
            remaining[key] += 1

    blocked_count = 0
    for finding in findings:
        baseline = finding.get("baseline") or {}
        key = (
            str(finding.get("checker") or ""),
            str(baseline.get("id") or ""),
            str(finding.get("resource") or ""),
        )
        blocked = remaining[key] > 0
        if blocked:
            remaining[key] -= 1
        finding["gate_blocked"] = blocked
        finding["risk_label"] = "门禁阻断" if blocked else "风险提示"
        if blocked:
            blocked_count += 1

    # Keep the report internally consistent if an older result has a stored
    # gate count but no longer carries enough reason metadata to match it.
    missing = int(gate.get("reason_count") or 0) - blocked_count
    if missing > 0:
        for finding in findings:
            if missing <= 0:
                break
            if finding.get("gate_blocked") or finding.get("status") != "FAIL":
                continue
            finding["gate_blocked"] = True
            finding["risk_label"] = "门禁阻断"
            blocked_count += 1
            missing -= 1
    return blocked_count


def _build_risk_groups(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for finding in findings:
        checker = str(finding.get("checker") or "")
        baseline = finding.get("baseline") or {}
        baseline_id = str(baseline.get("id") or "")
        group_key = checker + "|" + baseline_id
        group = groups.setdefault(
            group_key,
            {
                "checker": checker,
                "checker_label": CHECKER_LABELS.get(checker, checker),
                "baseline_id": baseline_id,
                "findings": [],
                "gate_count": 0,
                "notice_count": 0,
            },
        )
        group["findings"].append(finding)
        if finding.get("gate_blocked"):
            group["gate_count"] += 1
        else:
            group["notice_count"] += 1

    ordered = sorted(
        groups.values(),
        key=lambda group: (
            0 if group["gate_count"] else 1,
            group["checker"],
            group["baseline_id"],
        ),
    )
    for index, group in enumerate(ordered, start=1):
        group["group_id"] = f"R{index:02d}"
        group["is_gate"] = group["gate_count"] > 0
        group["label"] = "门禁阻断" if group["is_gate"] else "风险提示"
        group["badge_class"] = "gate" if group["is_gate"] else "notice"
        group["count"] = len(group["findings"])
    return ordered


def _gate_reason_refs(
    reasons: list[dict[str, Any]],
    risk_groups: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Attach the matching risk-group row id to each gate reason."""
    available: dict[tuple[str, str, str], list[str]] = {}
    for group in risk_groups:
        checker = str(group.get("checker") or "")
        group_id = str(group.get("group_id") or "")
        for index, finding in enumerate(group.get("findings") or [], start=1):
            baseline = finding.get("baseline") or {}
            key = (
                checker,
                str(baseline.get("id") or ""),
                str(finding.get("resource") or ""),
            )
            available.setdefault(key, []).append(f"{group_id}-{index:02d}")

    rows: list[dict[str, Any]] = []
    for reason in reasons:
        if not isinstance(reason, dict):
            continue
        item = dict(reason)
        key = (
            str(reason.get("checker") or ""),
            str(reason.get("rule") or ""),
            str(reason.get("resource") or ""),
        )
        matches = available.get(key) or []
        item["risk_index"] = matches.pop(0) if matches else "R--"
        rows.append(item)
    return rows


def _chart_data(
    pass_count: int,
    gate_count: int,
    risk_count: int,
    other_count: int,
    error_count: int,
) -> tuple[list[dict[str, Any]], int, str]:
    entries = [
        ("pass", "通过", "pass", pass_count),
        ("gate", "门禁阻断", "gate", gate_count),
        ("risk", "风险提示", "risk", risk_count),
        ("other", "其他核查记录", "other", other_count),
        ("error", "采集异常", "error", error_count),
    ]
    total = sum(count for _, _, _, count in entries)
    items = []
    for key, label, class_name, count in entries:
        percent = (count * 100.0 / total) if total else 0.0
        items.append(
            {
                "key": key,
                "label": label,
                "class_name": class_name,
                "count": count,
                "percent": f"{percent:.4f}".rstrip("0").rstrip("."),
            }
        )
    pass_rate = (pass_count * 100.0 / total) if total else 0.0
    return items, total, f"{pass_rate:.2f}".rstrip("0").rstrip(".")


def _is_interactive_user(user: object) -> bool:
    """Return True only for a login-capable unprivileged account."""
    if not isinstance(user, dict):
        return False
    if str(user.get("class") or "") != "interactive_unprivileged":
        return False
    if "is_login" in user and not bool(user.get("is_login")):
        return False
    return True


def _account_summary(account_context: dict[str, Any] | None) -> dict[str, Any]:
    if not account_context:
        return {"available": False}
    users = account_context.get("users") or {}
    counts = {"root": 0, "admin": 0, "interactive_unprivileged": 0, "service": 0, "unknown": 0}
    for u in users.values():
        klass = str(u.get("class") or "unknown")
        if klass == "interactive_unprivileged" and not _is_interactive_user(u):
            klass = "service"
        counts[klass] = counts.get(klass, 0) + 1
    return {
        "available": True,
        "total_users": len(users),
        "total_groups": len(account_context.get("groups") or {}),
        "counts": counts,
        "admin_users": [k for k, v in users.items() if str(v.get("class") or "") == "admin"][:10],
        "unprivileged_users": [k for k, v in users.items() if _is_interactive_user(v)][:10],
    }


def _template_source(name: str) -> str:
    # pkgutil works both from the source tree and from inside a zipapp bundle.
    data = pkgutil.get_data("kylin_audit.report", f"templates/{name}")
    if data is None:
        raise RuntimeError(f"Report template not found: {name}")
    return data.decode("utf-8")


def _report_title(result: dict[str, Any]) -> str:
    host = result.get("host") or {}
    profile = result.get("profile") or {}
    flavor = {"desktop": "Desktop", "server": "Server"}.get(
        str(profile.get("system_type") or ""), "Kylin"
    )

    # Prefer the exact /etc/os-release VERSION field. The slug keeps the
    # report filename stable while preserving version tokens such as V10 SP1.
    version_text = str(host.get("VERSION") or "").strip()
    if not version_text:
        version_text = str(host.get("PRETTY_NAME") or "").strip()
    version_slug = "-".join(re.findall(r"[A-Za-z0-9]+", version_text))
    if not version_slug:
        version_slug = str(host.get("VERSION_ID") or "Unknown").strip() or "Unknown"

    hostname = re.sub(r"\s+", "-", str(host.get("hostname") or "unknown").strip())
    return f"Kylin-{flavor}-{version_slug}-{hostname}权限基线检查报告"


def write_html(
    result: dict[str, Any],
    path: str | Path,
    *,
    content_rules: Iterable[ContentRule] = (),
) -> Path:
    environment = Environment(
        loader=DictLoader({"report.html.j2": _template_source("report.html.j2")}),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = environment.get_template("report.html.j2")

    findings = _findings_with_content_metadata(
        result.get("findings", []), content_rules
    )
    risk_records = [
        finding
        for finding in findings
        if finding.get("status") in {"FAIL", "NEED_REVIEW"}
    ]
    collection_errors = [
        finding
        for finding in findings
        if finding.get("status") == "COLLECT_ERROR"
    ]
    other_records = [
        finding
        for finding in findings
        if finding.get("status") in _OTHER_STATUSES
    ]
    account_context = result.get("account_context") or {}
    display_risk = [
        _display_finding(finding, account_context) for finding in risk_records
    ]
    display_errors = [
        _display_finding(finding, account_context) for finding in collection_errors
    ]
    display_other_records = [
        _display_finding(finding, account_context) for finding in other_records
    ]
    summary = result.get("summary", {})
    gate = result.get("gate") or {}

    gate_blocked_count = _annotate_gate_findings(display_risk, gate)
    display_risk.sort(
        key=lambda finding: (
            0 if finding.get("gate_blocked") else 1,
            _STATUS_ORDER.get(finding.get("status", ""), 9),
            finding.get("checker", ""),
            finding.get("resource", ""),
        )
    )
    display_errors.sort(
        key=lambda finding: (
            finding.get("checker", ""),
            finding.get("resource", ""),
        )
    )
    display_other_records.sort(
        key=lambda finding: (
            _STATUS_ORDER.get(finding.get("status", ""), 9),
            finding.get("checker", ""),
            finding.get("resource", ""),
        )
    )

    risk_groups = _build_risk_groups(display_risk)
    risk_count = len(display_risk)
    risk_notice_count = max(0, risk_count - gate_blocked_count)
    error_count = len(display_errors)
    other_count = len(display_other_records)
    pass_count = int(summary.get("PASS", 0) or 0)
    chart_items, chart_total, pass_rate = _chart_data(
        pass_count,
        gate_blocked_count,
        risk_notice_count,
        other_count,
        error_count,
    )
    gate_reasons = gate.get("reasons") or []
    gate_reason_count = int(gate.get("reason_count") or len(gate_reasons))
    gate_reason_items = _gate_reason_refs(gate_reasons, risk_groups)
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        template.render(
            result=result,
            report_title=_report_title(result),
            risk_groups=risk_groups,
            risk_count=risk_count,
            risk_notice_count=risk_notice_count,
            gate_blocked_count=gate_blocked_count,
            collection_errors=display_errors,
            collection_error_groups=_issue_groups(display_errors),
            collection_error_count=error_count,
            other_records=display_other_records,
            other_groups=_issue_groups(display_other_records),
            other_count=other_count,
            chart_items=chart_items,
            chart_total=chart_total,
            pass_rate=pass_rate,
            gate=gate,
            gate_decision=gate.get("decision", "PASS"),
            gate_reasons=gate_reason_items,
            gate_reason_count=gate_reason_count,
            gate_truncated=bool(gate.get("truncated")),
        ),
        encoding="utf-8",
    )
    return output
