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

_UDEV_DIRECTIVE_REQUIREMENTS = {
    "TAG+=uaccess": "仅授权设备可应用 uaccess 标签",
    "RUN{builtin}+=uaccess": "uaccess 内建项不得被替换或放宽",
    "RUN+=external": "RUN+= 引用的外部程序及其依赖必须仅 root 可写",
    "IMPORT{program}=external": "IMPORT{program} 引用的外部程序及其依赖必须仅 root 可写",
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
_INVENTORY_ONLY_RULES = {("polkit", "polkit-0043")}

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
        "root 定时任务入口宜纳入审批白名单",
        "未列入的入口可能存在风险，需核实来源与用途",
    ),
    ("polkit", "polkit_action_defaults"): (
        "action 默认授权不得宽于审批值",
    ),
    ("polkit", "polkit_rule_files"): (
        "规则文件及符号链接链必须由 root 拥有且非 root 不可写",
        "最终类型必须为普通文件",
    ),
    ("polkit", "polkit_action_inventory"): (
        "未列入基线的 action，默认免认证需有审批依据",
    ),
    ("polkit", "polkit_permissive_exec"): (
        "宽松 action 不得执行可传任意参数的通用命令",
        "须用 exec.argv 限定参数",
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
    elif check == "polkit_permissive_exec":
        commands = params.get("dangerous_execs")
        if isinstance(commands, list) and commands:
            parts.append("通用命令：" + _preview_paths([str(item) for item in commands], 3))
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
    directive_items = [str(item) for item in (baseline.get("directives") or [])]
    if directive_items:
        if baseline.get("checker") == "udev":
            for directive in directive_items:
                requirement = _UDEV_DIRECTIVE_REQUIREMENTS.get(directive)
                if requirement:
                    lines.append(requirement)
                else:
                    lines.append(f"指令：{directive}")
        else:
            lines.append("指令：" + ", ".join(directive_items))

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


_ASSET_SCOPE_LABELS = {
    "container_image": "容器镜像层资产",
    "component_layer": "自研组件层资产",
    "backup_asset": "备份资产",
    "host": "当前宿主",
}

_ASSET_AGGREGATE_SCOPES = {"container_image", "component_layer", "backup_asset"}


def _asset_scope(path: Any) -> str:
    value = str(path or "")
    if "/docker/overlay2/" in value:
        return "container_image"
    if "/var/opt/kaiming/layers/" in value:
        return "component_layer"
    if "/.backup/" in value:
        return "backup_asset"
    return "host"


def _actual_text(actual: dict[str, Any]) -> str:
    if not actual:
        return "不存在"
    if actual.get("asset_scope"):
        scope = str(actual.get("asset_scope") or "host")
        label = _ASSET_SCOPE_LABELS.get(scope, scope)
        count = int(actual.get("count") or 0)
        samples = [
            str(item)
            for item in (actual.get("samples") or [])
            if str(item)
        ][:5]
        lines = [f"资产范围：{label}", f"命中：{count} 项"]
        if samples:
            lines.append("样本：")
            lines.extend(samples)
        if count > len(samples):
            lines.append(f"...另有 {count - len(samples)} 项，完整证据保留在 result.json")
        return chr(10).join(lines)
    if "issues" in actual and (
        actual.get("path") or "checked_count" in actual
    ):
        issues = actual.get("issues") or []
        if not issues:
            checked = int(actual.get("checked_count") or 0)
            files = int(actual.get("file_count") or 0)
            return f"已核查 {checked} 条 udev 指令，涉及 {files} 个规则文件，未发现可替换的外部程序。"
        lines: list[str] = []
        for item in issues[:30]:
            if not isinstance(item, dict):
                continue
            line = str(item.get("line") or "").strip()
            directive = str(item.get("directive") or "").strip()
            problem = str(item.get("problem") or "").strip()
            if directive:
                prefix = f"第 {line} 行：" if line else ""
                lines.append(prefix + directive)
            if problem:
                lines.append("问题：" + problem)
        if len(issues) > 30:
            lines.append(f"...另有 {len(issues) - 30} 条，完整证据保留在 result.json")
        return chr(10).join(lines)
    if "action" in actual and "any" in actual:
        lines = []
        for field in ("any", "inactive", "active"):
            value = actual.get(field)
            lines.append(f"{field}={'-' if value is None else value}")
        exec_path = str(actual.get("exec_path") or "").strip()
        if exec_path:
            lines.append(f"exec.path={exec_path}")
            argv = actual.get("exec_argv")
            if isinstance(argv, list) and argv:
                lines.append("exec.argv=" + "、".join(str(item) for item in argv))
            else:
                lines.append("exec.argv=未配置")
        return chr(10).join(lines)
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
            "Action 总数：{}；宽松：{} 个；命中通用命令：{} 个".format(
                actual.get("actions", 0),
                actual.get("permissive_exec_count", 0),
                actual.get("match_count", 0),
            )
        ]
        matches = actual.get("matches") or []
        for item in matches[:5]:
            action = item.get("action", "?")
            exec_path = item.get("exec_path", "?")
            contexts = "、".join(str(v) for v in (item.get("contexts") or []))
            argv = item.get("exec_argv") or []
            arg_note = "argv：" + "、".join(str(v) for v in argv) if argv else "无 argv 限制"
            lines.append(f"{action} → {exec_path}（{contexts} 宽松，{arg_note}）")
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
    if actual.get("kind") and actual.get("path") and actual.get("issue"):
        return chr(10).join([
            f"路径：{actual['path']}",
            f"问题：{actual['issue']}",
        ])
    if "root_jobs" in actual and (
        "reviews" in actual or "review_count" in actual or "problem_count" in actual
    ):
        reviews = [str(item) for item in (actual.get("reviews") or []) if str(item)]
        problem_count = int(actual.get("problem_count") or 0)
        review_count = int(actual.get("review_count") or len(reviews))
        lines = [f"Root 任务：{int(actual.get('root_jobs') or 0)}"]
        if problem_count:
            lines.append(f"可判定问题：{problem_count} 条")
        if review_count:
            lines.append(f"潜在风险：{review_count} 条")
        lines.extend(reviews[:5])
        if review_count > 5:
            lines.append(f"...另有 {review_count - 5} 条")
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
    entry = actual.get("focus_entry")
    if isinstance(entry, dict):
        command = str(entry.get("command") or entry.get("identifier") or "")
        return f"命令：{command}" if command else "-"
    if "unlisted_count" in actual:
        unlisted = actual.get("unlisted") or []
        total = int(actual["unlisted_count"])
        lines = [f"入口：{actual.get('entries', 0)} 个", f"未列入（{total} 个）："]
        show = list(unlisted)[:10]
        for item in show:
            if isinstance(item, dict):
                command = str(item.get("command") or item.get("identifier") or "")
                source = str(item.get("source") or "")
                line = str(item.get("line") or "")
                location = source + (f":{line}" if line else "")
                suffix = f"（来源：{location}）" if source else ""
                lines.append(f"  {command}{suffix}")
            else:
                lines.append(f"  {item}")
        if total > len(show):
            lines.append(f"  ...另有 {total - len(show)} 个，完整证据保留在 result.json")
        return chr(10).join(lines)
    if (
        "entries" in actual
        and "mode" not in actual
        and "count" in actual
        and "file_count" in actual
    ):
        count = int(actual.get("count") or 0)
        file_count = int(actual.get("file_count") or 0)
        problem_count = int(actual.get("problem_count") or 0)
        review_count = int(actual.get("review_count") or 0)
        lines = [
            f"命中：{count} 条，涉及 {file_count} 个文件",
            f"可判定问题：{problem_count} 条；潜在风险：{review_count} 条",
        ]
        files = actual.get("files") or []
        if isinstance(files, list):
            risk_files = [
                item
                for item in files
                if isinstance(item, dict)
                and (
                    int(item.get("problem_count") or 0)
                    + int(item.get("review_count") or 0)
                    > 0
                )
            ]
            for item in risk_files[:5]:
                path = str(item.get("path") or "-")
                file_entries = int(item.get("count") or 0)
                file_problems = int(item.get("problem_count") or 0)
                file_reviews = int(item.get("review_count") or 0)
                lines.append(
                    f"{path}：{file_entries} 条（问题 {file_problems}，潜在风险 {file_reviews}）"
                )
            risk_file_count = int(actual.get("risk_file_count") or len(risk_files))
            if risk_file_count > 5:
                lines.append(f"...另有 {risk_file_count - 5} 个文件存在问题")
        return chr(10).join(lines)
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
            group_context = str(actual.get("group_context") or "").strip()
            if group_context:
                lines.append(group_context)
            owner_context = str(actual.get("owner_context") or "").strip()
            if owner_context:
                lines.append(owner_context)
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


def _ownership_impact_text(
    finding: dict[str, Any],
    account_context: dict[str, Any] | None,
) -> str:
    actual = finding.get("actual") or {}
    baseline = finding.get("baseline") or {}
    users = (account_context or {}).get("users") or {}
    owner = str(actual.get("owner") or "-")
    group = str(actual.get("group") or "-")
    expected_owner = str(baseline.get("owner") or "root")
    owner_role = _account_role(users.get(owner))
    group_known, group_roles = _group_member_roles(group, account_context)
    # sudo/wheel accounts are still ordinary non-root users.  Only "root" vs
    # "not root" matters for this impact decision.
    group_has_normal_user = bool(group_roles["interactive"] or group_roles["admin"])
    group_unconfirmed = not group_known or bool(group_roles["unknown"])
    mode_text = str(actual.get("mode") or "")
    try:
        mode = int(mode_text or "0000", 8)
    except (TypeError, ValueError):
        mode = 0

    if mode & 0o002:
        return (
            f"权限 {mode_text or '未知'} 允许其他用户写入；"
            "任意本地用户可直接篡改该特权资源。"
        )
    if owner_role in {"interactive", "admin"} and mode & 0o200:
        return (
            f"该资源应由 {expected_owner} 管理；当前属主 {owner} 非 {expected_owner} "
            "且拥有写权限，普通用户可直接替换或篡改，形成提权路径。"
        )
    if mode & 0o020 and group_has_normal_user:
        return (
            f"权限 {mode_text} 允许属组写入，属组 {group} 含普通用户；"
            "普通用户可直接篡改该特权资源。"
        )
    if mode & 0o020 and group_unconfirmed:
        return (
            f"权限 {mode_text} 允许属组写入，属组成员未确认；"
            "需人工核实是否存在普通用户。"
        )
    if group_has_normal_user and mode & 0o040:
        return (
            f"普通用户可通过属组 {group} 读取该资源，"
            "但无属组写权限，未形成直接篡改路径。"
        )
    if group_has_normal_user:
        return (
            f"属组 {group} 含普通用户，但当前权限未向属组开放读取，"
            "未发现直接访问路径。"
        )
    if owner_role == "service" and mode & 0o200:
        return "属主为系统服务账号且拥有写权限，需结合该服务账号的可控性评估。"
    if not _account_context_available(account_context):
        return "账号上下文不可用，无法排除普通用户可利用性，需人工核实。"
    if (owner != expected_owner and owner_role == "unknown") or (
        group != str(baseline.get("group") or "") and group_unconfirmed
    ):
        return "账号身份未完全确认，无法排除普通用户可利用性，需人工核实。"
    return "未形成普通用户写入路径。"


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
    if (
        finding.get("checker") == "cron"
        and str(baseline.get("check") or "") == "cron_root_whitelist"
        and status == "NEED_REVIEW"
    ):
        return (
            "未列入白名单的 root 定时任务可能是正常组件，也可能被用于持久化；"
            "需核实命令来源、文件权限与实际用途。",
            "影响（本次判定）",
        )
    params = baseline.get("params") or {}
    impact = str(baseline.get("impact") or params.get("impact") or "").strip()
    if impact:
        rule_id = baseline.get("id")
        source = "影响（基线规则）" if rule_id else "影响（基线表）"
        return impact, source

    note = str(baseline.get("note") or baseline.get("description") or "").strip()
    if note:
        rule_id = baseline.get("id")
        source = "影响（基线规则）" if rule_id else "影响（基线表）"
        return note, source

    if (
        status == "NEED_REVIEW"
        and not baseline
        and finding.get("checker") == "device_nodes"
    ):
        return (
            "权限允许普通用户写入该设备；具体影响取决于设备接口和驱动，需结合实际用途与访问控制评估。",
            "影响（本次判定）",
        )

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
    baseline_text = _baseline_text(
        finding.get("baseline") or {},
        finding.get("actual") or {},
    )
    if (
        baseline_text in {"", "-"}
        and finding.get("checker") == "device_nodes"
        and finding.get("status") == "NEED_REVIEW"
    ):
        baseline_text = "待评估设备节点"
    return {
        **finding,
        "checker_label": CHECKER_LABELS.get(
            finding.get("checker", ""), finding.get("checker", "")
        ),
        "status_label": STATUS_LABELS.get(
            finding.get("status", ""), finding.get("status", "")
        ),
        "baseline_text": baseline_text,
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


def _split_unlisted_entries(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Render each unlisted root cron entry as its own report row."""
    expanded: list[dict[str, Any]] = []
    for finding in findings:
        baseline = finding.get("baseline") or {}
        actual = finding.get("actual") or {}
        items = actual.get("unlisted")
        if (
            baseline.get("check") == "cron_root_whitelist"
            and isinstance(items, list)
            and len(items) > 1
            and all(isinstance(item, dict) for item in items)
        ):
            for item in items:
                copy = dict(finding)
                copy_actual = dict(actual)
                copy_actual["unlisted"] = [item]
                copy_actual["unlisted_count"] = 1
                copy_actual["focus_entry"] = item
                copy["actual"] = copy_actual
                source = str(item.get("source") or "")
                line = str(item.get("line") or "")
                if source:
                    copy["resource"] = f"{source}:{line}" if line else source
                expanded.append(copy)
            continue
        expanded.append(finding)
    return expanded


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


def _other_summary_groups(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate non-actionable records into compact report summaries."""
    statuses: dict[str, list[dict[str, Any]]] = {}
    for finding in records:
        statuses.setdefault(str(finding.get("status") or ""), []).append(finding)

    groups: list[dict[str, Any]] = []
    for status in sorted(
        statuses, key=lambda value: (_STATUS_ORDER.get(value, 9), value)
    ):
        buckets: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for finding in statuses[status]:
            baseline = finding.get("baseline") or {}
            key = (
                str(finding.get("checker") or ""),
                str(baseline.get("id") or ""),
                str(finding.get("message_text") or ""),
            )
            buckets.setdefault(key, []).append(finding)

        items: list[dict[str, Any]] = []
        for (checker, _baseline_id, reason), findings in buckets.items():
            title_finding = findings[0]
            title_baseline = dict(title_finding.get("baseline") or {})
            title_baseline.pop("note", None)
            title_finding = {**title_finding, "baseline": title_baseline}
            resources = sorted(
                {
                    str(finding.get("resource") or "")
                    for finding in findings
                    if str(finding.get("resource") or "")
                }
            )
            items.append(
                {
                    "checker_label": CHECKER_LABELS.get(checker, checker),
                    "rule_label": _rule_title(title_finding),
                    "reason": reason or "-",
                    "count": len(findings),
                    "resource_sample": "、".join(resources[:3]) or "-",
                    "resource_count": len(resources),
                    "more_resource_count": max(0, len(resources) - 3),
                }
            )
        items.sort(
            key=lambda item: (
                -int(item["count"]),
                str(item["rule_label"]),
                str(item["resource_sample"]),
            )
        )
        groups.append(
            {
                "status": status,
                "label": STATUS_LABELS.get(status, status),
                "count": len(statuses[status]),
                "item_count": len(items),
                "entries": items,
            }
        )
    return groups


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


# Whitelist checkers have one baseline rule per approved file, so grouping by
# rule would split the same category into many tiny groups (or leave unlisted
# files in a rule-less group).  Aggregate these by checker instead.
_MERGE_BY_CHECKER = {"suid_sgid", "capabilities"}

# Keep the visible rule name readable while retaining baseline ids internally.
_RULE_TITLE_OVERRIDES = {
    "dac-0003": "根目录不可被非 root 改写",
    "dac-0006": "共享库与加载入口不可被普通用户替换",
    "dac-0015": "认证栈与口令文件不可被非授权改写",
    "dac-0017": "凭证与私钥目录不可被普通用户进入",
    "dac-0025": "systemd 单元文件不可被普通用户篡改",
    "dac-0028": "系统调度与任务配置不可被普通用户篡改",
    "dac-0061": "引导配置不可被普通用户写入",
    "systemd-0001": "服务执行目标不可被普通用户替换",
    "systemd-0002": "服务启停脚本不可被普通用户改写",
    "systemd-0003": "sh -c 插值参数不可被普通用户控制",
    "systemd-0004": "环境文件与工作目录不可被普通用户控制",
    "systemd-0005": "状态目录与 UMask 不得放宽为普通用户可写",
    "systemd-0006": "运行身份与能力不得过宽",
    "cron-0004": "root 定时任务必须在审批白名单内",
    "device_nodes-0018": "普通用户不可访问虚拟化与数据面设备",
    "device_nodes-0024": "专用硬件设备不可被普通用户写入",
    "udev-0003": "udev 外部程序不可被普通用户替换",
    "udev-0004": "udev 导入属性时外部程序不可被普通用户替换",
    "polkit-0017": "udisks2 SMART 与磁盘电源控制需认证",
    "polkit-0018": "udisks2 系统盘与外部卷管理需认证",
    "polkit-0043": "polkit 规则文件必须经过审批",
    "polkit-0044": "未列入 action 默认免认证需有审批依据",
    "polkit-0045": "宽松 action 不可执行通用命令",
}

_CHECK_TITLES = {
    "exec_target": "服务执行目标",
    "auxiliary_exec": "服务启停脚本",
    "shell_interpolation": "Shell 动态插值",
    "environment": "环境文件与工作目录",
    "directories_umask": "状态目录与 UMask",
    "identity_capabilities": "运行身份与能力",
    "cron_exec_chain": "cron 执行链",
    "cron_referenced_objects": "cron 引用对象",
    "cron_environment": "cron 环境变量",
    "cron_root_whitelist": "root 定时任务审批白名单",
    "user_crontab_permissions": "用户 crontab 权限",
    "polkit_action_inventory": "未列入 action 盘点",
    "polkit_permissive_exec": "宽松 action 执行通用命令",
}

_RULE_TITLE_MAX = 40


def _clean_category(value: Any) -> str:
    text = str(value or "").strip()
    text = re.sub(r"^[一二三四五六七八九十百]+、\s*", "", text)
    text = re.sub(r"\s*基线$", "", text)
    return text.strip()


def _short_action_name(action_id: str) -> str:
    return action_id.rsplit(".", 1)[-1] if action_id else ""


def _rule_title(finding: dict[str, Any]) -> str:
    """Return a readable rule name without changing the baseline rule id."""
    baseline = finding.get("baseline") or {}
    rule_id = str(baseline.get("id") or "")
    override = _RULE_TITLE_OVERRIDES.get(rule_id)
    if override:
        return override

    params = baseline.get("params")
    params = params if isinstance(params, dict) else {}
    check = str(baseline.get("check") or "")
    if check == "polkit_action_defaults":
        component = str(params.get("component") or "").strip()
        actions = params.get("actions")
        action_ids = [
            str(item.get("id") or "")
            for item in actions or []
            if isinstance(item, dict) and item.get("id")
        ] if isinstance(actions, list) else []
        if component and action_ids:
            suffix = f" 等 {len(action_ids)} 个 action" if len(action_ids) > 1 else ""
            return f"{component}：{_short_action_name(action_ids[0])}{suffix}"
        if component:
            return f"{component}：action 默认授权"
    elif check == "polkit_rule_files":
        component = str(params.get("component") or "").strip()
        paths = params.get("paths")
        if isinstance(paths, list) and paths:
            rule_file = posixpath.basename(str(paths[0]))
            return f"{component}：{rule_file}" if component else rule_file
    title = _CHECK_TITLES.get(check)
    if title:
        return title

    patterns = baseline.get("patterns")
    if isinstance(patterns, list) and patterns:
        first = str(patterns[0])
        return f"{first} 等 {len(patterns)} 类路径" if len(patterns) > 1 else first

    source = str(baseline.get("note") or baseline.get("description") or "").strip()
    if source:
        title = re.split(r"[。；，：]", source, maxsplit=1)[0].strip()
        title = re.sub(r"^若", "", title).strip()
        title = re.sub(r"时$", "", title).strip()
        if title:
            if len(title) > _RULE_TITLE_MAX:
                title = title[: _RULE_TITLE_MAX - 1].rstrip() + "…"
            return title

    category = _clean_category(baseline.get("category"))
    if category:
        return category
    return "未命名规则"


def _is_inventory_only_notice(finding: dict[str, Any]) -> bool:
    if finding.get("status") != "NEED_REVIEW":
        return False
    baseline = finding.get("baseline") or {}
    key = (
        str(finding.get("checker") or ""),
        str(baseline.get("id") or ""),
    )
    return key in _INVENTORY_ONLY_RULES


def _asset_summary_finding(
    checker: str,
    scope: str,
    findings: list[dict[str, Any]],
) -> dict[str, Any]:
    label = _ASSET_SCOPE_LABELS.get(scope, scope)
    samples = [
        str(finding.get("resource") or "")
        for finding in findings
        if finding.get("resource")
    ][:5]
    summary = dict(findings[0])
    summary.update(
        {
            "resource": f"{label}（{len(findings)} 项）",
            "baseline_text": summary.get("baseline_text") or "基线外核查项",
            "actual_text": _actual_text(
                {
                    "asset_scope": scope,
                    "count": len(findings),
                    "samples": samples,
                }
            ),
            "impact_text": (
                "聚合展示同层资产，原始证据与门禁判定不变；"
                "相关文件仍可能可执行，需确认所在层是否可达。"
            ),
            "impact_label": "影响（本次判定）",
            "message_text": "同一资产范围内的未审批项已聚合展示。",
            "gate_blocked": False,
        }
    )
    return summary


def _collapse_notice_assets(
    checker: str,
    findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Collapse noisy NEED_REVIEW asset layers inside one checker group."""
    if checker not in _MERGE_BY_CHECKER:
        return findings
    by_scope: dict[str, list[dict[str, Any]]] = {}
    ordered_scopes: list[str] = []
    visible: list[dict[str, Any]] = []
    for finding in findings:
        scope = _asset_scope(finding.get("resource"))
        if (
            finding.get("status") == "NEED_REVIEW"
            and not finding.get("gate_blocked")
            and scope in _ASSET_AGGREGATE_SCOPES
        ):
            if scope not in by_scope:
                by_scope[scope] = []
                ordered_scopes.append(scope)
            by_scope[scope].append(finding)
            continue
        visible.append(finding)
    for scope in ordered_scopes:
        visible.append(_asset_summary_finding(checker, scope, by_scope[scope]))
    return visible


def _build_risk_groups(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep gate findings separate and aggregate risk notices by checker type."""
    groups: dict[str, dict[str, Any]] = {}
    for finding in findings:
        checker = str(finding.get("checker") or "")
        baseline = finding.get("baseline") or {}
        baseline_id = str(baseline.get("id") or "")
        is_gate = bool(finding.get("gate_blocked"))
        merged = checker in _MERGE_BY_CHECKER
        if is_gate:
            group_key = (
                f"{checker}|gate"
                if merged
                else f"{checker}|gate|{baseline_id}"
            )
        else:
            group_key = f"{checker}|notice"
        group = groups.setdefault(
            group_key,
            {
                "checker": checker,
                "checker_label": CHECKER_LABELS.get(checker, checker),
                "baseline_id": baseline_id if is_gate and not merged else "",
                "findings": [],
                "gate_count": 0,
                "notice_count": 0,
                "asset_scope": "",
                "collapsed": False,
            },
        )
        group["findings"].append(finding)
        if is_gate:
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
        group["group_id"] = f"R{index:02d}" if group["gate_count"] else ""
        group["is_gate"] = group["gate_count"] > 0
        group["label"] = "门禁阻断" if group["is_gate"] else "风险提示"
        group["badge_class"] = "gate" if group["is_gate"] else "notice"
        group["count"] = len(group["findings"])
        if group["is_gate"]:
            if group["checker"] in _MERGE_BY_CHECKER:
                group["rule_label"] = ""
            elif group["baseline_id"]:
                group["rule_label"] = _rule_title(group["findings"][0])
            else:
                group["rule_label"] = "基线外核查项"
            continue
        if all(
            finding.get("status") == "COLLECT_ERROR"
            for finding in group["findings"]
        ):
            group["rule_label"] = "采集异常"
        else:
            group["rule_label"] = ""
        group["findings"] = _collapse_notice_assets(
            group["checker"], group["findings"]
        )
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

    # Use the exact /etc/os-release VERSION field value as the version segment
    # (e.g. "银河麒麟桌面操作系统V10 SP1"), falling back to PRETTY_NAME /
    # VERSION_ID when it is empty.
    version_text = str(host.get("VERSION") or "").strip()
    if not version_text:
        version_text = str(host.get("PRETTY_NAME") or "").strip()
    if not version_text:
        version_text = str(host.get("VERSION_ID") or "").strip()
    version_text = " ".join(version_text.split()) or "Unknown"

    return f"{version_text}权限基线检查报告"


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
        and not _is_inventory_only_notice(finding)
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
        _display_finding(finding, account_context)
        for finding in _split_unlisted_entries(risk_records)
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
    other_summary_groups = _other_summary_groups(display_other_records)

    risk_groups = _build_risk_groups(display_risk)
    gate_risk_groups = [group for group in risk_groups if group["is_gate"]]
    notice_risk_groups = [group for group in risk_groups if not group["is_gate"]]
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
            gate_risk_groups=gate_risk_groups,
            notice_risk_groups=notice_risk_groups,
            risk_count=risk_count,
            risk_notice_count=risk_notice_count,
            gate_blocked_count=gate_blocked_count,
            collection_errors=display_errors,
            collection_error_groups=_issue_groups(display_errors),
            collection_error_count=error_count,
            other_records=display_other_records,
            other_summary_groups=other_summary_groups,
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
