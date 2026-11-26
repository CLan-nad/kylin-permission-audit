from __future__ import annotations

import pkgutil
import posixpath
from pathlib import Path
from typing import Any

from jinja2 import DictLoader, Environment, select_autoescape

PASS = "PASS"

STATUS_LABELS = {
    "PASS": "通过",
    "STRICTER": "更严格",
    "FAIL": "不合规",
    "NOT_APPLICABLE": "不适用",
    "NEED_REVIEW": "需复核",
    "COLLECT_ERROR": "采集失败",
}

CHECKER_LABELS = {
    "dac": "文件属主与权限位",
    "suid_sgid": "SUID/SGID",
    "capabilities": "capability",
    "device_nodes": "设备节点权限",
    "udev": "udev 规则",
    "systemd_service": "systemd 服务配置",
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
}


def _kind_label(kind: Any) -> str:
    return _KIND_LABELS.get(str(kind), str(kind))


def _baseline_text(baseline: dict[str, Any]) -> str:
    parts: list[str] = []
    owner = baseline.get("owner")
    group = baseline.get("group")
    if owner or group:
        group_text = group or '-'
        if baseline.get("group_policy") == "no_write":
            group_text = f"{group_text}（属组允许只读差异）"
        parts.append(f"属主 {owner or '-'}:{group_text}")
    modes = " / ".join(
        f"{_kind_label(item.get('kind'))} {item.get('mode')}"
        + ("（允许额外 x 位）" if item.get("allow_extra_exec") else "")
        for item in baseline.get("modes", [])
    )
    if modes:
        parts.append(f"权限位 {modes}")
    managed_targets = baseline.get("managed_targets") or []
    if managed_targets:
        targets = " / ".join(
            f"{item.get('path')}（期望 {item.get('owner') or '-'}:{item.get('group') or '-'}）"
            for item in managed_targets
        )
        parts.append(f"托管目标 {targets}")
    capabilities = ", ".join(baseline.get("capabilities") or [])
    if capabilities:
        parts.append(f"权能 {capabilities}")
    directives = ", ".join(baseline.get("directives") or [])
    if directives:
        parts.append(f"指令 {directives}")
    description = str(baseline.get("description") or "").strip()
    if description:
        parts.append(f"说明 {description}")
    check = str(baseline.get("check") or "").strip()
    if check:
        parts.append(f"检查项 {check}")
    services = baseline.get("services") or []
    if services:
        if len(services) <= 6:
            parts.append("服务 " + ", ".join(str(item) for item in services))
        else:
            parts.append(f"服务白名单 {len(services)} 项")
    return "；".join(parts) or "-"


def _actual_text(actual: dict[str, Any]) -> str:
    if not actual:
        return "不存在"
    if "entries" in actual and "mode" not in actual:
        return f"命中 {actual.get('count', 0)} 条指令"
    if "unit" in actual or "services" in actual:
        parts: list[str] = []
        if actual.get("unit"):
            parts.append(f"服务 {actual['unit']}")
        if actual.get("field"):
            parts.append(f"字段 {actual['field']}")
        if actual.get("path"):
            parts.append(f"路径 {actual['path']}")
        if actual.get("issue"):
            parts.append(f"问题 {actual['issue']}")
        if actual.get("user") or actual.get("group"):
            parts.append(
                f"运行身份 {actual.get('user') or '-'}:{actual.get('group') or '-'}"
            )
        capabilities = ", ".join(actual.get("capabilities") or [])
        if capabilities:
            parts.append(f"能力 {capabilities}")
        if actual.get("umask"):
            parts.append(f"UMask {actual['umask']}")
        issues = actual.get("issues")
        if isinstance(issues, list) and len(issues) > 1:
            parts.append(f"共 {len(issues)} 项问题")
        return "；".join(parts) or "未提供细节"
    parts = [
        f"属主 {actual.get('owner') or '-'}:{actual.get('group') or '-'}",
        f"权限 {actual.get('mode')}（{_kind_label(actual.get('kind'))}）",
    ]
    capabilities = ", ".join(actual.get("capabilities") or [])
    if capabilities:
        parts.append(f"权能 {capabilities}")
    if actual.get("target"):
        parts.append(f"链接目标 {actual['target']}")
    return "，".join(parts)


def _mode_has_group_or_other_write(actual: dict[str, Any]) -> bool:
    try:
        mode = int(str(actual.get("mode") or "0000"), 8)
    except ValueError:
        return True
    return bool(mode & 0o022)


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


def _impact_text(finding: dict[str, Any]) -> tuple[str, str]:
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
        return "归属错误，但当前不能据此认定可篡改或提权。", "影响（本次判定）"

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


def _display_finding(finding: dict[str, Any]) -> dict[str, Any]:
    impact_text, impact_label = _impact_text(finding)
    return {
        **finding,
        "checker_label": CHECKER_LABELS.get(
            finding.get("checker", ""), finding.get("checker", "")
        ),
        "status_label": STATUS_LABELS.get(
            finding.get("status", ""), finding.get("status", "")
        ),
        "baseline_text": _baseline_text(finding.get("baseline") or {}),
        "actual_text": _actual_text(finding.get("actual") or {}),
        "message_text": str(finding.get("message") or "").replace("。；", "；"),
        "impact_text": impact_text,
        "impact_label": impact_label,
    }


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


def _template_source(name: str) -> str:
    # pkgutil works both from the source tree and from inside a zipapp bundle.
    data = pkgutil.get_data("kylin_audit.report", f"templates/{name}")
    if data is None:
        raise RuntimeError(f"Report template not found: {name}")
    return data.decode("utf-8")


def write_html(result: dict[str, Any], path: str | Path) -> Path:
    environment = Environment(
        loader=DictLoader({"report.html.j2": _template_source("report.html.j2")}),
        autoescape=select_autoescape(["html", "j2"]),
    )
    template = environment.get_template("report.html.j2")

    findings = result.get("findings", [])
    issues = [
        finding
        for finding in findings
        if finding.get("status") in _ACTIONABLE_STATUSES
    ]
    other_records = [
        finding
        for finding in findings
        if finding.get("status") in _OTHER_STATUSES
    ]
    display_issues = [_display_finding(finding) for finding in issues]
    display_other_records = [
        _display_finding(finding) for finding in other_records
    ]
    sort_key = lambda finding: (
        _STATUS_ORDER.get(finding.get("status", ""), 9),
        finding.get("checker", ""),
        finding.get("resource", ""),
    )
    display_issues.sort(key=sort_key)
    display_other_records.sort(key=sort_key)
    summary_items = [
        {
            "status": status,
            "label": STATUS_LABELS[status],
            "count": result.get("summary", {}).get(status, 0),
        }
        for status in _SUMMARY_ORDER
    ]
    summary = result.get("summary", {})
    profile = result.get("profile") or {}
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        template.render(
            result=result,
            profile=profile,
            issues=display_issues,
            issue_groups=_issue_groups(display_issues),
            other_records=display_other_records,
            other_groups=_issue_groups(display_other_records),
            status_labels=STATUS_LABELS,
            summary_items=summary_items,
            passed_count=summary.get("PASS", 0),
            total_count=sum(item["count"] for item in summary_items),
        ),
        encoding="utf-8",
    )
    return output
