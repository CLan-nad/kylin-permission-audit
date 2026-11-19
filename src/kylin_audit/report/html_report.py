from __future__ import annotations

import pkgutil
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
    "system": "系统信息",
}

_KIND_LABELS = {"any": "任意", "file": "文件", "dir": "目录"}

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


def _kind_label(kind: Any) -> str:
    return _KIND_LABELS.get(str(kind), str(kind))


def _baseline_text(baseline: dict[str, Any]) -> str:
    parts: list[str] = []
    owner = baseline.get("owner")
    group = baseline.get("group")
    if owner or group:
        parts.append(f"属主 {owner or '-'}:{group or '-'}")
    modes = " / ".join(
        f"{_kind_label(item.get('kind'))} {item.get('mode')}"
        for item in baseline.get("modes", [])
    )
    if modes:
        parts.append(f"权限位 {modes}")
    capabilities = ", ".join(baseline.get("capabilities") or [])
    if capabilities:
        parts.append(f"权能 {capabilities}")
    return "；".join(parts) or "-"


def _actual_text(actual: dict[str, Any]) -> str:
    if not actual:
        return "不存在"
    parts = [
        f"属主 {actual.get('owner') or '-'}:{actual.get('group') or '-'}",
        f"权限 {actual.get('mode')}（{_kind_label(actual.get('kind'))}）",
    ]
    capabilities = ", ".join(actual.get("capabilities") or [])
    if capabilities:
        parts.append(f"权能 {capabilities}")
    return "，".join(parts)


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
    issues = [finding for finding in findings if finding.get("status") != PASS]
    display_issues = [
        {
            **finding,
            "checker_label": CHECKER_LABELS.get(
                finding.get("checker", ""), finding.get("checker", "")
            ),
            "status_label": STATUS_LABELS.get(
                finding.get("status", ""), finding.get("status", "")
            ),
            "baseline_text": _baseline_text(finding.get("baseline") or {}),
            "actual_text": _actual_text(finding.get("actual") or {}),
        }
        for finding in issues
    ]
    issues.sort(
        key=lambda finding: (
            _STATUS_ORDER.get(finding.get("status", ""), 9),
            finding.get("checker", ""),
            finding.get("resource", ""),
        )
    )
    summary_items = [
        {
            "status": status,
            "label": STATUS_LABELS[status],
            "count": result.get("summary", {}).get(status, 0),
        }
        for status in _SUMMARY_ORDER
    ]
    profile = result.get("profile") or {}
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        template.render(
            result=result,
            profile=profile,
            issues=display_issues,
            issue_groups=_issue_groups(display_issues),
            status_labels=STATUS_LABELS,
            summary_items=summary_items,
            passed_count=len(findings) - len(issues),
            total_count=len(findings),
        ),
        encoding="utf-8",
    )
    return output
