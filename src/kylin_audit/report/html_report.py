from __future__ import annotations

import pkgutil
from pathlib import Path
from typing import Any

from jinja2 import DictLoader, Environment, select_autoescape

PASS = "PASS"
EVIDENCE_PREVIEW_CHARS = 2000

_STATUS_ORDER = {
    "FAIL": 0,
    "COLLECT_ERROR": 1,
    "NEED_REVIEW": 2,
    "STRICTER": 3,
    "NOT_APPLICABLE": 4,
}


def _preview(text: str | None) -> dict[str, Any]:
    text = text or ""
    return {
        "text": text[:EVIDENCE_PREVIEW_CHARS],
        "truncated": len(text) > EVIDENCE_PREVIEW_CHARS,
        "total_chars": len(text),
    }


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
    issues.sort(
        key=lambda finding: (
            _STATUS_ORDER.get(finding.get("status", ""), 9),
            finding.get("checker", ""),
            finding.get("resource", ""),
        )
    )
    evidence = [
        {
            **item,
            "stdout_preview": _preview(item.get("stdout")),
            "stderr_preview": _preview(item.get("stderr")),
        }
        for item in result.get("evidence", [])
    ]

    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        template.render(
            result=result,
            issues=issues,
            passed_count=len(findings) - len(issues),
            total_count=len(findings),
            evidence=evidence,
            preview_limit=EVIDENCE_PREVIEW_CHARS,
        ),
        encoding="utf-8",
    )
    return output
