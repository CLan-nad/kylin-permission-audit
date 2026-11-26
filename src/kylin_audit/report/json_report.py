from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_json(result: dict[str, Any], path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return output


_DETAIL_STATUSES = {"FAIL", "STRICTER", "NEED_REVIEW", "COLLECT_ERROR"}
_BASELINE_KEYS = (
    "id",
    "checker",
    "check",
    "reference",
    "row_number",
    "sheet",
    "category",
    "description",
    "services",
    "patterns",
    "owner",
    "group",
    "group_policy",
    "managed_targets",
    "modes",
    "capabilities",
    "selector",
    "directives",
    "note",
)


def _baseline_key(baseline: dict[str, Any]) -> str:
    baseline_id = str(baseline.get("id") or "")
    if baseline_id:
        return baseline_id
    return "{}:{}:{}".format(
        baseline.get("checker") or "unknown",
        baseline.get("check") or "",
        baseline.get("row_number") or "",
    )


def _baseline_rule(baseline: dict[str, Any]) -> dict[str, Any]:
    return {
        key: baseline[key]
        for key in _BASELINE_KEYS
        if key in baseline and baseline[key] not in (None, "", [], {})
    }


def _compact_baseline(baseline: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "checker", "check", "reference", "row_number")
    return {
        key: baseline[key]
        for key in keys
        if key in baseline and baseline[key] not in (None, "", [], {})
    }


def _compact_actual(actual: object) -> dict[str, Any]:
    if not isinstance(actual, dict):
        return {}
    compact: dict[str, Any] = {}
    for key, value in actual.items():
        if key == "services":
            # The service list belongs to the baseline rule, not to each finding.
            continue
        if value in (None, "", [], {}):
            continue
        compact[str(key)] = value
    return compact


def build_summary(result: dict[str, Any]) -> dict[str, Any]:
    """Build a compact, analysis-oriented view of a full result.

    ``result.json`` remains the evidence of record.  This summary keeps only
    actionable findings and describes each baseline rule once instead of
    repeating its full service list and description on every finding.  PASS and
    NOT_APPLICABLE outcomes remain available as counts and in ``by_baseline``;
    their full records stay in ``result.json``.
    """
    findings = result.get("findings", [])
    by_checker: dict[str, dict[str, int]] = {}
    by_baseline: dict[str, dict[str, int]] = {}
    baseline_index: dict[str, dict[str, Any]] = {}
    details: list[dict[str, Any]] = []
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            checker = str(finding.get("checker") or "unknown")
            status = str(finding.get("status") or "unknown")
            counts = by_checker.setdefault(checker, {})
            counts[status] = counts.get(status, 0) + 1

            baseline = finding.get("baseline")
            if isinstance(baseline, dict):
                baseline_key = _baseline_key(baseline)
                if baseline_key not in baseline_index:
                    baseline_index[baseline_key] = _baseline_rule(baseline)
                baseline_counts = by_baseline.setdefault(baseline_key, {})
                baseline_counts[status] = baseline_counts.get(status, 0) + 1

            if status not in _DETAIL_STATUSES:
                continue
            entry: dict[str, Any] = {}
            for key in ("checker", "reference", "resource", "status", "message"):
                value = finding.get(key)
                if value not in (None, ""):
                    entry[key] = value
            if isinstance(baseline, dict):
                entry["baseline_id"] = _baseline_key(baseline)
                entry["baseline"] = _compact_baseline(baseline)
            actual = _compact_actual(finding.get("actual"))
            if actual:
                entry["actual"] = actual
            if finding.get("evidence") not in (None, {}, []):
                entry["evidence"] = finding["evidence"]
            details.append(entry)

    evidence: list[dict[str, Any]] = []
    raw_evidence = result.get("evidence", [])
    if isinstance(raw_evidence, list):
        for item in raw_evidence:
            if not isinstance(item, dict):
                continue
            entry = {
                "command": item.get("command"),
                "exit_code": item.get("exit_code"),
                "duration_ms": item.get("duration_ms"),
            }
            stdout = item.get("stdout")
            if isinstance(stdout, str):
                entry["stdout_chars"] = len(stdout)
            stderr = item.get("stderr")
            if isinstance(stderr, str) and stderr:
                limit = 4000
                entry["stderr"] = stderr[:limit]
                if len(stderr) > limit:
                    entry["stderr_truncated"] = True
            evidence.append(entry)

    return {
        "schema_version": result.get("schema_version"),
        "scan_time": result.get("scan_time"),
        "host": result.get("host"),
        "baseline": result.get("baseline"),
        "reference": result.get("reference"),
        "profile": result.get("profile"),
        "summary": result.get("summary"),
        "detail_policy": {
            "included_statuses": ["FAIL", "STRICTER", "NEED_REVIEW", "COLLECT_ERROR"],
            "counted_only_statuses": ["PASS", "NOT_APPLICABLE"],
            "note": "仅计数状态与完整证据见同目录 result.json",
        },
        "by_checker": by_checker,
        "by_baseline": by_baseline,
        "baseline_rules": baseline_index,
        "findings": details,
        "evidence": evidence,
    }
