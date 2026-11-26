from __future__ import annotations

import gzip
import hashlib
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


def write_gzip_json(payload: dict[str, Any], path: str | Path) -> Path:
    """Write deterministic gzip-compressed JSON (mtime pinned to 0)."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    output.write_bytes(gzip.compress(raw, compresslevel=9, mtime=0))
    return output


def read_json(path: str | Path) -> dict[str, Any]:
    """Load a result file, transparently handling `.json.gz`."""
    source = Path(path)
    if source.suffix == ".gz":
        raw = gzip.decompress(source.read_bytes())
    else:
        raw = source.read_bytes()
    return json.loads(raw.decode("utf-8"))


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


def _aggregate_findings(
    findings: object,
) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]], dict[str, dict[str, Any]]]:
    by_checker: dict[str, dict[str, int]] = {}
    by_baseline: dict[str, dict[str, int]] = {}
    baseline_index: dict[str, dict[str, Any]] = {}
    if not isinstance(findings, list):
        return by_checker, by_baseline, baseline_index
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
    return by_checker, by_baseline, baseline_index


_STDERR_INLINE_LIMIT = 4000


def split_evidence(
    result: dict[str, Any], *, name: str = "evidence.json.gz"
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Move raw command output out of `result.json` into its own file.

    The raw stdout of a full-disk `stat` or a systemd inventory is by far the
    heaviest part of a result payload and the least often read.  `result.json`
    keeps a compact index (command, exit code, duration, output size, sha256 and
    a truncated stderr) plus the name/digest of the evidence archive, so a
    reader can tell exactly what was collected without loading megabytes.
    """
    items = result.get("evidence") or []
    index: list[dict[str, Any]] = []
    raw_items: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_items.append(item)
        stdout = item.get("stdout")
        stdout_text = stdout if isinstance(stdout, str) else ""
        stderr = item.get("stderr")
        stderr_text = stderr if isinstance(stderr, str) else ""
        entry: dict[str, Any] = {
            "command": item.get("command"),
            "exit_code": item.get("exit_code"),
            "duration_ms": item.get("duration_ms"),
            "stdout_chars": len(stdout_text),
            "stdout_sha256": hashlib.sha256(
                stdout_text.encode("utf-8", "surrogatepass")
            ).hexdigest(),
        }
        if stderr_text:
            entry["stderr"] = stderr_text[:_STDERR_INLINE_LIMIT]
            if len(stderr_text) > _STDERR_INLINE_LIMIT:
                entry["stderr_truncated"] = True
                entry["stderr_chars"] = len(stderr_text)
        index.append(entry)

    payload = {
        "schema_version": result.get("schema_version"),
        "scan_time": result.get("scan_time"),
        "host": result.get("host"),
        "items": raw_items,
    }
    archive = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
        "utf-8"
    )

    split = dict(result)
    split["evidence"] = index
    split["evidence_file"] = name
    split["evidence_sha256"] = hashlib.sha256(archive).hexdigest()
    split["evidence_count"] = len(raw_items)
    return split, payload



def compact_result(result: dict[str, Any], *, keep_pass: bool = False) -> dict[str, Any]:
    """Drop per-item PASS records from the evidence-of-record payload.

    PASS findings are the bulk of `result.json` (roughly 80-90% of bytes on
    real hosts) while carrying the least analytical value: the outcome is fully
    described by the counts in `summary` plus the `aggregates` block written
    here.  Everything else (FAIL/STRICTER/NEED_REVIEW/COLLECT_ERROR and the
    raw command evidence) is preserved unchanged.
    """
    findings = result.get("findings") or []
    by_checker, by_baseline, _ = _aggregate_findings(findings)
    compacted = dict(result)
    if not keep_pass:
        compacted["findings"] = [
            finding
            for finding in findings
            if not (isinstance(finding, dict) and finding.get("status") == "PASS")
        ]
        compacted["detail_policy"] = {
            "included_statuses": ["FAIL", "STRICTER", "NEED_REVIEW", "COLLECT_ERROR", "NOT_APPLICABLE"],
            "counted_only_statuses": ["PASS"],
            "note": "PASS 明细默认不落盘；数量与分布见 summary/aggregates，使用 --keep-pass 保留全部明细",
        }
    compacted["aggregates"] = {"by_checker": by_checker, "by_baseline": by_baseline}
    return compacted


def build_summary(result: dict[str, Any]) -> dict[str, Any]:
    """Build a compact, analysis-oriented view of a full result.

    ``result.json`` remains the evidence of record.  This summary keeps only
    actionable findings and describes each baseline rule once instead of
    repeating its full service list and description on every finding.  PASS and
    NOT_APPLICABLE outcomes remain available as counts and in ``by_baseline``;
    their full records stay in ``result.json``.
    """
    findings = result.get("findings", [])
    by_checker, by_baseline, baseline_index = _aggregate_findings(findings)
    details: list[dict[str, Any]] = []
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            status = str(finding.get("status") or "unknown")
            baseline = finding.get("baseline")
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
            if "stdout_chars" in item:
                entry["stdout_chars"] = item["stdout_chars"]
            else:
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
