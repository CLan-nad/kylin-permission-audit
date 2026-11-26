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


def _baseline_key(baseline: dict[str, Any]) -> str:
    baseline_id = str(baseline.get("id") or "")
    if baseline_id:
        return baseline_id
    return "{}:{}:{}".format(
        baseline.get("checker") or "unknown",
        baseline.get("check") or "",
        baseline.get("row_number") or "",
    )


def _aggregate_findings(
    findings: object,
) -> tuple[dict[str, dict[str, int]], dict[str, dict[str, int]]]:
    by_checker: dict[str, dict[str, int]] = {}
    by_baseline: dict[str, dict[str, int]] = {}
    if not isinstance(findings, list):
        return by_checker, by_baseline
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
            baseline_counts = by_baseline.setdefault(baseline_key, {})
            baseline_counts[status] = baseline_counts.get(status, 0) + 1
    return by_checker, by_baseline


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
    by_checker, by_baseline = _aggregate_findings(findings)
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
            "note": "PASS 明细默认不落盘；数量与分布见 aggregates，使用 --keep-pass 保留全部明细",
        }
    compacted["aggregates"] = {"by_checker": by_checker, "by_baseline": by_baseline}
    return compacted
