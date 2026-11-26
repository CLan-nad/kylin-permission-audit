"""Read-only helpers for inspecting a result file without dumping it whole.

The audit result of a real host is 1-16 MB, and a full `result.json` read can
easily exhaust an agent's context window.  These helpers back the
`kylin-audit query` command: they filter in memory and emit a bounded, compact
view so callers only pay for the rows they actually need.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence

# Most useful first: action items before informational statuses.
STATUS_ORDER = (
    "FAIL",
    "COLLECT_ERROR",
    "NEED_REVIEW",
    "STRICTER",
    "NOT_APPLICABLE",
    "PASS",
)


def normalize_filters(values: Iterable[str] | None) -> list[str]:
    """Split repeated/comma-separated option values into a clean list."""
    result: list[str] = []
    for value in values or ():
        for part in str(value).split(","):
            part = part.strip()
            if part and part not in result:
                result.append(part)
    return result


def _baseline_id(finding: dict[str, Any]) -> str:
    value = finding.get("baseline_id")
    if value:
        return str(value)
    baseline = finding.get("baseline")
    if isinstance(baseline, dict) and baseline.get("id"):
        return str(baseline["id"])
    return ""


def _matches(finding: dict[str, Any], needle: str) -> bool:
    haystack = [
        str(finding.get("resource") or ""),
        str(finding.get("message") or ""),
        str(finding.get("checker") or ""),
        _baseline_id(finding),
        str(finding.get("actual") or ""),
    ]
    return any(needle in item.lower() for item in haystack)


def select_findings(
    findings: Sequence[Any],
    *,
    statuses: Sequence[str] = (),
    checkers: Sequence[str] = (),
    match: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return the matching findings, ordered by status then checker."""
    wanted_status = {item.upper() for item in statuses}
    wanted_checker = {item.lower() for item in checkers}
    needle = match.lower() if match else None
    matched: list[dict[str, Any]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if wanted_status and str(finding.get("status") or "").upper() not in wanted_status:
            continue
        if wanted_checker and str(finding.get("checker") or "").lower() not in wanted_checker:
            continue
        if needle and not _matches(finding, needle):
            continue
        matched.append(finding)

    def sort_key(finding: dict[str, Any]) -> tuple[int, str, str]:
        status = str(finding.get("status") or "").upper()
        rank = STATUS_ORDER.index(status) if status in STATUS_ORDER else len(STATUS_ORDER)
        return rank, str(finding.get("checker") or ""), str(finding.get("resource") or "")

    matched.sort(key=sort_key)
    start = max(offset, 0)
    stop = start + limit if limit and limit > 0 else None
    return matched[start:stop]


def count_findings(findings: Sequence[Any], **filters: Any) -> int:
    """Count matches without materialising more than the filtered list."""
    options = dict(filters)
    options["limit"] = 0
    options["offset"] = 0
    return len(select_findings(findings, **options))


def inline_detail(finding: dict[str, Any]) -> str:
    """One short line of the actual value: mode, owner, capabilities, unit."""
    actual = finding.get("actual")
    if not isinstance(actual, dict):
        return ""
    parts: list[str] = []
    mode = actual.get("mode")
    if mode:
        parts.append(f"mode={mode}")
    owner = actual.get("owner")
    group = actual.get("group")
    if owner or group:
        parts.append(f"{owner or '?'}:{group or '?'}")
    capabilities = actual.get("capabilities")
    if isinstance(capabilities, list) and capabilities:
        parts.append("caps=" + ",".join(str(item) for item in capabilities))
    unit = actual.get("unit")
    if unit and str(unit) != str(finding.get("resource") or ""):
        parts.append(f"unit={unit}")
    field = actual.get("field")
    if field:
        parts.append(f"field={field}")
    return "  ".join(parts)


def format_text(finding: dict[str, Any]) -> str:
    status = str(finding.get("status") or "?")
    checker = str(finding.get("checker") or "?")
    resource = str(finding.get("resource") or "?")
    if len(resource) > 90:
        resource = resource[:87] + "..."
    line = f"{status:<14} {checker:<16} {resource}"
    detail = inline_detail(finding)
    if detail:
        line += f"  {detail}"
    baseline_id = _baseline_id(finding)
    if baseline_id and baseline_id != "unknown::":
        line += f"  [{baseline_id}]"
    return line


def build_stats(result: dict[str, Any], *, top: int = 10) -> list[str]:
    """Bounded overview: host, totals, per-checker counts, top messages."""
    host = result.get("host") or {}
    profile = result.get("profile") or {}
    label = host.get("hostname") or "?"
    ip = host.get("ip")
    profile_label = (
        profile.get("reference_label")
        or profile.get("system_type_label")
        or profile.get("system_type")
        or "?"
    )
    summary = result.get("summary") or {}
    order = [status for status in STATUS_ORDER if status in summary]
    order += [status for status in summary if status not in STATUS_ORDER]
    totals = " ".join(f"{status}={summary[status]}" for status in order)

    lines = [
        f"host: {label}{f' ({ip})' if ip else ''}  profile: {profile_label}",
        f"summary: {totals}",
    ]

    aggregates = result.get("aggregates") or {}
    by_checker = aggregates.get("by_checker")
    if not isinstance(by_checker, dict):
        by_checker = {}
        for finding in result.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            checker = str(finding.get("checker") or "unknown")
            status = str(finding.get("status") or "unknown")
            counts = by_checker.setdefault(checker, {})
            counts[status] = counts.get(status, 0) + 1

    if by_checker:
        lines.append("by checker:")
        ranked = sorted(
            by_checker.items(),
            key=lambda item: sum(v for k, v in item[1].items() if k != "PASS"),
            reverse=True,
        )
        for checker, counts in ranked[:top]:
            detail = " ".join(
                f"{status}={counts[status]}"
                for status in (*STATUS_ORDER, *sorted(set(counts) - set(STATUS_ORDER)))
                if status in counts and status != "PASS"
            )
            lines.append(f"  {checker:<16} {detail or 'PASS only'}")

    messages: dict[tuple[str, str], int] = {}
    for finding in result.get("findings") or []:
        if not isinstance(finding, dict):
            continue
        status = str(finding.get("status") or "")
        message = str(finding.get("message") or "")
        if status in ("PASS", "NOT_APPLICABLE") or not message:
            continue
        key = (status, message)
        messages[key] = messages.get(key, 0) + 1
    if messages:
        lines.append("top messages:")
        for (status, message), count in sorted(messages.items(), key=lambda item: -item[1])[:top]:
            if len(message) > 110:
                message = message[:107] + "..."
            lines.append(f"  {count:>5}  {status:<13} {message}")
    return lines
