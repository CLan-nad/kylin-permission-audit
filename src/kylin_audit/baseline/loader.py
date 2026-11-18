from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Iterable

from openpyxl import load_workbook

from kylin_audit.checkers.utils import parse_capabilities

from kylin_audit.models import Baseline, BaselineRule, ModeSpec


FILE_SHEET = "file"
SUID_SHEET = "suid"
CAPABILITY_SHEET = "capability"


def _text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _sheet_key(name: str, headers: list[str]) -> str | None:
    lowered = name.lower()
    joined = "".join(headers)
    if "文件属主" in name or "文件属主" in joined:
        return FILE_SHEET
    if "suid" in lowered or "suid" in joined.lower():
        return SUID_SHEET
    if "capabilit" in lowered or "capabilit" in joined.lower():
        return CAPABILITY_SHEET
    return None


def _split_label_line(line: str) -> tuple[str | None, str]:
    labels = []
    text = line.strip()
    if not text:
        return None, ""
    if "ubuntu" in text.lower():
        labels.append("ubuntu")
    if "centos" in text.lower():
        labels.append("centos")
    if not labels:
        return None, text
    if "：" in text:
        text = text.split("：", 1)[1].strip()
    elif ":" in text:
        text = text.split(":", 1)[1].strip()
    return labels[0] if len(labels) == 1 else "common", text


def _reference_parts(cell: object) -> dict[str, str]:
    text = _text(cell)
    if not text:
        return {}
    parts: dict[str, list[str]] = {}
    for line in text.splitlines():
        label, value = _split_label_line(line)
        key = label or "common"
        parts.setdefault(key, []).append(value)
    return {key: "\n".join(values).strip() for key, values in parts.items() if values}


_PARENTHETICAL = re.compile(r"（[^（）]*）|\([^()]*\)")
_PLACEHOLDER = re.compile(r"<[^>\n]+>")


def _expand_braces(token: str) -> list[str]:
    if "{" not in token or "}" not in token:
        return [token]
    start = token.index("{")
    end = token.index("}", start)
    prefix = token[:start]
    suffix = token[end + 1 :]
    values = [value.strip() for value in token[start + 1 : end].split(",")]
    expanded: list[str] = []
    for value in values:
        for candidate in _expand_braces(prefix + value + suffix):
            if candidate not in expanded:
                expanded.append(candidate)
    return expanded


def _extract_patterns(text: str) -> tuple[str, ...]:
    paths_in_parentheses: list[str] = []
    for matched in _PARENTHETICAL.findall(text):
        paths_in_parentheses.extend(re.findall(r"/[^\s，,、；;。()（）]+", matched))

    cleaned = _PARENTHETICAL.sub("", text)
    cleaned = cleaned.replace("：", "\n").replace(":", "\n")
    protected = []
    depth = 0
    for char in cleaned:
        if char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
        if char == "," and depth > 0:
            protected.append("\0")
        else:
            protected.append(char)
    cleaned = "".join(protected)
    tokens = re.split(r"[\n,，、;；]|以及|和|及| PATH 中的目录", cleaned)
    patterns: list[str] = []
    for token in tokens:
        value = token.strip(" \t\r\n。；;，,")
        if not value or not value.startswith("/"):
            continue
        value = value.replace("\0", ",").split()[0].rstrip("。；;，,")
        for expanded in _expand_braces(value):
            if expanded and expanded not in patterns:
                patterns.append(expanded)
    for value in paths_in_parentheses:
        value = value.strip("。；;，,（）()")
        for expanded in _expand_braces(value):
            if expanded and expanded not in patterns:
                patterns.append(expanded)
    return tuple(patterns)


_OWNER_GROUP = re.compile(r"(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]+):([A-Za-z0-9_.-]+)(?![A-Za-z0-9_.-])")


def _owner_group(text: str) -> tuple[str | None, str | None]:
    match = _OWNER_GROUP.search(text)
    if not match:
        return None, None
    return match.group(1), match.group(2)


def _mode_specs(text: str) -> tuple[ModeSpec, ...]:
    specs: list[ModeSpec] = []
    segments = re.split(r"[\n;；,，]", text)
    for segment in segments:
        if not segment.strip():
            continue
        kind = "any"
        if "目录" in segment or "directories" in segment.lower():
            kind = "dir"
        elif any(word in segment for word in ("文件", "配置", "库", "加载器", "证书", "私钥", "文件")):
            kind = "file"
        for value in re.findall(r"(?<![0-9])([0-7]{3,4})(?![0-9])", segment):
            spec = ModeSpec(kind=kind, mode=int(value, 8))
            if spec not in specs:
                specs.append(spec)
    return tuple(specs)


def _capabilities(text: str) -> tuple[str, ...]:
    return parse_capabilities(text)


def _merge_reference(
    resource_parts: dict[str, str],
    attribute_parts: dict[str, str],
    reference: str,
) -> tuple[str, str]:
    resource = resource_parts.get(reference, resource_parts.get("common", ""))
    attribute = attribute_parts.get(reference, attribute_parts.get("common", ""))
    return resource, attribute


def _rule_for_row(
    sheet_name: str,
    sheet_type: str,
    category: str,
    row_number: int,
    resource_cell: object,
    owner_cell: object,
    mode_cell: object,
    capability_cell: object,
    note_cell: object,
) -> list[BaselineRule]:
    resource_parts = _reference_parts(resource_cell)
    owner_parts = _reference_parts(owner_cell)
    mode_parts = _reference_parts(mode_cell)
    capability_parts = _reference_parts(capability_cell)
    references = sorted(
        set(resource_parts) | set(owner_parts) | set(mode_parts) | set(capability_parts)
    )
    rules: list[BaselineRule] = []
    for reference in references:
        resource, _ = _merge_reference(resource_parts, {}, reference)
        _, owner = _merge_reference({}, owner_parts, reference)
        _, mode = _merge_reference({}, mode_parts, reference)
        _, capability = _merge_reference({}, capability_parts, reference)
        owner_name, group_name = _owner_group(owner or mode or capability)
        modes = _mode_specs(mode)
        capabilities = _capabilities(capability)
        pattern_source = resource
        if sheet_type == FILE_SHEET and owner:
            pattern_source = f"{resource}\n{owner}"
        patterns = _extract_patterns(pattern_source)
        if sheet_type in {FILE_SHEET, SUID_SHEET} and not modes:
            continue
        if sheet_type == CAPABILITY_SHEET and not capabilities:
            continue
        if not patterns:
            continue
        rules.append(
            BaselineRule(
                sheet=sheet_name,
                category=category,
                reference=reference,
                patterns=patterns,
                owner=owner_name,
                group=group_name,
                modes=modes,
                capabilities=capabilities,
                raw_resource=_text(resource_cell),
                raw_owner=_text(owner_cell),
                raw_mode=_text(mode_cell),
                raw_capability=_text(capability_cell),
                note=_text(note_cell),
                row_number=row_number,
            )
        )
    return rules


def load_baseline(path: str | Path) -> Baseline:
    baseline_path = Path(path)
    if not baseline_path.exists():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")
    digest = hashlib.sha256(baseline_path.read_bytes()).hexdigest()
    workbook = load_workbook(baseline_path, data_only=True, read_only=True)
    rules: list[BaselineRule] = []
    warnings: list[str] = []
    ignored: list[str] = []
    for sheet_name in workbook.sheetnames:
        sheet = workbook[sheet_name]
        rows = list(sheet.iter_rows(values_only=True))
        if not rows:
            ignored.append(sheet_name)
            continue
        headers = [_text(cell) for cell in rows[0]]
        sheet_type = _sheet_key(sheet_name, headers)
        if sheet_type is None:
            ignored.append(sheet_name)
            continue
        data_start = 0
        for index, row in enumerate(rows[:5]):
            values = [_text(cell) for cell in row]
            if "资源" in values or "适用配置文件" in values:
                data_start = index + 1
                break
        if data_start == 0:
            data_start = 1
        category = ""
        for row_number, row in enumerate(rows[data_start:], start=data_start + 1):
            resource = _text(row[0]) if len(row) > 0 else ""
            if not resource:
                continue
            structured_cells = [_text(row[index]) for index in range(min(len(row), 4))]
            if _PLACEHOLDER.search("\n".join(structured_cells)):
                warnings.append(
                    f"{sheet_name} row {row_number}: contains a placeholder; skip automatic checking"
                )
                continue
            if re.match(r"^[一二三四五六七八九十]+、", resource) and all(
                not _text(row[index]) for index in range(1, min(len(row), 6))
            ):
                category = resource
                continue
            if sheet_type == FILE_SHEET:
                generated = _rule_for_row(
                    sheet_name,
                    sheet_type,
                    category,
                    row_number,
                    row[0],
                    row[1],
                    row[2],
                    None,
                    row[3] if len(row) > 3 else None,
                )
            elif sheet_type == SUID_SHEET:
                generated = _rule_for_row(
                    sheet_name,
                    sheet_type,
                    category,
                    row_number,
                    row[0],
                    row[1],
                    row[1],
                    None,
                    None,
                )
            elif sheet_type == CAPABILITY_SHEET:
                generated = _rule_for_row(
                    sheet_name,
                    sheet_type,
                    category,
                    row_number,
                    row[0],
                    None,
                    None,
                    row[1],
                    None,
                )
            else:
                generated = []
            if not generated:
                warnings.append(f"{sheet_name} row {row_number}: no parseable path pattern")
            rules.extend(generated)
    if not rules:
        raise ValueError("No baseline rules were parsed from the workbook")
    return Baseline(
        path=baseline_path,
        sha256=digest,
        rules=tuple(rules),
        sheet_names=tuple(workbook.sheetnames),
        ignored_sheets=tuple(ignored),
        warnings=tuple(warnings),
    )


def summarize(baseline: Baseline) -> dict[str, int]:
    summary: dict[str, int] = {}
    for rule in baseline.rules:
        key = f"{rule.sheet}:{rule.reference}"
        summary[key] = summary.get(key, 0) + 1
    return dict(sorted(summary.items()))


def iter_rules(baseline: Baseline, references: Iterable[str]) -> Iterable[BaselineRule]:
    allowed = {reference.lower() for reference in references}
    for rule in baseline.rules:
        if rule.reference in allowed or rule.reference == "common" or "all" in allowed:
            yield rule
