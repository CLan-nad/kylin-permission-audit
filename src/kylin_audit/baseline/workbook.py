"""Keep the human-readable baseline workbook aligned with the JSON baseline.

The JSON file is the machine source of truth used by the scanner; the
workbook is the human-facing reference.  This module builds a generated
``规则索引`` sheet that mirrors every rule in the JSON file and validates that
each rule's ``source`` anchor points at a populated row of its human-readable
sheet.  Run ``scripts/sync_baseline_workbook.py --write`` after changing the
JSON baseline, and ``--check`` in CI or tests.
"""

from __future__ import annotations

from typing import Any

from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

INDEX_SHEET = "规则索引"
INDEX_TITLE = "Kylin 权限基线规则索引"
INDEX_HEADERS = (
    "规则ID",
    "检查器",
    "适用系统",
    "分类",
    "检查对象",
    "期望配置",
    "判定说明",
    "源工作表",
    "源行",
)
REFERENCE_LABELS = {
    "common": "通用",
    "ubuntu": "Ubuntu 26.04",
    "centos": "CentOS 8.2",
    "kylin": "麒麟",
}
#: Checkers whose ``resources`` entries must be absolute paths.
PATH_CHECKERS = frozenset({"dac", "suid_sgid", "capabilities", "device_nodes"})


def all_rules(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Return factual and content rules in their declared order."""

    return list(payload.get("rules") or []) + list(payload.get("content_rules") or [])


def _join(values: list[Any]) -> str:
    return "\n".join(str(value) for value in values if str(value).strip())


def _subject(rule: dict[str, Any]) -> str:
    directives = rule.get("directives") or []
    if directives:
        return _join(directives)
    resources = rule.get("resources") or []
    if resources:
        return _join(resources)

    params = rule.get("params") or {}
    actions = params.get("actions")
    if isinstance(actions, list) and actions:
        component = str(params.get("component") or "-")
        action_ids = [
            str(item.get("id"))
            for item in actions
            if isinstance(item, dict) and item.get("id")
        ]
        return "组件：%s\n%s" % (component, _join(action_ids))
    for key in ("files", "paths"):
        values = params.get(key)
        if isinstance(values, list) and values:
            prefix = ""
            if params.get("component"):
                prefix = "组件：%s\n" % params["component"]
            return prefix + _join(values)

    if rule.get("check") == "user_crontab_permissions":
        root = str(params.get("root") or "").rstrip("/")
        return "%s/*（用户 crontab）" % root if root else "用户 crontab"
    services = rule.get("services") or []
    if services == ["*"]:
        component = params.get("component")
        if component:
            return "全部 service（组件：%s）" % component
        return "全部 service"
    if services:
        if len(services) > 10:
            preview = _join(services[:6])
            return "%s\n…（共 %d 个 service）" % (preview, len(services))
        return _join(services)
    check = rule.get("check")
    return str(check) if check else "-"


def _expected(rule: dict[str, Any]) -> str:
    parts: list[str] = []
    owner = rule.get("owner")
    group = rule.get("group")
    if owner or group:
        parts.append("属主：%s；属组：%s" % (owner or "-", group or "-"))
    modes = rule.get("modes") or []
    if modes:
        rendered = "；".join(
            "%s %s" % (item.get("kind"), item.get("mode"))
            for item in modes
            if isinstance(item, dict)
        )
        if rendered:
            parts.append("权限：%s" % rendered)
    capabilities = rule.get("capabilities") or []
    if capabilities:
        parts.append("能力：%s" % "；".join(str(item) for item in capabilities))

    check = rule.get("check")
    if check:
        parts.append("检查项：%s" % check)
    params = rule.get("params") or {}
    if params.get("mode"):
        parts.append("期望权限：%s" % params["mode"])
    if params.get("group"):
        parts.append("期望属组：%s" % params["group"])
    if params.get("component") and str(check or "").startswith("polkit_action"):
        parts.append("组件：%s" % params["component"])
    return "\n".join(parts) or "-"


def _row(rule: dict[str, Any]) -> list[str]:
    source = rule.get("source") or {}
    reference = str(rule.get("reference") or "")
    return [
        str(rule.get("id") or ""),
        str(rule.get("checker") or ""),
        REFERENCE_LABELS.get(reference, reference),
        str(rule.get("category") or ""),
        _subject(rule),
        _expected(rule),
        str(rule.get("description") or "-"),
        str(source.get("sheet") or ""),
        str(source.get("row") or ""),
    ]


def build_index_matrix(payload: dict[str, Any]) -> list[list[str]]:
    """Build the expected cell matrix of the generated rule-index sheet."""

    rules = all_rules(payload)
    subtitle = "基线版本 %s · %d 条事实规则 + %d 条内容规则 · 由 JSON 自动生成，请勿手工编辑" % (
        payload.get("baseline_version") or "-",
        len(payload.get("rules") or []),
        len(payload.get("content_rules") or []),
    )
    padding = [""] * (len(INDEX_HEADERS) - 1)
    matrix = [
        [INDEX_TITLE] + padding,
        [subtitle] + padding,
        list(INDEX_HEADERS),
    ]
    matrix.extend(_row(rule) for rule in rules)
    return matrix


def validate_sources(payload: dict[str, Any], workbook: Any) -> list[str]:
    """Return every broken source anchor or suspicious resource path."""

    errors: list[str] = []
    for rule in all_rules(payload):
        rule_id = str(rule.get("id") or "<unknown>")
        source = rule.get("source") or {}
        sheet = str(source.get("sheet") or "")
        row = source.get("row")
        if sheet not in workbook.sheetnames:
            errors.append("%s: source sheet %r not in workbook" % (rule_id, sheet))
            continue
        worksheet = workbook[sheet]
        if not isinstance(row, int) or not 1 <= row <= worksheet.max_row:
            errors.append(
                "%s: source row %r outside %s (1..%d)"
                % (rule_id, row, sheet, worksheet.max_row)
            )
            continue
        populated = [
            cell.value
            for cell in worksheet[row]
            if cell.value is not None and str(cell.value).strip()
        ]
        if not populated:
            errors.append("%s: source row %s!%d is empty" % (rule_id, sheet, row))

    for rule in payload.get("rules") or []:
        if rule.get("checker") not in PATH_CHECKERS:
            continue
        rule_id = str(rule.get("id") or "<unknown>")
        for path in rule.get("resources") or []:
            text = str(path)
            if (
                not text.startswith("/")
                or "..." in text
                or "<" in text
                or ">" in text
            ):
                errors.append("%s: suspicious resource path %r" % (rule_id, text))
    return errors


def read_index_matrix(worksheet: Worksheet) -> list[list[str]]:
    """Read the committed rule-index sheet as a cell matrix."""

    width = len(INDEX_HEADERS)
    rows: list[list[str]] = []
    for row in range(1, worksheet.max_row + 1):
        rows.append(
            [
                ""
                if worksheet.cell(row=row, column=column).value is None
                else str(worksheet.cell(row=row, column=column).value)
                for column in range(1, width + 1)
            ]
        )
    while rows and not any(rows[-1]):
        rows.pop()
    return rows


def diff_index(expected: list[list[str]], actual: list[list[str]]) -> list[str]:
    """Compare the committed index with the matrix generated from JSON."""

    errors: list[str] = []
    if len(actual) != len(expected):
        errors.append(
            "index row count %d != expected %d" % (len(actual), len(expected))
        )
    for row_number, (expected_row, actual_row) in enumerate(
        zip(expected, actual), start=1
    ):
        for column, (expected_value, actual_value) in enumerate(
            zip(expected_row, actual_row), start=1
        ):
            if expected_value != actual_value:
                errors.append(
                    "index R%dC%d: %r != %r"
                    % (row_number, column, actual_value, expected_value)
                )
                if len(errors) >= 20:
                    return errors
    return errors


def rebuild_index(workbook: Any, payload: dict[str, Any]) -> None:
    """Replace the generated rule-index sheet and style it for reading."""

    if INDEX_SHEET in workbook.sheetnames:
        del workbook[INDEX_SHEET]
    worksheet = workbook.create_sheet(INDEX_SHEET)
    matrix = build_index_matrix(payload)
    for row_number, values in enumerate(matrix, start=1):
        for column, value in enumerate(values, start=1):
            worksheet.cell(row=row_number, column=column, value=value or None)
    _style_index(worksheet, len(matrix))


def _style_index(worksheet: Worksheet, last_row: int) -> None:
    width = len(INDEX_HEADERS)
    worksheet.merge_cells(start_row=1, start_column=1, end_row=1, end_column=width)
    worksheet.merge_cells(start_row=2, start_column=1, end_row=2, end_column=width)
    worksheet["A1"].font = Font(bold=True, size=14)
    worksheet["A1"].alignment = Alignment(vertical="center")
    worksheet["A2"].font = Font(size=9, color="666666")
    worksheet["A2"].alignment = Alignment(vertical="center", wrap_text=True)
    worksheet.row_dimensions[1].height = 24
    worksheet.row_dimensions[2].height = 20

    header_fill = PatternFill("solid", fgColor="305496")
    header_font = Font(bold=True, color="FFFFFF")
    thin = Side(style="thin", color="D9D9D9")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)
    for column in range(1, width + 1):
        cell = worksheet.cell(row=3, column=column)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(
            horizontal="center", vertical="center", wrap_text=True
        )
        cell.border = border
    worksheet.row_dimensions[3].height = 22

    for row in range(4, last_row + 1):
        lines = 1
        for column in range(1, width + 1):
            cell = worksheet.cell(row=row, column=column)
            cell.alignment = Alignment(vertical="top", wrap_text=True)
            cell.border = border
            if isinstance(cell.value, str):
                lines = max(lines, cell.value.count("\n") + 1)
        worksheet.row_dimensions[row].height = min(15 * lines, 180)

    for index, width_value in enumerate((18, 16, 12, 24, 52, 44, 70, 20, 8), start=1):
        worksheet.column_dimensions[get_column_letter(index)].width = width_value
    worksheet.freeze_panes = "A4"
    worksheet.auto_filter.ref = "A3:%s%d" % (get_column_letter(width), last_row)
    worksheet.sheet_view.showGridLines = False
