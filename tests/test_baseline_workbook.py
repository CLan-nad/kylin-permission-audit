import json
from pathlib import Path

import openpyxl

from kylin_audit.baseline.workbook import (
    INDEX_SHEET,
    build_index_matrix,
    diff_index,
    read_index_matrix,
    validate_sources,
)

BASELINE_DIR = Path(__file__).parents[1] / "baselines"
BASELINE_JSON = BASELINE_DIR / "kylin-permission-baseline.json"
BASELINE_WORKBOOK = BASELINE_DIR / "kylin-permission-baseline.xlsx"


def _load():
    payload = json.loads(BASELINE_JSON.read_text(encoding="utf-8"))
    workbook = openpyxl.load_workbook(BASELINE_WORKBOOK)
    return payload, workbook


def test_workbook_sources_are_populated() -> None:
    payload, workbook = _load()
    assert validate_sources(payload, workbook) == []


def test_generated_rule_index_matches_json() -> None:
    payload, workbook = _load()
    assert INDEX_SHEET in workbook.sheetnames
    expected = build_index_matrix(payload)
    actual = read_index_matrix(workbook[INDEX_SHEET])
    assert diff_index(expected, actual) == []


def test_polkit_rules_have_human_rows() -> None:
    payload, workbook = _load()
    worksheet = workbook["polkit 策略基线"]
    by_id = {rule["id"]: rule for rule in payload["content_rules"]}

    inventory = by_id["polkit-0043"]["source"]
    assert inventory == {"sheet": "polkit 策略基线", "row": 48}
    assert "未列入基线" in str(worksheet["B48"].value)

    action_inventory = by_id["polkit-0044"]["source"]
    assert action_inventory == {"sheet": "polkit 策略基线", "row": 51}
    assert str(worksheet["B51"].value) == "未列入基线的 action，默认免认证需有审批依据"
    assert "allow_any=yes" in str(worksheet["C51"].value)
    assert "不得无需认证" not in str(worksheet["B51"].value)

    permissive = by_id["polkit-0045"]["source"]
    assert permissive == {"sheet": "polkit 策略基线", "row": 52}
    assert "exec.argv" in str(worksheet["B52"].value)


def test_rule_resources_have_no_placeholder_paths() -> None:
    payload, _ = _load()
    for rule in payload["rules"]:
        for resource in rule.get("resources") or []:
            assert "..." not in resource, (rule["id"], resource)
