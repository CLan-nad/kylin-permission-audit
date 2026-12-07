#!/usr/bin/env python3
"""Keep the baseline workbook in sync with the JSON baseline.

Usage:
    python scripts/sync_baseline_workbook.py --check
    python scripts/sync_baseline_workbook.py --write
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import openpyxl

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from kylin_audit.baseline.workbook import (  # noqa: E402
    INDEX_SHEET,
    all_rules,
    build_index_matrix,
    diff_index,
    read_index_matrix,
    rebuild_index,
    validate_sources,
)

DEFAULT_JSON = ROOT / "baselines" / "kylin-permission-baseline.json"
DEFAULT_WORKBOOK = ROOT / "baselines" / "kylin-permission-baseline.xlsx"


def _load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _check(payload: dict, workbook) -> list[str]:
    errors = validate_sources(payload, workbook)
    if INDEX_SHEET not in workbook.sheetnames:
        errors.append("generated sheet %r is missing; run --write" % INDEX_SHEET)
        return errors
    expected = build_index_matrix(payload)
    actual = read_index_matrix(workbook[INDEX_SHEET])
    errors.extend(diff_index(expected, actual))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", default=str(DEFAULT_JSON), help="JSON baseline path")
    parser.add_argument(
        "--workbook", default=str(DEFAULT_WORKBOOK), help="workbook path"
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="verify sync (default)")
    group.add_argument("--write", action="store_true", help="rebuild the index sheet")
    args = parser.parse_args(argv)

    json_path = Path(args.json)
    workbook_path = Path(args.workbook)
    payload = _load_json(json_path)
    workbook = openpyxl.load_workbook(workbook_path)

    if args.write:
        errors = validate_sources(payload, workbook)
        if errors:
            print(
                "cannot rebuild: baseline workbook has invalid source anchors",
                file=sys.stderr,
            )
            for error in errors[:20]:
                print("  - %s" % error, file=sys.stderr)
            return 1
        rebuild_index(workbook, payload)
        workbook.save(workbook_path)
        print(
            "rebuilt %r with %d rules in %s"
            % (INDEX_SHEET, len(all_rules(payload)), workbook_path)
        )
        return 0

    errors = _check(payload, workbook)
    if errors:
        print("baseline workbook is out of sync:", file=sys.stderr)
        for error in errors[:20]:
            print("  - %s" % error, file=sys.stderr)
        print("run --write after updating the human-readable sheets", file=sys.stderr)
        return 1
    print(
        "baseline workbook is in sync: %d rules, %d sheets"
        % (len(all_rules(payload)), len(workbook.sheetnames))
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
