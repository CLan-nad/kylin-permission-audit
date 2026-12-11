#!/usr/bin/env python3
"""Build the runtime JSON baseline from one-YAML-per-rule sources."""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from kylin_audit.baseline.loader import load_baseline  # noqa: E402
from kylin_audit.baseline.yaml_source import (  # noqa: E402
    YamlBaselineError,
    _rule_path,
    dump_baseline_json,
    load_yaml_rules,
)

RULES_DIR = ROOT / "rules"
TARGET = ROOT / "baselines" / "kylin-permission-baseline.json"


def _init_from_json() -> int:
    if RULES_DIR.exists() and any(RULES_DIR.iterdir()):
        print("rules/ already contains files; refusing --init", file=sys.stderr)
        return 1
    payload = json.loads(TARGET.read_text(encoding="utf-8"))
    metadata = {
        key: payload[key]
        for key in ("schema_version", "baseline_version", "source_workbook", "profiles", "coverage")
    }
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    with (RULES_DIR / "baseline.yaml").open("w", encoding="utf-8", newline="\n") as stream:
        yaml.safe_dump(
            metadata,
            stream,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
    manifest: dict[str, list[str]] = {"rules": [], "content_rules": []}
    for kind in ("rules", "content_rules"):
        for rule in payload[kind]:
            relative = _rule_path(rule)
            path = RULES_DIR.joinpath(*relative.parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w", encoding="utf-8", newline="\n") as stream:
                yaml.safe_dump(
                    rule,
                    stream,
                    allow_unicode=True,
                    sort_keys=False,
                    default_flow_style=False,
                )
            manifest[kind].append(relative.as_posix())
    with (RULES_DIR / "manifest.yaml").open("w", encoding="utf-8", newline="\n") as stream:
        yaml.safe_dump(
            manifest,
            stream,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
        )
    print("initialized %d YAML rules" % sum(len(value) for value in manifest.values()))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--check", action="store_true", help="verify YAML and JSON match")
    group.add_argument("--write", action="store_true", help="write the runtime JSON")
    group.add_argument("--init", action="store_true", help="split the current JSON into YAML")
    args = parser.parse_args(argv)

    if args.init:
        return _init_from_json()

    try:
        payload = load_yaml_rules(RULES_DIR)
    except YamlBaselineError as exc:
        print("YAML baseline error: %s" % exc, file=sys.stderr)
        return 1
    generated = dump_baseline_json(payload)
    current = TARGET.read_bytes() if TARGET.exists() else b""
    current = current.replace(b"\r\n", b"\n")

    if args.write:
        temporary = TARGET.with_suffix(".json.tmp")
        temporary.write_bytes(generated)
        try:
            load_baseline(temporary)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        temporary.replace(TARGET)
        print("wrote %s (%d bytes)" % (TARGET, len(generated)))
        return 0

    if generated == current:
        print("YAML baseline matches %s" % TARGET)
        return 0
    print("YAML baseline differs from %s" % TARGET, file=sys.stderr)
    diff = difflib.unified_diff(
        current.decode("utf-8", "replace").splitlines(),
        generated.decode("utf-8", "replace").splitlines(),
        fromfile=str(TARGET),
        tofile="rules/",
        lineterm="",
    )
    for line in list(diff)[:40]:
        print(line, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
