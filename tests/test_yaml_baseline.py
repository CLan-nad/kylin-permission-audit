from __future__ import annotations

import json
from pathlib import Path

import pytest

from kylin_audit.baseline.loader import load_baseline
from kylin_audit.baseline.yaml_source import (
    YamlBaselineError,
    dump_baseline_json,
    load_yaml_rules,
)

ROOT = Path(__file__).resolve().parents[1]


def _metadata() -> dict:
    return {
        "schema_version": 2,
        "baseline_version": "test",
        "source_workbook": "test.xlsx",
        "profiles": {
            "desktop": {"reference": "ubuntu", "label": "Ubuntu"},
            "server": {"reference": "centos", "label": "CentOS"},
        },
        "coverage": {"implemented_sheets": ["s"], "deferred_sheets": []},
    }


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _rule() -> dict:
    return {
        "id": "dac-0001",
        "checker": "dac",
        "reference": "common",
        "category": "test",
        "resources": ["/etc/test"],
        "owner": "root",
        "group": "root",
        "modes": [{"kind": "any", "mode": "0644"}],
        "capabilities": [],
        "description": "test",
        "source": {"sheet": "s", "row": 1},
    }


def test_yaml_rules_round_trip_to_json(tmp_path: Path) -> None:
    import yaml

    root = tmp_path / "rules"
    _write(root / "baseline.yaml", yaml.safe_dump(_metadata(), sort_keys=False))
    _write(root / "dac/common/dac-0001.yaml", yaml.safe_dump(_rule(), sort_keys=False))
    content = {
        "id": "cron-0001",
        "checker": "cron",
        "reference": "common",
        "category": "test",
        "check": "user_crontab_permissions",
        "description": "test",
        "services": ["*"],
        "params": {"root": "/var/spool/cron/crontabs", "group": "crontab", "mode": "0600"},
        "source": {"sheet": "s", "row": 2},
    }
    _write(root / "cron/common/cron-0001.yaml", yaml.safe_dump(content, sort_keys=False))
    _write(
        root / "manifest.yaml",
        "rules:\n  - dac/common/dac-0001.yaml\ncontent_rules:\n  - cron/common/cron-0001.yaml\n",
    )

    payload = load_yaml_rules(root)

    assert payload["rules"] == [_rule()]
    assert payload["content_rules"] == [content]
    target = tmp_path / "result.json"
    target.write_bytes(dump_baseline_json(payload))
    assert load_baseline(target).rules[0].id == "dac-0001"


def test_yaml_duplicate_key_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "rules"
    _write(root / "baseline.yaml", "schema_version: 2\nschema_version: 2\n")

    with pytest.raises(YamlBaselineError, match="duplicate YAML key"):
        load_yaml_rules(root)


def test_yaml_multiple_documents_are_rejected(tmp_path: Path) -> None:
    root = tmp_path / "rules"
    _write(root / "baseline.yaml", "---\na: 1\n---\nb: 2\n")

    with pytest.raises(YamlBaselineError, match="exactly one YAML document"):
        load_yaml_rules(root)


def test_manifest_must_cover_every_yaml_file(tmp_path: Path) -> None:
    root = tmp_path / "rules"
    _write(root / "baseline.yaml", "schema_version: 2\n")
    _write(root / "dac/common/dac-0001.yaml", "id: dac-0001\n")
    _write(root / "manifest.yaml", "rules: []\ncontent_rules: []\n")

    with pytest.raises(YamlBaselineError, match="missing from manifest"):
        load_yaml_rules(root)


def test_duplicate_factual_rule_is_rejected(tmp_path: Path) -> None:
    import yaml

    root = tmp_path / "rules"
    _write(root / "baseline.yaml", yaml.safe_dump(_metadata(), sort_keys=False))
    rule = _rule()
    _write(root / "dac/common/dac-0001.yaml", yaml.safe_dump(rule, sort_keys=False))
    _write(
        root / "manifest.yaml",
        "rules:\n  - dac/common/dac-0001.yaml\n  - dac/common/dac-0001.yaml\ncontent_rules: []\n",
    )

    with pytest.raises(YamlBaselineError, match="duplicate manifest entry"):
        load_yaml_rules(root)


def test_unquoted_mode_is_rejected_by_runtime_loader(tmp_path: Path) -> None:
    import yaml

    root = tmp_path / "rules"
    _write(root / "baseline.yaml", yaml.safe_dump(_metadata(), sort_keys=False))
    rule = _rule()
    rule["modes"] = [{"kind": "any", "mode": 644}]
    _write(root / "dac/common/dac-0001.yaml", yaml.safe_dump(rule, sort_keys=False))
    _write(
        root / "manifest.yaml",
        "rules:\n  - dac/common/dac-0001.yaml\ncontent_rules: []\n",
    )

    payload = load_yaml_rules(root)
    target = tmp_path / "result.json"
    target.write_bytes(dump_baseline_json(payload))

    with pytest.raises(ValueError, match="mode must be a string"):
        load_baseline(target)


def test_committed_yaml_matches_committed_json() -> None:
    payload = load_yaml_rules(ROOT / "rules")

    committed = (ROOT / "baselines" / "kylin-permission-baseline.json").read_bytes()
    assert dump_baseline_json(payload) == committed.replace(b"\r\n", b"\n")
