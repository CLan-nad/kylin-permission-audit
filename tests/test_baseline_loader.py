import copy
import json
from pathlib import Path

import pytest

from kylin_audit.baseline import load_baseline, summarize
from kylin_audit.baseline.loader import iter_rules


BASELINE = Path(__file__).parents[1] / "baselines" / "kylin-permission-baseline.json"


def _payload() -> dict:
    return json.loads(BASELINE.read_text(encoding="utf-8"))


def _write_payload(tmp_path: Path, payload: dict) -> Path:
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def test_load_real_json_baseline() -> None:
    baseline = load_baseline(BASELINE)
    assert baseline.sha256
    assert baseline.schema_version == 1
    assert baseline.baseline_version == "2026.11.19"
    assert baseline.source_workbook == "kylin-permission-baseline.xlsx"
    assert len(baseline.rules) == 109
    assert baseline.profiles["desktop"].reference == "ubuntu"
    assert baseline.profiles["server"].reference == "centos"
    assert "设备节点权限基线" in baseline.deferred_sheets
    assert summarize(baseline)


def test_rule_counts_are_split_by_explicit_checker() -> None:
    baseline = load_baseline(BASELINE)
    counts = {checker: 0 for checker in ("dac", "suid_sgid", "capabilities")}
    for rule in baseline.rules:
        counts[rule.checker] += 1
    assert counts == {"dac": 62, "suid_sgid": 36, "capabilities": 11}


def test_reference_variants_are_preserved() -> None:
    baseline = load_baseline(BASELINE)
    root_rules = [rule for rule in baseline.rules if rule.id == "dac-0003"]
    modes = {rule.reference: rule.modes[0].mode for rule in root_rules}
    assert modes == {"ubuntu": 0o755, "centos": 0o555}


def test_expanded_resource_lists_are_loaded_as_is() -> None:
    baseline = load_baseline(BASELINE)
    rule = next(rule for rule in baseline.rules if rule.id == "dac-0005" and rule.reference == "ubuntu")
    assert {"/usr/local/bin", "/usr/local/sbin", "/usr/local/lib"}.issubset(rule.patterns)


def test_suid_rule_keeps_paths_inside_parentheses() -> None:
    baseline = load_baseline(BASELINE)
    rule = next(
        rule
        for rule in baseline.rules
        if rule.id == "suid_sgid-0012" and rule.reference == "ubuntu"
    )
    assert "/usr/bin/sudo.ws" in rule.patterns
    assert "/usr/bin/sudo" in rule.patterns


def test_user_home_patterns_are_machine_matchable() -> None:
    baseline = load_baseline(BASELINE)
    rule = next(rule for rule in baseline.rules if rule.id == "dac-0058")
    assert {"/home/*", "/run/user/*"}.issubset(rule.patterns)
    assert all("<" not in pattern for pattern in rule.patterns)


def test_iter_rules_selects_common_and_one_reference() -> None:
    baseline = load_baseline(BASELINE)
    selected = list(iter_rules(baseline, {"ubuntu"}))
    assert {rule.reference for rule in selected} == {"common", "ubuntu"}
    assert len(selected) == 72


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (
            lambda payload: payload["rules"].append(copy.deepcopy(payload["rules"][0])),
            "duplicate rule id/reference",
        ),
        (
            lambda payload: payload["rules"][0].update(checker="unknown"),
            "checker is not supported",
        ),
        (
            lambda payload: payload["rules"][0]["resources"].__setitem__(0, "/etc/<user>"),
            "unresolved placeholder",
        ),
        (
            lambda payload: payload["coverage"]["deferred_sheets"].append("文件属主与基础权限位"),
            "implemented and deferred sheets overlap",
        ),
    ],
)
def test_invalid_baseline_structures_are_rejected(tmp_path: Path, mutate, message: str) -> None:
    payload = _payload()
    mutate(payload)
    path = _write_payload(tmp_path, payload)
    with pytest.raises(ValueError, match=message):
        load_baseline(path)
