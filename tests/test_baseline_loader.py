from pathlib import Path

from kylin_audit.baseline import load_baseline, summarize


BASELINE = Path(__file__).parents[1] / "baselines" / "kylin-permission-baseline.xlsx"


def test_load_real_baseline() -> None:
    baseline = load_baseline(BASELINE)
    assert baseline.sha256
    assert len(baseline.rules) > 100
    assert "文件属主与基础权限位" in baseline.sheet_names
    assert "设备节点权限基线" in baseline.ignored_sheets
    assert summarize(baseline)


def test_brace_patterns_are_expanded() -> None:
    baseline = load_baseline(BASELINE)
    row_five = [rule for rule in baseline.rules if rule.row_number == 5]
    assert row_five
    assert "/usr/local/bin" in row_five[0].patterns
    assert "/usr/local/sbin" in row_five[0].patterns
    assert "/usr/local/lib" in row_five[0].patterns


def test_reference_variants_are_parsed() -> None:
    baseline = load_baseline(BASELINE)
    ubuntu_rules = [rule for rule in baseline.rules if rule.row_number == 3 and rule.reference == "ubuntu"]
    centos_rules = [rule for rule in baseline.rules if rule.row_number == 3 and rule.reference == "centos"]
    assert ubuntu_rules[0].modes[0].mode == 0o755
    assert centos_rules[0].modes[0].mode == 0o555


def test_incomplete_common_rules_are_not_duplicated() -> None:
    baseline = load_baseline(BASELINE)
    root_rules = [rule for rule in baseline.rules if rule.row_number == 3]
    assert {rule.reference for rule in root_rules} == {"ubuntu", "centos"}


def test_paths_inside_parentheses_are_kept() -> None:
    baseline = load_baseline(BASELINE)
    sudo_rules = [
        rule
        for rule in baseline.rules
        if rule.row_number == 12 and "suid" in rule.sheet.lower() and rule.reference == "ubuntu"
    ]
    assert "/usr/bin/sudo.ws" in sudo_rules[0].patterns
    assert "/usr/bin/sudo" in sudo_rules[0].patterns


def test_placeholder_rows_are_skipped_with_warning() -> None:
    baseline = load_baseline(BASELINE)
    file_rules = [rule for rule in baseline.rules if "文件属主" in rule.sheet]
    assert not [rule for rule in file_rules if rule.row_number == 30]
    assert any("row 30" in warning and "placeholder" in warning for warning in baseline.warnings)


def test_user_home_patterns_are_machine_matchable() -> None:
    baseline = load_baseline(BASELINE)
    rules = [rule for rule in baseline.rules if rule.row_number == 58 and "文件属主" in rule.sheet]
    assert {"/home/*", "/run/user/*"}.issubset(rules[0].patterns)
    assert all("<" not in pattern for pattern in rules[0].patterns)
