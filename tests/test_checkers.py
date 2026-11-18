from kylin_audit.checkers.capabilities import check_capabilities
from kylin_audit.checkers.dac import check_dac
from kylin_audit.checkers.suid import check_suid
from kylin_audit.checkers.utils import mode_result, mode_specs_result
from kylin_audit.models import ActualResource, BaselineRule, ModeSpec, Status
from kylin_audit.checkers.utils import parse_capabilities
from kylin_audit.collector.collect import (
    SYSTEM_COMMAND,
    _capability_resources,
    _dac_resources,
    collect,
)
from kylin_audit.collector.runner import Runner
from kylin_audit.models import Baseline, Evidence
from pathlib import Path


def make_rule(**kwargs):
    values = {
        "sheet": "文件属主与基础权限位",
        "category": "test",
        "reference": "common",
        "patterns": ("/usr/bin/test",),
        "owner": "root",
        "group": "root",
        "modes": (ModeSpec("file", 0o755),),
        "capabilities": (),
        "raw_resource": "/usr/bin/test",
        "raw_owner": "root:root",
        "raw_mode": "0755",
        "raw_capability": "",
        "note": "",
        "row_number": 2,
    }
    values.update(kwargs)
    return BaselineRule(**values)


def test_mode_result_basic() -> None:
    assert mode_result(0o755, 0o755) is Status.PASS
    assert mode_result(0o700, 0o755) is Status.STRICTER
    assert mode_result(0o777, 0o755) is Status.FAIL


def test_mode_specs_accepts_documented_alternatives() -> None:
    specs = (ModeSpec("file", 0o644), ModeSpec("file", 0o755))
    assert mode_specs_result(0o755, "file", specs) is Status.PASS
    assert mode_specs_result(0o700, "file", specs) is Status.STRICTER
    assert mode_specs_result(0o777, "file", specs) is Status.FAIL


def test_dac_parser_supports_literal_stat_tabs() -> None:
    resources = _dac_resources("/usr\\troot\\troot\\t755\\t目录\n")
    assert resources == [ActualResource("/usr", "root", "root", 0o755, "dir")]


def test_collect_keeps_partial_dac_results() -> None:
    class PartialDacRunner(Runner):
        def run(self, command: str, input_text: str | None = None) -> Evidence:
            if command == SYSTEM_COMMAND:
                return Evidence(command, 0, "hostname=host\n", "", 1)
            if command.startswith("LC_ALL=C; shopt -s globstar"):
                return Evidence(
                    command,
                    1,
                    "/usr/bin/test\troot\troot\t755\t普通文件\n",
                    "stat: cannot statx '/broken/link': No such file or directory\n",
                    2,
                )
            if command.startswith("LC_ALL=C find /"):
                return Evidence(
                    command,
                    1,
                    "/usr/bin/sudo\troot\troot\t4755\n",
                    "find: '/restricted': Permission denied\n",
                    2,
                )
            return Evidence(command, 0, "", "", 1)

    baseline = Baseline(
        path=Path("baseline.xlsx"),
        sha256="test",
        rules=(make_rule(),),
        sheet_names=("文件属主与基础权限位",),
        ignored_sheets=(),
    )
    _, actual, evidence = collect(PartialDacRunner(), baseline, {"common"})

    assert actual["dac"] == [
        ActualResource("/usr/bin/test", "root", "root", 0o755, "file")
    ]
    assert actual["suid_sgid"] == [
        ActualResource("/usr/bin/sudo", "root", "root", 0o4755, "file")
    ]
    assert evidence[1].exit_code == 1
    assert "No such file or directory" in evidence[1].stderr


def test_capability_parser_ignores_assignment_marker() -> None:
    resources = _capability_resources("/usr/bin/ping = cap_net_raw+ep\n")
    assert resources[0].capabilities == ("cap_net_raw+ep",)


def test_baseline_capability_syntax_is_normalized() -> None:
    assert parse_capabilities("cap_net_raw=ep") == ("cap_net_raw+ep",)
    assert parse_capabilities("cap_net_admin,cap_net_raw+p") == (
        "cap_net_admin+p",
        "cap_net_raw+p",
    )


def test_dac_checker_pass_and_fail() -> None:
    rule = make_rule()
    actual = [ActualResource("/usr/bin/test", "root", "root", 0o700, "file")]
    findings = check_dac([rule], actual)
    assert len(findings) == 1
    assert findings[0].status is Status.STRICTER


def test_suid_checker_rejects_extra_resource() -> None:
    rule = make_rule(
        sheet="SUID-SGID白名单",
        modes=(ModeSpec("file", 0o4755),),
    )
    actual = [
        ActualResource("/usr/bin/unknown", "root", "root", 0o4755, "file"),
        ActualResource("/usr/bin/test", "root", "root", 0o4755, "file"),
    ]
    findings = check_suid([rule], actual)
    assert findings[0].status is Status.FAIL
    assert findings[1].status is Status.PASS


def test_capability_checker_rejects_extra_capability() -> None:
    rule = make_rule(
        sheet="Capabilities白名单",
        modes=(),
        capabilities=("cap_net_raw+ep",),
    )
    actual = [
        ActualResource(
            "/usr/bin/test",
            "root",
            "root",
            0,
            "file",
            ("cap_net_raw+ep", "cap_sys_admin+ep"),
        )
    ]
    findings = check_capabilities([rule], actual)
    assert findings[0].status is Status.FAIL
