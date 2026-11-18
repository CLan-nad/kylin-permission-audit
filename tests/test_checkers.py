from kylin_audit.checkers.capabilities import check_capabilities
from kylin_audit.checkers.dac import check_dac
from kylin_audit.checkers.suid import check_suid
from kylin_audit.checkers.utils import mode_result
from kylin_audit.models import ActualResource, BaselineRule, ModeSpec, Status
from kylin_audit.checkers.utils import parse_capabilities
from kylin_audit.collector.collect import _capability_resources, _dac_resources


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


def test_dac_parser_supports_literal_stat_tabs() -> None:
    resources = _dac_resources("/usr\\troot\\troot\\t755\\t目录\n")
    assert resources == [ActualResource("/usr", "root", "root", 0o755, "dir")]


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
