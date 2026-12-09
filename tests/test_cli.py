from kylin_audit.cli import _collection_finding, _command_checker
from kylin_audit.collector.collect import (
    CAPABILITY_COMMAND,
    CRON_COMMAND,
    POLKIT_COMMAND,
    SUID_COMMAND,
    SYSTEMD_COMMAND,
)
from kylin_audit.models import Evidence, Status


def test_collection_finding_accepts_partial_suid_output() -> None:
    item = Evidence(
        SUID_COMMAND,
        1,
        "/usr/bin/sudo\troot\troot\t4755\n",
        "find: '/etc/kyexectl': Operation not permitted\n",
        10,
    )

    assert _collection_finding(item, "ubuntu") is None


def test_collection_finding_accepts_partial_capability_output() -> None:
    item = Evidence(
        CAPABILITY_COMMAND,
        1,
        "/usr/bin/find\troot\troot\t0755\tcap_dac_override+ep\n",
        "getcap: permission denied\n",
        10,
    )

    assert _collection_finding(item, "ubuntu") is None


def test_collection_finding_marks_empty_output_as_error() -> None:
    item = Evidence(SUID_COMMAND, 2, "", "find failed\n", 10)

    finding = _collection_finding(item, "ubuntu")

    assert finding is not None
    assert finding.status is Status.COLLECT_ERROR
    assert "采集失败" in finding.message


def test_collection_finding_ignores_successful_command() -> None:
    item = Evidence("find /", 0, "output\n", "", 10)

    assert _collection_finding(item, "ubuntu") is None


def test_command_checker_routes_systemd_inventory() -> None:
    assert _command_checker(SYSTEMD_COMMAND) == "systemd_service"


def test_collection_finding_labels_systemd_failure() -> None:
    item = Evidence(
        SYSTEMD_COMMAND,
        1,
        "",
        "systemctl: command not found\n",
        10,
    )

    finding = _collection_finding(item, "ubuntu")

    assert finding is not None
    assert finding.checker == "systemd_service"
    assert finding.resource == "systemd 服务配置采集"
    assert finding.status is Status.COLLECT_ERROR


def test_command_checker_routes_cron_inventory() -> None:
    assert _command_checker(CRON_COMMAND) == "cron"


def test_command_checker_routes_polkit_inventory() -> None:
    assert _command_checker(POLKIT_COMMAND) == "polkit"


def test_collection_finding_labels_cron_failure() -> None:
    item = Evidence(CRON_COMMAND, 1, "", "python3: not found\n", 10)

    finding = _collection_finding(item, "ubuntu")

    assert finding is not None
    assert finding.checker == "cron"
    assert finding.resource == "cron 定时任务配置采集"
    assert finding.status is Status.COLLECT_ERROR


def test_collection_finding_labels_polkit_failure() -> None:
    item = Evidence(POLKIT_COMMAND, 1, "", "pkaction: not found\n", 10)

    finding = _collection_finding(item, "ubuntu")

    assert finding is not None
    assert finding.checker == "polkit"
    assert finding.resource == "polkit 策略与规则文件采集"
    assert finding.status is Status.COLLECT_ERROR

def test_collection_finding_keeps_fatal_suid_error() -> None:
    item = Evidence(
        SUID_COMMAND,
        2,
        "/usr/bin/sudo\troot\troot\t4755\n",
        "find: filesystem loop detected\n",
        10,
    )

    finding = _collection_finding(item, "ubuntu")

    assert finding is not None
    assert finding.status is Status.COLLECT_ERROR
    assert "退出码 2" in finding.message
