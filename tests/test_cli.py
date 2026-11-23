from kylin_audit.cli import _collection_finding
from kylin_audit.models import Evidence, Status


def test_collection_finding_marks_nonzero_output_as_error() -> None:
    item = Evidence(
        "find /",
        1,
        "/usr/bin/sudo\troot\troot\t4755\n",
        "find: '/etc/kyexectl': Operation not permitted\n",
        10,
    )

    finding = _collection_finding(item, "ubuntu")

    assert finding is not None
    assert finding.status is Status.COLLECT_ERROR
    assert "采集失败" in finding.message
    assert "/etc/kyexectl" in finding.message


def test_collection_finding_marks_empty_output_as_error() -> None:
    item = Evidence("find /", 2, "", "find failed\n", 10)

    finding = _collection_finding(item, "ubuntu")

    assert finding is not None
    assert finding.status is Status.COLLECT_ERROR
    assert "采集失败" in finding.message


def test_collection_finding_ignores_successful_command() -> None:
    item = Evidence("find /", 0, "output\n", "", 10)

    assert _collection_finding(item, "ubuntu") is None
