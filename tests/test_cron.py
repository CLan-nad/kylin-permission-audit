from __future__ import annotations

from kylin_audit.checkers.cron import check_cron
from kylin_audit.models import ContentRule, Status


def _rule(check: str, params: dict | None = None) -> ContentRule:
    return ContentRule(
        id="cron-test",
        checker="cron",
        sheet="cron 定时任务基线",
        category="cron",
        reference="common",
        check=check,
        description="test",
        services=("*",),
        row_number=2,
        params=params,
    )


def _hop(
    path: str,
    kind: str = "file",
    uid: int | None = 0,
    mode: int | None = 0o755,
    gid: int | None = None,
) -> dict:
    result = {"path": path, "type": kind}
    if uid is not None:
        result["uid"] = uid
    if gid is not None:
        result["gid"] = gid
    if mode is not None:
        result["mode"] = mode
    return result


def _entry(
    path: str = "/etc/cron.d/demo",
    *,
    kind: str = "cron_d",
    chain: list[dict] | None = None,
    jobs: list[dict] | None = None,
    env: dict | None = None,
    shebang: str | None = None,
    includes: list[dict] | None = None,
    interpreter_chain: list[dict] | None = None,
    owner: str = "",
    group: str = "",
    error: str | None = None,
) -> dict:
    result = {
        "path": path,
        "kind": kind,
        "chain": chain if chain is not None else [_hop(path)],
        "owner": owner,
        "group": group,
        "jobs": jobs or [],
        "env": env or {},
        "shebang": shebang,
        "includes": includes or [],
    }
    if interpreter_chain is not None:
        result["interpreter_chain"] = interpreter_chain
    if error is not None:
        result["error"] = error
    return result


def test_cron_exec_chain_ignores_symlink_mode_and_checks_resolved_target() -> None:
    entry = _entry(
        "/etc/cron.daily/demo",
        kind="run_parts_script",
        shebang="/bin/sh",
        interpreter_chain=[
            _hop("/bin", "symlink", mode=0o777),
            _hop("/usr/bin/dash"),
        ],
    )

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.PASS
    assert findings[0].actual["problems"] == []


def test_cron_exec_chain_fails_when_resolved_interpreter_is_writable() -> None:
    entry = _entry(
        "/etc/cron.daily/demo",
        kind="run_parts_script",
        shebang="/bin/sh",
        interpreter_chain=[
            _hop("/bin", "symlink", mode=0o777),
            _hop("/usr/bin/dash", mode=0o775),
        ],
    )

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert any(
        "/usr/bin/dash" in problem
        for problem in findings[0].actual["problems"]
    )


def test_cron_exec_chain_checks_root_job_interpreter_chain() -> None:
    entry = _entry(
        jobs=[
            {
                "user": "root",
                "identifier": "/usr/bin/os_check_timezone_for_rsyslog.sh",
                "command": (
                    "/bin/bash /usr/bin/os_check_timezone_for_rsyslog.sh "
                    "1>/dev/null 2>&1"
                ),
                "kind": "cron_d",
                "chain": [_hop("/usr/bin/os_check_timezone_for_rsyslog.sh")],
                "interpreter": "/bin/bash",
                "interpreter_chain": [
                    _hop("/bin", "symlink", mode=0o777),
                    _hop("/usr/bin/bash"),
                ],
            }
        ]
    )

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.PASS
    assert findings[0].actual["problems"] == []


def test_cron_exec_chain_checks_root_job_target_chain() -> None:
    entry = _entry(
        jobs=[
            {
                "user": "root",
                "identifier": "/usr/local/bin/demo",
                "command": "/usr/local/bin/demo --run",
                "kind": "cron_d",
                "chain": [_hop("/usr/local/bin/demo", mode=0o777)],
            }
        ]
    )

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert any("/usr/local/bin/demo" in problem for problem in findings[0].actual["problems"])


def test_cron_exec_chain_rejects_relative_root_command() -> None:
    entry = _entry(
        jobs=[
            {
                "user": "root",
                "identifier": "backup.sh",
                "command": "backup.sh --run",
                "kind": "cron_d",
            }
        ]
    )

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert "不是绝对路径" in findings[0].message


def test_cron_exec_chain_is_not_applicable_without_files() -> None:
    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.NOT_APPLICABLE


def test_cron_referenced_objects_flags_shared_paths() -> None:
    entry = _entry(
        jobs=[
            {
                "user": "root",
                "identifier": "/bin/sh",
                "command": "/bin/sh /tmp/payload.sh",
                "kind": "cron_d",
            }
        ]
    )

    findings = check_cron(
        [_rule("cron_referenced_objects")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.NEED_REVIEW
    assert "/tmp/payload.sh" in findings[0].message


def test_cron_environment_flags_writable_path_directory() -> None:
    entry = _entry(env={"PATH": "/usr/local/bin:/usr/bin"})
    path_dirs = [
        {"path": "/usr/local/bin", "chain": [_hop("/usr/local/bin", "dir", mode=0o777)]},
        {"path": "/usr/bin", "chain": [_hop("/usr/bin", "dir")]},
    ]

    findings = check_cron(
        [_rule("cron_environment")],
        {"files": [entry], "path_dirs": path_dirs, "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert any("PATH 目录" in problem for problem in findings[0].actual["problems"])


def test_cron_exec_chain_ignores_user_crontab() -> None:
    entry = _entry(
        "/var/spool/cron/crontabs/alice",
        kind="user_crontab",
        chain=[
            _hop(
                "/var/spool/cron/crontabs/alice",
                uid=1000,
                mode=0o600,
            )
        ],
        jobs=[
            {
                "user": "alice",
                "identifier": "/home/alice/bin/job",
                "command": "/home/alice/bin/job",
                "kind": "user_crontab",
            }
        ],
    )

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.NOT_APPLICABLE


def test_cron_environment_ignores_user_crontab_path() -> None:
    entry = _entry(
        "/var/spool/cron/crontabs/alice",
        kind="user_crontab",
        chain=[
            _hop(
                "/var/spool/cron/crontabs/alice",
                uid=1000,
                mode=0o600,
            )
        ],
        env={"PATH": "/home/alice/bin"},
    )

    findings = check_cron(
        [_rule("cron_environment")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.NOT_APPLICABLE


def test_cron_root_group_write_is_not_a_root_escalation_path() -> None:
    entry = _entry(
        "/etc/cron.d/job",
        chain=[
            _hop("/etc/cron.d/job", uid=0, mode=0o664, gid=0),
        ],
        jobs=[
            {
                "user": "root",
                "identifier": "/bin/true",
                "command": "/bin/true",
                "kind": "cron_d",
            }
        ],
    )

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.PASS
    assert findings[0].actual["problems"] == []


def test_cron_environment_flags_dynamic_loader_variable() -> None:
    entry = _entry(env={"LD_PRELOAD": "/tmp/evil.so"})

    findings = check_cron(
        [_rule("cron_environment")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert "LD_PRELOAD" in findings[0].message


def test_cron_environment_passes_root_owned_paths() -> None:
    entry = _entry(env={"PATH": "/usr/local/bin:/usr/bin"})
    path_dirs = [
        {"path": "/usr/local/bin", "chain": [_hop("/usr/local/bin", "dir")]},
        {"path": "/usr/bin", "chain": [_hop("/usr/bin", "dir")]},
    ]

    findings = check_cron(
        [_rule("cron_environment")],
        {"files": [entry], "path_dirs": path_dirs, "errors": []},
    )

    assert findings[0].status is Status.PASS


def test_cron_root_whitelist_passes_listed_entries() -> None:
    entry = _entry("/etc/cron.daily/demo", kind="run_parts_script")
    rule = _rule(
        "cron_root_whitelist",
        {"whitelist": [{"component": "cron", "path": entry["path"], "reason": "test"}]},
    )

    findings = check_cron(
        [rule],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.PASS


def test_cron_root_whitelist_needs_review_for_unlisted_entry() -> None:
    entry = _entry("/etc/cron.daily/demo", kind="run_parts_script")
    rule = _rule(
        "cron_root_whitelist",
        {"whitelist": [{"component": "cron", "path": "/etc/cron.daily/known", "reason": "test"}]},
    )

    findings = check_cron(
        [rule],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.NEED_REVIEW
    unlisted = findings[0].actual["unlisted"]
    assert any(
        isinstance(item, dict) and item.get("identifier") == entry["path"]
        for item in unlisted
    )


def test_cron_root_whitelist_reports_full_command_and_source() -> None:
    job = {
        "source": "/etc/cron.d/wpsupdatetask",
        "line": 1,
        "user": "root",
        "command": "/bin/bash -c 'sleep 58 && /opt/kingsoft/wtool/wpsupdate /from:task'",
        "identifier": "/bin/bash",
        "kind": "cron_d",
    }
    entry = _entry("/etc/cron.d/wpsupdatetask", jobs=[job])
    rule = _rule(
        "cron_root_whitelist",
        {"whitelist": [{"component": "cron", "path": "/etc/cron.daily/known", "reason": "test"}]},
    )

    findings = check_cron(
        [rule],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.NEED_REVIEW
    item = findings[0].actual["unlisted"][0]
    assert item["command"] == job["command"]
    assert item["source"] == "/etc/cron.d/wpsupdatetask"
    assert item["line"] == "1"
    assert "/bin/bash -c" in findings[0].message


def test_cron_collection_errors_are_reported_as_collect_error() -> None:
    findings = check_cron(
        [_rule("cron_exec_chain")],
        {
            "files": [_entry(error="读取失败")],
            "path_dirs": [],
            "errors": [{"kind": "scan", "path": "/etc/cron.d", "message": "目录不可读"}],
        },
    )

    errors = [item for item in findings if item.status is Status.COLLECT_ERROR]
    assert len(errors) == 2
    assert any(item.resource == "/etc/cron.d" for item in errors)


def test_cron_exec_chain_limits_problem_details() -> None:
    includes = [
        {"line": index, "path": "relative-%d" % index}
        for index in range(25)
    ]
    entry = _entry(kind="run_parts_script", includes=includes)

    findings = check_cron(
        [_rule("cron_exec_chain")],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert findings[0].actual["problem_count"] >= 25
    assert len(findings[0].actual["problems"]) == 20

def test_user_crontab_permissions_pass_for_matching_owner_group_mode() -> None:
    path = "/var/spool/cron/crontabs/root"
    entry = _entry(
        path,
        kind="user_crontab",
        chain=[_hop(path, uid=0, mode=0o600)],
        owner="root",
        group="crontab",
    )
    rule = _rule(
        "user_crontab_permissions",
        {"root": "/var/spool/cron/crontabs", "group": "crontab", "mode": "0600"},
    )

    findings = check_cron(
        [rule],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.PASS
    assert findings[0].actual["files"] == 1


def test_user_crontab_permissions_fail_when_root_crontab_owner_is_not_root() -> None:
    path = "/var/spool/cron/crontabs/root"
    entry = _entry(
        path,
        kind="user_crontab",
        chain=[_hop(path, uid=1000, mode=0o600)],
        owner="cl",
        group="crontab",
    )
    rule = _rule(
        "user_crontab_permissions",
        {"root": "/var/spool/cron/crontabs", "group": "crontab", "mode": "0600"},
    )

    findings = check_cron(
        [rule],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert "属主" in findings[0].message


def test_user_crontab_permissions_fail_when_root_crontab_is_group_writable() -> None:
    path = "/var/spool/cron/crontabs/root"
    entry = _entry(
        path,
        kind="user_crontab",
        chain=[_hop(path, uid=0, mode=0o620)],
        owner="root",
        group="crontab",
    )
    rule = _rule(
        "user_crontab_permissions",
        {"root": "/var/spool/cron/crontabs", "group": "crontab", "mode": "0600"},
    )

    findings = check_cron(
        [rule],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.FAIL
    assert "0620" in findings[0].message


def test_user_crontab_permissions_ignore_other_crontab_roots() -> None:
    path = "/var/spool/cron/root"
    entry = _entry(
        path,
        kind="user_crontab",
        chain=[_hop(path, uid=0, mode=0o600)],
        owner="root",
        group="root",
    )
    rule = _rule(
        "user_crontab_permissions",
        {"root": "/var/spool/cron/crontabs", "group": "crontab", "mode": "0600"},
    )

    findings = check_cron(
        [rule],
        {"files": [entry], "path_dirs": [], "errors": []},
    )

    assert findings[0].status is Status.NOT_APPLICABLE
