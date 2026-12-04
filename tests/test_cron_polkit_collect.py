from __future__ import annotations

import json

import pytest

from kylin_audit.collector.collect import (
    CAPABILITY_COMMAND,
    CRON_COMMAND,
    POLKIT_COMMAND,
    SUID_COMMAND,
    SYSTEM_COMMAND,
    _cron_inventory,
    _polkit_inventory,
    collect,
)
from kylin_audit.collector.runner import Runner
from kylin_audit.models import ContentRule, Evidence


class RecordingRunner(Runner):
    def __init__(self, responses: dict[str, str] | None = None) -> None:
        self.commands: list[str] = []
        self.inputs: dict[str, str | None] = {}
        self._responses = responses or {}

    def run(self, command: str, input_text: str | None = None) -> Evidence:
        self.commands.append(command)
        self.inputs[command] = input_text
        return Evidence(command, 0, self._responses.get(command, ""), "", 1)


def _content_rule(checker: str, check: str) -> ContentRule:
    return ContentRule(
        id="%s-test" % checker,
        checker=checker,
        sheet="%s baseline" % checker,
        category=checker,
        reference="common",
        check=check,
        description="test",
        services=("*",),
        row_number=2,
    )


def test_collect_routes_cron_and_polkit_inventories() -> None:
    cron_payload = json.dumps(
        {
            "files": [{"path": "/etc/crontab", "kind": "crontab"}],
            "path_dirs": [],
            "errors": [],
        }
    )
    polkit_payload = json.dumps(
        {
            "actions": {"org.test.action": {"any": "auth_admin"}},
            "rules": [],
            "errors": [],
        }
    )
    runner = RecordingRunner(
        {CRON_COMMAND: cron_payload, POLKIT_COMMAND: polkit_payload}
    )

    _, actual, evidence = collect(
        runner,
        [],
        content_rules=[
            _content_rule("cron", "cron_environment"),
            _content_rule("polkit", "polkit_action_defaults"),
        ],
    )

    assert actual["cron"]["files"][0]["path"] == "/etc/crontab"
    assert actual["polkit"]["actions"]["org.test.action"]["any"] == "auth_admin"
    assert CRON_COMMAND in runner.commands
    assert POLKIT_COMMAND in runner.commands
    assert runner.inputs[CRON_COMMAND] is not None
    assert runner.inputs[POLKIT_COMMAND] is not None
    assert any(item.command == CRON_COMMAND for item in evidence)
    assert any(item.command == POLKIT_COMMAND for item in evidence)


@pytest.mark.parametrize("parser", [_cron_inventory, _polkit_inventory])
def test_content_inventory_tolerates_invalid_json(parser) -> None:
    inventory = parser("not json")

    assert inventory["errors"][0]["kind"] == "json_parse"


@pytest.mark.parametrize("parser", [_cron_inventory, _polkit_inventory])
def test_content_inventory_rejects_non_object_root(parser) -> None:
    inventory = parser(json.dumps(["unexpected"]))

    assert inventory["errors"][0]["kind"] == "invalid_payload"


def test_collect_default_content_inventory_shape() -> None:
    _, actual, _ = collect(RecordingRunner(), [])

    assert actual["cron"] == {"files": [], "path_dirs": [], "errors": []}
    assert actual["polkit"] == {"actions": {}, "rules": [], "errors": []}


def test_collect_skips_content_inventories_without_rules() -> None:
    runner = RecordingRunner()

    collect(runner, [])

    assert CRON_COMMAND not in runner.commands
    assert POLKIT_COMMAND not in runner.commands


def test_collect_only_runs_requested_content_inventory() -> None:
    cron_runner = RecordingRunner()
    collect(cron_runner, [], content_rules=[_content_rule("cron", "cron_environment")])

    assert CRON_COMMAND in cron_runner.commands
    assert POLKIT_COMMAND not in cron_runner.commands

    polkit_runner = RecordingRunner()
    collect(
        polkit_runner,
        [],
        content_rules=[_content_rule("polkit", "polkit_action_defaults")],
    )

    assert POLKIT_COMMAND in polkit_runner.commands
    assert CRON_COMMAND not in polkit_runner.commands


def test_polkit_inventory_drops_rule_file_bodies() -> None:
    payload = json.dumps(
        {
            "actions": {
                "org.test.action": {
                    "any": "auth_admin",
                    "content": "SECRET action body",
                }
            },
            "rules": [
                {
                    "path": "/etc/polkit-1/rules.d/50-test.rules",
                    "kind": "rule_file",
                    "chain": [],
                    "readable": True,
                    "content": "SECRET polkit rule body",
                    "error": None,
                }
            ],
            "errors": [],
        }
    )

    inventory = _polkit_inventory(payload)

    assert "content" not in inventory["rules"][0]
    assert inventory["rules"][0]["readable"] is True
    assert "content" not in inventory["actions"]["org.test.action"]
    assert "SECRET" not in json.dumps(inventory)


def test_polkit_inventory_keeps_exec_metadata() -> None:
    payload = json.dumps(
        {
            "actions": {
                "org.test.action": {
                    "any": "yes",
                    "inactive": "yes",
                    "active": "yes",
                    "exec_path": "/usr/bin/rm",
                    "exec_argv": [],
                    "policy_path": "/usr/share/polkit-1/actions/org.test.policy",
                    "content": "SECRET action body",
                }
            },
            "rules": [],
            "errors": [],
        }
    )

    inventory = _polkit_inventory(payload)

    action = inventory["actions"]["org.test.action"]
    assert action["exec_path"] == "/usr/bin/rm"
    assert action["exec_argv"] == []
    assert action["policy_path"].endswith("org.test.policy")
    assert "content" not in action


def test_polkit_inventory_keeps_rule_read_errors() -> None:
    payload = json.dumps(
        {
            "actions": {},
            "rules": [
                {
                    "path": "/etc/polkit-1/rules.d/50-test.rules",
                    "error": "permission denied",
                }
            ],
            "errors": [],
        }
    )

    inventory = _polkit_inventory(payload)

    assert inventory["rules"][0]["error"] == "permission denied"


def test_unconditional_commands_do_not_include_content_inventories() -> None:
    runner = RecordingRunner()

    collect(runner, [])

    assert runner.commands[:1] == [SYSTEM_COMMAND]
    assert SUID_COMMAND in runner.commands
    assert CAPABILITY_COMMAND in runner.commands
