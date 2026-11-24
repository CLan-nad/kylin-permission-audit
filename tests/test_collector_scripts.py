import ast
import os
from pathlib import Path

import pytest

from kylin_audit.collector.scripts import CAPABILITY_SCRIPT, DEVICE_SCRIPT, UDEV_SCRIPT


def test_capability_script_parses_as_python_38() -> None:
    ast.parse(CAPABILITY_SCRIPT, feature_version=(3, 8))


def _udev_namespace() -> dict:
    source = UDEV_SCRIPT.rsplit("\nentries = []", 1)[0]
    namespace: dict = {}
    exec(compile(source, "<udev-script>", "exec"), namespace)
    return namespace


def _device_namespace() -> dict:
    tree = ast.parse(DEVICE_SCRIPT)
    env_keys = next(
        node
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(getattr(target, "id", None) == "ENV_KEYS" for target in node.targets)
    )
    read_sysfs = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "read_sysfs_data"
    )
    module = ast.Module(body=[env_keys, read_sysfs], type_ignores=[])
    namespace: dict = {"os": os}
    exec(compile(module, "<device-script-fragment>", "exec"), namespace)
    return namespace


@pytest.mark.parametrize(
    "command",
    [
        "/usr/bin/udevadm trigger $env{DEVNAME}",
        "/usr/bin/logger --tag=udev %k",
    ],
)
def test_udev_command_arguments_allow_rule_substitutions(command: str) -> None:
    namespace = _udev_namespace()
    namespace["add_file_issues"] = lambda *args, **kwargs: None

    problems, reviews = namespace["evaluate_command"](command)

    assert problems == []
    assert reviews == []


def test_udev_program_path_with_substitution_needs_review() -> None:
    namespace = _udev_namespace()
    namespace["add_file_issues"] = lambda *args, **kwargs: None

    problems, reviews = namespace["evaluate_command"](
        "/usr/lib/udev/$env{HELPER} $env{DEVNAME}"
    )

    assert problems == []
    assert reviews == ["程序路径含变量或命令替换：/usr/lib/udev/$env{HELPER}"]


def test_udev_shell_command_needs_review() -> None:
    namespace = _udev_namespace()
    namespace["add_file_issues"] = lambda *args, **kwargs: None

    problems, reviews = namespace["evaluate_command"](
        "/bin/sh -c 'logger $env{DEVNAME}'"
    )

    assert problems == []
    assert reviews == ["通过 shell -c 执行动态命令：/bin/sh -c 'logger $env{DEVNAME}'"]


def test_missing_sysfs_subsystem_link_does_not_emit_literal_name(
    tmp_path: Path,
) -> None:
    namespace = _device_namespace()

    attributes = namespace["read_sysfs_data"]("char", 240, 7, root=str(tmp_path))

    assert "subsystem" not in attributes
