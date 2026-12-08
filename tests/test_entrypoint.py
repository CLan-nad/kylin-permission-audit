from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_main_module():
    spec = importlib.util.spec_from_file_location("kylin_audit_main", ROOT / "main.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_zero_argument_entrypoint_uses_local_auto_scan(tmp_path: Path) -> None:
    module = _load_main_module()

    assert module.build_cli_args([], tmp_path) == [
        "scan",
        "--local",
        "--profile",
        "auto",
        "--output-dir",
        str(tmp_path / "kylin-audit-run"),
    ]


def test_explicit_arguments_are_passed_through_unchanged() -> None:
    module = _load_main_module()
    argv = ["query", "--result", "result.json", "--stats"]

    assert module.build_cli_args(argv, Path("/unused")) == argv


def test_runtime_archive_contains_pure_python_packages() -> None:
    from zipfile import ZipFile

    with ZipFile(ROOT / "vendor" / "runtime-deps.zip") as archive:
        names = archive.namelist()

    assert "click/__init__.py" in names
    assert "jinja2/__init__.py" in names
    assert "markupsafe/__init__.py" in names
    assert not any(name.endswith((".pyd", ".pyc", ".so", ".dll")) for name in names)
