#!/usr/bin/env python3
"""Run kylin-permission-audit from a source checkout or bundle.

With no arguments this performs a local scan and writes the report to
``output/`` beside this file. Existing subcommands and options are passed
through unchanged, so ``python3 main.py validate-baseline`` and
``python3 main.py query ...`` keep working.
"""

from __future__ import annotations

import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def _bootstrap_paths() -> None:
    candidates = (
        ROOT / "vendor" / "runtime-deps.zip",
        ROOT / "src",
        ROOT,
    )
    for candidate in candidates:
        if candidate.exists():
            sys.path.insert(0, str(candidate))


_bootstrap_paths()

from kylin_audit.cli import cli  # noqa: E402


def build_cli_args(argv: list[str], project_root: Path) -> list[str]:
    """Return explicit CLI arguments, adding the zero-argument scan defaults."""
    if argv:
        return list(argv)
    return [
        "scan",
        "--local",
        "--profile",
        "auto",
        "--output-dir",
        str(project_root / "output"),
    ]


def main(argv: list[str] | None = None) -> None:
    arguments = list(sys.argv[1:] if argv is None else argv)
    cli(args=build_cli_args(arguments, ROOT), prog_name="kylin-audit")


if __name__ == "__main__":
    main()
