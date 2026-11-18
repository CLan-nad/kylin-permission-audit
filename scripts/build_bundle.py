"""Pack the auditor into a single zipapp that runs inside the target system.

The bundle vendors its pure-Python dependencies and the current Excel
baseline, so the target host needs nothing but python3 (>= 3.9).

Usage:
    python scripts/build_bundle.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
BUNDLE = DIST / "kylin-audit.pyz"
BASELINE = ROOT / "baselines" / "kylin-permission-baseline.xlsx"

VENDORED = (
    "click==8.5.1",
    "openpyxl==3.1.5",
    "et_xmlfile==2.0.0",
    "Jinja2==3.1.6",
    "MarkupSafe==3.0.4",
)
PACKAGES = ("click", "openpyxl", "et_xmlfile", "jinja2", "markupsafe")


def main() -> None:
    with tempfile.TemporaryDirectory() as workspace:
        workspace_path = Path(workspace)
        vendor = workspace_path / "vendor"
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--quiet",
                "--disable-pip-version-check",
                "--no-compile",
                "--target",
                str(vendor),
                *VENDORED,
            ],
            check=True,
        )

        staging = workspace_path / "staging"
        shutil.copytree(
            ROOT / "src" / "kylin_audit",
            staging / "kylin_audit",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        baseline_dir = staging / "kylin_audit" / "baselines"
        baseline_dir.mkdir()
        shutil.copy2(BASELINE, baseline_dir / BASELINE.name)

        for package in PACKAGES:
            source = vendor / package
            if not source.is_dir():
                raise SystemExit(f"missing dependency directory: {package}")
            shutil.copytree(
                source,
                staging / package,
                ignore=shutil.ignore_patterns(
                    "__pycache__", "*.pyc", "*.pyd", "*.so", "*.so.*", "*.dll"
                ),
            )

        (staging / "__main__.py").write_text(
            "from kylin_audit.cli import cli\n"
            "\n"
            "if __name__ == '__main__':\n"
            "    cli(prog_name='kylin-audit')\n",
            encoding="utf-8",
        )

        DIST.mkdir(exist_ok=True)
        if BUNDLE.exists():
            BUNDLE.unlink()
        zipapp.create_archive(
            staging,
            BUNDLE,
            interpreter="/usr/bin/env python3",
            compressed=True,
        )

    print(f"Bundle: {BUNDLE} ({BUNDLE.stat().st_size} bytes)")
    print("Target usage: python3 kylin-audit.pyz scan --local")


if __name__ == "__main__":
    main()
