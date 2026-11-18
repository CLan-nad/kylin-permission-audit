"""Build a self-contained copy of the auditor for use inside the target system.

Output layout:

    dist/kylin-audit/
        main.py
        kylin_audit/
        click/ openpyxl/ jinja2/ ...   (vendored pure-Python dependencies)
    dist/kylin-audit.tar.gz

The target host only needs python3 (>= 3.9); nothing is installed and no
network access is required.

Usage:
    python scripts/build_bundle.py
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
PACKAGE_DIR = DIST / "kylin-audit"
ARCHIVE = DIST / "kylin-audit.tar.gz"
LEGACY_BUNDLE = DIST / "kylin-audit.pyz"
BASELINE = ROOT / "baselines" / "kylin-permission-baseline.xlsx"

VENDORED = (
    "click==8.5.1",
    "openpyxl==3.1.5",
    "et_xmlfile==2.0.0",
    "Jinja2==3.1.6",
    "MarkupSafe==3.0.4",
)
PACKAGES = ("click", "openpyxl", "et_xmlfile", "jinja2", "markupsafe")

MAIN_PY = '''"""Entry point for running the auditor inside the target system."""

from kylin_audit.cli import cli

if __name__ == "__main__":
    cli(prog_name="kylin-audit")
'''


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

        DIST.mkdir(exist_ok=True)
        if LEGACY_BUNDLE.exists():
            LEGACY_BUNDLE.unlink()
        if PACKAGE_DIR.exists():
            shutil.rmtree(PACKAGE_DIR)
        PACKAGE_DIR.mkdir()

        shutil.copytree(
            ROOT / "src" / "kylin_audit",
            PACKAGE_DIR / "kylin_audit",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        baseline_dir = PACKAGE_DIR / "kylin_audit" / "baselines"
        baseline_dir.mkdir()
        shutil.copy2(BASELINE, baseline_dir / BASELINE.name)

        for package in PACKAGES:
            source = vendor / package
            if not source.is_dir():
                raise SystemExit(f"missing dependency directory: {package}")
            shutil.copytree(
                source,
                PACKAGE_DIR / package,
                ignore=shutil.ignore_patterns(
                    "__pycache__", "*.pyc", "*.pyd", "*.so", "*.so.*", "*.dll"
                ),
            )

        (PACKAGE_DIR / "main.py").write_text(MAIN_PY, encoding="utf-8")

        if ARCHIVE.exists():
            ARCHIVE.unlink()
        with tarfile.open(ARCHIVE, "w:gz") as archive:
            archive.add(PACKAGE_DIR, arcname="kylin-audit")

    print(f"Directory: {PACKAGE_DIR}")
    print(f"Archive:   {ARCHIVE} ({ARCHIVE.stat().st_size} bytes)")
    print("Target usage: python3 main.py scan --local --output-dir /root/kylin-audit-run")


if __name__ == "__main__":
    main()
