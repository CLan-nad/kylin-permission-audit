"""Build a self-contained copy of the auditor for offline distribution.

Output layout::

    dist/kylin-audit/
        main.py
        kylin_audit/
        vendor/runtime-deps.zip
        vendor/THIRD_PARTY_LICENSES.txt
    dist/kylin-audit.tar.gz

The target host only needs ``python3``; no pip install or network access is
required.  ``main.py`` is shared by the source checkout and this bundle.
"""

from __future__ import annotations

import shutil
import tarfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"
PACKAGE_DIR = DIST / "kylin-audit"
ARCHIVE = DIST / "kylin-audit.tar.gz"
LEGACY_BUNDLE = DIST / "kylin-audit.pyz"
BASELINE = ROOT / "baselines" / "kylin-permission-baseline.json"
MAIN_PY = ROOT / "main.py"
RUNTIME_ZIP = ROOT / "vendor" / "runtime-deps.zip"
LICENSES = ROOT / "vendor" / "THIRD_PARTY_LICENSES.txt"


def main() -> None:
    missing = [path for path in (MAIN_PY, RUNTIME_ZIP, LICENSES, BASELINE) if not path.is_file()]
    if missing:
        joined = ", ".join(str(path) for path in missing)
        raise SystemExit(f"missing bundle input: {joined}")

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

    shutil.copy2(MAIN_PY, PACKAGE_DIR / "main.py")
    vendor_dir = PACKAGE_DIR / "vendor"
    vendor_dir.mkdir()
    shutil.copy2(RUNTIME_ZIP, vendor_dir / RUNTIME_ZIP.name)
    shutil.copy2(LICENSES, vendor_dir / LICENSES.name)

    if ARCHIVE.exists():
        ARCHIVE.unlink()
    with tarfile.open(ARCHIVE, "w:gz") as archive:
        archive.add(PACKAGE_DIR, arcname="kylin-audit")

    print(f"Directory: {PACKAGE_DIR}")
    print(f"Archive:   {ARCHIVE} ({ARCHIVE.stat().st_size} bytes)")
    print("Target usage: python3 main.py")


if __name__ == "__main__":
    main()
