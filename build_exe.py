"""Build the standalone portable executable and Windows public installer."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

from src.version import APP_VERSION


def find_inno_compiler() -> Optional[Path]:
    found = shutil.which("ISCC") or shutil.which("iscc")
    if found:
        return Path(found)
    for candidate in (
        Path(r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe"),
        Path(r"C:\Program Files\Inno Setup 6\ISCC.exe"),
    ):
        if candidate.is_file():
            return candidate
    return None


def run_pyinstaller(spec_file: Path, root: Path) -> int:
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        str(spec_file),
    ]
    print("Running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=str(root))


def write_checksums(dist_dir: Path) -> None:
    lines = []
    for exe in sorted(dist_dir.glob("*.exe")):
        digest = hashlib.sha256(exe.read_bytes()).hexdigest()
        lines.append(f"{digest}  {exe.name}")
    if lines:
        (dist_dir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Build WoW Add-on Hub portable exe and installer")
    parser.add_argument("--portable-only", action="store_true", help="Build only dist/WoWAddonHub.exe")
    parser.add_argument(
        "--installer-engine",
        choices=("auto", "inno", "native"),
        default="auto",
        help="Installer builder to use (Inno Setup if available, or native Python Setup wizard)",
    )
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parents[0]
    rc = run_pyinstaller(root / "WoWAddonHub.spec", root)
    if rc != 0:
        return rc

    if not args.portable_only:
        iscc = find_inno_compiler() if args.installer_engine in ("auto", "inno") else None
        if args.installer_engine == "inno" and not iscc:
            raise SystemExit("Inno Setup 6 (ISCC.exe) not found.")
        if iscc:
            print("Running Inno Setup:", iscc)
            rc = subprocess.call(
                [str(iscc), f"/DMyAppVersion={APP_VERSION}", str(root / "installer" / "WoWAddonHub.iss")],
                cwd=str(root),
            )
        else:
            rc = run_pyinstaller(root / "WoWAddonHubSetup.spec", root)
        if rc != 0:
            return rc

    write_checksums(root / "dist")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
