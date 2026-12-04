"""Build the standalone Windows desktop release with PyInstaller."""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uac-admin", action="store_true", help="build terpisah yang selalu meminta elevasi")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("Build harus dijalankan di Windows")
    project = Path(__file__).resolve().parent
    name = "WinGuard-Inspector-Admin" if args.uac_admin else "WinGuard-Inspector"
    command = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--windowed",
        "--name", name, "--paths", str(project),
        "--add-data", "rules/windows_protected_paths.json:rules",
        "--add-data", "rules/windows_startup_rules.json:rules",
        "src/ui/__main__.py",
    ]
    if args.uac_admin:
        command.insert(-1, "--uac-admin")
    subprocess.run(command, cwd=project, check=True)
    executable = project / "dist" / f"{name}.exe"
    with executable.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    executable.with_suffix(".sha256").write_text(f"{checksum}  {executable.name}\n", encoding="ascii")
    print(executable)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
