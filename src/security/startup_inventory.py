"""Read common Windows Startup and Run entries without opening their targets."""

from __future__ import annotations

import winreg
from pathlib import Path

from win32com.shell import shell, shellcon


def startup_inventory() -> str:
    groups = []
    for label, location in (
        ("Startup pengguna", shellcon.CSIDL_STARTUP),
        ("Startup semua pengguna", shellcon.CSIDL_COMMON_STARTUP),
    ):
        try:
            folder = Path(shell.SHGetFolderPath(0, location, None, 0))
            entries = sorted(str(item) for item in folder.iterdir() if item.name.casefold() != "desktop.ini")
        except Exception as error:
            entries = [f"Tidak dapat dibaca: {error}"]
        groups.append("\n".join([label, *(entries or ["(kosong)"])]))

    for label, hive in (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE)):
        for subkey in ("Run", "RunOnce"):
            path = fr"Software\Microsoft\Windows\CurrentVersion\{subkey}"
            found = set()
            errors = []
            for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
                try:
                    with winreg.OpenKey(hive, path, access=winreg.KEY_READ | view) as key:
                        for index in range(winreg.QueryInfoKey(key)[1]):
                            name, value, _ = winreg.EnumValue(key, index)
                            found.add(f"{name or '(default)'} · {value}")
                except FileNotFoundError:
                    continue
                except OSError as error:
                    errors.append(f"Tidak dapat dibaca: {error}")
            groups.append("\n".join([f"{label} · {subkey}", *(sorted(found) + errors or ["(kosong)"])]))
    return "\n\n".join(groups)
