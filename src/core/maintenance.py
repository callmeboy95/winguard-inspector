"""Recheck a selected folder before asking Windows to move it."""

from __future__ import annotations

import os
from pathlib import Path

from send2trash import send2trash

from src.core.scanner import FolderStats, scan
from src.security.safety_engine import RiskLevel, assess


def vault_location() -> Path:
    return Path(os.environ["LOCALAPPDATA"]) / "WinGuard Inspector" / "quarantine_vault"


def validate_selection(selected: FolderStats) -> None:
    import win32file

    path = selected.path
    vault = vault_location().resolve()
    profile = Path(os.environ["USERPROFILE"]).resolve()
    if path in (profile, profile.parent) or path.is_relative_to(vault) or vault.is_relative_to(path):
        raise PermissionError("Folder profil atau penyimpanan karantina dilindungi")
    if selected.incomplete or selected.identity is None:
        raise PermissionError("Pindai ulang folder sampai pemindaian lengkap")
    if path.anchor.startswith("\\\\") or win32file.GetDriveType(path.anchor) != win32file.DRIVE_FIXED:
        raise PermissionError("Pemindahan tersedia untuk drive lokal tetap yang mendukung Recycle Bin")

    result = scan(path)
    current = result.folders[result.root]
    risk = assess(result)[result.root]
    if result.root != path or risk.level == RiskLevel.CRITICAL or current.incomplete:
        raise PermissionError("Pemeriksaan terbaru mengunci pemindahan folder ini")
    if (selected.identity, selected.size_bytes, selected.file_count, selected.subfolder_count, selected.mtime) != (
        current.identity, current.size_bytes, current.file_count, current.subfolder_count, current.mtime,
    ):
        raise PermissionError("Folder berubah sejak pemindaian. Pindai ulang dan tinjau hasilnya")


def recycle_folder(selected: FolderStats) -> None:
    validate_selection(selected)
    send2trash(os.fspath(selected.path))
