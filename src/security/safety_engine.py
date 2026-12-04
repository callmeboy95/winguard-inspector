"""Explain deletion risk from folder inventory and local Windows evidence."""

from __future__ import annotations

import fnmatch
import json
import os
import stat
from collections import defaultdict
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

import psutil

from src.core.scanner import FolderStats, ScanResult

if os.name == "nt":
    import pywintypes
    import win32security
    import winreg

RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "windows_protected_paths.json"
SYSTEM_OWNERS = {
    "S-1-5-18": "NT AUTHORITY\\SYSTEM",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": "TrustedInstaller",
}


class RiskLevel(StrEnum):
    SAFE = "Aman dihapus"
    CAUTION = "Hati-hati"
    CRITICAL = "Berbahaya"


@dataclass(frozen=True, slots=True, order=True)
class ProcessUse:
    pid: int
    name: str


@dataclass(frozen=True, slots=True)
class Assessment:
    score: int
    reasons: tuple[str, ...]
    processes: tuple[ProcessUse, ...]

    @property
    def level(self) -> RiskLevel:
        if self.score <= 20:
            return RiskLevel.SAFE
        return RiskLevel.CAUTION if self.score <= 70 else RiskLevel.CRITICAL


@dataclass(frozen=True, slots=True)
class _Rules:
    windows_root: Path | None
    windows_temp: Path | None
    protected_paths: tuple[Path, ...]
    protected_drive_directories: tuple[str, ...]
    junk_paths: tuple[Path, ...]
    user_paths: tuple[Path, ...]
    app_data_paths: tuple[Path, ...]
    leftover_patterns: tuple[str, ...]
    developer_directory_names: frozenset[str]


def _absolute_path(raw: str) -> Path | None:
    expanded = Path(os.path.expandvars(raw.strip().strip('"')))
    return Path(os.path.normpath(expanded)) if expanded.is_absolute() else None


def _redirected_folders() -> tuple[Path, ...]:
    if os.name != "nt":
        return ()
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    names = ("Desktop", "Personal", "{374DE290-123F-4565-9164-39C4925E467B}")
    paths = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
            for name in names:
                if path := _absolute_path(_registry_string(key, name)):
                    paths.append(path)
    except OSError:
        pass
    return tuple(paths)


def _load_rules() -> _Rules:
    raw = json.loads(RULES_PATH.read_text(encoding="utf-8"))

    def expand_paths(key: str) -> tuple[Path, ...]:
        return tuple(path for value in raw[key] if (path := _absolute_path(value)))

    return _Rules(
        _absolute_path(raw["windows_root"]), _absolute_path(raw["windows_temp"]),
        expand_paths("protected_paths"), tuple(raw["protected_drive_directories"]),
        expand_paths("junk_paths"), expand_paths("user_paths") + _redirected_folders(),
        expand_paths("app_data_paths"), tuple(raw["leftover_patterns"]),
        frozenset(raw["developer_directory_names"]),
    )


def _process_uses(root: Path) -> dict[Path, set[ProcessUse]]:
    uses = defaultdict(set)
    for process in psutil.process_iter(["name", "exe", "cwd", "open_files"], ad_value=None):
        info = process.info
        user = ProcessUse(process.pid, info["name"] or f"PID {process.pid}")
        for raw in (info["exe"], info["cwd"], *(item.path for item in info["open_files"] or ())):
            if not raw or not (path := _absolute_path(raw)) or not path.is_relative_to(root):
                continue
            for folder in (path, *path.parents):
                uses[folder].add(user)
                if folder == root:
                    break
    return uses


def _registry_string(key: winreg.HKEYType, name: str) -> str:
    try:
        value, _ = winreg.QueryValueEx(key, name)
    except OSError:
        return ""
    return value if isinstance(value, str) else ""


def _app_name(value: str) -> str:
    return "".join(char for char in value.casefold() if char.isalnum())


def _installed_apps() -> tuple[set[Path], set[str]]:
    locations: set[Path] = set()
    names: set[str] = set()
    if os.name != "nt":
        return locations, names
    uninstall = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        for view in (winreg.KEY_WOW64_32KEY, winreg.KEY_WOW64_64KEY):
            try:
                with winreg.OpenKey(hive, uninstall, access=winreg.KEY_READ | view) as key:
                    for index in range(winreg.QueryInfoKey(key)[0]):
                        try:
                            name = winreg.EnumKey(key, index)
                            with winreg.OpenKey(key, name, access=winreg.KEY_READ | view) as entry:
                                if name := _app_name(_registry_string(entry, "DisplayName")):
                                    names.add(name)
                                if location := _absolute_path(_registry_string(entry, "InstallLocation")):
                                    locations.add(location)
                        except OSError:
                            continue
            except OSError:
                continue
    return locations, names


def _folder_owner(path: Path) -> str | None:
    if os.name != "nt":
        return None
    try:
        descriptor = win32security.GetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT, win32security.OWNER_SECURITY_INFORMATION,
        )
        owner = descriptor.GetSecurityDescriptorOwner()
        return win32security.ConvertSidToStringSid(owner) if owner else None
    except (OSError, pywintypes.error):
        return None


def _path_risk(
    folder: FolderStats, rules: _Rules, installations: tuple[set[Path], set[str]],
) -> tuple[int, str]:
    path = folder.path
    in_windows_temp = rules.windows_temp is not None and path.is_relative_to(rules.windows_temp)
    if path == path.parent:
        return 100, "Direktori akar volume"
    if any(path.is_relative_to(protected) for protected in rules.protected_paths):
        return 100, "Direktori Windows atau aplikasi yang dilindungi aturan"
    on_volume = path.relative_to(path.anchor)
    protected_on_volume = any(
        on_volume.is_relative_to(name)
        for name in rules.protected_drive_directories
        if not (name == "Windows" and in_windows_temp)
    )
    if protected_on_volume or (
        not in_windows_temp and rules.windows_root and path.is_relative_to(rules.windows_root)
    ):
        return 100, "Direktori sistem Windows yang dilindungi aturan"
    if any(path.is_relative_to(personal) for personal in rules.user_paths):
        return 60, "Lokasi data pribadi yang dapat berisi dokumen atau unduhan"
    if any(part.casefold() in rules.developer_directory_names for part in path.parts):
        return 45, "Dependensi atau lingkungan pengembangan mungkin perlu dipasang ulang"
    if in_windows_temp or any(path.is_relative_to(junk) for junk in rules.junk_paths):
        return 15, "Lokasi sementara, cache terdaftar, atau crash dump yang bisa dibuat ulang"
    for app_data in rules.app_data_paths:
        if path.is_relative_to(app_data):
            parts = path.relative_to(app_data).parts
            locations, names = installations
            if parts and (
                _app_name(parts[0]) in names
                or any(path.is_relative_to(location) or location.is_relative_to(path)
                       for location in locations)
            ):
                return 65, "Registry Uninstall menunjukkan aplikasi terkait. Pengaturan atau login bisa hilang"
            if parts and any(fnmatch.fnmatch(p.casefold(), pattern)
                             for p in parts for pattern in rules.leftover_patterns):
                return 50, "Nama menyerupai sisa instalasi. Periksa apakah folder berisi data atau cadangan"
            return 55, "Lokasi data aplikasi. Registry Uninstall hanya mencatat sebagian aplikasi"
    if folder.file_count == 0 and folder.subfolder_count == 0 and not folder.incomplete:
        return 10, "Pemindaian mendapati folder kosong"
    return 35, "Isi dan penggunaan folder perlu diperiksa sebelum penghapusan"


def assess(scan: ScanResult) -> dict[Path, Assessment]:
    """Assess folders bottom-up so a protected child also protects its ancestors."""
    rules = _load_rules()
    installations = _installed_apps()
    uses = _process_uses(scan.root)
    finding_folders = {finding.path.parent for finding in scan.findings}
    assessments = {}
    highest_child: dict[Path, tuple[int, Path]] = {}
    for path, folder in scan.folders.items():
        path_score, reason = _path_risk(folder, rules, installations)
        evidence = [(path_score, reason)]
        processes = tuple(sorted(uses.get(path, ())))
        if processes:
            evidence.append((90, "Proses aktif menggunakan folder atau salah satu file di dalamnya"))
        owner = _folder_owner(path) if path_score < 100 else None
        if owner in SYSTEM_OWNERS:
            evidence.append((95, f"Pemilik ACL Windows adalah {SYSTEM_OWNERS[owner]}"))
        elif owner is None and path_score < 100:
            evidence.append((60, "Pemilik ACL folder tidak dapat dipastikan"))
        if folder.attributes & stat.FILE_ATTRIBUTE_SYSTEM:
            evidence.append((65, "Folder memiliki atribut System"))
        if folder.incomplete:
            evidence.append((60, "Pemindaian parsial karena ada entri yang gagal dibaca atau dilewati"))
        if path in finding_folders:
            evidence.append((55, "Ada indikator atau pemeriksaan file executable yang belum lengkap"))

        score = max(weight for weight, _ in evidence)
        if (child := highest_child.get(path)) and child[0] > score:
            score, child_path = child
            evidence.append((score, f"Subfolder memerlukan tingkat kehati-hatian yang lebih tinggi: {child_path.name}"))
        assessments[path] = Assessment(score, tuple(reason for _, reason in evidence), processes)
        current_score, _ = highest_child.get(path.parent, (-1, path))
        if score > current_score:
            highest_child[path.parent] = (score, path)
    return assessments
