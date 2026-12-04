"""Journal intentional startup changes before applying them and restore by identity."""

from __future__ import annotations

import base64
import ctypes
import json
import msvcrt
import os
import stat
import subprocess
import sys
import tempfile
import winreg
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pythoncom
import win32api
import win32crypt
import win32file
import win32security
import win32service as scm
from win32com.shell import shell, shellcon

from src.core.startup_scanner import (
    StartupEntry, StartupScan, StartupSource, registry_location, shortcut_stamp,
    startup_folder, task_by_path, task_definition,
)
from src.security.startup_auditor import StartupAssessment, audit_startup

MANIFEST = "startup_backup_manifest.json"
DPAPI_NO_UI = 1
ADMINISTRATORS = "S-1-5-32-544"
SYSTEM = "S-1-5-18"


def is_administrator() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def restart_as_admin(page: int = 1) -> None:
    if page not in (1, 2):
        raise ValueError("Halaman auditor tidak valid")
    frozen = getattr(sys, "frozen", False)
    arguments = [] if frozen else ["-m", "src.ui"]
    arguments += ["--startup-page", str(page)]
    directory = str(Path(sys.executable).parent if frozen else Path(__file__).resolve().parents[2])
    # Force PyInstaller to start a new one-file session across the privilege boundary.
    previous = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
    if frozen:
        os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    try:
        execute = ctypes.windll.shell32.ShellExecuteW
        execute.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                            ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
        execute.restype = ctypes.c_void_p
        result = execute(None, "runas", sys.executable, subprocess.list2cmdline(arguments), directory, 1)
    finally:
        if frozen:
            if previous is None:
                os.environ.pop("PYINSTALLER_RESET_ENVIRONMENT", None)
            else:
                os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = previous
    if (result or 0) <= 32:
        raise OSError("Windows membatalkan atau gagal membuka WinGuard sebagai Administrator")


@dataclass(frozen=True, slots=True)
class StartupBackup:
    id: str
    entry: StartupEntry
    created_at: str
    state: str


def _existing_plain(path: Path) -> None:
    if os.path.lexists(path) and path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError("Lokasi cadangan melewati reparse point")


def _secure_machine_directory(path: Path) -> None:
    _existing_plain(path)
    if not path.exists():
        descriptor = win32security.ConvertStringSecurityDescriptorToSecurityDescriptor(
            "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", win32security.SDDL_REVISION_1,
        )
        attributes = win32security.SECURITY_ATTRIBUTES()
        attributes.SECURITY_DESCRIPTOR = descriptor
        win32file.CreateDirectory(str(path), attributes)
    security = win32security.GetNamedSecurityInfo(
        str(path), win32security.SE_FILE_OBJECT,
        win32security.OWNER_SECURITY_INFORMATION | win32security.DACL_SECURITY_INFORMATION,
    )
    owner = win32security.ConvertSidToStringSid(security.GetSecurityDescriptorOwner())
    acl = security.GetSecurityDescriptorDacl()
    trusted = {ADMINISTRATORS, SYSTEM}
    if owner not in trusted or acl is None or not (security.GetSecurityDescriptorControl()[0] & 0x1000):
        raise PermissionError("Penyimpanan cadangan Administrator tidak terlindungi")
    for index in range(acl.GetAceCount()):
        header, _mask, sid = acl.GetAce(index)
        if header[0] != win32security.ACCESS_ALLOWED_ACE_TYPE or win32security.ConvertSidToStringSid(sid) not in trusted:
            raise PermissionError("Izin penyimpanan Administrator berbeda dari aturan WinGuard")


def _entry_scope(entry: StartupEntry) -> bool:
    if entry.source == StartupSource.REGISTRY:
        hive, _, _ = registry_location(entry.location)
        machine = hive == winreg.HKEY_LOCAL_MACHINE
    elif entry.source == StartupSource.FOLDER:
        machine = entry.machine
        path = Path(entry.location)
        if path != startup_folder(machine) or (not machine and path == startup_folder(True)):
            raise PermissionError("Jalur folder Startup berubah")
    else:
        machine = True
    if entry.machine != machine:
        raise PermissionError("Cakupan item startup tidak cocok")
    return machine


class StartupManager:
    def __init__(self, user_directory: Path | None = None) -> None:
        self.user_directory = user_directory or (
            Path(shell.SHGetFolderPath(0, shellcon.CSIDL_LOCAL_APPDATA, None, 0))
            / "WinGuard Inspector" / "backup"
        )

    def _directory(self, machine: bool) -> Path:
        if machine:
            if not is_administrator():
                raise PermissionError("Buka WinGuard sebagai Administrator untuk item ini")
            parent = Path(shell.SHGetFolderPath(0, shellcon.CSIDL_COMMON_APPDATA, None, 0))
            path = parent / "WinGuard Inspector Startup Backup"
            if parent.resolve(strict=True) != parent:
                raise PermissionError("Jalur cadangan Administrator telah dialihkan")
            _secure_machine_directory(path)
            return path
        self.user_directory.mkdir(parents=True, exist_ok=True)
        if self.user_directory.resolve(strict=True) != self.user_directory:
            raise PermissionError("Jalur cadangan startup telah dialihkan")
        return self.user_directory

    @contextmanager
    def _journal(self, machine: bool) -> Iterator[Path]:
        directory = self._directory(machine)
        lock = directory / "startup_backup.lock"
        _existing_plain(lock)
        with lock.open("a+b") as stream:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            try:
                yield directory
            finally:
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)

    @staticmethod
    def _read(directory: Path, machine: bool) -> dict[str, StartupBackup]:
        manifest = directory / MANIFEST
        _existing_plain(manifest)
        if not manifest.exists():
            return {}
        wrapper = json.loads(manifest.read_text(encoding="utf-8"))
        if wrapper.get("version") != 1:
            raise ValueError("Versi cadangan startup tidak dikenal")
        payload = base64.b64decode(wrapper["protected"], validate=True)
        _, plaintext = win32crypt.CryptUnprotectData(payload, None, None, None, DPAPI_NO_UI)
        entries = {}
        for record in json.loads(plaintext):
            entry_id = record["id"]
            if UUID(entry_id).hex != entry_id or entry_id in entries:
                raise ValueError("ID cadangan startup tidak valid")
            data = record["entry"]
            data["source"] = StartupSource(data["source"])
            data["launches"] = tuple(tuple(parts) for parts in data["launches"])
            entry = StartupEntry(**data)
            if entry.machine != machine:
                raise PermissionError("Cadangan startup berada di cakupan yang berbeda")
            entries[entry_id] = StartupBackup(entry_id, entry, record["created_at"], record["state"])
        return entries

    @staticmethod
    def _save(directory: Path, entries: dict[str, StartupBackup]) -> None:
        payload = json.dumps([asdict(entry) for entry in entries.values()]).encode("utf-8")
        protected = win32crypt.CryptProtectData(payload, "WinGuard startup backup", None, None, None, DPAPI_NO_UI)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as stream:
                temporary = Path(stream.name)
                json.dump({"version": 1, "protected": base64.b64encode(protected).decode("ascii")}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, directory / MANIFEST)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def backups(self) -> tuple[StartupBackup, ...]:
        records = list(self._read(self._directory(False), False).values())
        if is_administrator():
            records.extend(self._read(self._directory(True), True).values())
        return tuple(sorted(records, key=lambda item: item.created_at, reverse=True))

    def disable(self, selected: StartupAssessment) -> StartupBackup:
        entry = selected.entry
        machine = _entry_scope(entry)
        if not selected.can_disable or not audit_startup(StartupScan((entry,), ()))[0].can_disable:
            raise PermissionError("Pemeriksaan ulang mengunci perubahan pada item ini")
        with self._journal(machine) as directory:
            records = self._read(directory, machine)
            if any(record.entry.key == entry.key for record in records.values()):
                raise ValueError("Item ini sudah tercatat dalam cadangan startup")
            record = StartupBackup(uuid4().hex, entry, datetime.now(timezone.utc).isoformat(), "pending")
            records[record.id] = record
            self._save(directory, records)
            _change(record, directory, restore=False)
            record = replace(record, state="disabled")
            records[record.id] = record
            self._save(directory, records)
            return record

    def restore(self, entry_id: str, machine: bool) -> StartupEntry:
        with self._journal(machine) as directory:
            records = self._read(directory, machine)
            record = records.get(entry_id)
            if record is None or _entry_scope(record.entry) != machine:
                raise ValueError("Cadangan startup tidak ditemukan")
            _change(record, directory, restore=True)
            del records[entry_id]
            self._save(directory, records)
            return record.entry


def _change(record: StartupBackup, directory: Path, restore: bool) -> None:
    entry = record.entry
    if entry.source == StartupSource.REGISTRY:
        hive, flags, path = registry_location(entry.location)
        value, args = entry.launches[0]
        if args is not None or entry.value_type not in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
            raise ValueError("Cadangan tipe registry tidak valid")
        with winreg.OpenKey(hive, path, access=winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE | flags) as key:
            try:
                current = winreg.QueryValueEx(key, entry.name)
            except FileNotFoundError:
                current = None
            if restore and current is None:
                winreg.SetValueEx(key, entry.name, 0, entry.value_type, value)
            elif current != (value, entry.value_type):
                raise PermissionError("Nilai registry berubah sejak audit")
            elif not restore:
                winreg.DeleteValue(key, entry.name)
        return
    if entry.source == StartupSource.FOLDER:
        if Path(entry.name).name != entry.name or Path(entry.name).suffix.casefold() != ".lnk" or not entry.stamp:
            raise ValueError("Nama shortcut cadangan tidak valid")
        original = Path(entry.location) / entry.name
        saved = directory / (record.id + ".lnk")
        source, target = (saved, original) if restore else (original, saved)
        if restore and not os.path.lexists(source) and shortcut_stamp(target) == entry.stamp:
            return
        if os.path.lexists(target) or shortcut_stamp(source) != entry.stamp:
            raise PermissionError("Shortcut berubah atau lokasi tujuan sudah berisi file")
        source.rename(target)
        return
    if entry.source == StartupSource.TASK:
        pythoncom.CoInitialize()
        try:
            task = task_by_path(entry.location)
            if task_definition(task.Xml)[3] != entry.stamp or (not restore and not task.Enabled):
                raise PermissionError("Definisi task berubah sejak audit")
            if bool(task.Enabled) != restore:
                task.Enabled = restore
            if bool(task.Enabled) != restore:
                raise OSError("Task Scheduler tidak mengonfirmasi status perubahan")
        finally:
            pythoncom.CoUninitialize()
        return
    _change_service(entry, restore)


def _change_service(entry: StartupEntry, restore: bool) -> None:
    if entry.delayed is None or not entry.location or "\\" in entry.location:
        raise ValueError("Konfigurasi awal layanan tidak lengkap")
    manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
    try:
        access = scm.SERVICE_QUERY_CONFIG | scm.SERVICE_CHANGE_CONFIG | scm.SERVICE_ENUMERATE_DEPENDENTS
        service = scm.OpenService(manager, entry.location, access)
        try:
            config = scm.QueryServiceConfig(service)
            if (config[3], config[7].casefold()) != (entry.launches[0][0], entry.account.casefold()):
                raise PermissionError("Binary atau akun layanan berubah sejak audit")
            current_delayed = bool(scm.QueryServiceConfig2(service, scm.SERVICE_CONFIG_DELAYED_AUTO_START_INFO))
            before, after = (scm.SERVICE_DEMAND_START, scm.SERVICE_AUTO_START) if restore else (
                scm.SERVICE_AUTO_START, scm.SERVICE_DEMAND_START,
            )
            if restore and config[1] == after and entry.delayed == current_delayed:
                return
            if config[1] != before or (not restore and current_delayed != entry.delayed):
                raise PermissionError("Mode startup layanan berubah sejak audit")
            if not restore and scm.EnumDependentServices(service, scm.SERVICE_STATE_ALL):
                raise PermissionError("Layanan lain bergantung pada komponen ini")
            unchanged = scm.SERVICE_NO_CHANGE
            scm.ChangeServiceConfig(service, unchanged, after, unchanged, None, None, 0, None, None, None, None)
            if restore:
                try:
                    scm.ChangeServiceConfig2(service, scm.SERVICE_CONFIG_DELAYED_AUTO_START_INFO, entry.delayed)
                except Exception:
                    scm.ChangeServiceConfig(service, unchanged, before, unchanged, None, None, 0, None, None, None, None)
                    raise
        finally:
            scm.CloseServiceHandle(service)
    finally:
        scm.CloseServiceHandle(manager)
