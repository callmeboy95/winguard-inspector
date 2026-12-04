"""Collect Windows logon, scheduled and service auto-start entries."""

from __future__ import annotations

import hashlib
import stat
import winreg
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from threading import Event
from xml.etree import ElementTree

import psutil
import pythoncom
import pywintypes
import win32service as scm
from win32com.client import dynamic
from win32com.shell import shell, shellcon

from src.security.signature_verifier import local_file_info

NATIVE_ERRORS = (OSError, pywintypes.error, pywintypes.com_error)
RUN_PATH = r"Software\Microsoft\Windows\CurrentVersion"
REGISTRY_VIEWS = {
    "HKCU": (winreg.HKEY_CURRENT_USER, 0),
    "HKLM 64-bit": (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
    "HKLM 32-bit": (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
}
TASK_NS = {"task": "http://schemas.microsoft.com/windows/2004/02/mit/task"}


class StartupSource(StrEnum):
    REGISTRY = "Registry"
    FOLDER = "Folder Startup"
    TASK = "Task Scheduler"
    SERVICE = "Service"


@dataclass(frozen=True, slots=True)
class StartupEntry:
    source: StartupSource
    name: str
    location: str
    launches: tuple[tuple[str, str | None], ...]
    account: str = ""
    machine: bool = False
    stamp: str = ""
    delayed: bool | None = None
    value_type: int | None = None
    trigger: str = ""

    @property
    def key(self) -> tuple[StartupSource, str, str]:
        return self.source, self.location.casefold(), self.name.casefold()


@dataclass(frozen=True, slots=True)
class StartupScan:
    entries: tuple[StartupEntry, ...]
    issues: tuple[str, ...]


def registry_location(location: str) -> tuple[int, int, str]:
    scope, _, name = location.partition("\\")
    if scope not in REGISTRY_VIEWS or name not in ("Run", "RunOnce"):
        raise ValueError("Lokasi registry di luar cakupan startup")
    hive, flags = REGISTRY_VIEWS[scope]
    return hive, flags, RUN_PATH + "\\" + name


def _registry_entries(issues: list[str]):
    for scope in REGISTRY_VIEWS:
        for subkey in ("Run", "RunOnce"):
            location = f"{scope}\\{subkey}"
            hive, flags, path = registry_location(location)
            try:
                with winreg.OpenKey(hive, path, access=winreg.KEY_READ | flags) as key:
                    for index in range(winreg.QueryInfoKey(key)[1]):
                        try:
                            name, value, kind = winreg.EnumValue(key, index)
                            if isinstance(value, str) and kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                                yield StartupEntry(StartupSource.REGISTRY, name, location, ((value, None),),
                                                   machine=scope != "HKCU", value_type=kind)
                            else:
                                issues.append(f"{location}: tipe nilai yang tidak didukung")
                        except OSError:
                            issues.append(f"{location}: nilai registry berubah saat dibaca")
            except FileNotFoundError:
                continue
            except OSError as error:
                issues.append(f"{location}: {error}")


def startup_folder(machine: bool) -> Path:
    folder = shellcon.CSIDL_COMMON_STARTUP if machine else shellcon.CSIDL_STARTUP
    return Path(shell.SHGetFolderPath(0, folder, None, 0))


def shortcut_stamp(path: Path) -> str:
    local_file_info(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _folder_entries(issues: list[str]):
    script_shell = None
    for machine in (False, True):
        try:
            directory = startup_folder(machine)
            for file in directory.iterdir():
                if file.name.casefold() == "desktop.ini":
                    continue
                try:
                    local_file_info(file)
                    command, args, stamp = str(file), "", ""
                    if file.suffix.casefold() == ".lnk":
                        stamp = shortcut_stamp(file)
                        script_shell = script_shell or dynamic.Dispatch("WScript.Shell")
                        link = script_shell.CreateShortcut(str(file))
                        command, args = str(link.TargetPath or ""), str(link.Arguments or "")
                    yield StartupEntry(StartupSource.FOLDER, file.name, str(directory),
                                       ((command, args),), machine=machine, stamp=stamp)
                except (*NATIVE_ERRORS, ValueError) as error:
                    issues.append(f"Folder Startup · {file.name}: {error}")
        except FileNotFoundError:
            continue
        except NATIVE_ERRORS as error:
            issues.append(f"Folder Startup: {error}")


def scheduler():
    service = dynamic.Dispatch("Schedule.Service")
    service.Connect()
    return service


def task_by_path(path: str):
    folder, separator, name = path.rpartition("\\")
    if not separator or not name or not path.startswith("\\") or ".." in path.split("\\"):
        raise ValueError("Jalur Task Scheduler tidak valid")
    return scheduler().GetFolder(folder or "\\").GetTask(name)


def task_definition(xml: str) -> tuple[tuple[tuple[str, str | None], ...], str, str, str]:
    root = ElementTree.fromstring(xml)
    launch_list: list[tuple[str, str | None]] = []
    for action in root.findall("task:Actions/*", TASK_NS):
        if action.tag.endswith("}Exec"):
            launch_list.append((action.findtext("task:Command", "", TASK_NS),
                                action.findtext("task:Arguments", "", TASK_NS)))
        else:
            launch_list.append(("", action.tag.rsplit("}", 1)[-1]))

    triggers = []
    for trigger in root.findall("task:Triggers/*", TASK_NS):
        if trigger.findtext("task:Enabled", "true", TASK_NS).casefold() in ("false", "0"):
            continue
        label = trigger.tag.rsplit("}", 1)[-1]
        repetitive = trigger.find("task:Repetition/task:Interval", TASK_NS) is not None
        calendar = label == "CalendarTrigger"
        if label in ("BootTrigger", "LogonTrigger") or calendar or repetitive:
            triggers.append(label + (" · berulang" if repetitive else ""))
    principal = root.find("task:Principals/task:Principal", TASK_NS)
    account = "" if principal is None else (
        principal.findtext("task:UserId", "", TASK_NS) or principal.findtext("task:GroupId", "", TASK_NS)
    )
    settings = root.find("task:Settings", TASK_NS)
    if settings is not None:
        enabled = settings.find("task:Enabled", TASK_NS)
        if enabled is not None:
            settings.remove(enabled)
    stamp = hashlib.sha256(ElementTree.canonicalize(ElementTree.tostring(root)).encode()).hexdigest()
    return tuple(launch_list), account, ", ".join(triggers), stamp


def _task_entries(issues: list[str]):
    folders = [scheduler().GetFolder("\\")]
    while folders:
        folder = folders.pop()
        try:
            folders.extend(folder.GetFolders(0))
        except NATIVE_ERRORS as error:
            issues.append(f"Subfolder Task Scheduler: {error}")
        try:
            for task in folder.GetTasks(1):  # Include hidden tasks, with Microsoft tasks classified separately.
                try:
                    if not task.Enabled:
                        continue
                    launches, account, trigger, stamp = task_definition(task.Xml)
                    if trigger:
                        yield StartupEntry(StartupSource.TASK, task.Name, task.Path, launches, account,
                                           machine=True, stamp=stamp, trigger=trigger)
                except (*NATIVE_ERRORS, ElementTree.ParseError) as error:
                    issues.append(f"Definisi Task Scheduler: {error}")
        except NATIVE_ERRORS as error:
            issues.append(f"Task Scheduler · {folder.Path}: {error}")


def service_delayed(manager, name: str) -> bool:
    service = scm.OpenService(manager, name, scm.SERVICE_QUERY_CONFIG)
    try:
        return bool(scm.QueryServiceConfig2(service, scm.SERVICE_CONFIG_DELAYED_AUTO_START_INFO))
    finally:
        scm.CloseServiceHandle(service)


def _service_entries(issues: list[str]):
    manager = scm.OpenSCManager(None, None, scm.SC_MANAGER_CONNECT)
    try:
        for service in psutil.win_service_iter():
            try:
                data = service.as_dict()
                if data["start_type"] != "automatic":
                    continue
                delayed = None
                try:
                    delayed = service_delayed(manager, data["name"])
                except NATIVE_ERRORS:
                    issues.append(f"Mode delayed start tidak dapat dibaca · {data['name']}")
                yield StartupEntry(StartupSource.SERVICE, data["display_name"], data["name"],
                                   ((data["binpath"], None),), data["username"], True, delayed=delayed)
            except (*NATIVE_ERRORS, psutil.Error) as error:
                issues.append(f"Service Windows: {error}")
    finally:
        scm.CloseServiceHandle(manager)


def scan_startup(cancelled: Event | None = None, report: Callable[[str], None] | None = None) -> StartupScan:
    issues: list[str] = []
    entries: list[StartupEntry] = []
    pythoncom.CoInitialize()
    try:
        for title, read in (
            ("Registry", _registry_entries), ("Folder Startup", _folder_entries),
            ("Task Scheduler", _task_entries), ("Services", _service_entries),
        ):
            if cancelled and cancelled.is_set():
                raise InterruptedError("Audit startup dibatalkan")
            if report:
                report(f"Membaca {title}…")
            try:
                for entry in read(issues):
                    if cancelled and cancelled.is_set():
                        break
                    entries.append(entry)
            except NATIVE_ERRORS as error:
                issues.append(f"{title}: {error}")
        if cancelled and cancelled.is_set():
            raise InterruptedError("Audit startup dibatalkan")
    finally:
        pythoncom.CoUninitialize()
    return StartupScan(tuple(entries), tuple(issues))
