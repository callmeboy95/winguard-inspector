"""Parallel, read-only directory scans with recursive folder totals."""

from __future__ import annotations

import ctypes
import os
import stat
from collections import deque
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from threading import Event

from src.security.malware_heuristics import Finding, inspect_executable, suspicious_locations

if os.name == "nt":
    _GetFileAttributesW = ctypes.WinDLL("kernel32", use_last_error=True).GetFileAttributesW
    _GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    _GetFileAttributesW.restype = ctypes.c_uint32


def _attributes(path: Path, info: os.stat_result) -> int:
    if os.name != "nt":
        return getattr(info, "st_file_attributes", 0)
    attributes = _GetFileAttributesW(str(path))
    if attributes == 0xFFFFFFFF:
        raise ctypes.WinError(ctypes.get_last_error())
    return attributes


def _is_link(info: os.stat_result, attributes: int) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def format_size(size_bytes: int) -> str:
    for scale, unit in ((1024**3, "GB"), (1024**2, "MB"), (1024, "KB")):
        if size_bytes >= scale:
            return f"{size_bytes / scale:.2f} {unit}"
    return f"{size_bytes} B"


@dataclass(frozen=True, slots=True)
class ScanIssue:
    path: Path
    reason: str


@dataclass(frozen=True, slots=True)
class FolderStats:
    path: Path
    size_bytes: int
    file_count: int
    subfolder_count: int
    atime: float | None
    mtime: float | None
    attributes: int
    incomplete: bool
    identity: tuple[int, int, int] | None = None

    @property
    def attribute_labels(self) -> tuple[str, ...]:
        return attribute_labels(self.attributes)


def attribute_labels(attributes: int) -> tuple[str, ...]:
    flags = (
        (stat.FILE_ATTRIBUTE_HIDDEN, "Hidden"),
        (stat.FILE_ATTRIBUTE_SYSTEM, "System"),
        (stat.FILE_ATTRIBUTE_READONLY, "Read-only"),
    )
    return tuple(label for flag, label in flags if attributes & flag)


@dataclass(frozen=True, slots=True)
class AttributedFile:
    path: Path
    size_bytes: int
    atime: float
    mtime: float
    attributes: int


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Folder records appear in child-before-parent order for risk aggregation."""

    root: Path
    folders: dict[Path, FolderStats]
    issues: tuple[ScanIssue, ...]
    findings: tuple[Finding, ...]
    attributed_files: tuple[AttributedFile, ...]


@dataclass(slots=True)
class _Directory:
    info: os.stat_result | None = None
    attributes: int = 0
    size_bytes: int = 0
    file_count: int = 0
    subfolder_count: int = 0
    incomplete: bool = False
    children: list[Path] = field(default_factory=list)
    issues: list[ScanIssue] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    attributed_files: list[AttributedFile] = field(default_factory=list)


def _read_directory(
    path: Path, locations: tuple[Path, ...] | None, cancelled: Event | None,
) -> _Directory:
    directory = _Directory()
    try:
        directory.info = path.lstat()
        directory.attributes = _attributes(path, directory.info)
        if _is_link(directory.info, directory.attributes):
            raise OSError("Symlink, junction, atau reparse point dilewati")
        with os.scandir(path) as entries:
            for entry in entries:
                if cancelled is not None and cancelled.is_set():
                    break
                child = Path(entry.path)
                try:
                    info = entry.stat(follow_symlinks=False)
                    attributes = getattr(info, "st_file_attributes", 0)
                    if _is_link(info, attributes):
                        directory.issues.append(ScanIssue(child, "Symlink, junction, atau reparse point dilewati"))
                    elif stat.S_ISDIR(info.st_mode):
                        directory.children.append(child)
                    elif stat.S_ISREG(info.st_mode):
                        directory.size_bytes += info.st_size
                        directory.file_count += 1
                        if attributes & (
                            stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM | stat.FILE_ATTRIBUTE_READONLY
                        ):
                            directory.attributed_files.append(
                                AttributedFile(child, info.st_size, info.st_atime, info.st_mtime, attributes)
                            )
                        if locations is not None and (finding := inspect_executable(child, attributes, locations)):
                            directory.findings.append(finding)
                    else:
                        directory.issues.append(ScanIssue(child, "Jenis entri bukan file biasa atau folder"))
                except OSError as error:
                    directory.issues.append(ScanIssue(child, str(error)))
    except OSError as error:
        directory.issues.append(ScanIssue(path, str(error)))
    directory.incomplete = bool(directory.issues)
    return directory


def scan(
    target: str | os.PathLike[str], *, workers: int = 8, heuristics: bool = True,
    progress: Callable[[int, int], None] | None = None, cancelled: Event | None = None,
) -> ScanResult:
    """Inventory logical file sizes. Access failures make ancestor totals partial."""
    if workers < 1:
        raise ValueError("Jumlah worker minimal 1")
    root = Path(os.path.abspath(os.path.expanduser(target)))
    if os.name == "nt" and root.drive.startswith(("\\\\?\\", "\\\\.\\")):
        raise ValueError("Masukkan path drive atau folder Windows biasa")
    info = root.lstat()
    if _is_link(info, _attributes(root, info)) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("Pilih direktori nyata, tanpa symlink atau junction pada target")
    # Windows resolves short names and redirects in ancestors to the actual path.
    root = root.resolve(strict=True)

    locations = suspicious_locations() if heuristics else None
    directories = {}
    queued = deque([root])
    pending: dict[Future[_Directory], Path] = {}
    with ThreadPoolExecutor(max_workers=workers) as executor:
        while queued or pending:
            while queued and len(pending) < workers:
                path = queued.popleft()
                pending[executor.submit(_read_directory, path, locations, cancelled)] = path
            finished, _ = wait(pending, return_when=FIRST_COMPLETED)
            if cancelled is not None and cancelled.is_set():
                raise InterruptedError("Pemindaian dibatalkan")
            for future in finished:
                path = pending.pop(future)
                directory = future.result()
                directories[path] = directory
                queued.extend(directory.children)
            if progress:
                progress(len(directories), len(directories) + len(queued) + len(pending))

    folders = {}
    for path, directory in reversed(directories.items()):
        for child in directory.children:
            totals = folders[child]
            directory.size_bytes += totals.size_bytes
            directory.file_count += totals.file_count
            directory.subfolder_count += 1 + totals.subfolder_count
            directory.incomplete |= totals.incomplete
        folders[path] = FolderStats(
            path, directory.size_bytes, directory.file_count, directory.subfolder_count,
            directory.info.st_atime if directory.info else None,
            directory.info.st_mtime if directory.info else None,
            directory.attributes, directory.incomplete,
            directory_identity(directory.info) if directory.info else None,
        )
    return ScanResult(
        root,
        folders,
        tuple(issue for directory in directories.values() for issue in directory.issues),
        tuple(finding for directory in directories.values() for finding in directory.findings),
        tuple(item for directory in directories.values() for item in directory.attributed_files),
    )


def directory_identity(info: os.stat_result) -> tuple[int, int, int]:
    return info.st_dev, info.st_ino, getattr(info, "st_birthtime_ns", info.st_ctime_ns)
