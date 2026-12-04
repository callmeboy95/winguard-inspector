"""Authenticated per-user quarantine archives and restore journals."""

from __future__ import annotations

import base64
import json
import os
import shutil
import stat
import tempfile
import zipfile
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import BinaryIO
from uuid import UUID, uuid4

import win32api
import win32crypt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from send2trash import send2trash

from src.core.maintenance import validate_selection, vault_location
from src.core.scanner import FolderStats

MANIFEST = "quarantine_manifest.json"
ARCHIVE = "archive.wgi"
CHUNK = 1024 * 1024
DOS_FLAGS = stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM | stat.FILE_ATTRIBUTE_READONLY
DPAPI_NO_UI = 1


@dataclass(frozen=True, slots=True)
class Entry:
    id: str
    original: str
    size_bytes: int
    created_at: str
    status: str
    wrapped_key: str

    @property
    def path(self) -> Path:
        return Path(self.original)

    @property
    def associated_data(self) -> bytes:
        return json.dumps([self.id, self.original, self.size_bytes]).encode("utf-8")


class _EncryptedWriter:
    def __init__(self, stream: BinaryIO, key: bytes, entry: Entry) -> None:
        self.stream = stream
        nonce = os.urandom(12)
        self.cipher = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
        self.cipher.authenticate_additional_data(entry.associated_data)
        self.stream.write(nonce)

    def write(self, data: bytes) -> int:
        self.stream.write(self.cipher.update(data))
        return len(data)

    def flush(self) -> None:
        self.stream.flush()

    def finish(self) -> None:
        self.stream.write(self.cipher.finalize())
        self.stream.write(self.cipher.tag)
        self.flush()
        os.fsync(self.stream.fileno())


def _tree_snapshot(root: Path) -> dict[Path, tuple[int, int, int, int, int]]:
    snapshot = {}
    pending = [root]
    while pending:
        path = pending.pop()
        info = path.lstat()
        attrs = getattr(info, "st_file_attributes", 0)
        if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT or not (
            stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)
        ):
            raise PermissionError(f"Entri berubah atau memakai reparse point: {path}")
        snapshot[path] = info.st_mode, info.st_ino, info.st_size, info.st_mtime_ns, attrs
        if stat.S_ISDIR(info.st_mode):
            with os.scandir(path) as children:
                pending.extend(Path(child.path) for child in children)
    return snapshot


def _write_entry(directory: Path, entry: Entry) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as file:
        temporary = Path(file.name)
        json.dump(asdict(entry), file, ensure_ascii=False, indent=2)
        file.flush()
        os.fsync(file.fileno())
    try:
        os.replace(temporary, directory / MANIFEST)
    finally:
        temporary.unlink(missing_ok=True)


def _decrypt(archive: Path, plaintext: BinaryIO, entry: Entry) -> None:
    wrapped = base64.b64decode(entry.wrapped_key, validate=True)
    _, key = win32crypt.CryptUnprotectData(wrapped, None, None, None, DPAPI_NO_UI)
    with archive.open("rb") as file:
        size = os.fstat(file.fileno()).st_size
        if size < 28:
            raise ValueError("Arsip karantina tidak lengkap")
        nonce = file.read(12)
        file.seek(-16, os.SEEK_END)
        cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, file.read(16))).decryptor()
        cipher.authenticate_additional_data(entry.associated_data)
        file.seek(12)
        left = size - 28
        while left:
            block = file.read(min(left, CHUNK))
            if not block:
                raise ValueError("Arsip karantina tidak lengkap")
            plaintext.write(cipher.update(block))
            left -= len(block)
        try:
            plaintext.write(cipher.finalize())
        except InvalidTag as error:
            raise ValueError("Integritas arsip karantina gagal diverifikasi") from error
    plaintext.seek(0)


def _extract(plaintext: BinaryIO, destination: Path) -> None:
    with zipfile.ZipFile(plaintext) as archive:
        for member in archive.infolist():
            relative = PurePosixPath(member.filename)
            if relative.is_absolute() or any(
                part in ("..", ".") or ":" in part or "\\" in part for part in relative.parts
            ):
                raise ValueError("Arsip berisi jalur pemulihan yang tidak valid")
        archive.extractall(destination)
        for member in reversed(archive.infolist()):
            target = destination.joinpath(*PurePosixPath(member.filename).parts)
            modified = datetime(*member.date_time).timestamp()
            os.utime(target, (modified, modified))
            attrs = member.external_attr & DOS_FLAGS
            if attrs:
                win32api.SetFileAttributes(str(target), attrs)


class QuarantineVault:
    def __init__(self, directory: Path | None = None) -> None:
        self.directory = directory if directory is not None else vault_location()

    def entries(self) -> list[Entry]:
        entries = [self._read_entry(file.parent.name) for file in self.directory.glob(f"*/{MANIFEST}")]
        return sorted(entries, key=lambda entry: entry.created_at, reverse=True)

    def _read_entry(self, entry_id: str) -> Entry:
        if UUID(entry_id).hex != entry_id:
            raise ValueError("ID karantina tidak valid")
        path = self.directory / entry_id
        if path.resolve() != path:
            raise PermissionError("Lokasi arsip karantina berubah")
        entry = Entry(**json.loads((path / MANIFEST).read_text(encoding="utf-8")))
        if entry.id != entry_id:
            raise ValueError("ID dalam manifest karantina tidak cocok")
        return entry

    def move(self, selected: FolderStats) -> Entry:
        source = selected.path
        if self.directory.is_relative_to(source) or source.is_relative_to(self.directory):
            raise PermissionError("Penyimpanan karantina dilindungi")
        validate_selection(selected)
        snapshot = _tree_snapshot(source)
        key = os.urandom(32)
        wrapped = win32crypt.CryptProtectData(key, "WinGuard Inspector", None, None, None, DPAPI_NO_UI)
        entry = Entry(
            uuid4().hex, str(source), selected.size_bytes,
            datetime.now(timezone.utc).isoformat(timespec="seconds"), "archived",
            base64.b64encode(wrapped).decode("ascii"),
        )
        self.directory.mkdir(parents=True, exist_ok=True)
        if self.directory.resolve() != self.directory:
            raise PermissionError("Penyimpanan karantina harus berupa direktori lokal")
        with tempfile.TemporaryDirectory(dir=self.directory) as stage:
            staging = Path(stage)
            with (staging / ARCHIVE).open("xb") as file:
                writer = _EncryptedWriter(file, key, entry)
                with zipfile.ZipFile(writer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=1,
                                     strict_timestamps=False) as archive:
                    for path, (mode, _, _, _, attrs) in snapshot.items():
                        if path == source:
                            continue
                        member = zipfile.ZipInfo.from_file(path, path.relative_to(source), strict_timestamps=False)
                        member.external_attr |= attrs & DOS_FLAGS
                        if stat.S_ISDIR(mode):
                            archive.writestr(member, b"")
                        else:
                            member.compress_type = zipfile.ZIP_DEFLATED
                            with path.open("rb") as original, archive.open(member, "w") as copy:
                                shutil.copyfileobj(original, copy, CHUNK)
                writer.finish()
            _write_entry(staging, entry)
            directory = self.directory / entry.id
            staging.rename(directory)
        validate_selection(selected)
        if _tree_snapshot(source) != snapshot:
            raise PermissionError("Isi folder berubah. Arsip tersimpan dan pemindahan dibatalkan")
        if source.lstat().st_ino != selected.identity[1]:
            raise PermissionError("Identitas folder sumber berubah")
        send2trash(str(source))
        entry = replace(entry, status="quarantined")
        _write_entry(directory, entry)
        return entry

    def restore(self, entry_id: str) -> Path:
        entry = self._read_entry(entry_id)
        original = entry.path
        if entry.status == "restored":
            raise ValueError("Arsip ini sudah dipulihkan")
        if not original.is_absolute() or original.parent == original or (
            original.parent.resolve(strict=True) != original.parent
        ):
            raise PermissionError("Folder induk asli berubah atau tidak tersedia")
        if os.path.lexists(original):
            raise FileExistsError(f"Lokasi asli sudah terisi: {original}")
        directory = self.directory / entry.id
        with tempfile.TemporaryFile(dir=directory) as plaintext:
            _decrypt(directory / ARCHIVE, plaintext, entry)
            with tempfile.TemporaryDirectory(dir=original.parent) as stage:
                staging = Path(stage)
                _extract(plaintext, staging)
                staging.rename(original)
        _write_entry(directory, replace(entry, status="restored"))
        return original
