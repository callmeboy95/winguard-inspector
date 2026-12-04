"""Resolve startup commands and verify local Authenticode signatures."""

from __future__ import annotations

import ctypes as ct
import hashlib
import msvcrt
import os
import re
import stat
from ctypes import wintypes as w
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from uuid import UUID

import win32api
import win32file

_COMMAND = re.compile(r"^(.+?\.(?:exe|com|dll|bat|cmd|ps1|vbs|js|hta|scr|msi))(?=\s|$)", re.I)
_EXTENSION = re.compile(r"\.[a-z0-9]+$", re.I)
_DOS_DRIVE = re.compile(r"^[A-Z]:$", re.I)


@dataclass(frozen=True, slots=True)
class Command:
    path: Path | None
    arguments: str
    ambiguous: bool = False


def parse_command(command: str, arguments: str | None = None) -> Command:
    """Separate a raw command line or normalize a path provided separately by COM."""
    raw = command.strip()
    if not raw:
        return Command(None, arguments or "")
    ambiguous = False
    if arguments is None:
        if raw.startswith('"'):
            binary, closing, arguments = raw[1:].partition('"')
            if not closing:
                return Command(None, "", True)
            ambiguous = bool(arguments and not arguments[0].isspace())
        elif match := _COMMAND.match(raw):
            binary = match[1]
            arguments = raw[match.end():]
            ambiguous = any(char.isspace() for char in binary)
        else:
            binary, _, arguments = raw.partition(" ")
    else:
        binary = raw.strip('"')

    expanded = os.path.expandvars(binary.strip())
    if "%" in expanded or not expanded:
        return Command(None, arguments.strip(), True)
    path = Path(expanded)
    if not path.is_absolute():
        if len(path.parts) != 1 or path.name != expanded:
            return Command(None, arguments.strip(), True)
        # Bare commands have a context-dependent search order. A system candidate is useful for display only.
        system = Path(win32api.GetSystemDirectory())
        path = system / (path.name if _EXTENSION.search(path.name) else path.name + ".exe")
        ambiguous = True
    return Command(path, arguments.strip(), ambiguous)


class SignatureStatus(StrEnum):
    VALID = "Valid (Signed)"
    UNSIGNED = "Unsigned"
    INVALID = "Invalid / Tampered"
    UNKNOWN = "Belum terverifikasi"


@dataclass(frozen=True, slots=True)
class Signature:
    status: SignatureStatus
    publisher: str = "Unknown"
    sha256: str = ""
    hidden: bool = False
    error: str = ""


P = ct.c_void_p
DWORD = w.DWORD
WSTR = w.LPCWSTR


class _Guid(ct.Structure):
    _fields_ = [("data", ct.c_ubyte * 16)]


class _File(ct.Structure):
    _fields_ = [("size", DWORD), ("path", WSTR), ("file", P), ("subject", P)]


class _Trust(ct.Structure):
    _fields_ = [
        ("size", DWORD), ("policy", P), ("sip", P), ("ui", DWORD), ("revocation", DWORD),
        ("choice", DWORD), ("union", P), ("action", DWORD), ("state", P), ("url", WSTR),
        ("flags", DWORD), ("context", DWORD), ("signature_settings", P),
    ]


class _Catalog(ct.Structure):
    _fields_ = [
        ("size", DWORD), ("version", DWORD), ("catalog", WSTR), ("tag", WSTR),
        ("path", WSTR), ("file", P), ("hash", P), ("hash_size", DWORD),
        ("context", P), ("admin", P),
    ]


class _CatalogLocation(ct.Structure):
    _fields_ = [("size", DWORD), ("path", ct.c_wchar * w.MAX_PATH)]


class _ProviderCert(ct.Structure):
    _fields_ = [("size", DWORD), ("certificate", P)]


def _bind(library, name: str, result, *args):
    function = getattr(library, name)
    function.restype, function.argtypes = result, args
    return function


_wintrust = ct.WinDLL("wintrust", use_last_error=True)
_crypto = ct.WinDLL("crypt32", use_last_error=True)
_verify = _bind(_wintrust, "WinVerifyTrust", w.LONG, P, ct.POINTER(_Guid), ct.POINTER(_Trust))
_provider = _bind(_wintrust, "WTHelperProvDataFromStateData", P, P)
_signer = _bind(_wintrust, "WTHelperGetProvSignerFromChain", P, P, DWORD, w.BOOL, DWORD)
_certificate = _bind(_wintrust, "WTHelperGetProvCertFromChain", ct.POINTER(_ProviderCert), P, DWORD)
_cert_name = _bind(_crypto, "CertGetNameStringW", DWORD, P, DWORD, DWORD, P, w.LPWSTR, DWORD)
_cat_acquire = _bind(_wintrust, "CryptCATAdminAcquireContext2", w.BOOL, ct.POINTER(P), P, WSTR, P, DWORD)
_cat_hash = _bind(_wintrust, "CryptCATAdminCalcHashFromFileHandle2", w.BOOL, P, P, ct.POINTER(DWORD), P, DWORD)
_cat_find = _bind(_wintrust, "CryptCATAdminEnumCatalogFromHash", P, P, P, DWORD, DWORD, ct.POINTER(P))
_cat_info = _bind(_wintrust, "CryptCATCatalogInfoFromContext", w.BOOL, P, ct.POINTER(_CatalogLocation), DWORD)
_cat_release_info = _bind(_wintrust, "CryptCATAdminReleaseCatalogContext", w.BOOL, P, P, DWORD)
_cat_release = _bind(_wintrust, "CryptCATAdminReleaseContext", w.BOOL, P, DWORD)
_AUTHENTICODE = _Guid.from_buffer_copy(UUID("00aac56b-cd44-11d0-8cc2-00c04fc295ee").bytes_le)
_NO_SIGNATURE = 0x800B0100


def _verify_subject(subject: _File | _Catalog, choice: int) -> tuple[int, str]:
    # VERIFY/CLOSE state, no UI, and cached-only certificate retrieval.
    trust = _Trust(size=ct.sizeof(_Trust), ui=2, choice=choice, union=ct.addressof(subject),
                   action=1, flags=0x1000)
    try:
        code = _verify(None, ct.byref(_AUTHENTICODE), ct.byref(trust)) & 0xFFFFFFFF
        if not trust.state:
            return code, "Unknown"
        provider = _provider(trust.state)
        signer = _signer(provider, 0, False, 0) if provider else None
        cert = _certificate(signer, 0) if signer else None
        if cert:
            pointer = cert.contents.certificate
            size = _cert_name(pointer, 4, 0, None, None, 0)
            buffer = ct.create_unicode_buffer(size)
            if size > 1 and _cert_name(pointer, 4, 0, None, buffer, size):
                return code, buffer.value
        return code, "Unknown"
    finally:
        if trust.state:
            trust.action = 2
            _verify(None, ct.byref(_AUTHENTICODE), ct.byref(trust))


def _catalog_signature(path: Path, file: int) -> tuple[int, str]:
    failed = None
    for algorithm in ("SHA256", "SHA1"):
        context = P()
        if not _cat_acquire(ct.byref(context), None, algorithm, None, 0):
            raise ct.WinError(ct.get_last_error())
        try:
            size = DWORD()
            if not _cat_hash(context, file, ct.byref(size), None, 0) or not size.value:
                raise ct.WinError(ct.get_last_error())
            digest = (ct.c_ubyte * size.value)()
            if not _cat_hash(context, file, ct.byref(size), digest, 0):
                raise ct.WinError(ct.get_last_error())
            catalog = _cat_find(context, digest, size.value, 0, None)
            if not catalog:
                continue
            try:
                location = _CatalogLocation(size=ct.sizeof(_CatalogLocation))
                if not _cat_info(catalog, ct.byref(location), 0):
                    raise ct.WinError(ct.get_last_error())
                subject = _Catalog(ct.sizeof(_Catalog), 0, location.path, bytes(digest).hex().upper(),
                                   str(path), file, ct.addressof(digest), size.value, None, context)
                result = _verify_subject(subject, 2)
                if result[0] == 0:
                    return result
                failed = result
            finally:
                _cat_release_info(context, catalog, 0)
        finally:
            _cat_release(context, 0)
    return failed or (_NO_SIGNATURE, "Unknown")


def local_file_info(path: Path) -> os.stat_result:
    if not path.is_absolute() or not _DOS_DRIVE.fullmatch(path.drive) or (
        win32file.GetDriveType(path.anchor) != win32file.DRIVE_FIXED
    ) or any(":" in part or part == ".." for part in path.parts[1:]):
        raise ValueError("Jalur target bukan file pada drive lokal tetap")
    for parent in reversed(path.parents):
        if parent.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Jalur target melewati reparse point")
    info = path.lstat()
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or not stat.S_ISREG(info.st_mode):
        raise ValueError("Target bukan file lokal biasa")
    return info


def verify_signature(path: Path) -> Signature:
    try:
        before = local_file_info(path)
        with path.open("rb") as stream:
            file = msvcrt.get_osfhandle(stream.fileno())
            code, publisher = _verify_subject(_File(ct.sizeof(_File), str(path), file, None), 1)
            if code == _NO_SIGNATURE and path.suffix.casefold() in {".exe", ".dll", ".sys", ".scr", ".com"}:
                code, publisher = _catalog_signature(path, file)
            stream.seek(0)
            sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
            after = os.fstat(stream.fileno())
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
            return Signature(SignatureStatus.UNKNOWN, error="Target berubah saat diverifikasi")
    except FileNotFoundError:
        return Signature(SignatureStatus.UNKNOWN, error="File target tidak ditemukan")
    except (OSError, ValueError) as error:
        return Signature(SignatureStatus.UNKNOWN, error=str(error))
    status = (SignatureStatus.VALID if code == 0 else
              SignatureStatus.UNSIGNED if code == _NO_SIGNATURE else SignatureStatus.INVALID)
    return Signature(status, publisher, sha256, bool(before.st_file_attributes & stat.FILE_ATTRIBUTE_HIDDEN),
                     f"WinVerifyTrust 0x{code:08X}" if status == SignatureStatus.INVALID else "")
