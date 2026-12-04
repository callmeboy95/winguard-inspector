"""Explain startup evidence and authorize only reviewable, reversible changes."""

from __future__ import annotations

import json
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from threading import Event

import win32api

from src.core.scanner import ScanResult
from src.core.startup_scanner import StartupEntry, StartupScan, StartupSource
from src.security.malware_heuristics import suspicious_locations
from src.security.signature_verifier import Command, Signature, SignatureStatus, parse_command, verify_signature

RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "windows_startup_rules.json"
INTERPRETERS = {"cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe"}
POWERSHELL = {"powershell.exe", "pwsh.exe"}
HIDDEN_SCRIPT = re.compile(r"(?:^|\s)-(?:windowstyle|w)\s+[\"']?hidden\b|(?:^|\s)-(?:encodedcommand|enc)\b", re.I)
SYSTEM_ACCOUNTS = {"localsystem", r"nt authority\system", "system", "s-1-5-18"}


class StartupRisk(StrEnum):
    CRITICAL = "Inti Windows"
    IMPORTANT = "Penting / Perlu ditinjau"
    SAFE = "Aman dinonaktifkan"
    SUSPICIOUS = "Mencurigakan"


@dataclass(frozen=True, slots=True)
class LaunchEvidence:
    command: Command
    signature: Signature


@dataclass(frozen=True, slots=True)
class StartupAssessment:
    entry: StartupEntry
    risk: StartupRisk
    explanation: str
    reasons: tuple[str, ...]
    evidence: tuple[LaunchEvidence, ...]

    @property
    def can_disable(self) -> bool:
        if self.entry.source == StartupSource.FOLDER and not self.entry.stamp:
            return False
        if self.entry.source == StartupSource.SERVICE:
            return self.risk == StartupRisk.SAFE and self.entry.delayed is not None
        return self.risk in (StartupRisk.SAFE, StartupRisk.SUSPICIOUS)


@dataclass(frozen=True, slots=True)
class _Rules:
    microsoft: frozenset[str]
    protected_services: frozenset[str]
    hardware: dict[str, str]
    daily: dict[str, frozenset[str]]
    services: dict[str, tuple[str, frozenset[str]]]
    explain: dict[str, str]
    system_paths: tuple[Path, ...]
    unusual_paths: tuple[Path, ...]


def load_startup_rules() -> _Rules:
    raw = json.loads(RULES_PATH.read_text(encoding="utf-8"))
    windows = Path(win32api.GetWindowsDirectory())
    return _Rules(
        frozenset(item.casefold() for item in raw["microsoft_publishers"]),
        frozenset(item.casefold() for item in raw["protected_services"]),
        {item.casefold().rstrip("."): text for item, text in raw["hardware"].items()},
        {name: frozenset(item.casefold() for item in publishers) for name, publishers in raw["daily_apps"].items()},
        {key.casefold(): (name, frozenset(value.casefold() for value in publishers))
         for key, (name, *publishers) in raw["optional_services"].items()},
        raw["explain"], (windows / "System32", windows / "WinSxS", windows / "SysWOW64"),
        suspicious_locations(),
    )


def classify_startup(
    entry: StartupEntry, evidence: tuple[LaunchEvidence, ...], rules: _Rules,
    disk: ScanResult | None = None, disk_findings: frozenset[Path] = frozenset(),
) -> StartupAssessment:
    names = tuple(item.command.path.name.casefold() for item in evidence if item.command.path)
    explanation = next((rules.explain[name] for name in names if name in rules.explain), "")
    protected = []
    if entry.source == StartupSource.TASK and entry.location.casefold().startswith("\\microsoft\\windows\\"):
        protected.append("Tugas terdaftar dalam kelompok internal Microsoft Windows.")
    if entry.source == StartupSource.SERVICE and entry.location.casefold() in rules.protected_services:
        protected.append("Nama layanan termasuk daftar komponen Windows yang dilindungi.")

    flags = []
    hardware = []
    approved = bool(evidence)
    for item in evidence:
        path, args = item.command.path, item.command.arguments
        signature = item.signature
        name = path.name.casefold() if path else ""
        publisher = signature.publisher.casefold().strip()
        valid = signature.status == SignatureStatus.VALID
        system = path is not None and any(path.is_relative_to(base) for base in rules.system_paths)
        if system and entry.source == StartupSource.SERVICE:
            protected.append("Binary layanan berada pada direktori inti Windows.")
        if (system and valid and publisher in rules.microsoft and entry.account.casefold() in SYSTEM_ACCOUNTS
                and name not in INTERPRETERS | POWERSHELL):
            protected.append("Komponen Windows bertanda tangan Microsoft dan berjalan sebagai SYSTEM.")
        if valid and publisher.rstrip(".") in rules.hardware:
            hardware.append(rules.hardware[publisher.rstrip(".")])
        if item.command.ambiguous:
            flags.append(f"Jalur peluncuran {name or 'target'} tidak bisa ditentukan secara tunggal.")
        if signature.status == SignatureStatus.INVALID:
            flags.append(f"Windows menolak kepercayaan tanda tangan {name}.")
        if signature.status == SignatureStatus.UNSIGNED and path and any(
            path.is_relative_to(base) for base in rules.unusual_paths
        ):
            flags.append(f"{name} berada di lokasi berisiko tanpa tanda tangan.")
        if entry.source in (StartupSource.REGISTRY, StartupSource.TASK) and (
            name in INTERPRETERS or (name in POWERSHELL and HIDDEN_SCRIPT.search(args))
        ):
            flags.append(f"Peluncuran {name} dapat menjalankan perintah lain di latar belakang.")
        if signature.hidden:
            flags.append(f"File target {name} memiliki atribut Hidden.")
        if disk and path and path.is_relative_to(disk.root) and any(
            folder in disk_findings or (
                (stats := disk.folders.get(folder)) is not None and
                stats.attributes & stat.FILE_ATTRIBUTE_HIDDEN
            ) for folder in path.parents
        ):
            flags.append("Folder target memiliki indikator atau atribut Hidden dalam hasil Disk & Folder Inspector.")
        if entry.source == StartupSource.SERVICE:
            service_name, publishers = rules.services.get(entry.location.casefold(), ("", frozenset()))
            approved &= valid and name == service_name and publisher in publishers and not item.command.ambiguous
        else:
            approved &= valid and publisher in rules.daily.get(name, ()) and not item.command.ambiguous

    if protected:
        risk, reasons = StartupRisk.CRITICAL, protected + flags
        explanation = explanation or "Komponen Windows ini dilindungi dari perubahan startup."
    elif flags:
        risk, reasons = StartupRisk.SUSPICIOUS, flags
        explanation = explanation or "Periksa cara item ini dijalankan dan asal aplikasinya."
    elif hardware:
        risk, reasons = StartupRisk.IMPORTANT, hardware
        explanation = explanation or hardware[0]
    elif approved:
        risk, reasons = StartupRisk.SAFE, ["Nama executable dan penerbit valid cocok dengan daftar aplikasi harian."]
        explanation = explanation or "Aplikasi dapat dibuka manual setelah pengguna masuk."
    else:
        risk, reasons = StartupRisk.IMPORTANT, ["Dampak menonaktifkan item ini belum dapat dipastikan."]
        explanation = explanation or "Tinjau fungsi item dan penerbitnya sebelum mengubah startup."
    return StartupAssessment(entry, risk, explanation, tuple(dict.fromkeys(reasons)), evidence)


def audit_startup(
    scan: StartupScan, disk: ScanResult | None = None, cancelled: Event | None = None,
    report: Callable[[str], None] | None = None,
) -> tuple[StartupAssessment, ...]:
    rules = load_startup_rules()
    verified = {}
    findings = frozenset(item.path.parent for item in disk.findings) if disk else frozenset()
    results = []
    for index, entry in enumerate(scan.entries):
        if cancelled and cancelled.is_set():
            raise InterruptedError("Audit startup dibatalkan")
        if report and index % 16 == 0:
            report(f"Menilai item startup {index + 1:,} dari {len(scan.entries):,}…")
        evidence = []
        for raw, args in entry.launches:
            command = parse_command(raw, args)
            if command.path is None:
                signature = Signature(SignatureStatus.UNKNOWN, error="Target executable tidak tersedia")
            else:
                if command.path not in verified:
                    verified[command.path] = verify_signature(command.path)
                signature = verified[command.path]
            evidence.append(LaunchEvidence(command, signature))
        results.append(classify_startup(entry, tuple(evidence), rules, disk, findings))
    return tuple(results)
