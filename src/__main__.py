"""WinGuard Inspector command-line entry point."""

from __future__ import annotations

import argparse
from datetime import datetime

from src.core.scanner import attribute_labels, format_size, scan
from src.security.safety_engine import assess


def _local_time(timestamp: float | None) -> str:
    return datetime.fromtimestamp(timestamp).isoformat(sep=" ", timespec="seconds") if timestamp is not None else "?"


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspeksi direktori dan risiko penghapusan Windows")
    parser.add_argument("folder", help="Drive atau folder yang akan dipindai")
    parser.add_argument("--workers", type=int, default=8, help="Jumlah thread pemindaian (default 8)")
    args = parser.parse_args()
    try:
        result = scan(args.folder, workers=args.workers)
        assessments = assess(result)
    except (OSError, ValueError) as error:
        parser.exit(2, f"Pemindaian gagal: {error}\n")

    for path in sorted(result.folders):
        folder = result.folders[path]
        risk = assessments[path]
        attributes = ", ".join(folder.attribute_labels) or "-"
        partial = " (parsial)" if folder.incomplete else ""
        print(f"{risk.level} {risk.score:3}/100 | {format_size(folder.size_bytes)}{partial} | {path}")
        print(f"  {folder.file_count} file, {folder.subfolder_count} subfolder | {attributes}")
        print(f"  Akses {_local_time(folder.atime)} | Ubah {_local_time(folder.mtime)}")
        for reason in risk.reasons:
            print(f"  - {reason}")
        if risk.processes:
            print("  Proses " + ", ".join(f"{process.name} ({process.pid})" for process in risk.processes))

    for item in sorted(result.attributed_files, key=lambda entry: entry.path):
        print(f"Atribut file {item.path} | {', '.join(attribute_labels(item.attributes))} | {format_size(item.size_bytes)}")
        print(f"  Akses {_local_time(item.atime)} | Ubah {_local_time(item.mtime)}")
    for finding in sorted(result.findings, key=lambda entry: entry.path):
        print(f"Indikator file {finding.path}")
        for indicator in finding.indicators:
            print(f"  - {indicator}")
        if finding.sha256:
            print(f"  SHA-256 {finding.sha256}")
        if finding.error:
            print(f"  Pemeriksaan isi gagal: {finding.error}")
    for issue in sorted(result.issues, key=lambda entry: entry.path):
        print(f"Entri dilewati atau gagal dibaca {issue.path}: {issue.reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
