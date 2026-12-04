"""Desktop entry point used from source and by PyInstaller."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from src import __version__
from src.core.scanner import scan
from src.security.safety_engine import RULES_PATH, assess
from src.security.startup_auditor import load_startup_rules
from src.ui.dashboard import Dashboard
from src.ui.scan_view import ScanView
from src.ui.theme import apply_theme


def main() -> int:
    parser = argparse.ArgumentParser(description="WinGuard Inspector")
    parser.add_argument("folder", nargs="?", default="")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--startup-page", type=int, choices=(1, 2), help=argparse.SUPPRESS)
    parser.add_argument("--self-check", type=Path, metavar="REPORT", help="uji build dan tulis hasil sebagai JSON")
    args = parser.parse_args()
    app = QApplication([sys.argv[0]])
    app.setApplicationName("WinGuard Inspector")
    app.setApplicationVersion(__version__)
    app.setStyle("Fusion")
    apply_theme(app, dark=True)
    window = Dashboard(args.folder)
    window.show()
    if args.startup_page and not args.self_check:
        window.select_page(args.startup_page)
    if args.self_check:
        result = scan(args.folder or RULES_PATH.parent)
        window._set_view(ScanView(result, assess(result)))
        app.processEvents()
        if window.model.rowCount() != 1 or not RULES_PATH.is_file() or window.pages.count() != 3:
            raise RuntimeError("Self-check GUI atau database aturan gagal")
        load_startup_rules()
        args.self_check.write_text(
            json.dumps({"ok": True, "frozen": getattr(sys, "frozen", False),
                        "folders": len(result.folders), "version": __version__, "startup_rules": True}),
            encoding="utf-8",
        )
        window.close()
        return 0
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
