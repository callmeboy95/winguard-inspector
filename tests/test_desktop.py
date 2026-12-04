import os
import stat
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import win32api

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from src.core.scanner import scan
from src.core.startup_scanner import StartupEntry, StartupSource
from src.security import safety_engine
from src.security.startup_auditor import StartupAssessment, StartupRisk
from src.ui.dashboard import Dashboard
from src.ui.theme import apply_theme


class DesktopTests(unittest.TestCase):
    def wait_for_scan(self, app, window) -> None:
        deadline = time.monotonic() + 10
        while window.job is not None and time.monotonic() < deadline:
            time.sleep(0.015)
            app.processEvents()
        self.assertIsNone(window.job)

    def test_drive_scan_defaults_to_inventory_and_keeps_move_disabled(self) -> None:
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as name:
            root = Path(name).resolve()
            (root / "document.pdf.exe").write_bytes(b"non-executable fixture")
            window = Dashboard(root.anchor)
            self.addCleanup(window.close)
            window.show()
            with (
                patch("src.ui.dashboard.scan", side_effect=lambda _path, **options: scan(root, **options)) as run_scan,
                patch.object(safety_engine, "_process_uses", return_value={}),
                patch("src.ui.dashboard.assess", wraps=safety_engine.assess) as run_assessment,
            ):
                window.scan_button.click()
                self.wait_for_scan(app, window)
            self.assertFalse(run_scan.call_args.kwargs.get("heuristics", True))
            run_assessment.assert_not_called()
            self.assertEqual(window.view.root.stats.file_count, 1)
            self.assertEqual(window.progress.maximum(), 0)
            self.assertEqual(window.model.index(0, 3).data(), "Belum dinilai")
            self.assertFalse(window.recycle.isEnabled())
            self.assertFalse(window.quarantine.isEnabled())
            self.assertTrue(window.inspect_folder.isVisible())
            self.assertFalse(window.filter.model().item(3).isEnabled())

            with patch.object(safety_engine, "_process_uses", return_value={}):
                window.inspect_folder.click()
                self.wait_for_scan(app, window)
            self.assertTrue(window.view.assessed)
            self.assertTrue(window.filter.model().item(3).isEnabled())
            self.assertIn("SHA-256", window.details.toPlainText())
            window.close()

    def test_scan_filter_inspector_and_critical_action_state(self) -> None:
        app = QApplication.instance() or QApplication([])
        app.setStyle("Fusion")
        apply_theme(app, dark=True)
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1]) as name:
            root = Path(name).resolve()
            hidden = root / "hidden"
            hidden.mkdir()
            win32api.SetFileAttributes(str(hidden), stat.FILE_ATTRIBUTE_HIDDEN)
            folder = root / "protected"
            folder.mkdir()
            (folder / "document.pdf.exe").write_bytes(b"non-executable fixture")
            window = Dashboard(str(root))
            self.addCleanup(window.close)
            window.show()
            with (
                patch.object(safety_engine, "_process_uses", return_value={}),
                patch.object(safety_engine, "_folder_owner",
                             side_effect=lambda path: "S-1-5-18" if path == folder else "S-1-5-32-545"),
            ):
                window.scan_button.click()
                self.assertTrue(window.progress.isVisible())
                self.wait_for_scan(app, window)
            index = window.model.index(0, 0)
            self.assertEqual(window.model.rowCount(index), 2)
            self.assertFalse(window.recycle.isEnabled())
            window.filter.setCurrentIndex(2)
            index = window.model.index(0, 0)
            self.assertEqual(window.model.rowCount(index), 1)
            self.assertEqual(window.model.index(0, 0, index).data(), "hidden")
            window.filter.setCurrentIndex(3)
            index = window.model.index(0, 0)
            suspicious = window.model.index(0, 0, index)
            window.tree.setCurrentIndex(suspicious)
            self.assertEqual(suspicious.data(), "protected")
            self.assertIn("SHA-256", window.details.toPlainText())
            self.assertFalse(window.quarantine.isEnabled())
            window.theme.click()
            self.assertEqual(window.theme.text(), "Tema gelap")
            window.close()

    def test_startup_sidebar_filters_and_protects_critical_entries(self) -> None:
        app = QApplication.instance() or QApplication([])
        window = Dashboard()
        self.addCleanup(window.close)
        window.show()
        window.select_page(1)
        self.assertEqual(window.pages.currentWidget(), window.startup.audit_page)
        core = StartupAssessment(
            StartupEntry(StartupSource.SERVICE, "Critical fixture", "RpcSs", (), machine=True),
            StartupRisk.CRITICAL, "Windows fixture", ("Protected",), (),
        )
        suspicious = StartupAssessment(
            StartupEntry(StartupSource.REGISTRY, "Suspicious fixture", r"HKCU\Run", ()),
            StartupRisk.SUSPICIOUS, "Review fixture", ("Check command",), (),
        )
        window.startup._audit_complete(((core, suspicious), ()))
        app.processEvents()
        self.assertEqual(window.startup.table.rowCount(), 2)
        self.assertFalse(window.startup.disable_button.isEnabled())
        window.startup.filter.setCurrentIndex(2)
        self.assertEqual(window.startup.table.rowCount(), 1)
        self.assertEqual(window.startup.table.item(0, 0).text(), "Suspicious fixture")
        self.assertTrue(window.startup.disable_button.isEnabled())
        window.select_page(0)
        self.assertEqual(window.pages.currentIndex(), 0)
        window.close()
