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

from src.security import safety_engine
from src.ui.dashboard import Dashboard
from src.ui.theme import apply_theme


class DesktopTests(unittest.TestCase):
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
                deadline = time.monotonic() + 10
                while window.job is not None and time.monotonic() < deadline:
                    time.sleep(0.015)
                    app.processEvents()
            self.assertIsNone(window.job)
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
