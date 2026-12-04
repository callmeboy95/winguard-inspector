import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src.core import maintenance, quarantine
from src.core.scanner import scan
from src.security import safety_engine


class MaintenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.source = self.base / "source"
        self.source.mkdir()
        self.recycled = self.base / "recycled"
        self.vault = quarantine.QuarantineVault(self.base / "vault")
        patcher = patch.object(safety_engine, "_process_uses", return_value={})
        patcher.start()
        self.addCleanup(patcher.stop)

    def selected(self):
        return scan(self.source).folders[self.source]

    def test_recycle_checks_new_protection_and_folder_changes(self) -> None:
        selected = self.selected()
        with (
            patch.object(maintenance, "send2trash") as recycle,
            patch.object(safety_engine, "_folder_owner", return_value="S-1-5-18"),
        ):
            with self.assertRaises(PermissionError):
                maintenance.recycle_folder(selected)
            recycle.assert_not_called()
        (self.source / "new.txt").write_text("changed", encoding="utf-8")
        with patch.object(maintenance, "send2trash") as recycle:
            with self.assertRaises(PermissionError):
                maintenance.recycle_folder(selected)
            recycle.assert_not_called()
        with patch.object(maintenance, "send2trash") as recycle:
            maintenance.recycle_folder(self.selected())
            recycle.assert_called_once_with(os.fspath(self.source))

    def _move(self):
        with patch.object(quarantine, "send2trash", side_effect=lambda path: Path(path).rename(self.recycled)):
            return self.vault.move(self.selected())

    def test_quarantine_round_trip_and_overwrite_protection(self) -> None:
        content = b"content that must stay out of the stored ciphertext"
        (self.source / "data.txt").write_bytes(content)
        (self.source / "empty").mkdir()
        entry = self._move()
        self.assertFalse(self.source.exists())
        self.assertEqual(self.vault.entries()[0].status, "quarantined")
        self.assertNotIn(content, (self.vault.directory / entry.id / quarantine.ARCHIVE).read_bytes())

        self.source.mkdir()
        with self.assertRaises(FileExistsError):
            self.vault.restore(entry.id)
        self.source.rmdir()
        self.assertEqual(self.vault.restore(entry.id), self.source)
        self.assertEqual((self.source / "data.txt").read_bytes(), content)
        self.assertTrue((self.source / "empty").is_dir())
        self.assertEqual(self.vault.entries()[0].status, "restored")

    def test_tampered_archive_does_not_create_destination(self) -> None:
        (self.source / "data.txt").write_text("original", encoding="utf-8")
        entry = self._move()
        archive = self.vault.directory / entry.id / quarantine.ARCHIVE
        with archive.open("r+b") as file:
            file.seek(-1, os.SEEK_END)
            byte = file.read(1)
            file.seek(-1, os.SEEK_END)
            file.write(bytes([byte[0] ^ 1]))
        with self.assertRaisesRegex(ValueError, "Integritas"):
            self.vault.restore(entry.id)
        self.assertFalse(self.source.exists())
        self.assertEqual((self.recycled / "data.txt").read_text(encoding="utf-8"), "original")

    def test_failure_to_recycle_keeps_source_and_recoverable_archive(self) -> None:
        (self.source / "data.txt").write_text("original", encoding="utf-8")
        with patch.object(quarantine, "send2trash", side_effect=OSError("Recycle Bin unavailable")):
            with self.assertRaisesRegex(OSError, "unavailable"):
                self.vault.move(self.selected())
        self.assertEqual((self.source / "data.txt").read_text(encoding="utf-8"), "original")
        self.assertEqual(self.vault.entries()[0].status, "archived")
