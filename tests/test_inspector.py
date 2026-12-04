import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src.core.scanner import format_size, scan
from src.security import safety_engine
from src.security.safety_engine import RiskLevel, assess


class InspectorTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def test_recursive_totals_match_across_worker_counts(self) -> None:
        nested = self.root / "nested"
        nested.mkdir()
        (nested / "deep").mkdir()
        (nested / "deep" / "large.bin").write_bytes(b"x" * 4096)
        (self.root / "small.txt").write_bytes(b"123")
        results = [scan(self.root, workers=count, heuristics=False) for count in (1, 4)]
        stats = results[1].folders[self.root]
        self.assertEqual(set(results[0].folders), set(results[1].folders))
        for path, single in results[0].folders.items():
            parallel = results[1].folders[path]
            self.assertEqual(
                (single.size_bytes, single.file_count, single.subfolder_count, single.incomplete),
                (parallel.size_bytes, parallel.file_count, parallel.subfolder_count, parallel.incomplete),
            )
        self.assertEqual((stats.size_bytes, stats.file_count, stats.subfolder_count), (4099, 2, 2))
        self.assertIsNotNone(stats.atime)
        self.assertIsNotNone(stats.mtime)
        self.assertEqual(format_size(1024**3), "1.00 GB")

    def test_scan_failure_is_partial_and_cannot_be_marked_safe(self) -> None:
        blocked = self.root / "blocked"
        blocked.mkdir()
        real_scandir = os.scandir

        def permission_failure(path):
            if path == blocked:
                raise PermissionError("fixture blocked")
            return real_scandir(path)

        with patch("src.core.scanner.os.scandir", side_effect=permission_failure):
            result = scan(self.root, heuristics=False)
        self.assertEqual(result.issues[0].path, blocked)
        self.assertTrue(result.folders[blocked].incomplete)
        self.assertTrue(result.folders[self.root].incomplete)
        with patch.object(safety_engine, "_process_uses", return_value={}):
            self.assertNotEqual(assess(result)[blocked].level, RiskLevel.SAFE)

    def test_multiple_indicators_and_hash_for_nonexecuted_fixture(self) -> None:
        target = self.root / "invoice.pdf.exe"
        payload = bytes(range(256)) * 2048
        target.write_bytes(payload)
        result = scan(self.root)
        (finding,) = result.findings
        self.assertEqual(finding.path, target)
        self.assertEqual(finding.sha256, hashlib.sha256(payload).hexdigest())
        self.assertGreater(finding.entropy, 7.2)
        self.assertTrue(any("Ekstensi ganda" in clue for clue in finding.indicators))
        self.assertTrue(any("Header PE" in clue for clue in finding.indicators))
        with patch.object(safety_engine, "_process_uses", return_value={}):
            self.assertNotEqual(assess(result)[self.root].level, RiskLevel.SAFE)

    def test_registry_evidence_and_leftover_patterns_preserve_app_data(self) -> None:
        app_data = self.root / "Applications"
        installed = app_data / "Example App"
        leftover = app_data / "Other App.old"
        installed.mkdir(parents=True)
        leftover.mkdir()
        result = scan(self.root, heuristics=False)
        with (
            patch.dict(os.environ, {"APPDATA": str(app_data)}),
            patch.object(safety_engine, "_installed_apps", return_value=(set(), {"exampleapp"})),
            patch.object(safety_engine, "_process_uses", return_value={}),
            patch.object(safety_engine, "_folder_owner", return_value="S-1-5-32-545"),
        ):
            risks = assess(result)
        self.assertEqual(risks[installed].level, RiskLevel.CAUTION)
        self.assertIn("Registry Uninstall", risks[installed].reasons[0])
        self.assertEqual(risks[leftover].level, RiskLevel.CAUTION)
        self.assertIn("sisa instalasi", risks[leftover].reasons[0])

    def test_process_and_system_owner_protect_parents(self) -> None:
        active = self.root / "active"
        protected = self.root / "protected"
        empty = self.root / "empty"
        for folder in (active, protected, empty):
            folder.mkdir()
        process = SimpleNamespace(
            pid=12, info={"name": "example", "cwd": str(active), "exe": None, "open_files": []},
        )
        result = scan(self.root, heuristics=False)

        with (
            patch.object(safety_engine.psutil, "process_iter", return_value=[process]),
            patch.object(safety_engine, "_folder_owner",
                         side_effect=lambda path: "S-1-5-18" if path == protected else "S-1-5-32-545"),
        ):
            risks = assess(result)
        self.assertEqual(risks[empty].level, RiskLevel.SAFE)
        self.assertEqual(risks[active].level, RiskLevel.CRITICAL)
        self.assertEqual(risks[active].processes[0].pid, 12)
        self.assertEqual(risks[protected].level, RiskLevel.CRITICAL)
        self.assertEqual(risks[self.root].score, risks[protected].score)

    @unittest.skipUnless(os.name == "nt", "Windows path rules")
    def test_windows_temp_exception_keeps_system_directories_protected(self) -> None:
        windows = self.root / "Windows"
        temporary = windows / "Temp"
        protected = windows / "System32"
        temporary.mkdir(parents=True)
        protected.mkdir()
        result = scan(windows, heuristics=False)
        with (
            patch.dict(os.environ, {"SystemRoot": str(windows)}),
            patch.object(safety_engine, "_process_uses", return_value={}),
            patch.object(safety_engine, "_folder_owner", return_value="S-1-5-32-545"),
        ):
            risks = assess(result)
        self.assertEqual(risks[windows].level, RiskLevel.CRITICAL)
        self.assertEqual(risks[protected].level, RiskLevel.CRITICAL)
        self.assertEqual(risks[temporary].level, RiskLevel.SAFE)

    @unittest.skipUnless(os.name == "nt", "Windows attributes")
    def test_native_windows_attributes_and_owner(self) -> None:
        import win32api

        folder = self.root / "hidden"
        folder.mkdir()
        target = folder / "secret.txt"
        target.write_text("test", encoding="utf-8")
        attrs = stat.FILE_ATTRIBUTE_SYSTEM | stat.FILE_ATTRIBUTE_HIDDEN
        win32api.SetFileAttributes(str(folder), attrs)
        win32api.SetFileAttributes(str(target), attrs)
        result = scan(self.root)
        self.assertEqual(result.folders[folder].attribute_labels, ("Hidden", "System"))
        (file,) = result.attributed_files
        self.assertEqual(file.path, target)
        self.assertTrue(safety_engine._folder_owner(folder).startswith("S-1-"))

    @unittest.skipUnless(os.name == "nt", "Windows junction")
    def test_junction_does_not_follow_target_or_recurse(self) -> None:
        import _winapi

        junction = self.root / "loop"
        try:
            _winapi.CreateJunction(str(self.root), str(junction))
        except PermissionError as error:
            self.skipTest(f"Filesystem menolak pembuatan junction: {error}")
        self.addCleanup(junction.rmdir)
        result = scan(self.root)
        self.assertEqual(len(result.folders), 1)
        self.assertEqual(result.issues[0].path, junction)
        self.assertTrue(result.folders[self.root].incomplete)
        with self.assertRaises(ValueError):
            scan(junction)

    @unittest.skipUnless(os.name == "nt", "Windows sharing mode")
    def test_locked_executable_reports_inspection_error(self) -> None:
        import win32con
        import win32file

        target = self.root / "invoice.pdf.exe"
        target.write_text("fixture", encoding="utf-8")
        handle = win32file.CreateFile(
            str(target), win32con.GENERIC_READ, 0, None,
            win32con.OPEN_EXISTING, win32con.FILE_ATTRIBUTE_NORMAL, None,
        )
        try:
            result = scan(self.root)
        finally:
            handle.Close()
        (finding,) = result.findings
        self.assertIsNone(finding.sha256)
        self.assertIsNotNone(finding.error)
        self.assertEqual(result.folders[self.root].file_count, 1)


if __name__ == "__main__":
    unittest.main()
