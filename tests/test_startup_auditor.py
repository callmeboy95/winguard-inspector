"""Startup assessment and reversible native operations with isolated fixtures."""

import hashlib
import os
import stat
import tempfile
import unittest
import winreg
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import win32service as scm

from src.core.scanner import FolderStats, ScanResult
from src.core.startup_manager import MANIFEST, StartupManager, StartupBackup, _change
from src.core.startup_scanner import StartupEntry, StartupSource, StartupScan, task_definition
from src.security.signature_verifier import Command, Signature, SignatureStatus, parse_command
from src.security.startup_auditor import (
    LaunchEvidence, StartupRisk, audit_startup, classify_startup, load_startup_rules,
)


TASK_XML = """<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <LogonTrigger><Enabled>false</Enabled></LogonTrigger>
    <TimeTrigger><Repetition><Interval>PT15M</Interval></Repetition></TimeTrigger>
  </Triggers>
  <Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions><Exec><Command>%SystemRoot%\\System32\\cmd.exe</Command><Arguments>/c echo fixture</Arguments></Exec>
  <ComHandler><ClassId>{11111111-1111-1111-1111-111111111111}</ClassId></ComHandler></Actions>
</Task>"""


class StartupAuditorTests(unittest.TestCase):
    def test_command_parser_preserves_arguments_and_flags_unquoted_paths(self):
        with patch.dict(os.environ, {"SystemRoot": r"C:\Windows"}):
            parsed = parse_command(r'"%SystemRoot%\System32\notepad.exe" "Personal notes.txt" /flag')
        self.assertEqual(parsed, Command(Path(r"C:\Windows\System32\notepad.exe"), '"Personal notes.txt" /flag'))
        ambiguous = parse_command(r"C:\Program Files\Sample App\agent.exe --minimized")
        self.assertEqual(ambiguous.path, Path(r"C:\Program Files\Sample App\agent.exe"))
        self.assertTrue(ambiguous.ambiguous)
        separate = parse_command(r"C:\Program Files\Sample App\agent.exe", "--minimized")
        self.assertFalse(separate.ambiguous)
        self.assertIsNone(parse_command(r".\agent.exe").path)
        self.assertIsNone(parse_command(r"%WINGUARD_TEST_UNDEFINED%\agent.exe").path)

    def _classify(self, entry, path, signature, args="", **options):
        return classify_startup(entry, (LaunchEvidence(Command(path, args), signature),),
                                load_startup_rules(), **options)

    def test_windows_core_and_hardware_are_protected(self):
        system = load_startup_rules().system_paths[0] / "example.exe"
        service = StartupEntry(StartupSource.SERVICE, "Example", "ExampleSvc",
                               ((str(system), None),), "LocalSystem", True, delayed=False)
        core = self._classify(service, system, Signature(SignatureStatus.VALID, "Microsoft Windows"))
        self.assertEqual(core.risk, StartupRisk.CRITICAL)
        self.assertFalse(core.can_disable)
        driver = self._classify(replace(service, source=StartupSource.TASK, location=r"\Example"),
                                Path(r"C:\Program Files\Realtek\RtkAudUService64.exe"),
                                Signature(SignatureStatus.VALID, "Realtek Semiconductor Corp."))
        self.assertEqual(driver.risk, StartupRisk.IMPORTANT)
        self.assertIn("audio", driver.explanation)
        self.assertFalse(driver.can_disable)

    def test_signed_app_matches_allowlist_and_unknown_publisher_does_not(self):
        path = Path(r"C:\Apps\Spotify\Spotify.exe")
        entry = StartupEntry(StartupSource.REGISTRY, "Spotify", r"HKCU\Run", ((str(path), None),))
        safe = self._classify(entry, path, Signature(SignatureStatus.VALID, "Spotify AB"))
        unknown = self._classify(entry, path, Signature(SignatureStatus.VALID, "Other Publisher"))
        self.assertEqual(safe.risk, StartupRisk.SAFE)
        self.assertTrue(safe.can_disable)
        self.assertEqual(unknown.risk, StartupRisk.IMPORTANT)

    def test_temp_and_hidden_script_increase_risk(self):
        temp = Path(r"C:\Example\Temp")
        rules = replace(load_startup_rules(), unusual_paths=(temp,))
        target = temp / "agent.exe"
        entry = StartupEntry(StartupSource.TASK, "Example", r"\Example", ((str(target), ""),), machine=True)
        finding = LaunchEvidence(Command(target, ""), Signature(SignatureStatus.UNSIGNED))
        self.assertEqual(classify_startup(entry, (finding,), rules).risk, StartupRisk.SUSPICIOUS)
        script = self._classify(entry, rules.system_paths[0] / "powershell.exe",
                                Signature(SignatureStatus.VALID, "Microsoft Windows"), "-WindowStyle Hidden")
        self.assertEqual(script.risk, StartupRisk.SUSPICIOUS)

    def test_disk_hidden_folder_promotes_verified_daily_app(self):
        folder = Path(r"C:\Apps\Spotify")
        target = folder / "Spotify.exe"
        entry = StartupEntry(StartupSource.REGISTRY, "Spotify", r"HKCU\Run", ((str(target), ""),))
        stats = FolderStats(folder, 1, 1, 0, None, None, stat.FILE_ATTRIBUTE_HIDDEN, False)
        disk = ScanResult(folder, {folder: stats}, (), (), ())
        result = self._classify(entry, target, Signature(SignatureStatus.VALID, "Spotify AB"), disk=disk)
        self.assertEqual(result.risk, StartupRisk.SUSPICIOUS)
        self.assertTrue(any("Disk & Folder Inspector" in reason for reason in result.reasons))

    def test_task_definition_tracks_repetition_and_all_actions(self):
        actions, user, trigger, stamp = task_definition(TASK_XML)
        self.assertEqual(user, "S-1-5-18")
        self.assertIn("BootTrigger", trigger)
        self.assertIn("berulang", trigger)
        self.assertNotIn("LogonTrigger", trigger)
        self.assertEqual(actions[0][1], "/c echo fixture")
        self.assertEqual(actions[1], ("", "ComHandler"))
        disabled = TASK_XML.replace("<Settings><Enabled>true", "<Settings><Enabled>false")
        self.assertEqual(task_definition(disabled)[3], stamp)
        self.assertNotEqual(task_definition(TASK_XML.replace("echo fixture", "echo other"))[3], stamp)

    def test_audit_caches_signature_for_multiple_entries(self):
        entry = StartupEntry(StartupSource.REGISTRY, "Spotify", r"HKCU\Run",
                             ((r"C:\Apps\Spotify\Spotify.exe", ""),))
        with patch("src.security.startup_auditor.verify_signature",
                   return_value=Signature(SignatureStatus.VALID, "Spotify AB")) as verify:
            results = audit_startup(StartupScan((entry, replace(entry, name="Copy")), ()))
        self.assertEqual([item.risk for item in results], [StartupRisk.SAFE] * 2)
        verify.assert_called_once()


class StartupBackupTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        self.addCleanup(fixture.cleanup)
        self.directory = Path(fixture.name).resolve()
        self.manager = StartupManager(self.directory)
        self.entry = StartupEntry(StartupSource.REGISTRY, "Fixture Spotify", r"HKCU\Run",
                                  ((r'"C:\Apps\Spotify\Spotify.exe" --fixture', None),),
                                  value_type=winreg.REG_EXPAND_SZ)
        self.value = (self.entry.launches[0][0], self.entry.value_type)
        self.values = {self.entry.name: self.value}
        evidence = LaunchEvidence(parse_command(self.value[0]), Signature(SignatureStatus.VALID, "Spotify AB"))
        self.assessment = classify_startup(self.entry, (evidence,), load_startup_rules())

    def test_registry_backup_restores_original_arguments_and_value_type(self):
        def query(_, name):
            if name not in self.values:
                raise FileNotFoundError(name)
            return self.values[name]

        def delete(_, name):
            self.assertTrue((self.directory / MANIFEST).is_file())
            self.values.pop(name)

        def write(_, name, reserved, kind, value):
            self.values[name] = value, kind

        with (
            patch("src.core.startup_manager.is_administrator", return_value=False),
            patch("src.core.startup_manager.audit_startup", return_value=(self.assessment,)),
            patch.object(winreg, "OpenKey", side_effect=lambda *args, **kwargs: nullcontext(object())),
            patch.object(winreg, "QueryValueEx", side_effect=query),
            patch.object(winreg, "DeleteValue", side_effect=delete),
            patch.object(winreg, "SetValueEx", side_effect=write),
        ):
            record = self.manager.disable(self.assessment)
            self.assertNotIn(self.entry.name, self.values)
            self.assertNotIn("--fixture", (self.directory / MANIFEST).read_text())
            self.assertEqual(self.manager.backups(), (record,))
            self.values[self.entry.name] = ("replacement", winreg.REG_SZ)
            with self.assertRaises(PermissionError):
                self.manager.restore(record.id, False)
            self.assertEqual(self.values.pop(self.entry.name), ("replacement", winreg.REG_SZ))
            self.manager.restore(record.id, False)
            self.assertEqual(self.values[self.entry.name], self.value)
            self.assertEqual(self.manager.backups(), ())

    def test_backup_survives_failed_disable(self):
        with (
            patch("src.core.startup_manager.is_administrator", return_value=False),
            patch("src.core.startup_manager.audit_startup", return_value=(self.assessment,)),
            patch("src.core.startup_manager._change", side_effect=PermissionError("fixture")),
        ):
            with self.assertRaises(PermissionError):
                self.manager.disable(self.assessment)
            self.assertEqual(self.manager.backups()[0].state, "pending")

    def test_shortcut_moves_and_restores_without_overwriting(self):
        startup = self.directory / "startup-fixture"
        startup.mkdir()
        shortcut = startup / "fixture.lnk"
        data = b"synthetic shortcut bytes"
        shortcut.write_bytes(data)
        entry = StartupEntry(StartupSource.FOLDER, shortcut.name, str(startup),
                             ((r"C:\Apps\Spotify\Spotify.exe", ""),),
                             stamp=hashlib.sha256(data).hexdigest())
        record = StartupBackup("1" * 32, entry, "", "disabled")
        _change(record, self.directory, restore=False)
        self.assertFalse(shortcut.exists())
        shortcut.write_bytes(b"replacement")
        with self.assertRaises(PermissionError):
            _change(record, self.directory, restore=True)
        shortcut.unlink()
        _change(record, self.directory, restore=True)
        self.assertEqual(shortcut.read_bytes(), data)

    def test_task_reset_checks_definition_and_preserves_registration(self):
        task = SimpleNamespace(Enabled=True, Xml=TASK_XML)
        entry = StartupEntry(StartupSource.TASK, "Fixture", r"\Fixture", (), machine=True,
                             stamp=task_definition(TASK_XML)[3])
        record = StartupBackup("2" * 32, entry, "", "disabled")
        with patch("src.core.startup_manager.task_by_path", return_value=task):
            _change(record, self.directory, restore=False)
            self.assertFalse(task.Enabled)
            _change(record, self.directory, restore=True)
            self.assertTrue(task.Enabled)
            task.Xml = TASK_XML.replace("echo fixture", "echo replacement")
            with self.assertRaises(PermissionError):
                _change(record, self.directory, restore=False)
            self.assertTrue(task.Enabled)

    def test_service_changes_to_manual_and_restores_delayed_start(self):
        binary = r"C:\Apps\Adobe\armsvc.exe"
        entry = StartupEntry(StartupSource.SERVICE, "Adobe Update", "AdobeARMservice",
                             ((binary, None),), "LocalSystem", True, delayed=True)
        record = StartupBackup("3" * 32, entry, "", "disabled")
        state = {"start": scm.SERVICE_AUTO_START, "delayed": True}

        def config(_handle):
            return 0, state["start"], 0, binary, "", 0, [], "LocalSystem", "Adobe Update"

        def change(_handle, _kind, start, *_args):
            state["start"] = start
            if start == scm.SERVICE_DEMAND_START:
                state["delayed"] = False

        def delay(_handle, _kind, enabled):
            state["delayed"] = enabled

        with (
            patch.object(scm, "OpenSCManager", return_value="manager"),
            patch.object(scm, "OpenService", return_value="service"),
            patch.object(scm, "CloseServiceHandle"),
            patch.object(scm, "QueryServiceConfig", side_effect=config),
            patch.object(scm, "QueryServiceConfig2", side_effect=lambda *_: state["delayed"]),
            patch.object(scm, "ChangeServiceConfig", side_effect=change),
            patch.object(scm, "ChangeServiceConfig2", side_effect=delay),
            patch.object(scm, "EnumDependentServices", return_value=[("Dependency",)]) as dependents,
        ):
            with self.assertRaises(PermissionError):
                _change(record, self.directory, restore=False)
            dependents.return_value = []
            _change(record, self.directory, restore=False)
            self.assertEqual(state, {"start": scm.SERVICE_DEMAND_START, "delayed": False})
            _change(record, self.directory, restore=True)
            self.assertEqual(state, {"start": scm.SERVICE_AUTO_START, "delayed": True})
