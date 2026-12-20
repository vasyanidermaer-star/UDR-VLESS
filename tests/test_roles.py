"""A provisional order never becomes permanent without fresh worker and kernel evidence."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_config import MAIN, BACKUP, CFG
from vless import config, core, monitor, pbr, priority, profile_control, profiles, roles, versions


class LiveOrder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.worker = self.root / "run"
        self.worker.mkdir()
        self.file = self.root / "config.json"
        self.entry = dict(CFG, main=MAIN, backup=BACKUP, mtu=1400, mtu_backup=1340, preferred="backup",
                          ips=["192.0.2.10", "192.0.2.20"], recover=60)
        config.save(self.file, self.entry)
        self.original = self.file.read_bytes()
        self.generation = self.file.stat().st_mtime_ns
        self.expected = roles.revision(self.entry)
        self.status = self.worker / "state.json"
        self.job = self.worker / roles.FILE
        self.write()
        self.mock(config, "check", None)
        self.route = self.mock(pbr, "effective_route", True)
        self.guard = self.mock(pbr, "kill_switch", True)
        self.tick = self.mock(roles.time, "sleep", None)
        self.tick.side_effect = self.observe
        self.ticket = None

    def mock(self, module, name, value):
        obj = patch.object(module, name, return_value=value)
        self.addCleanup(obj.stop)
        return obj.start()

    def write(self, **kw):
        cfg = dict(generation=self.file.stat().st_mtime_ns, stamp=time.monotonic(),
                   active="vlmain", pbr_ok=True, kill_switch=True, latency={"vlmain": 150, "vlbackup": 250})
        config.save(self.status, dict(cfg, **kw))

    def observe(self, _):
        job = roles.pending(self.worker, self.generation, time.monotonic())
        if job:
            self.assertEqual(self.original, self.file.read_bytes())
            self.assertFalse((self.root / versions.FILE).exists())
            self.assertNotIn("vless://", self.job.read_text())
            self.assertEqual(job["expected"], self.expected)
            self.ticket = job["ticket"]
            self.write(generation=self.ticket)
        else:
            self.write()

    def swap(self):
        config.swap_roles(self.root, runtime=self.worker, expected=self.expected, rail=CFG["rail"])

    def test_success_requires_live_evidence_and_saves_exactly_once(self):
        self.write(active="vlbackup")
        self.swap()
        self.assertTrue(self.ticket)
        self.assertEqual(self.guard.call_count, 3)
        self.assertEqual(self.route.call_count, 3)
        self.assertEqual(config.read(self.file), config.reversed_roles(self.entry))
        self.assertEqual(len(config.read(self.root / versions.FILE)["primary"]), 1)
        self.assertFalse(self.job.exists())
        with self.assertRaisesRegex(ValueError, "изменился"):
            self.swap()

    def test_corrupt_status_during_cleanup_does_not_report_committed_swap_as_failed(self):
        def final_report(*args, **kwargs):
            result = commit(*args, **kwargs)
            self.status.write_text("[unfinished")
            return result
        commit = versions.commit
        with patch.object(versions, "commit", side_effect=final_report):
            self.swap()
        self.assertFalse(self.job.exists())
        self.assertEqual(config.read(self.file), config.reversed_roles(self.entry))

    def test_never_start_with_missing_evidence(self):
        for change in (dict(generation=0), dict(stamp=time.monotonic()-26), dict(active=None),
                       dict(active="vlex1"), dict(pbr_ok=False), dict(kill_switch=False), dict(kill_switch=None),
                       dict(wan_until=1), dict(mtu_test="active"), dict(vision_pending=True),
                       dict(latency={"vlmain": 1}), dict(latency={"vlmain": True, "vlbackup": 3})):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "Kill Switch"):
                self.write(**change)
                self.swap()
        self.write()
        self.guard.return_value = None
        with self.assertRaisesRegex(ValueError, "Kill Switch"):
            self.swap()
        self.assertFalse(self.job.exists())
        self.assertEqual(self.original, self.file.read_bytes())
        self.tick.assert_not_called()

    def test_declined_final_route_does_not_replace_snapshot_history_or_auth(self):
        original_backup = self.root / "previous.json"
        config.save(original_backup, {"keep": True})
        priority.set_priority("primary", CFG["rail"], "backup", 0, until_failure=True,
                              directory=self.root, runtime=self.worker)
        manual = self.worker / "manual.json"
        before = manual.read_bytes()
        for probe in (self.guard, self.route):
            with self.subTest(probe=probe):
                probe.side_effect = [True, True, False]
                with self.assertRaisesRegex(ValueError, "не подтверждён"):
                    self.swap()
                probe.side_effect = None
                self.assertEqual(self.original, self.file.read_bytes())
                self.assertEqual(config.read(original_backup), {"keep": True})
                self.assertEqual(before, manual.read_bytes())
                self.assertFalse((self.root / versions.FILE).exists())
                self.assertFalse(self.job.exists())

    def test_writer_exit_deadline_and_other_generation(self):
        job = dict(started=100, generation=self.generation, ticket="a"*32, expected=self.expected)
        config.save(self.job, job)
        with core._lock(self.worker / roles.LOCK):
            self.assertEqual(roles.pending(self.worker, self.generation, 100), job)
            for now in (99, 100+roles.TTL, 999):
                self.assertIsNone(roles.pending(self.worker, self.generation, now))
            self.assertIsNone(roles.pending(self.worker, self.generation + 1, 120))
        self.assertIsNone(roles.pending(self.worker, self.generation, 120))

    def test_busy_installer_mtu_or_switch_trial_does_not_start(self):
        for path in (self.root / "install.lock", self.worker / ".switch-test.lock",
                     monitor.mtu_request(self.root, "primary").with_suffix(".lock")):
            with self.subTest(path=path), core._lock(path), self.assertRaises(core.LockBusy):
                self.swap()
        self.assertFalse(self.job.exists())
        self.assertEqual(self.original, self.file.read_bytes())

    def test_lost_request_or_concurrent_edit_never_overwritten(self):
        def cancel(dt):
            self.observe(dt)
            self.job.unlink(missing_ok=True)
        self.tick.side_effect = cancel
        with self.assertRaisesRegex(ValueError, "не подтверждён"):
            self.swap()
        self.assertEqual(self.original, self.file.read_bytes())
        newer = dict(self.entry, recover=120)
        def edit(dt):
            self.observe(dt)
            config.save(self.file, newer)
        self.tick.side_effect = edit
        with self.assertRaisesRegex(ValueError, "изменился"):
            self.swap()
        self.assertEqual(config.read(self.file), newer)
        self.assertFalse(self.job.exists())

    def test_socket_requires_exact_revision_both_profiles(self):
        for slot in ("primary", "1"):
            fields = {"id": slot, "rail": CFG["rail"], "current": self.expected}
            profile_control.validate("swap", fields)
            for bad in (dict(fields, current=None), dict(fields, current=self.expected[:24]),
                        dict(fields, current="g"*64), dict(fields, offline=True), dict(fields, id="9"),
                        {"id":slot, "rail":CFG["rail"]}):
                with self.assertRaises(ValueError):
                    profile_control.validate("swap", bad)
            with (patch.object(config, "swap_roles") as main, patch.object(profiles, "swap_roles") as additional):
                profile_control._apply("swap", fields)
                if slot == "primary":
                    main.assert_called_once_with(rail=CFG["rail"], expected=self.expected)
                    additional.assert_not_called()
                else:
                    additional.assert_called_once_with("1", rail=CFG["rail"], expected=self.expected)
                    main.assert_not_called()
