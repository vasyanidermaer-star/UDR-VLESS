"""No actual shutdown command or service call may run in these tests."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch, call

from vless import app_jobs, config, core, core_jobs, events, maintenance, notify, profile_control, reboot


class Reboot(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        for obj, attr in ((reboot, "uptime"), (reboot.threading, "Thread"), (reboot.time, "sleep"),
                          (reboot.subprocess, "run")):
            mock = patch.object(obj, attr)
            setattr(self, attr, mock.start())
            self.addCleanup(mock.stop)
        self.uptime.return_value = 601

    def work(self):
        job = self.Thread.call_args.kwargs
        job["target"](*job["args"])

    def test_require_known_request_and_available_router(self):
        for action, fields in (("router-reboot", {"delay": 0}), ("reboot", {})):
            with self.assertRaises(ValueError):
                profile_control.validate(action, fields)
        self.assertNotIn("router-reboot", profile_control.ACTIONS)
        self.uptime.return_value = 599
        with self.assertRaises(ValueError):
            reboot.schedule("panel", self.base)
        self.uptime.return_value = 600
        with self.assertRaises(ValueError):
            reboot.schedule("api", self.base)
        for path in ("install.lock", ".app-job.lock", ".xray-job.lock", ".config.lock"):
            with core._lock(self.base / path), self.assertRaises(ValueError):
                reboot.schedule("panel", self.base)
        for path in (core.PENDING, maintenance.FILE, app_jobs.JOB, core_jobs.JOB):
            config.save(self.base / path, dict(running=True, started=int(time.time())))
            with self.assertRaises(ValueError):
                reboot.schedule("mqtt", self.base)
            (self.base / path).unlink()
        self.Thread.assert_not_called()
        self.run.assert_not_called()

    def test_controller_fixed_delay_holds_update_lock_and_audits(self):
        (self.base / notify.FILE).touch()
        with patch.object(config, "BASE", self.base), patch.object(notify, "enqueue") as enqueue:
            self.assertEqual(profile_control._apply("router-reboot", {}), {"delay": 5})
            self.assertEqual(enqueue.call_args.args[1], "reboot.request")
        self.Thread.return_value.start.assert_called_once_with()
        self.run.assert_not_called()
        with self.assertRaises(ValueError):
            reboot.schedule("panel", self.base)
        with self.assertRaises(ValueError), core._lock(self.base / "install.lock"):
            self.fail("install lock not retained")
        self.work()
        self.assertEqual(self.sleep.call_args_list, [call(5), call(30)])
        self.run.assert_called_once_with(["systemctl", "--no-block", "reboot"], check=True, timeout=8, capture_output=True)
        with core._lock(self.base / "install.lock"):
            self.assertIn("reboot.request", (self.base / events.JOURNAL).read_text())

    def test_failure_logged_and_unlocks(self):
        with patch.object(events, "record", return_value=False), self.assertRaises(ValueError):
            reboot.schedule("panel", self.base)
        self.Thread.return_value.start.side_effect = RuntimeError()
        with self.assertRaises(ValueError):
            reboot.schedule("mqtt", self.base)
        self.Thread.return_value.start.side_effect = None
        reboot.schedule("mqtt", self.base)
        self.run.side_effect = OSError()
        self.work()
        self.assertEqual((self.base / events.JOURNAL).read_text().count("reboot.failed"), 2)
        with core._lock(self.base / "install.lock"):
            self.sleep.assert_called_once_with(5)
