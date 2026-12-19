from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from vless import app_restore, backup, config, modules, profile_control, upgrade


class ModuleTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def act(self, action):
        return modules.change(dict(action=action, expected=modules.view(self.base)["expected"]), self.base)

    def test_strict_scope_conflicts_and_old_release(self):
        status = modules.view(self.base)
        self.assertIn(modules.FILE, upgrade.STATE)
        self.assertNotIn(modules.FILE, backup.PORTABLE_STATE)
        for action in ("pause.wan_guard", "pause.monitor", "restart.xray", "pause.profiles", "stop.bot", []):
            with self.assertRaises(ValueError):
                profile_control.validate("modules", dict(action=action, expected=status["expected"]))
        with self.assertRaises(ValueError):
            self.act("resume.bot")
        after = self.act("pause.bot")
        self.assertFalse(after["items"]["bot"]["enabled"])
        self.assertTrue(after["items"]["notify"]["enabled"])
        self.assertIn("resume.bot", after["allowed"])
        self.assertNotIn("restart.bot", after["allowed"])
        with self.assertRaises(ValueError):
            modules.change(dict(action="restart.notify", expected=status["expected"]), self.base)
        with self.assertRaises(ValueError):
            app_restore.compatible(self.base, "1.6.0-rc.72")
        self.act("resume.bot")
        app_restore.compatible(self.base, "1.6.0-rc.72")

    def test_serial_restart_pause_resume_and_shutdown(self):
        shutdown = threading.Event()
        trace = []
        def worker(stop, base, runtime):
            trace.append("start")
            stop.wait(80)
            trace.append("end")

        def wait(count, state):
            until = time.monotonic() + 6
            while time.monotonic() < until:
                if len(trace) == count and modules.view(self.base)["items"]["bot"]["state"] == state:
                    return
                time.sleep(.02)
            self.fail((trace, modules.view(self.base)))

        with patch.object(modules, "POLL", .03):
            thread = threading.Thread(target=modules.supervise,
                                      args=(shutdown, "bot", worker, self.base, self.base), daemon=True)
            thread.start()
            try:
                wait(1, "running")
                self.act("restart.bot")
                wait(3, "running")
                self.act("pause.bot")
                wait(4, "paused")
                self.act("restart.notify")
                time.sleep(.07)
                self.act("resume.bot")
                wait(5, "running")
                config.save(self.base / modules.FILE, {"unknown": {}})
                with self.assertRaises(ValueError):
                    modules.view(self.base)
                until = time.monotonic() + 6
                while time.monotonic() < until and len(trace) < 6:
                    time.sleep(.02)
                self.assertEqual(len(trace), 6)
            finally:
                shutdown.set()
                thread.join(5)
            self.assertFalse(thread.is_alive())
            self.assertEqual(trace, ["start", "end"] * 3)

    def test_stopped_before_long_poll_returns(self):
        from vless import bot
        from unittest.mock import Mock
        target = dict(wan=False, grant="test")
        instance = Mock(target=target, base=self.base, runtime=self.base)
        config.save(self.base / bot.OFFSET, dict(grant="test", offset=9))
        stop = threading.Event()
        def receive(*args, **kwargs):
            stop.set()
            return [{"update_id": 10}]
        with patch.object(bot.delivery, "paths", return_value=["vlmain"]), \
                patch.object(bot.delivery, "telegram", side_effect=receive), \
                patch.object(bot, "access", return_value=target):
            bot.poll(instance, stop)
        instance.update.assert_not_called()
        self.assertEqual(config.read(self.base / bot.OFFSET)["offset"], 9)
