from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from vless import core_release, system_info, update_log


class UpdateLog(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.file = self.base / update_log.FILE

    def test_strict_format_running_and_failure(self):
        self.assertEqual(update_log.text(self.base), update_log.HEADER)
        with self.assertRaises(RuntimeError), update_log.operation(self.base, "app", "apply"):
            update_log.step("target", dict(version="1.6.0-rc.29", sha256="d"*64, commit="a"*40, token="secret"))
            update_log.step("target", {"version": "secret\n"})
            update_log.step("secret")
            data = update_log.text(self.base)
            self.assertIn("app apply target 1.6.0-rc.29 " + "d"*64 + " " + "a"*40, data)
            self.assertNotIn("failed", data)
            raise RuntimeError("secret")
        with self.file.open("a") as out:
            out.write("secret\n" + data.splitlines()[1].replace("begin", "secret") + "\n")
        data = update_log.text(self.base)
        self.assertNotIn("secret", data)
        self.assertIn("app apply failed", data)
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len({s.split()[1] for s in data.splitlines()[1:]}), 1)

    def test_bounded_and_unlogged_reads(self):
        with update_log.operation(self.base, "app", "status"):
            update_log.step("current")
        self.assertFalse(self.file.exists())
        with patch.object(update_log, "LIMIT", 1024):
            for _ in range(20):
                with update_log.operation(self.base, "xray", "check"):
                    update_log.step("target", {"version": "26.11.9"})
            self.assertLessEqual(self.file.stat().st_size, 1024)
            self.assertIn("xray check ok", update_log.text(self.base))
            self.assertLess(len(update_log.text(self.base).splitlines()), 20)

    def test_link_cannot_receive_writes_or_be_downloaded(self):
        private = self.base / "other"
        private.write_bytes(b"untouched")
        self.file.symlink_to(private)
        with update_log.operation(self.base, "app", "installer"):
            update_log.step("start")
        self.assertEqual(private.read_bytes(), b"untouched")
        with self.assertRaises(OSError):
            update_log.text(self.base)

    def test_boot_can_load_before_the_admin_version_panel(self):
        # A regular discovery run imports web first and can hide a circular import.
        root = Path(__file__).resolve().parents[1]
        subprocess.run([sys.executable, "-IB", "-c",
                        "import sys; sys.path.insert(0,sys.argv[1]); "
                        "from vless import boot, system_info, firmware; "
                        "assert boot.UNITS and system_info.RUNNING and callable(firmware.recover)", str(root)],
                       check=True, timeout=30)

    def test_system_versions_degrade_for_missing_and_bad_files(self):
        with patch("vless.firmware.versions", return_value={"os": "6.1.7", "network": None}):
            view = system_info.summary(self.base)
            self.assertFalse(view["verified"])
            self.assertEqual(view["os"], "6.1.7")
            self.assertIsNone(view["app"])
            self.assertIsNone(view["xray"])
            self.assertEqual(view["pinned"], core_release.PIN)
            self.assertTrue(view["python"] and view["panel"])
            app = self.base / "app"
            app.mkdir()
            (app / "VERSION").write_text("vless://secret")
            self.assertNotIn("secret", str(system_info.summary(self.base)))
