import fcntl
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import backup, backup_schedule as schedule, config


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CMS required")
class ScheduledBackup(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.base = self.root / "installed"
        self.base.mkdir()
        self.runtime = self.root / "run"
        self.runtime.mkdir()
        runtime = patch.object(config, "RUN", self.runtime)
        runtime.start()
        self.addCleanup(runtime.stop)
        self.options = {"base": self.base, "runtime": self.runtime}
        config.save(self.base / "config.json",
                    {"rail": "wgclt1", "table": 178, "mark": "0x21640000/0x3ffe0000", "wan": "eth3"})
        self.cert, self.key = self.certificate("first")

    def certificate(self, name):
        cert, key = self.root / (name + ".crt"), self.root / (name + ".key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=udr-schedule-test", "-keyout", str(key), "-out", str(cert)],
                       capture_output=True, check=True)
        return cert, key

    def test_schedule_due_retention_and_unpackable_archive(self):
        combined = self.root / "combined.pem"
        combined.write_bytes(self.cert.read_bytes() + self.key.read_bytes())
        schedule.configure(combined, 2, 2, **self.options)
        self.assertNotIn(b"PRIVATE KEY", (self.base / schedule.SCHEDULE).read_bytes())
        first = schedule.run_now(force=False, **self.options)
        self.assertEqual(first.stat().st_mode & 0o777, 0o600)
        self.assertIsNone(schedule.run_now(force=False, **self.options))
        old = time.time() - 3 * 3600
        os.utime(first, (old, old))
        second = schedule.run_now(force=False, **self.options)
        third = schedule.run_now(**self.options)
        self.assertFalse(first.exists())
        self.assertTrue(second.is_file())
        self.assertEqual(schedule.status(**self.options)["copies"], 2)
        result = backup.inspect(third, self.cert, self.key, base=self.base)
        self.assertEqual(result["files"], 2)
        schedule.disable(**self.options)
        self.assertEqual(schedule.status(**self.options), {"enabled": False})
        self.assertTrue(third.is_file())
        self.assertIsNone(schedule.run_now(force=False, **self.options))

    def test_rotation_scopes_old_recipient_and_ignores_symlinks(self):
        schedule.configure(self.cert, 24, 1, **self.options)
        first = schedule.run_now(**self.options)
        second_cert, _ = self.certificate("second")
        schedule.configure(second_cert, 24, 1, **self.options)
        next_backup = schedule.run_now(**self.options)
        unowned = next_backup.parent / "manual.cms"
        unowned.write_bytes(b"untouched")
        fake = next_backup.with_name(next_backup.name[:-16] + "feed00123456.cms")
        fake.symlink_to(unowned)
        last = schedule.run_now(**self.options)
        self.assertTrue(first.is_file())
        self.assertTrue(last.is_file())
        self.assertTrue(fake.is_symlink())
        self.assertEqual(unowned.read_bytes(), b"untouched")
        self.assertFalse(next_backup.exists())

    def test_failed_creation_leaves_old_copies_and_records_error(self):
        schedule.configure(self.cert, 24, 1, **self.options)
        existing = schedule.run_now(**self.options)
        previous = existing.read_bytes()
        with patch("vless.backup_schedule.backup.export", side_effect=OSError("test write error")):
            with self.assertRaises(RuntimeError):
                schedule.run_now(**self.options)
        self.assertEqual(existing.read_bytes(), previous)
        self.assertIsNotNone(schedule.status(**self.options)["last_error"])
        succeeding = schedule.run_now(**self.options)
        self.assertFalse(existing.exists())
        self.assertIsNone(schedule.status(**self.options)["last_error"])
        self.assertTrue(succeeding.is_file())

    def test_schedule_respects_install_lock(self):
        schedule.configure(self.cert, 24, 1, **self.options)
        with (self.base / "install.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(ValueError):
                schedule.run_now(**self.options)
        self.assertEqual(schedule.status(**self.options)["copies"], 0)
