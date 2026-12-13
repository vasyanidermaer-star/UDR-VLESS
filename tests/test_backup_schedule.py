import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import backup, backup_check, backup_schedule as schedule, config, events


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

    def test_verified_copy_matches_owner_key_and_checked_bytes(self):
        schedule.configure(self.cert, 24, 1, **self.options)
        path = schedule.run_now(**self.options)
        self.assertTrue(schedule.status(**self.options)["verified_at_creation"])
        marker = backup_check.receipt(path)
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(schedule.verify(**self.options)["sha256"], digest)
        self.assertEqual(backup.inspect(path, self.cert, self.key, base=self.base)["files"], 2)
        self.assertEqual(events.recent(directory=self.base)[0]["operation"], "backup.local")
        data = path.read_bytes()
        path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "сумма"):
            schedule.verify(**self.options)
        self.assertEqual(events.recent(directory=self.base)[0]["operation"], "backup.integrity")
        self.assertFalse(events.recent(directory=self.base)[0]["ok"])
        self.assertTrue(schedule.status(**self.options)["last_error"])
        path.write_bytes(data)
        schedule.verify(**self.options)
        self.assertFalse(schedule.status(**self.options)["last_error"])
        replacement = schedule.run_now(**self.options)
        self.assertFalse(marker.exists())
        backup_check.receipt(replacement).unlink()
        self.assertFalse(schedule.status(**self.options)["verified_at_creation"])
        with self.assertRaisesRegex(ValueError, "отметки"):
            schedule.verify(**self.options)
        self.assertEqual(backup.inspect(replacement, self.cert, self.key, base=self.base)["files"], 2)

    def test_bad_readback_and_failed_verification_never_rotate_a_good_copy(self):
        schedule.configure(self.cert, 24, 1, **self.options)
        previous = schedule.run_now(**self.options)
        files = set(previous.parent.iterdir())
        openssl = backup._openssl

        def faulty(args, data, **kw):
            if "-decrypt" in args:
                return b"different data"
            return openssl(args, data, **kw)

        read = backup_check._read

        def faulty_disk(path, limit):
            return b"damaged" if path.name.startswith(".udr-backup-") else read(path, limit)

        for failure in (patch.object(backup_check, "_read", side_effect=faulty_disk),
                        patch.object(backup, "_openssl", side_effect=faulty)):
            with failure, self.assertRaisesRegex(ValueError, "проверка"):
                schedule.run_now(**self.options)
            self.assertEqual(files, set(previous.parent.iterdir()))
            self.assertTrue(schedule.status(**self.options)["last_error"])
        self.assertEqual([e["ok"] for e in events.recent(directory=self.base)], [False, True])
        schedule.run_now(**self.options)
        self.assertFalse(previous.exists())

    def test_health_and_revision_guard_on_settings_change(self):
        from vless import backup_panel, inspection, selftest

        self.assertIsNone(backup_panel.health(self.base, self.runtime))
        schedule.configure(self.cert, 24, 2, **self.options)
        active = backup_panel.status(self.base, self.runtime)
        self.assertFalse(active["overdue"])
        self.assertFalse(active["failed"])
        first = schedule.run_now(expected=active["revision"], **self.options)
        schedule.configure(self.cert, 168, 1, expected=active["revision"], **self.options)
        for method in (schedule.run_now, schedule.disable):
            with self.assertRaisesRegex(ValueError, "изменилось"):
                method(expected=active["revision"], **self.options)
        self.assertTrue(first.exists())
        old = time.time() - 170 * 3600
        os.utime(first, (old, old))
        report = {"version": "1", "system_issues": [], "profiles": {},
                  "backups": backup_panel.health(self.base, self.runtime)}
        self.assertTrue(report["backups"]["local_error"])
        self.assertIn("проверьте расписание", selftest.explain(report))
        self.assertEqual(next(inspection.issues(report))["command"], "udr-vless backup schedule status")
        config.save(self.base / schedule.SCHEDULE, {"invalid": True})
        self.assertTrue(backup_panel.health(self.base, self.runtime)["invalid"])

    def test_schedule_respects_install_lock(self):
        schedule.configure(self.cert, 24, 1, **self.options)
        with (self.base / "install.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(ValueError):
                schedule.run_now(**self.options)
        self.assertEqual(schedule.status(**self.options)["copies"], 0)
