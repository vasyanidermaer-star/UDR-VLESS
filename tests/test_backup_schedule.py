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

from vless import backup, backup_check, backup_password, backup_schedule as schedule, config, events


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

    @unittest.skipUnless(backup_password.schedule_available(), "password scheduling support")
    def test_portable_scheduled_password_without_saved_passphrase_or_original_router(self):
        from vless import archives, backup_panel, app_restore
        password = "only the owner knows this пароль"
        def action(name, **kwargs):
            return backup_panel.apply(dict(action=name, **kwargs), self.base, self.runtime)
        params = dict(hours=24, keep=2, confirm=True, expected="off", passphrase=password)
        view = action("set-password", **params)
        rev = view["revision"]
        self.assertEqual(view["format"], "udrbak")
        self.assertNotIn(password, repr(view))
        self.assertNotIn("keybox", repr(view))
        path = self.base / schedule.SCHEDULE
        plan = schedule.settings(self.base)
        self.assertNotIn(password.encode(), path.read_bytes())
        self.assertEqual(set(plan), {"fingerprint", "hours", "keep", "keybox"})
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(ValueError, "udrbak"):
            app_restore.compatible(self.base, "1.6.0-rc.73")
        # There is no password derivation, persistent plaintext or private
        # recipient key read when an unattended timer runs.
        with patch.object(backup_password, "_key", side_effect=AssertionError):
            first = schedule.run_now(force=False, **self.options)
            self.assertIsNone(schedule.run_now(force=False, **self.options))
            second = schedule.run_now(**self.options)
        self.assertNotEqual(first.read_bytes(), second.read_bytes())
        self.assertEqual(second.suffix, ".udrbak")
        self.assertEqual(schedule.verify(**self.options)["sha256"], backup_check.expected(second))
        listing = action("catalog", expected=rev, page=0)
        self.assertEqual(listing["total"], 2)
        row = next(r for r in listing["items"] if r["name"] == second.name)
        self.assertTrue(row["password_format"])
        self.assertFalse(row["manual"])
        self.assertNotIn(plan["keybox"], repr(listing))
        data = action("download", expected=rev, id=row["id"], confirm=True)
        self.assertEqual(backup.download_type(data), "application/octet-stream")
        checked = action("inspect-password", expected=rev, id=row["id"], passphrase=password, confirm=True)
        self.assertEqual(checked["inspected"]["files"], 2)
        new = action("retime", expected=rev, hours=12, keep=1, confirm=True)
        self.assertNotEqual(rev, new["revision"])
        self.assertEqual(new["recipient_sha256"], plan["fingerprint"])
        with self.assertRaises(ValueError):
            schedule.retime(1, 1, expected=rev, **self.options)
        third = schedule.run_now(**self.options)
        self.assertFalse(first.exists() or second.exists())
        self.assertTrue(third.is_file())
        schedule.disable(**self.options)
        self.assertFalse(path.exists())
        standalone = self.root / "elsewhere.udrbak"
        standalone.write_bytes(data)
        other = self.root / "fresh"
        other.mkdir()
        destination = self.root / "restore-here"
        with self.assertRaises(ValueError):
            backup.unpack(standalone, destination, None, None, "not the same password", other)
        self.assertFalse(destination.exists())
        backup.unpack(standalone, destination, None, None, password, other)
        self.assertEqual(config.read(destination / "config.json"), config.read(self.base / "config.json"))
        self.assertEqual(schedule.settings(destination), plan)
        self.assertEqual(archives.inspect(standalone, None, None, password, other)["files"], 2)

    @unittest.skipUnless(backup_password.schedule_available(), "password scheduling support")
    def test_scheduled_key_rotation_corruption_and_failed_readback_preserve_good_files(self):
        password = "my strong passphrase"
        schedule.configure_password(password, 1, 1, **self.options)
        first = schedule.run_now(**self.options)
        plan = schedule.settings(self.base)
        with patch.object(backup_password, "check_scheduled", return_value=b"incomplete"):
            with self.assertRaises(ValueError):
                schedule.run_now(**self.options)
        self.assertEqual([path for _, path in schedule._archives(first.parent, plan["fingerprint"])], [first])
        for change in (dict(keybox=None), dict(keybox="!" * len(plan["keybox"])), dict(fingerprint="0"*64),
                       dict(keybox=plan["keybox"][:-1]), dict(recipient="oops"), dict(password=password)):
            config.save(self.base / schedule.SCHEDULE, dict(plan, **change))
            with self.assertRaises(ValueError):
                schedule.settings(self.base)
        config.save(self.base / schedule.SCHEDULE, plan)
        schedule.configure_password("a different password", 1, 1, **self.options)
        second = schedule.run_now(**self.options)
        self.assertTrue(first.exists())
        self.assertNotEqual(schedule.settings(self.base)["fingerprint"], plan["fingerprint"])
        with self.assertRaises(ValueError):
            backup.inspect(second, None, None, password, self.base)
        self.assertEqual(backup.inspect(first, None, None, password, self.base)["files"], 2)
        for i in (0, len(backup_password.AUTO) + 1, backup_password.BOX - 1,
                  backup_password.BOX + 1, backup_password.AUTO_HEADER - 1, -1):
            data = bytearray(first.read_bytes())
            data[i] ^= 1
            with self.assertRaises(ValueError):
                backup_password.unseal(bytes(data), password)

    @unittest.skipUnless(backup_password.schedule_available(), "password scheduling support")
    def test_rollback_requires_support_for_an_active_password_schedule(self):
        from vless import app_restore
        prior = "1.6.0-rc.89"
        schedule.configure_password("test archive password", 24, 2, **self.options)
        plan = schedule.settings(self.base)
        for aes, exchange in (("OpenSSL 3", "OpenSSL 3"), ("python3-cryptography", "OpenSSL 3"), (None, None)):
            support = dict(aes256_gcm=aes, x25519_hkdf=exchange)
            with patch.object(backup_password, "capabilities", return_value=support):
                app_restore.compatible(self.base, "1.6.0-rc.90")
                with self.assertRaisesRegex(ValueError, "python3-cryptography"):
                    app_restore.compatible(self.base, prior)
        self.assertEqual(schedule.settings(self.base), plan)
        old = dict(aes256_gcm="python3-cryptography", x25519_hkdf="python3-cryptography")
        with patch.object(backup_password, "capabilities", return_value=old):
            app_restore.compatible(self.base, prior)
        schedule.disable(**self.options)
        with patch.object(backup_password, "capabilities", side_effect=AssertionError):
            app_restore.compatible(self.base, prior)
            schedule.configure(self.cert, 24, 2, **self.options)
            app_restore.compatible(self.base, prior)

    def _same_timestamp(self):
        from vless import archives
        first_ns = time.time_ns()
        with patch.object(backup_check, "time_ns", return_value=first_ns), patch.object(schedule, "secrets") as nonce:
            nonce.token_hex.side_effect = ["f" * 12, "b" * 12, "a" * 12]
            first, second, third = [schedule.run_now(**self.options) for _ in range(3)]
        self.assertFalse(first.exists())
        self.assertEqual(second.stat().st_mtime_ns, first_ns + 1)
        self.assertEqual(third.stat().st_mtime_ns, first_ns + 2)
        self.assertEqual(schedule.verify(**self.options)["sha256"], backup_check.expected(third))
        self.assertEqual([path for _, path, _ in archives._rows(self.base)], [third, second])
        self.assertIsNone(schedule.run_now(force=False, **self.options))

    def test_latest_cms_verification_when_timestamps_tie(self):
        schedule.configure(self.cert, 24, 2, **self.options)
        self._same_timestamp()

    @unittest.skipUnless(backup_password.schedule_available(), "password scheduling support")
    def test_latest_password_verification_when_timestamps_tie(self):
        schedule.configure_password("test archive password", 24, 2, **self.options)
        self._same_timestamp()

    def test_failure_to_stamp_never_publishes_or_rotates(self):
        schedule.configure(self.cert, 24, 1, **self.options)
        original = schedule.run_now(**self.options)
        listing = set(original.parent.iterdir())
        with patch.object(backup_check.os, "utime", side_effect=OSError), self.assertRaises(RuntimeError):
            schedule.run_now(**self.options)
        self.assertEqual(set(original.parent.iterdir()), listing)
        self.assertEqual(schedule.verify(**self.options)["sha256"], backup_check.expected(original))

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

    def test_rotation_only_deletes_verified_archives_of_the_selected_format(self):
        from vless import archives, backup_targets
        schedule.configure(self.cert, 24, 1, **self.options)
        first = schedule.run_now(**self.options)
        original = first.read_bytes()
        self.assertEqual(set(archives.managed_members(first)), {first, backup_check.receipt(first)})
        # A foreign file under the same prefix cannot postpone the next scheduled copy.
        wrong = first.with_suffix(".udrbak")
        wrong.write_bytes(original)
        wrong.chmod(0o600)
        self.assertEqual(schedule.status(**self.options)["copies"], 1)
        fake = first.with_name(first.name[:-16] + "feed00123456.cms")
        fake.write_bytes(b"not an archive")
        fake.chmod(0o600)
        backup_check.record(fake, hashlib.sha256(fake.read_bytes()).hexdigest())
        duplicate = first.with_name(first.name[:-16] + "112233445566.cms")
        os.link(first, duplicate)
        second = schedule.run_now(**self.options)
        self.assertTrue(first.exists() and duplicate.exists() and second.exists())
        duplicate.unlink()
        marker = backup_targets.marker(first)
        config.save(marker, {"unrelated": "keep"})
        schedule.run_now(**self.options)
        self.assertEqual(marker.read_bytes().strip().count(b"keep"), 1)
        self.assertTrue(first.exists() and wrong.exists() and fake.exists())
        self.assertFalse(second.exists())
        marker.unlink()
        schedule.run_now(**self.options)
        self.assertFalse(first.exists())
        self.assertTrue(wrong.exists() and fake.exists())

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
