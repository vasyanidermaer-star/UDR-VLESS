import base64
import hashlib
import io
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from vless import backup, backup_remote as remote, backup_schedule as schedule, config


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CMS required")
class OffsiteBackup(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)
        self.runtime = self.base / "run"
        self.runtime.mkdir()
        self.options = {"base": self.base, "runtime": self.runtime}
        config.save(self.base / "config.json",
                    {"rail": "wgclt1", "table": 178, "mark": "0x21640000/0x3ffe0000", "wan": "eth3"})
        cert, key = self.base / "cert.pem", self.base / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=udr-offsite-test", "-keyout", str(key), "-out", str(cert)],
                       capture_output=True, check=True)
        schedule.configure(cert, 24, 1, **self.options)
        kind = b"ssh-ed25519"
        public = len(kind).to_bytes(4, "big") + kind + (32).to_bytes(4, "big") + b"\x01" * 32
        token = base64.b64encode(hashlib.sha256(public).digest()).decode().rstrip("=")
        record = "127.0.0.1 ssh-ed25519 " + base64.b64encode(public).decode()
        self.plan = {"ip": "127.0.0.1", "port": 22, "user": "backup", "directory": "/incoming",
                     "fingerprint": "SHA256:" + token, "record": record}
        config.save(self.base / remote.PLAN, self.plan)

    def test_queue_keeps_unconfirmed_and_rotates_after_confirmation(self):
        first = schedule.run_now(**self.options)
        with self.assertRaises(ValueError):
            schedule.run_now(**self.options)
        self.assertTrue(first.exists())
        with patch("vless.backup_remote._identity", return_value=self.base / "unused"), \
                patch("vless.backup_remote._send", side_effect=ValueError("test transfer failure")):
            with self.assertRaises(ValueError):
                remote.sync(**self.options)
        self.assertEqual(remote.status(**self.options)["pending"], 1)
        self.assertTrue(first.exists())
        with patch("vless.backup_remote._identity", return_value=self.base / "unused"), \
                patch("vless.backup_remote._send", return_value="verified.cms") as send:
            self.assertEqual(remote.sync(**self.options), "verified.cms")
            self.assertIsNone(remote.sync(**self.options))
        send.assert_called_once()
        second = schedule.run_now(**self.options)
        self.assertFalse(first.exists())
        self.assertTrue(second.is_file())
        self.assertEqual(remote.status(**self.options)["pending"], 1)

    def test_portable_archive_omits_offsite_destination_and_rejects_plaintext(self):
        with tarfile.open(fileobj=io.BytesIO(backup._tar(self.base)), mode="r:") as archive:
            self.assertNotIn(remote.PLAN, archive.getnames())
        plain = self.base / "plain.txt"
        plain.write_text("test plaintext")
        with patch("vless.backup_remote._batch") as transport:
            with self.assertRaises(ValueError):
                remote._send(plain, self.plan, self.base / "unused")
            transport.assert_not_called()

    def test_rejects_unpinned_key_and_unsafe_directory(self):
        fingerprint = self.plan["fingerprint"]
        other = "Q" if fingerprint.endswith("A") else "A"
        for field, invalid in (("directory", "/incoming/../other"), ("directory", "/incoming\nput"),
                               ("fingerprint", fingerprint[:-1] + other)):
            with self.subTest(field=field):
                config.save(self.base / remote.PLAN, dict(self.plan, **{field: invalid}))
                with self.assertRaises(ValueError):
                    remote.settings(self.base)
