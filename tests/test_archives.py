"""Catalogue ownership, authenticated downloads and round-trip restore on a blank fixture."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from vless import archives, backup, backup_check, backup_panel, backup_remote, backup_schedule, config, profile_control


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CMS required")
class Archives(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base, self.runtime = self.root / "installed", self.root / "run"
        self.base.mkdir()
        self.runtime.mkdir()
        self.options = dict(base=self.base, runtime=self.runtime)
        config.save(self.base / "config.json",dict(rail="wgclt1",table=178,mark="0x21640000/0x3ffe0000",wan="eth3"))
        self.cert, self.key = self.root / "pub.pem", self.root / "owner.pem"
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                        "-nodes","-days","1","-subj","/CN=archive-test","-keyout",str(self.key),"-out",str(self.cert)],
                       check=True,capture_output=True)
        self.pem = self.cert.read_text()
        self.once = dict(action="once",expected="off",confirm=True,recipient=self.pem,
                         fingerprint=backup_schedule._fingerprint(self.pem))

    def apply(self, **fields):
        return backup_panel.apply(fields, **self.options)

    def test_password_actions_require_an_explicit_separate_secret_and_never_schedule_it(self):
        from vless import backup_password
        args = dict(action="once-password", expected="off", confirm=True)
        for secret in (None, [], 123, "   too short   ", "a"*257, "x"*14+"\n", "\ud800"*12):
            with self.assertRaises(ValueError):
                self.apply(**args, passphrase=secret)
        phrase = "synthetic manual password"
        for override in (dict(confirm=False), dict(action="run"), dict(action="inspect-password"),
                         dict(recipient=self.pem)):
            with self.assertRaises(ValueError):
                self.apply(**dict(args, **override), passphrase=phrase)
        with patch.object(backup_password, "_crypto", side_effect=ValueError(backup_password.UNAVAILABLE)):
            self.assertFalse(self.apply(action="catalog", expected="off", page=0)["password_available"])
            with self.assertRaisesRegex(ValueError, "cryptography"):
                self.apply(**args, passphrase=phrase)
        self.assertFalse(self.apply(action="catalog", expected="off", page=0)["items"])
        self.assertIsNone(backup.download_type(b"plaintext"))
        self.assertIsNone(backup.download_type(backup_password.MAGIC))

    @unittest.skipUnless(importlib.util.find_spec("cryptography"), "optional password backup library")
    def test_manual_password_download_roundtrip_and_authenticated_inspection(self):
        phrase = "test only пароль архива"
        common = dict(expected="off", confirm=True)
        create = dict(common, action="once-password", passphrase=phrase)
        with patch.object(backup, "inspect_password", side_effect=ValueError("test")):
            with self.assertRaises(ValueError):
                self.apply(**create)
        folder = self.base / "backups" / "manual"
        self.assertFalse(list(folder.iterdir()))
        saved = self.apply(**create)
        path = folder / saved["name"]
        row, = self.apply(action="catalog", expected="off", page=0)["items"]
        self.assertEqual(row["inspected"]["files"], 1)
        self.assertTrue(row["manual"] and row["password_format"])
        self.assertFalse(row["waiting"])
        self.assertFalse(backup_remote._archives(folder))
        self.assertFalse(backup_schedule.settings(self.base))
        self.assertFalse(backup_check._read(path, 64).startswith(b"-----BEGIN"))
        self.assertEqual(0o600, path.stat().st_mode & 0o777)
        for file in folder.iterdir():
            self.assertNotIn(phrase.encode(), file.read_bytes())
        self.assertNotIn(phrase, str((saved, row)))
        self.assertEqual(self.apply(action="verify-file", expected="off", id=row["id"])["sha256"], saved["sha256"])
        archives._seen(path).unlink()
        check = dict(common, action="inspect-password", id=row["id"])
        with self.assertRaisesRegex(ValueError, "пароль"):
            self.apply(**check, passphrase="synthetic wrong password")
        self.assertFalse(archives._seen(path).exists())
        self.assertEqual(self.apply(**check, passphrase=phrase)["inspected"]["files"], 1)
        self.assertTrue(archives._seen(path).is_file())
        raw = self.apply(**common, action="download", id=row["id"])
        self.assertEqual(backup.download_type(raw), "application/octet-stream")
        self.assertEqual(hashlib.sha256(raw).hexdigest(),saved["sha256"])
        new = self.root / "download.udrbak"
        new.write_bytes(raw)
        clean = self.root / "clean"
        backup.unpack(new,clean,None,None,phrase,base=self.base)
        self.assertEqual((clean/"config.json").read_bytes(),(self.base/"config.json").read_bytes())
        self.assertTrue(self.apply(**common, action="delete-file", id=row["id"])["deleted"])
        self.assertFalse(list(folder.iterdir()))

    def test_create_inspect_download_and_unpack_via_real_socket(self):
        saved = self.apply(**self.once)
        self.assertFalse(backup_schedule.settings(self.base))
        self.assertFalse(backup_remote._archives(backup_schedule._directory(self.base)))
        page = self.apply(action="catalog", expected="off", page=0)
        self.assertEqual(len(page["items"]),1)
        row = page["items"][0]
        self.assertTrue(row["manual"])
        self.assertIsNone(row["inspected"])
        self.assertNotIn("PRIVATE", json.dumps(page))
        path = self.base / "backups" / "manual" / saved["name"]
        self.assertTrue(self.apply(action="verify-file",expected="off",id=row["id"])["verified"])
        self.assertEqual(archives.inspect(path,self.cert,self.key,base=self.base)["files"],1)
        self.assertEqual(self.apply(action="catalog",expected="off",page=0)["items"][0]["inspected"]["files"],1)
        stop, listening = threading.Event(), threading.Event()

        class ArchiveServer(profile_control.UnixStreamServer):
            def server_activate(self):
                # bind() creates the socket file before listen() accepts a
                # connection. Signal readiness only after the real listen().
                super().server_activate()
                listening.set()

        with patch.object(config, "BASE", self.base), patch.object(config, "RUN", self.runtime), \
                patch.object(profile_control, "UnixStreamServer", ArchiveServer):
            worker = threading.Thread(target=profile_control.serve,args=(stop,self.runtime),daemon=True)
            worker.start()
            try:
                self.assertTrue(listening.wait(2.5), "archive socket did not start listening")
                raw = profile_control.request("backup",dict(action="download",confirm=True,id=row["id"],expected="off"),
                                               runtime=self.runtime)
            finally:
                stop.set()
                worker.join(timeout=4)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),saved["sha256"])
        new = self.root / "download.cms"
        new.write_bytes(raw)
        destination = self.root / "clean"
        backup.unpack(new,destination,self.cert,self.key,base=self.base)
        self.assertEqual((destination / "config.json").read_bytes(),(self.base / "config.json").read_bytes())
        self.assertFalse((destination / "wan-fallback.json").exists())
        other = path.parent / "other.cms"
        other.write_bytes(b"untouched")
        self.assertTrue(self.apply(action="delete-file",confirm=True,expected="off",id=row["id"])["deleted"])
        self.assertFalse(path.exists())
        self.assertFalse(backup_check.receipt(path).exists())
        self.assertFalse(archives._seen(path).exists())
        self.assertEqual(other.read_bytes(),b"untouched")

    def test_changed_files_queue_receipt_and_symlink(self):
        backup_schedule.configure(self.cert,1,2,**self.options)
        src = backup_schedule.run_now(**self.options)
        expected = backup_schedule.revision(backup_schedule.settings(self.base))
        page = self.apply(action="catalog",expected=expected,page=0)
        row = page["items"][0]
        fields = dict(action="delete-file",expected=expected,id=row["id"],confirm=True)
        with patch.object(backup_remote,"pending_names",return_value={src.name}):
            with self.assertRaisesRegex(ValueError,"очереди"):
                self.apply(**fields)
        other = self.root / "preserve"
        src.rename(other)
        src.symlink_to(other)
        for action in ("delete-file","download"):
            with self.assertRaises(ValueError):
                self.apply(**dict(fields,action=action))
        self.assertTrue(other.is_file())
        src.unlink()
        src.write_bytes(other.read_bytes())
        with self.assertRaises(ValueError):
            self.apply(**fields)
        backup_check.receipt(src).write_bytes(b"0"*64+b"\n")
        updated = self.apply(action="catalog",expected=expected,page=0)["items"][0]
        with self.assertRaises(ValueError):
            self.apply(**dict(fields,id=updated["id"]))
        self.assertTrue(src.exists())

    def test_no_private_key_input_and_sftp_is_pinned_and_revision_bound(self):
        for extra in (dict(recipient=self.pem+self.key.read_text()),dict(confirm=1),dict(key=str(self.key)),
                      dict(fingerprint="0"*64),dict(expected="0"*64)):
            with self.assertRaises(ValueError):
                self.apply(**dict(self.once,**extra))
        fields = dict(action="sftp-set",expected="off",target="off",confirm=True,ip="192.0.2.10",user="backup",
                      port=22,directory="/incoming",fingerprint="SHA256:"+"a"*43)
        with patch.object(backup_remote,"configure") as apply:
            for change in (dict(directory="/tmp/../other"),dict(password="test"), dict(port=True),
                           dict(fingerprint="auto"),dict(target="0"*64),dict(user="a\nls")):
                with self.assertRaises(ValueError):
                    self.apply(**dict(fields,**change))
            apply.assert_not_called()
            self.assertTrue(self.apply(**fields)["ok"])
            apply.assert_called_once_with("192.0.2.10",22,"backup","/incoming",fields["fingerprint"],
                                          base=self.base,expected="off")
