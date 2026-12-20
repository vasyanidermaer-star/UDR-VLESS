import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from vless import backup, backup_password, config, upgrade

ROUTE = {"rail": "wgclt1", "table": 178, "mark": "0x21640000/0x3ffe0000", "wan": "eth3"}
UUID = "12345678-1234-1234-1234-123456789abc"


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CMS required")
class BackupTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        runtime = patch.object(config, "RUN", self.root)
        runtime.start()
        self.addCleanup(runtime.stop)
        self.base = self.root / "installed"
        self.base.mkdir()
        self.config = dict(ROUTE, main=f"vless://{UUID}@192.0.2.10:443?security=tls&type=tcp&sni=server.example",
                           backup=f"vless://{UUID}@192.0.2.11:443?security=tls&type=tcp&sni=server.example",
                           ips=["192.0.2.10", "192.0.2.11"])
        config.save(self.base / "config.json", self.config)
        (self.base / "ssh").mkdir()
        (self.base / "ssh" / "id_ed25519").write_bytes(b"synthetic-test-secret")
        xray = os.getenv("XRAY_BIN")
        if xray:
            (self.base / "xray").symlink_to(Path(xray).resolve())
        else:
            fake = patch("vless.config.check")
            fake.start()
            self.addCleanup(fake.stop)
        self.cert, self.key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-days", "1",
                        "-passout", "pass:unit-test-only", "-subj", "/CN=udr-backup-test",
                        "-keyout", str(self.key), "-out", str(self.cert)], check=True, capture_output=True)
        self.archive = self.root / "state.cms"

    def test_roundtrip_exclusive_and_authenticated(self):
        backup.export(self.archive, self.cert, base=self.base)
        cipher = self.archive.read_bytes()
        self.assertNotIn(b"synthetic-test-secret", cipher)
        self.assertEqual(self.archive.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(ValueError):
            backup.export(self.archive, self.cert, base=self.base)
        self.assertEqual(self.archive.read_bytes(), cipher)
        result = backup.inspect(self.archive, self.cert, self.key, "unit-test-only", self.base)
        self.assertEqual(result, {"files": 2, "profiles": 0, "panel": False})
        dest = self.root / "restored"
        backup.unpack(self.archive, dest, self.cert, self.key, "unit-test-only", self.base)
        self.assertEqual(upgrade.signature(dest), upgrade.signature(self.base))
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((dest / "ssh" / "id_ed25519").stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            backup.unpack(self.archive, dest, self.cert, self.key, "unit-test-only", self.base)
        with self.assertRaises(ValueError):
            backup.inspect(self.archive, self.cert, self.key, "wrong-test-pass", self.base)
        self.archive.write_bytes(cipher[:-1] + bytes([cipher[-1] ^ 1]))
        with self.assertRaises(ValueError):
            backup.inspect(self.archive, self.cert, self.key, "unit-test-only", self.base)
        weak = subprocess.check_output(["openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc",
                                        "-outform", "DER", "-recip", str(self.cert)], input=b"not accepted")
        self.archive.write_bytes(weak)
        with self.assertRaises(ValueError):
            backup.inspect(self.archive, self.cert, self.key, "unit-test-only", self.base)

    @unittest.skipUnless(backup_password.available(), "password archive support")
    def test_manual_password_only_is_authenticated_and_not_a_scheduled_cms(self):
        destination = self.root / "manual.udrbak"
        phrase = "Фраза для копии № 1"
        with self.assertRaises(ValueError):
            backup.export(destination, self.cert, self.base, password=phrase)
        with self.assertRaises(ValueError):
            backup.export(destination, None, self.base, password=phrase, verify=True)
        for invalid in ("short", " " * 22, "x" * 257, "x" * 22 + "\n"):
            with self.assertRaises(ValueError):
                backup.export(destination, None, self.base, password=invalid)
            self.assertFalse(destination.exists())
        backup.export(destination, None, self.base, password=phrase)
        sealed = destination.read_bytes()
        self.assertTrue(sealed.startswith(backup_password.MAGIC))
        self.assertEqual(destination.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(phrase.encode(), sealed)
        self.assertNotIn(b"synthetic-test-secret", sealed)
        self.assertNotIn(phrase.encode(), b"".join(p.read_bytes() for p in self.base.rglob("*")
                                                   if p.is_file() and not p.is_symlink()))
        with self.assertRaises(ValueError):
            backup.inspect(destination, self.cert, self.key, phrase, self.base)
        with self.assertRaisesRegex(ValueError, "повреждён"):
            backup.inspect(destination, None, None, "incorrect demo password", self.base)
        work = self.root / "restored"
        backup.unpack(destination, work, None, None, phrase, self.base)
        self.assertEqual(upgrade.signature(work), upgrade.signature(self.base))
        with patch.object(backup, "_restore_state", return_value="verified") as restore:
            self.assertEqual(backup.restore(destination, None, None, phrase, self.base), "verified")
            for position in (0, len(backup_password.MAGIC), len(sealed) - 1):
                bad = bytearray(sealed)
                bad[position] ^= 1
                destination.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, "повреждён"):
                    backup.restore(destination, None, None, phrase, self.base)
            restore.assert_called_once()

    def test_password_cli_never_takes_a_secret_in_argv_and_requires_confirmation(self):
        import ctl
        parser = ctl.argument_parser()
        args = parser.parse_args(["backup", "export", str(self.archive), "--password"])
        self.assertTrue(args.archive_password)
        with patch.object(backup_password, "_crypto", side_effect=ValueError("not installed")), \
                patch.object(ctl, "secret") as secret, self.assertRaisesRegex(ValueError, "not installed"):
            ctl.dispatch(args)
        secret.assert_not_called()
        with patch.object(backup_password, "_crypto"), patch.object(ctl, "secret", side_effect=["one", "two"]), \
                self.assertRaisesRegex(ValueError, "не совпадают"):
            ctl.dispatch(args)
        self.assertFalse(self.archive.exists())
        with self.assertRaisesRegex(ValueError, "ключ"):
            ctl.dispatch(parser.parse_args(["backup", "inspect", "file.udrbak", "--key", "secret", "--password"]))
        with self.assertRaisesRegex(ValueError, "ключ"):
            ctl.dispatch(parser.parse_args(["backup", "inspect", "file.cms", "--recipient", "public.crt"]))
        for invalid in (["--password", "cleartext"], ["--password=cleartext"], ["--recipient", "file.crt", "--password"]):
            with patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
                parser.parse_args(["backup", "schedule", "set", *invalid])
        request = parser.parse_args(["backup", "schedule", "set", "--password", "--hours", "18"])
        with patch.object(backup_password, "_crypto"), patch.object(backup_password, "_exchange", side_effect=ValueError("X25519")), \
                patch.object(ctl, "secret") as secret, self.assertRaisesRegex(ValueError, "X25519"):
            ctl.dispatch(request)
        secret.assert_not_called()
        with patch.object(backup_password, "_crypto"), patch.object(backup_password, "_exchange"), \
                patch.object(ctl.backup_schedule, "configure_password") as save:
            with patch.object(ctl, "secret", side_effect=["one", "two"]), self.assertRaisesRegex(ValueError, "не совпадают"):
                ctl.dispatch(request)
            save.assert_not_called()
            with patch.object(ctl, "secret", return_value="strong test password") as read:
                ctl.dispatch(request)
            self.assertEqual(read.call_count, 2)
            save.assert_called_once_with("strong test password", 18, 7)
        remote = parser.parse_args(["backup", "remote", "restore", "file.udrbak", "--password"])
        self.assertTrue(remote.archive_password)
        self.assertIsNone(remote.recipient)
        self.assertIsNone(remote.key)

    def test_archive_rejects_outside_and_special_entries(self):
        for name, kind in (("../outside", tarfile.REGTYPE), ("ssh/key", tarfile.SYMTYPE),
                           ("config.json", tarfile.FIFOTYPE)):
            with self.subTest(name=name, kind=kind):
                artifact = io.BytesIO()
                with tarfile.open(fileobj=artifact, mode="w") as archive:
                    marker = tarfile.TarInfo(backup.MAGIC_NAME)
                    marker.size = len(backup.MAGIC)
                    archive.addfile(marker, io.BytesIO(backup.MAGIC))
                    member = tarfile.TarInfo(name)
                    member.type = kind
                    archive.addfile(member)
                with self.assertRaises(ValueError):
                    backup._extract(artifact.getvalue(), self.root)
                self.assertFalse((self.root / "config.json").exists())

    def test_restore_replaces_only_managed_state_and_rolls_back(self):
        from vless import integrations
        from vless import web_sessions
        session_file = web_sessions.path(self.base)
        session_file.parent.mkdir(mode=0o700, exist_ok=True)
        session_file.write_text("test data")
        old_token = integrations.issue("client", "control", 7, self.base)
        config.save(self.base / "config.json", dict(self.config, recover=120))
        backup.export(self.archive, self.cert, base=self.base)
        config.save(self.base / "config.json", dict(self.config, recover=60))
        integrations.revoke("client", self.base)
        current = integrations.issue("client", "read", 7, self.base)
        unrelated = self.base / "separate-service.conf"
        unrelated.write_bytes(b"untouched")
        original = upgrade.signature(self.base)
        with patch("vless.pbr.detect", return_value=ROUTE), \
                patch("vless.upgrade.service_state", return_value="active"), \
                patch("vless.upgrade.service") as service, \
                patch("vless.backup._wait_restored", side_effect=RuntimeError("test failed")):
            with self.assertRaises(RuntimeError):
                backup.restore(self.archive, self.cert, self.key, "unit-test-only", self.base)
            self.assertEqual(upgrade.signature(self.base), original)
            self.assertEqual(service.call_args.args, ("start", "udr-vless-web"))
            self.assertFalse(session_file.exists())
        with patch("vless.pbr.detect", return_value=ROUTE), \
                patch("vless.upgrade.service_state", return_value="active"), \
                patch("vless.upgrade.service"), patch("vless.backup._wait_restored"):
            rollback = backup.restore(self.archive, self.cert, self.key, "unit-test-only", self.base)
        self.assertEqual(upgrade.signature(rollback), original)
        self.assertEqual(config.read(self.base / "config.json")["recover"], 120)
        self.assertEqual(unrelated.read_bytes(), b"untouched")
        self.assertIsNone(integrations.scope(["Bearer " + old_token], self.base))
        self.assertEqual(integrations.scope(["Bearer " + current], self.base), "read")

    def test_restore_refuses_different_bindings_before_stopping(self):
        backup.export(self.archive, self.cert, base=self.base)
        config.save(self.base / "config.json", dict(self.config, table=180))
        with patch("vless.upgrade.service") as service:
            with self.assertRaises(ValueError):
                backup.restore(self.archive, self.cert, self.key, "unit-test-only", self.base)
            service.assert_not_called()
        self.assertEqual(config.read(self.base / "config.json")["table"], 180)

    def test_restore_keeps_the_key_for_the_current_sftp_destination(self):
        key = self.base / "ssh" / config.BACKUP_SFTP_KEY
        key.write_bytes(b"old-sftp-key")
        backup.export(self.archive, self.cert, base=self.base)
        key.write_bytes(b"current-sftp-key")
        plan = {"destination": "local"}
        config.save(self.base / config.BACKUP_REMOTE, plan)
        with patch("vless.pbr.detect", return_value=ROUTE), \
                patch("vless.upgrade.service_state", return_value="inactive"):
            before = backup.restore(self.archive, self.cert, self.key, "unit-test-only", self.base)
        self.assertEqual(key.read_bytes(), b"current-sftp-key")
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        self.assertEqual(config.read(self.base / config.BACKUP_REMOTE), plan)
        self.assertEqual((before / "ssh" / key.name).read_bytes(), b"current-sftp-key")
