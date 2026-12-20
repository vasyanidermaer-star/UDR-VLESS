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

from vless import backup, backup_remote as remote, backup_rotation as rotation, backup_schedule as schedule, backup_targets as targets, config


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

    def test_sftp_readback_precedes_publication_and_retries_only_verified_content(self):
        path = schedule.run_now(**self.options)
        data = path.read_bytes()
        final = "udr-" + hashlib.sha256(data).hexdigest() + ".cms"
        calls = []

        def exchange(command, work, lines):
            calls.append(lines)
            for line in lines:
                if line.startswith("get "):
                    self.assertIn(f"--fsize={len(data)}:{len(data)}", command)
                    local = Path(line.split(" ", 2)[2].strip('"'))
                    local.write_bytes(data if len(calls) != bad_read else data[:-1] + bytes([data[-1] ^ 1]))
            if lines[1].startswith("ln ") and existing:
                return 1, b""
            return 0, b""

        with patch.object(remote, "_batch", side_effect=exchange):
            for existing, bad_read in [(False, 1), (False, None), (True, None), (True, 3)]:
                with self.subTest(existing=existing, bad_read=bad_read):
                    calls.clear()
                    if bad_read:
                        with self.assertRaises(ValueError):
                            remote._send(path, self.plan, self.base / "unused")
                    else:
                        self.assertEqual(remote._send(path, self.plan, self.base / "unused"), final)
                    self.assertIn("get ." + final, calls[0][-1])
                    if bad_read == 1:
                        self.assertFalse(any(row[1].startswith("ln ") for row in calls))
                        self.assertTrue(calls[1][1].startswith("-rm ."))
                    else:
                        self.assertTrue(calls[1][1].endswith(" " + final))
                    if existing:
                        self.assertTrue(calls[2][-1].startswith("get " + final))

    @unittest.skipUnless(Path("/usr/lib/openssh/sftp-server").is_file() and shutil.which("sftp")
                         and shutil.which("prlimit"), "OpenSSH SFTP components required")
    def test_real_openssh_file_roundtrip_without_network_or_credentials(self):
        path = schedule.run_now(**self.options)
        plan = dict(self.plan, directory=str(self.base / "incoming"))
        target = Path(plan["directory"])
        target.mkdir()
        args = ["sftp", "-q", "-f", "-D", "/usr/lib/openssh/sftp-server", "-b", "-"]
        with patch.object(remote, "_command", return_value=args):
            final = remote._send(path, plan, self.base / "unused")
            self.assertEqual((target / final).read_bytes(), path.read_bytes())
            self.assertEqual(remote._send(path, plan, self.base / "unused"), final)
            self.assertEqual([p.name for p in target.iterdir()], [final])
            (target / final).write_bytes(b"existing file")
            with self.assertRaises(ValueError):
                remote._send(path, plan, self.base / "unused")
            self.assertEqual((target / final).read_bytes(), b"existing file")

    @unittest.skipUnless(Path("/usr/lib/openssh/sftp-server").is_file() and shutil.which("sftp")
                         and shutil.which("prlimit"), "OpenSSH SFTP components required")
    def test_scheduled_password_survives_sftp_verification_rotation_and_restore(self):
        from vless import backup_password
        if not backup_password.schedule_available():
            self.skipTest("password scheduling support")
        password = "scheduled offsite sample"
        schedule.configure_password(password, 1, 2, **self.options)
        target = self.base / "incoming"
        target.mkdir()
        config.save(self.base / remote.PLAN, dict(self.plan, directory=str(target)))
        args = ["sftp", "-q", "-f", "-D", "/usr/lib/openssh/sftp-server", "-b", "-"]
        rotation.configure(1, True, self.base)
        with patch.object(remote, "_command", return_value=args), \
                patch.object(remote, "_identity", return_value=self.base / "unused"):
            for _ in range(2):
                source = schedule.run_now(**self.options)
                name = remote.sync(**self.options)
                self.assertEqual(name, "udr-" + hashlib.sha256(source.read_bytes()).hexdigest() + ".udrbak")
                self.assertEqual((target / name).read_bytes(), source.read_bytes())
            self.assertEqual(remote.list_archives(base=self.base), [name])
            self.assertEqual(remote.status(**self.options)["rotation"]["managed"], 1)
            with patch.object(backup, "restore", side_effect=backup.inspect):
                summary = remote.restore(name, None, None, password, base=self.base)
                self.assertEqual(summary["files"], 2)
                with self.assertRaises(ValueError):
                    remote.restore(name, None, None, "wrong passphrase", base=self.base)
                (target / name).write_bytes(b"modified")
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    remote.restore(name, None, None, password, base=self.base)

    def test_retention_rejects_bad_limits_and_unconfirmed_changes(self):
        for limit in (True, -1, 91, "7"):
            with self.assertRaises(ValueError):
                rotation.configure(limit, True, self.base)
        with self.assertRaises(ValueError):
            rotation.configure(2, False, self.base)
        self.assertFalse(remote.status(**self.options)["rotation"]["enabled"])
        rotation.configure(2, True, self.base)
        self.assertEqual(remote.status(**self.options)["rotation"], {"enabled": True, "keep": 2, "managed": 0})
        directory = schedule._directory(self.base)
        auth = targets.grant(directory, targets.SFTP)
        config.save(directory / rotation.LEDGER, {"grant": auth["id"], "files": ["../untouched.cms"]})
        with patch.object(remote, "_batch") as send, self.assertRaises(ValueError):
            rotation.prune(directory, self.plan, "unused", auth)
        send.assert_not_called()
        rotation.configure(0, False, self.base)
        self.assertFalse(remote.status(**self.options)["rotation"]["enabled"])

    @unittest.skipUnless(Path("/usr/lib/openssh/sftp-server").is_file() and shutil.which("sftp")
                         and shutil.which("prlimit"), "OpenSSH SFTP components required")
    def test_rotation_never_adopts_legacy_existing_or_modified_remote_data(self):
        target = self.base / "incoming"
        target.mkdir()
        config.save(self.base / remote.PLAN, dict(self.plan, directory=str(target)))
        cmd = ["sftp", "-q", "-f", "-D", "/usr/lib/openssh/sftp-server", "-b", "-"]
        other = target / ("udr-" + "0" * 64 + ".cms")
        other.write_bytes(b"untouched")
        schedule.run_now(**self.options)
        rotation.configure(1, True, self.base)
        with patch.object(remote, "_command", return_value=cmd), \
                patch.object(remote, "_identity", return_value=self.base / "unused"):
            old = target / remote.sync(**self.options)
            self.assertEqual(remote.status(**self.options)["rotation"]["managed"], 0)
            preexisting = schedule.run_now(**self.options)
            name = "udr-" + hashlib.sha256(preexisting.read_bytes()).hexdigest() + ".cms"
            (target / name).write_bytes(preexisting.read_bytes())
            self.assertEqual(remote.sync(**self.options), name)
            self.assertEqual(remote.status(**self.options)["rotation"]["managed"], 0)
            schedule.run_now(**self.options)
            first = target / remote.sync(**self.options)
            self.assertEqual(remote.status(**self.options)["rotation"]["managed"], 1)
            original = first.read_bytes()
            first.write_bytes(b"replaced")
            schedule.run_now(**self.options)
            with self.assertRaisesRegex(ValueError, "изменилось"):
                remote.sync(**self.options)
            self.assertEqual(first.read_bytes(), b"replaced")
            self.assertEqual(remote.status(**self.options)["rotation"]["managed"], 2)
            self.assertEqual(remote.status(**self.options)["pending"], 0)
            first.write_bytes(original)
            newest, = set(target.iterdir()) - {other, first, old, target / name}
            recent = newest.read_bytes()
            newest.write_bytes(b"damaged latest")
            with self.assertRaisesRegex(ValueError, "изменилось"):
                remote.sync(**self.options)
            self.assertTrue(first.exists())
            newest.write_bytes(recent)
            remote.sync(**self.options)
            self.assertFalse(first.exists())
            self.assertEqual(remote.status(**self.options)["rotation"]["managed"], 1)
            self.assertIsNone(remote.status(**self.options)["last_error"])
            schedule.run_now(**self.options)
            last = target / remote.sync(**self.options)
            self.assertEqual(set(target.iterdir()), {old, target / name, other, last})
            self.assertEqual(other.read_bytes(), b"untouched")
            schedule.disable(**self.options)
            self.assertFalse(remote.status(**self.options)["rotation"]["enabled"])
            self.assertTrue(last.exists())

    def test_rejects_unpinned_key_and_unsafe_directory(self):
        fingerprint = self.plan["fingerprint"]
        other = "Q" if fingerprint.endswith("A") else "A"
        for field, invalid in (("directory", "/incoming/../other"), ("directory", "/incoming\nput"),
                               ("fingerprint", fingerprint[:-1] + other)):
            with self.subTest(field=field):
                config.save(self.base / remote.PLAN, dict(self.plan, **{field: invalid}))
                with self.assertRaises(ValueError):
                    remote.settings(self.base)

    def test_list_filters_partial_and_unrelated_paths(self):
        first = "udr-" + "0" * 64 + ".cms"
        second = "udr-" + "b" * 64 + ".cms"
        listing = f"sftp> ls -1\n{second}\n.{second}.part\nother/{first}\n{first}\n{second}\n"
        with patch.object(remote, "_identity", return_value=self.base / "unused"), \
                patch.object(remote, "_batch", return_value=(0, listing.encode())) as batch:
            self.assertEqual(remote.list_archives(base=self.base), [first, second])
        self.assertEqual(batch.call_args.args[2], ["cd /incoming", "ls -1"])
        self.assertIn("-oStrictHostKeyChecking=yes", batch.call_args.args[0])

    def test_restore_checks_transfer_and_digest_before_applying(self):
        cipher = schedule.run_now(**self.options).read_bytes()
        name = "udr-" + hashlib.sha256(cipher).hexdigest() + ".cms"
        cert, key = self.base / "cert.pem", self.base / "key.pem"

        def apply(archive, recipient, identity, passphrase, base):
            self.assertEqual(archive.read_bytes(), cipher)
            self.assertEqual((recipient, identity, passphrase, base), (cert, key, "secret", self.base))
            with backup._lock(base / "install.lock", remote.fcntl.LOCK_EX):
                return archive

        for result, payload in ((0, cipher), (0, b"tampered"), (1, cipher), (255, cipher)):
            with self.subTest(result=result, valid_payload=payload == cipher):
                def transfer(command, work, lines):
                    self.assertIn(f"--fsize={backup.MAX_ARCHIVE + 16384}:{backup.MAX_ARCHIVE + 16384}", command)
                    self.assertEqual(lines, ["cd /incoming", f"get {name} {remote._sftp_quote(work / 'incoming.cms')}"])
                    (work / "incoming.cms").write_bytes(payload)
                    return result, b""

                with patch.object(remote, "_identity", return_value=self.base / "unused"), \
                        patch.object(remote, "_batch", side_effect=transfer) as batch, \
                        patch.object(backup, "restore", side_effect=apply) as restore:
                    with self.assertRaises(ValueError):
                        remote.restore("../" + name, cert, key, base=self.base)
                    batch.assert_not_called()
                    if result or payload != cipher:
                        with self.assertRaises(ValueError):
                            remote.restore(name, cert, key, "secret", base=self.base)
                        restore.assert_not_called()
                    else:
                        temporary_archive = remote.restore(name, cert, key, "secret", base=self.base)
                        restore.assert_called_once()
                        self.assertFalse(temporary_archive.exists())
