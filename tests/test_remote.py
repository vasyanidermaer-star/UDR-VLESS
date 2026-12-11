"""Local tests for the VPS installer. Never call systemctl, SSH or UFW on the host."""
import fcntl
import json
import os
import platform
import shutil
import socket
import subprocess
import tempfile
import unittest
import uuid
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from vless import remote


SNI = "www.example.org"
ZIP = os.getenv("XRAY_ZIP")
ID = "11111111-2222-4333-8444-555555555555"
DATA = {"uuid": ID, "public_key": "K" * 43, "short_id": "1234abde1234abde"}


def proc(out=b"", code=0):
    return subprocess.CompletedProcess([], code, out, b"")


class Installer(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.base = self.tmp / "opt" / "udr-vless"
        self.service = self.tmp / remote.SERVICE
        self.lock = self.tmp / "lock"
        self.active = self.enabled = False
        self.calls = []
        self.dummy = self.tmp / "vendor"
        self.dummy.write_bytes(b"mock-core")
        items = dict(BASE=self.base, UNIT=self.service, LOCK=self.lock,
                     BUILDS={platform.machine(): ("zip", "", remote.digest(self.dummy))})
        stack.enter_context(patch.multiple(remote, **items))
        for key, stub in (("platform_check", lambda: None), ("system", self.system),
                          ("command", self.command), ("core", self.core),
                          ("ready", lambda port: None), ("available", lambda port: None),
                          ("firewall", lambda port: None)):
            stack.enter_context(patch.object(remote, key, stub))

    def system(self, *args, **kwargs):
        self.calls.append(args)
        cmd = args[0]
        if cmd == "show":
            return proc(b"not-found\n")
        if cmd == "is-active":
            return proc(code=int(not self.active))
        if cmd == "is-enabled":
            return proc(code=int(not self.enabled))
        if cmd in ("start", "stop"):
            self.active = cmd == "start"
        elif cmd in ("enable", "disable"):
            self.enabled = cmd == "enable"
        return proc()

    def command(self, *args, **kwargs):
        self.calls.append(args)
        if args[1] == "x25519":
            return proc(b"PrivateKey: " + b"X" * 43 + b"\nPassword (PublicKey): " + b"K" * 43 + b"\n")
        self.assertEqual(args[1:4], ("run", "-test", "-c"))
        self.assertTrue(Path(args[4]).is_file())
        return proc()

    def core(self, directory):
        dst = directory / "xray"
        shutil.copyfile(self.dummy, dst)
        dst.chmod(0o755)
        return dst

    def test_install_and_retry(self):
        reply = remote.install(443, SNI)
        self.assertEqual(set(reply), set(DATA))
        self.assertNotIn("X" * 43, json.dumps(reply))
        self.assertTrue(self.active and self.enabled)
        self.assertEqual(self.service.read_text(), remote.UNIT_TEXT)
        self.assertIn("DynamicUser=yes", remote.UNIT_TEXT)
        self.assertEqual((self.base / "xray").stat().st_mode & 0o777, 0o755)
        for name in ("server.json", "client.json"):
            self.assertEqual((self.base / name).stat().st_mode & 0o777, 0o600)
        saved = json.loads((self.base / "server.json").read_text())
        inbound = saved["inbounds"][0]
        self.assertEqual(inbound["settings"]["users"][0]["id"], reply["uuid"])
        self.assertEqual(inbound["settings"]["users"][0]["flow"], "xtls-rprx-vision")
        self.assertEqual(inbound["streamSettings"]["realitySettings"]["target"], SNI + ":443")
        self.assertEqual(remote.install(443, SNI), reply)
        self.assertEqual([x[0] for x in self.calls].count("start"), 1)
        self.assertNotIn("X" * 43, str(self.calls))
        self.active = False
        self.assertEqual(remote.install(443, SNI), reply)
        self.assertTrue(self.active)

    def test_invalid_arguments_before_network_or_commands(self):
        for port, name in ((0, SNI), (65536, SNI), (22, "127.0.0.1"), (443, "a;echo.me"),
                           (443, "a.example/path"), (443, "bad\n.ex"), (443, "a..example")):
            with self.assertRaisesRegex(remote.Failure, "ARGUMENTS"):
                remote.install(port, name)
        self.assertFalse(self.calls)

    def test_different_settings_or_modified_files_are_not_overwritten(self):
        remote.install(443, SNI)
        self.calls.clear()
        for port, name in ((444, SNI), (443, "other.example")):
            with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
                remote.install(port, name)
        self.service.write_text("foreign")
        with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
            remote.install(443, SNI)
        self.assertEqual(self.service.read_text(), "foreign")
        self.assertEqual(self.calls, [])

    def test_foreign_file_and_lock(self):
        with self.lock.open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(remote.Failure, "BUSY"):
                remote.install(443, SNI)
        self.service.symlink_to(self.tmp / "missing")
        with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
            remote.install(443, SNI)
        self.assertTrue(self.service.is_symlink())
        self.assertFalse(self.base.exists())

    def test_port_conflict_and_rollback_on_service_or_firewall_error(self):
        for fn, error in (("available", "PORT"), ("ready", "SERVICE"), ("firewall", "FIREWALL")):
            with patch.object(remote, fn, side_effect=remote.Failure(error)):
                with self.assertRaisesRegex(remote.Failure, error):
                    remote.install(443, SNI)
            self.assertFalse(self.active or self.enabled)
            self.assertFalse(self.base.exists() or self.service.exists())

    def test_existing_setup_remains_active_on_firewall_error(self):
        original = remote.install(443, SNI)
        with patch.object(remote, "firewall", side_effect=remote.Failure("FIREWALL")):
            with self.assertRaisesRegex(remote.Failure, "FIREWALL"):
                remote.install(443, SNI)
        self.assertTrue(self.active and self.enabled)
        self.assertEqual(remote.install(443, SNI), original)


class Core(unittest.TestCase):
    def test_bound_port_detected(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            with self.assertRaisesRegex(remote.Failure, "PORT"):
                remote.available(listener.getsockname()[1])

    def test_bad_zip_is_not_extracted(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                remote, "download", lambda path, name: path.write_bytes(b"bad")):
            with self.assertRaisesRegex(remote.Failure, "CHECKSUM"):
                remote.core(Path(tmp))
            self.assertFalse((Path(tmp) / "xray").exists())

    @patch("vless.remote.shutil.which", return_value="/usr/sbin/ufw")
    @patch("vless.remote.command")
    def test_ufw_only_when_enabled(self, command, _which):
        command.return_value = proc(b"Status: inactive\n")
        remote.firewall(8443)
        self.assertEqual(command.call_count, 1)
        command.return_value = proc(b"Status: active\n")
        remote.firewall(8443)
        command.assert_called_with("ufw", "allow", "8443/tcp", error="FIREWALL")

    @unittest.skipUnless(ZIP, "Set XRAY_ZIP to the matching official archive to exercise its binary.")
    def test_release_binary_and_config(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(
                remote, "download", lambda path, name: shutil.copyfile(ZIP, path)):
            client = remote.prepare(Path(tmp), 443, SNI)
            self.assertEqual(set(client), set(DATA))
            self.assertEqual(uuid.UUID(client["uuid"]).version, 4)
            self.assertEqual(len(client["short_id"]), 16)
            self.assertEqual(len(client["public_key"]), 43)
            self.assertNotIn("private", json.dumps(client).lower())


if __name__ == "__main__":
    unittest.main()
