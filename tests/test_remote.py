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
        self.available = self.tmp / "tcp_available_congestion_control"
        self.allowed = self.tmp / "tcp_allowed_congestion_control"
        self.available.write_text("reno cubic bbr\n")
        self.allowed.write_text("reno bbr\n")
        self.active = self.enabled = False
        self.calls = []
        self.dummy = self.tmp / "vendor"
        self.dummy.write_bytes(b"mock-core")
        items = dict(BASE=self.base, UNIT=self.service, LOCK=self.lock, TCP_SETTINGS=self.tmp,
                     TRIAL=self.tmp / 'run' / '95-udr-vless-trial.conf',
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
        if cmd == "show" and "DropInPaths" in args:
            return proc()
        if cmd == "stop" and args[-1].endswith(".timer"):
            return proc()
        if cmd == "show":
            return proc(b"not-found\n")
        if cmd == "is-active":
            return proc(code=int(not self.active))
        if cmd == "is-enabled":
            return proc(code=int(not self.enabled))
        if cmd in ("start", "restart", "stop"):
            self.active = cmd != "stop"
        elif cmd in ("enable", "disable"):
            self.enabled = cmd == "enable"
        return proc()

    def command(self, *args, **kwargs):
        self.calls.append(args)
        if args[0] == "systemd-run":
            return proc()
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

    def _trial(self, operation, client, token="a" * 32):
        return remote.maintain(operation, token, remote.credential_hash(client), 443, SNI)

    def test_trial_rotation_commit_cancel_and_structural_safety(self):
        old = remote.install(443, SNI, logs=True, bbr=True)
        token = "a" * 32
        initial = {p.name: p.read_bytes() for p in self.base.iterdir()}
        with self.assertRaisesRegex(remote.Failure, "CURRENT"):
            self._trial("update", old)
        with self.assertRaisesRegex(remote.Failure, "BINDING"):
            self._trial("rotate", DATA)
        with self.assertRaisesRegex(remote.Failure, "ARGUMENTS"):
            self._trial("rotate", old, "../path")
        (self.base / "foreign").write_text("untouched")
        with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
            self._trial("rotate", old)
        (self.base / "foreign").unlink()
        next_client = self._trial("rotate", old)["trial"]
        self.assertNotEqual(next_client["uuid"], old["uuid"])
        self.assertNotEqual(next_client["short_id"], old["short_id"])
        self.assertEqual({p.name: p.read_bytes() for p in self.base.iterdir()}, initial)
        self.assertEqual(remote._trial_id(), token)
        with self.assertRaisesRegex(remote.Failure, "BUSY"):
            self._trial("cancel", old, "b" * 32)
        with self.assertRaisesRegex(remote.Failure, "BUSY"):
            remote.install(443, SNI)
        with self.assertRaisesRegex(remote.Failure, "BINDING"):
            self._trial("confirm", old)
        self.assertEqual(self._trial("cancel", old)["installed"]["credential"], remote.credential_hash(old))
        self.assertEqual(remote._trial_id(), "")
        self.assertFalse(remote._stage(token).exists())
        self.assertEqual({p.name: p.read_bytes() for p in self.base.iterdir()}, initial)
        with self.assertRaisesRegex(remote.Failure, "STALE"):
            self._trial("confirm", next_client)
        next_client = self._trial("rotate", old)["trial"]
        self.assertEqual(self._trial("confirm", next_client)["installed"]["credential"], remote.credential_hash(next_client))
        self.assertEqual(remote.existing(443, SNI, True, True), (next_client, None))
        self.assertFalse(remote.TRIAL.exists())
        self.assertFalse(remote._stage(token).exists())
        # A retry after a lost SSH acknowledgement must identify the committed server.
        self.assertEqual(self._trial("cancel", old)["installed"]["credential"], remote.credential_hash(next_client))

    def test_trial_prior_binary_can_be_updated_but_unknown_is_rejected(self):
        old = remote.install(443, SNI)
        exe = self.base / "xray"
        exe.write_bytes(b"previous")
        with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
            self._trial("update", old)
        with patch.dict(remote.PREVIOUS, {platform.machine(): remote.digest(exe)}):
            self.assertEqual(self._trial("update", old)["trial"], old)
            self.assertEqual(exe.read_bytes(), b"previous")
            self._trial("confirm", old)
        self.assertEqual(exe.read_bytes(), self.dummy.read_bytes())
        self.assertEqual(remote.existing(443, SNI)[0], old)

    def test_trial_cannot_overwrite_concurrent_server_configuration(self):
        old = remote.install(443, SNI)
        candidate = self._trial("rotate", old)["trial"]
        current = self.base / "server.json"
        current.write_text(current.read_text() + " ")
        with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
            self._trial("confirm", candidate)
        self._trial("cancel", old)
        self.assertTrue(current.read_text().endswith(" "))

    def test_trial_rejects_changes_without_rollback_guard(self):
        old = remote.install(443, SNI)
        with patch.object(remote, "_arm", side_effect=remote.Failure("WATCHDOG")):
            with self.assertRaisesRegex(remote.Failure, "WATCHDOG"):
                self._trial("rotate", old)
        self.assertEqual(remote.existing(443, SNI)[0], old)
        self.assertFalse(remote.TRIAL.exists())
        self.assertFalse(remote._stage("a" * 32).exists())

    def test_failed_activation_and_commit_restore_prior_service(self):
        old = remote.install(443, SNI)
        for action in ("rotate", "confirm"):
            current = self._trial("rotate", old)["trial"] if action == "confirm" else old
            with patch.object(remote, "ready", side_effect=[None, remote.Failure("SERVICE"), None]):
                with self.assertRaisesRegex(remote.Failure, "SERVICE"):
                    self._trial(action, current)
            self.assertFalse(remote.TRIAL.exists())
            self.assertEqual(remote.existing(443, SNI)[0], old)
            self.assertTrue(self.active)
            self._trial("cancel", old)

    def test_watchdog_recovers_without_router_and_preserves_unrelated_paths(self):
        old = remote.install(443, SNI)
        self._trial("rotate", old)
        args = next(call for call in self.calls if call[0] == "systemd-run")
        self.assertNotIn(old["uuid"], str(args))
        self.assertIn("--on-active=300s", args)
        command = list(args[args.index("/usr/bin/python3"):])
        # Execute the real watchdog with a no-op stand-in for systemd.
        command[3] = command[3].replace("/usr/bin/systemctl", "/bin/true")
        stale = list(command)
        stale[4] = "b" * 32
        subprocess.run(stale, check=True, timeout=5)
        self.assertTrue(remote.TRIAL.exists())
        # Simulate SSH being killed just after removing the override.
        remote.TRIAL.unlink()
        subprocess.run(command, check=True, timeout=5)
        self.assertFalse(remote.TRIAL.exists())
        self.assertFalse(remote._stage("a" * 32).exists())
        self.assertEqual(remote.existing(443, SNI)[0], old)

    def test_audit_has_no_side_effects_or_credentials(self):
        client = remote.install(443, SNI)
        self.calls.clear()
        before = {p.name: p.read_bytes() for p in self.base.iterdir() if p.is_file()}
        with patch.object(remote.socket, "create_connection", side_effect=OSError):
            result = remote.audit(443, SNI)
        row = result["audit"]
        self.assertEqual(row["credential"], remote.credential_hash(client))
        self.assertTrue(row["active"] and row["enabled"] and row["unit"] and row["config"])
        self.assertFalse(row["listening"] or row["bbr"] or row["logs"])
        self.assertFalse(any(value in str(result) for value in client.values()))
        self.assertTrue(all(call[0] in ("is-active", "is-enabled", str(self.base / "xray")) for call in self.calls))
        self.assertEqual({p.name: p.read_bytes() for p in self.base.iterdir() if p.is_file()}, before)
        (self.base / "server.json").chmod(0o644)
        with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
            remote.audit(443, SNI)

    def test_install_and_retry(self):
        reply = remote.install(443, SNI)
        self.assertEqual(set(reply), set(DATA))
        self.assertNotIn("X" * 43, json.dumps(reply))
        self.assertTrue(self.active and self.enabled)
        self.assertEqual(self.service.read_text(), remote.QUIET_UNIT)
        self.assertIn("StandardOutput=null", self.service.read_text())
        self.assertIn("StandardError=null", self.service.read_text())
        self.assertIn("DynamicUser=yes", remote.UNIT_TEXT)
        self.assertEqual((self.base / "xray").stat().st_mode & 0o777, 0o755)
        for name in ("server.json", "client.json"):
            self.assertEqual((self.base / name).stat().st_mode & 0o777, 0o600)
        saved = json.loads((self.base / "server.json").read_text())
        self.assertEqual(saved["log"], {"loglevel": "none", "access": "none", "error": "none"})
        self.assertEqual(saved["outbounds"], [{"protocol": "freedom"}])
        inbound = saved["inbounds"][0]
        self.assertNotIn("sockopt", inbound["streamSettings"])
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
        for flags in ((0, False), (False, "0"), ("1", True), (True, None)):
            with self.assertRaisesRegex(remote.Failure, "ARGUMENTS"):
                remote.install(443, SNI, *flags)
        self.assertFalse(self.calls)

    def test_cli_flags(self):
        args = ["443", SNI.upper()]
        for flags, logs, bbr in (([], False, False), (["1"], True, False),
                                 (["0", "1"], False, True), (["1", "1"], True, True)):
            self.assertEqual(remote.parse_args(args + flags), (443, SNI, logs, bbr))
        for invalid in ([], ["443"], ["+443", SNI], args + ["true"], args + ["01"],
                        args + ["1", "2"], args + ["0", "0", "0"]):
            with self.assertRaisesRegex(remote.Failure, "ARGUMENTS"):
                remote.parse_args(invalid)

    def test_bbr_requires_available_and_allowed_without_changing_host(self):
        self.available.write_text("cubic bbr2")
        with self.assertRaisesRegex(remote.Failure, "BBR"):
            remote.install(443, SNI, bbr=True)
        self.assertEqual(self.available.read_text(), "cubic bbr2")
        self.assertFalse(self.calls or self.base.exists())
        remote.install(443, SNI)
        original = (self.base / "server.json").read_bytes()
        self.calls.clear()
        self.available.write_text("cubic bbr")
        self.allowed.write_text("cubic")
        with self.assertRaisesRegex(remote.Failure, "BBR"):
            remote.install(443, SNI, bbr=True)
        self.assertEqual(self.allowed.read_text(), "cubic")
        self.allowed.unlink()
        with self.assertRaisesRegex(remote.Failure, "BBR"):
            remote.install(443, SNI, bbr=True)
        self.assertFalse(self.calls)
        self.assertEqual((self.base / "server.json").read_bytes(), original)

    def test_legacy_upgrade_keeps_credentials_and_restarts_only_on_change(self):
        client = remote.install(443, SNI, logs=True)
        path = self.base / "server.json"
        legacy = json.loads(path.read_text())
        self.assertEqual(legacy["log"], {"loglevel": "warning", "access": "none"})
        self.assertEqual(legacy["outbounds"], [{"protocol": "freedom"}])
        self.assertNotIn("sockopt", legacy["inbounds"][0]["streamSettings"])
        self.calls.clear()
        for logs, bbr, changes in ((True, False, 0), (False, True, 1), (False, True, 1),
                                   (True, True, 2), (True, False, 3), (True, False, 3)):
            self.assertEqual(remote.install(443, SNI, logs, bbr), client)
            self.assertEqual(self.calls.count(("restart", remote.SERVICE)), changes)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            config = json.loads(path.read_text())
            if bbr:
                for section in ("inbounds", "outbounds"):
                    self.assertEqual(config[section][0]["streamSettings"]["sockopt"], {"tcpCongestion": "bbr"})
            self.assertEqual(config["log"]["loglevel"], "warning" if logs else "none")
            self.assertEqual(self.service.read_text(), remote.UNIT_TEXT if logs else remote.QUIET_UNIT)
        self.assertEqual(config, legacy)
        self.assertEqual(json.loads((self.base / "client.json").read_text()), client)
        self.assertFalse(any("x25519" in call for call in self.calls))

    def test_changed_bbr_config_not_managed(self):
        remote.install(443, SNI, bbr=True)
        path = self.base / "server.json"
        modified = json.loads(path.read_text())
        modified["outbounds"][0].pop("streamSettings")
        path.write_text(json.dumps(modified))
        self.calls.clear()
        with self.assertRaisesRegex(remote.Failure, "CONFLICT"):
            remote.install(443, SNI, logs=True)
        self.assertFalse(self.calls)
        self.assertEqual(json.loads(path.read_text()), modified)

    def test_rejected_candidate_preserves_running_service(self):
        remote.install(443, SNI)
        path = self.base / "server.json"
        original = path.read_bytes()
        with patch.object(remote, "command", side_effect=[proc(), remote.Failure("XRAY")]):
            with self.assertRaisesRegex(remote.Failure, "XRAY"):
                remote.install(443, SNI, logs=True)
        self.assertNotIn(("restart", remote.SERVICE), self.calls)
        self.assertEqual(path.read_bytes(), original)
        self.assertTrue(self.active and self.enabled)

    def test_failed_replace_never_restarts_service(self):
        remote.install(443, SNI)
        path = self.base / "server.json"
        original = path.read_bytes()
        with patch.object(remote.os, "replace", side_effect=OSError):
            with self.assertRaises(OSError):
                remote.install(443, SNI, logs=True)
        self.assertNotIn(("restart", remote.SERVICE), self.calls)
        self.assertEqual(path.read_bytes(), original)

    def test_update_stopped_service_starts_once(self):
        client = remote.install(443, SNI)
        self.active = False
        self.calls.clear()
        with patch.object(remote, "ready", side_effect=remote.Failure("SERVICE")):
            with self.assertRaisesRegex(remote.Failure, "SERVICE"):
                remote.install(443, SNI, logs=True)
        self.assertFalse(self.active)
        self.assertEqual(json.loads((self.base / "server.json").read_text())["log"]["loglevel"], "none")
        self.calls.clear()
        self.assertEqual(remote.install(443, SNI, logs=True), client)
        self.assertEqual(self.calls.count(("start", remote.SERVICE)), 1)
        self.assertNotIn(("restart", remote.SERVICE), self.calls)

    def test_update_rollback_restores_configuration_and_running_service(self):
        client = remote.install(443, SNI)
        path = self.base / "server.json"
        original = path.read_bytes()
        for fn, error in (("ready", "SERVICE"), ("firewall", "FIREWALL")):
            self.calls.clear()
            with patch.object(remote, fn, side_effect=[remote.Failure(error), None]):
                with self.assertRaisesRegex(remote.Failure, error):
                    remote.install(443, SNI, logs=True, bbr=True)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(self.calls.count(("restart", remote.SERVICE)), 2)
            self.assertTrue(self.active and self.enabled)
            self.assertEqual(remote.install(443, SNI), client)

    def test_recover_failed_restart(self):
        remote.install(443, SNI)
        path = self.base / "server.json"
        original = path.read_bytes()

        def fail_new_config(*args, **kwargs):
            if args[0] == "restart" and path.read_bytes() != original:
                self.active = False
                raise remote.Failure("SERVICE")
            return self.system(*args, **kwargs)

        with patch.object(remote, "system", fail_new_config):
            with self.assertRaisesRegex(remote.Failure, "SERVICE"):
                remote.install(443, SNI, bbr=True)
        self.assertIn(("reset-failed", remote.SERVICE), self.calls)
        self.assertTrue(self.active and self.enabled)
        self.assertEqual(path.read_bytes(), original)

    def test_reload_error_rolls_back_unit_and_credentials(self):
        remote.install(443, SNI, logs=True)
        original = (self.base / "server.json").read_bytes()
        def fail_first_reload(*args, **kwargs):
            if args[0] == "daemon-reload" and self.service.read_text() == remote.QUIET_UNIT:
                raise remote.Failure("SERVICE")
            return self.system(*args, **kwargs)
        with patch.object(remote, "system", fail_first_reload):
            with self.assertRaisesRegex(remote.Failure, "SERVICE"):
                remote.install(443, SNI, logs=False)
        self.assertEqual(self.service.read_text(), remote.UNIT_TEXT)
        self.assertEqual((self.base / "server.json").read_bytes(), original)
        self.assertTrue(self.active and self.enabled)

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
            root = Path(tmp)
            (root / "unit").write_text(remote.QUIET_UNIT)
            with (patch.multiple(remote, BASE=root, UNIT=root / "unit"),
                  patch.object(remote, "platform_check"), patch.object(remote, "system", return_value=proc()),
                  patch.object(remote.socket, "create_connection", side_effect=OSError)):
                audit = remote.audit(443, SNI)["audit"]
                self.assertTrue(audit["config"])
                self.assertEqual(audit["credential"], remote.credential_hash(client))
            path = Path(tmp) / "server.json"
            config = json.loads(path.read_text())
            key = config["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
            for logs, bbr in ((False, True), (True, True), (True, False)):
                path.write_text(json.dumps(remote.server_config(443, SNI, key, client, logs, bbr)))
                remote.command(str(Path(tmp) / "xray"), "run", "-test", "-c", str(path), error="XRAY")


if __name__ == "__main__":
    unittest.main()
