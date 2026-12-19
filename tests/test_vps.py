"""End-to-end plan validation without opening SSH connections outside the test lab."""
import fcntl
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import config, links, vps

ROUTE = {"rail": "wgclt3", "mark": "0x6a0000/0x7e0000", "table": 172, "wan": "eth3"}
SPEC = {"host": "192.0.2.10", "ip": "192.0.2.10", "ssh_port": 22, "user": "root",
        "password": "synthetic!credential", "sni": "www.example.org", "port": 443,
        "fingerprint": "SHA256:" + "B" * 43}
REPLY = {"uuid": "11111111-2222-4333-8444-555555555555", "short_id": "137a357bbcd123fa",
         "public_key": "ymjmBtlT4uNNT_GRJwDm54s_f6xBIv8vfum-Omp8ChI"}
MAIN = "vless://11111111-2222-4333-8444-555555555555@192.0.2.11:443?security=tls"
BACKUP = MAIN.replace(".11:", ".12:")
XRAY = os.getenv("XRAY_BIN") or shutil.which("xray")


class Deployment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.target = self.path / "config.json"
        if XRAY:
            (self.path / "xray").symlink_to(Path(XRAY).absolute())
        else:
            self.mock("vless.config.check")
        config.update(route=ROUTE, directory=self.path)
        self.ssh = self.mock("vless.ssh.deploy")
        self.ssh.return_value = REPLY
        self.check = self.mock("vless.vps.verify_link")
        self.messages = []

    def mock(self, name):
        helper = patch(name)
        self.addCleanup(helper.stop)
        return helper.start()

    def apply(self, **data):
        vps.provision(data, self.path, self.messages.append)

    def test_single_vps_then_add_second(self):
        with self.assertRaises(ValueError):
            self.apply(single=True, main=SPEC, backup=BACKUP)
        self.ssh.assert_not_called()
        self.apply(single=True, main=SPEC)
        self.ssh.assert_called_once()
        self.check.assert_called_once()
        entry = config.read(self.target)
        self.assertTrue(entry["single"])
        self.assertEqual(entry["ips"], [SPEC["ip"]])
        self.assertFalse(entry["backup"])
        self.apply(backup=dict(SPEC, host="192.0.2.22", ip="192.0.2.22"))
        self.assertEqual(config.read(self.target)["ips"], [SPEC["ip"], "192.0.2.22"])
        self.assertNotIn("single", config.read(self.target))

    def test_new_pair_both_remote(self):
        second = dict(SPEC, host="192.0.2.22", ip="192.0.2.22", user="operator", port=8443, password="")
        self.ssh.side_effect = [REPLY, dict(REPLY, uuid="22222222-2222-4333-8444-555555555555")]
        self.apply(main=SPEC, backup=second)
        self.assertEqual((self.ssh.call_count, self.check.call_count), (2, 2))
        cfg = config.read(self.target)
        primary, spare = config.settings(cfg)
        self.assertEqual(primary["flow"], "xtls-rprx-vision")
        self.assertEqual(primary["security"], "reality")
        self.assertEqual(primary["pbk"], REPLY["public_key"])
        self.assertEqual(spare["port"], 8443)
        self.assertNotEqual(primary["uuid"], spare["uuid"])
        from vless import fleet
        registered = fleet.listing(self.path)
        self.assertEqual({x["ip"] for x in registered["servers"]}, set(cfg["ips"]))
        self.assertNotIn(SPEC["password"], (self.path / fleet.FILE).read_text())
        self.assertEqual(cfg["ips"], ["192.0.2.10", "192.0.2.22"])
        for key in ("password", "fingerprint"):
            self.assertNotIn(SPEC[key], json.dumps(cfg) + repr(self.messages))
        self.assertNotIn("vless://", repr(self.messages))

    def test_existing_pair_one_replacement(self):
        config.update(MAIN, BACKUP, directory=self.path)
        self.apply(backup=SPEC)
        cfg = config.read(self.target)
        self.assertEqual(cfg["main"], MAIN)
        self.assertEqual(links.parse_vless(cfg["backup"])["host"], SPEC["ip"])
        self.assertEqual(config.read(self.path / "previous.json")["backup"], BACKUP)
        self.check.assert_called_once()

    def test_options_per_server_and_fallback(self):
        spare = dict(SPEC, host="192.0.2.21", ip="192.0.2.21", logs=True)
        self.apply(main=dict(SPEC, bbr=True), backup=spare)
        options = [args.args[0] for args in self.ssh.call_args_list]
        self.assertEqual([(o["logs"], o["bbr"]) for o in options], [(False, True), (True, False)])
        self.assertNotIn("bbr", self.target.read_text())
        old = self.target.read_bytes()
        self.ssh.return_value = {"error": "BBR"}
        with self.assertRaisesRegex(ValueError, "BBR"):
            self.apply(backup=dict(spare, bbr=True))
        self.assertEqual(old, self.target.read_bytes())

    def test_change_both_mixed(self):
        self.apply(main=SPEC, backup=BACKUP)
        self.assertEqual(config.read(self.target)["backup"], BACKUP)
        self.ssh.assert_called_once()
        self.assertIn(b"def install(", self.ssh.call_args.args[-1])

    def test_manual_backup_checked_before_primary_deployment(self):
        original = self.target.read_bytes()
        with patch("vless.config.check", side_effect=ValueError("Xray")) as check:
            with self.assertRaisesRegex(ValueError, "Xray"):
                self.apply(main=SPEC, backup=BACKUP)
        self.assertEqual(set(check.call_args.args[1]), {"vlbackup"})
        self.ssh.assert_not_called()
        self.check.assert_not_called()
        self.assertEqual(self.target.read_bytes(), original)

    def test_retained_domain_is_resolved_and_pinned_before_deployment(self):
        domain = MAIN.replace("192.0.2.11", "main.example.test")
        with patch("vless.config.socket.gethostbyname", return_value="192.0.2.11"):
            config.update(domain, BACKUP, directory=self.path)
        original = self.target.read_bytes()
        for address in (SPEC["ip"], "127.0.0.1"):
            with self.subTest(address=address), patch("vless.config.socket.gethostbyname", return_value=address):
                with self.assertRaises(ValueError):
                    self.apply(backup=SPEC)
                self.ssh.assert_not_called()
                self.assertEqual(self.target.read_bytes(), original)
        # The old address is now free. DNS changes again during installation.
        with patch("vless.config.socket.gethostbyname", return_value="192.0.2.33") as lookup:
            self.check.side_effect = lambda *_: setattr(lookup, "return_value", "192.0.2.11")
            self.apply(backup=dict(SPEC, host="192.0.2.11", ip="192.0.2.11"))
            lookup.assert_called_once_with("main.example.test")
        self.assertEqual(config.read(self.target)["ips"], ["192.0.2.33", "192.0.2.11"])
        self.ssh.assert_called_once()

    def test_second_server_error_and_secret_handling(self):
        config.update(MAIN, BACKUP, directory=self.path)
        original = self.target.read_bytes()
        for error in ("PORT", "CHECKSUM", SPEC["password"]):
            self.ssh.side_effect = [REPLY, {"error": error}]
            with self.assertRaisesRegex(ValueError, "уже настроен") as exc:
                self.apply(main=SPEC, backup=dict(SPEC, ip="192.0.2.22", host="192.0.2.22"))
            self.assertNotIn(SPEC["password"], str(exc.exception))
            self.assertEqual(original, self.target.read_bytes())

    def test_block_changes_on_bad_input(self):
        bad = (dict(ip="192.0.2.33"), dict(ssh_port=443), dict(user="-oControlMaster"),
               dict(ssh_port=0), dict(sni="a.b;touch bad"), dict(sni="127.0.0.1"),
               dict(port=99999), dict(password="\nsecret"), dict(password="ы" * 513), dict(host="-test.com"),
               dict(fingerprint=""), dict(port=False), dict(ssh_port=[]), dict(sni=SPEC["host"]),
               dict(logs="false"), dict(logs=None), dict(bbr=1), dict(bbr=[]))
        for mutation in bad:
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.apply(main=dict(SPEC, **mutation), backup=BACKUP)
        for backup in ("", "vless://invalid", MAIN.replace(".11:", ".10:"), SPEC, 23):
            with self.assertRaises(ValueError):
                self.apply(main=SPEC, backup=backup)
        self.ssh.assert_not_called()

    def test_no_route_or_collision_on_resolved_ip(self):
        with patch("vless.config.resolve", return_value=SPEC["ip"]):
            with self.assertRaises(ValueError):
                self.apply(main=SPEC, backup=BACKUP)
        self.target.unlink()
        with self.assertRaises(ValueError):
            self.apply(main=SPEC, backup=BACKUP)
        self.ssh.assert_not_called()

    def test_external_probe_fails_old_settings_retained(self):
        config.update(MAIN, BACKUP, directory=self.path)
        self.check.side_effect = ValueError("Нет соединения")
        with self.assertRaisesRegex(ValueError, "не изменена"):
            self.apply(backup=SPEC)
        self.assertEqual(config.read(self.target)["backup"], BACKUP)

    def test_optimistic_concurrency_and_install_lock(self):
        with (self.path / ".vps.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaisesRegex(ValueError, "Уже запущена"):
                self.apply(main=SPEC, backup=BACKUP)
        self.check.side_effect = lambda *_: config.update(MAIN, BACKUP, directory=self.path)
        with self.assertRaisesRegex(ValueError, "изменилась"):
            self.apply(main=SPEC, backup=BACKUP)
        self.assertEqual(config.read(self.target)["main"], MAIN)

    def test_untrusted_server_cannot_choose_url_or_send_secrets(self):
        for mutation in ({"uuid": "secret@other.host:23"}, {"short_id": "link?#"},
                         {"public_key": "secret\n"}, {"error": "bad-password-secret"}):
            with self.assertRaises(ValueError) as exc:
                vps.make_link(SPEC, dict(REPLY, **mutation))
            self.assertNotIn("secret", str(exc.exception))
        link = vps.make_link(SPEC, dict(REPLY, host="other.host", sni="different.host"))
        self.assertEqual(links.parse_vless(link)["host"], SPEC["ip"])
        self.assertNotIn("different.host", link)

    def test_scan_uses_resolved_ip_only(self):
        with patch("vless.ssh.scan", return_value={"fingerprint": SPEC["fingerprint"], "known": True}) as scan:
            result = vps.scan(SPEC["host"], "22", self.path)
            scan.assert_called_once_with(SPEC["ip"], 22, self.path)
            self.assertEqual(set(result), {"fingerprint", "ip", "known"})


class Verification(unittest.TestCase):
    def test_https_elapsed_includes_the_failed_first_target(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as work, \
                patch("vless.vps.subprocess.Popen") as popen, \
                patch("vless.vps.socket.create_connection"), \
                patch("vless.vps.time") as timer, \
                patch("vless.vps.subprocess.run", side_effect=[
                    SimpleNamespace(returncode=28, stdout=b"000"),
                    SimpleNamespace(returncode=0, stdout=b"204")]):
            timer.monotonic.side_effect = [100, 108.5]
            popen.return_value.__enter__.return_value.poll.return_value = None
            link = "vless://11111111-2222-3333-4444-555555555555@192.0.2.1:443?security=tls"
            self.assertEqual(vps.verify_link(Path(work), link, "eth3"), 8500)
