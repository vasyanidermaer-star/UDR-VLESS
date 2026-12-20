"""Credential handling, updates, rollback, and independence of the two clients."""
import json
import os
import shutil
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import ctl
from vless import config

UUID = "11111111-2222-3333-4444-555555555555"
MAIN = f"vless://{UUID}@192.0.2.10:443?type=tcp&security=tls&sni=server.example#primary"
BACKUP = f"vless://{UUID}@192.0.2.20:443?type=ws&security=tls&path=%2Fsecret#backup"
CFG = dict(rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan="eth3")
XRAY = os.getenv("XRAY_BIN") or shutil.which("xray")


def with_ipset(test):
    """Provide the router's ipset prerequisite for policy tests without running ipset."""
    which = shutil.which

    def lookup(cmd, *args, **kwargs):
        if cmd == "ipset":
            return "/usr/sbin/ipset"
        return which(cmd, *args, **kwargs)

    return patch("shutil.which", new=lookup)(test)


class Configuration(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.path = self.base / "config.json"
        config.update(route=CFG, directory=self.base)
        if XRAY:
            (self.base / "xray").symlink_to(Path(XRAY).absolute())
        else:
            fake = patch("vless.config.check")
            fake.start()
            self.addCleanup(fake.stop)

    def update(self, *args, **kwargs):
        config.update(*args, directory=self.base, **kwargs)

    def test_first_install_and_first_url_both_required(self):
        self.assertFalse(config.status(self.base, self.base)["main"]["host"])
        with self.assertRaises(ValueError):
            self.update(MAIN)
        self.assertFalse(config.read(self.path)["main"])

    def test_single_update_and_rollback(self):
        self.update(MAIN, BACKUP)
        new = BACKUP.replace(".20:", ".21:")
        self.update("", new)
        pair = config.read(self.path)
        self.assertEqual((pair["main"], pair["backup"]), (MAIN, new))
        for name in ("config.json", "previous.json"):
            self.assertEqual((self.base / name).stat().st_mode & 0o777, 0o600)
        self.update(rollback=True)
        self.assertEqual(config.read(self.path)["backup"], BACKUP)

    def test_quality_limit_defaults_to_off_and_survives_role_swap(self):
        self.update(MAIN, BACKUP)
        self.assertEqual(config.status(self.base, self.base)["latency_limit_ms"], 0)
        self.assertEqual(config.status(self.base, self.base)["loss_limit_pct"], 0)
        self.update(latency_limit_ms=1000, loss_limit_pct=30)
        for bad in (-1, 101, False, "25", 0.1):
            with self.assertRaises(ValueError):
                self.update(loss_limit_pct=bad)
        before = self.path.read_bytes()
        with self.assertRaises(ValueError):
            self.update(latency_limit_ms=-1)
        self.assertEqual(before, self.path.read_bytes())
        with patch("vless.roles._healthy", return_value=True):
            config.swap_roles(self.base, runtime=self.base)
        self.assertEqual(config.status(self.base, self.base)["latency_limit_ms"], 1000)
        self.assertEqual(config.status(self.base, self.base)["loss_limit_pct"], 30)
        self.update(latency_limit_ms=0, loss_limit_pct=0)
        self.assertEqual(config.status(self.base, self.base)["latency_limit_ms"], 0)

    def test_role_swap_follows_server_mtu_and_rollback_restores_role_settings(self):
        self.update(MAIN, BACKUP, mtu_main=1330, preferred="backup")
        before = config.read(self.path)
        with patch("vless.roles._healthy", return_value=True):
            config.swap_roles(self.base, runtime=self.base)
        after = config.read(self.path)
        self.assertEqual((after["main"], after["backup"]), (BACKUP, MAIN))
        self.assertEqual(after["ips"], before["ips"][::-1])
        self.assertNotIn("mtu_main", after)
        self.assertEqual(after["mtu_backup"], 1330)
        self.assertEqual(after["preferred"], "auto")
        self.update(rollback=True)
        self.assertEqual(config.read(self.path), before)
        self.update(rollback=True)
        self.assertEqual(config.read(self.path), after)

    def test_rejected_role_swap_leaves_old_pair_and_rollback_snapshot(self):
        self.update(MAIN, BACKUP)
        before = self.path.read_bytes()
        with patch("vless.config.check", side_effect=ValueError("Xray")):
            with self.assertRaises(ValueError):
                config.swap_roles(self.base, runtime=self.base)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse((self.base / "previous.json").exists())

    def test_bad_or_colliding_resolved_pair_preserves_known_good(self):
        self.update(MAIN, BACKUP)
        before = self.path.read_bytes()
        with patch("vless.config.socket.gethostbyname", return_value="192.0.2.10"):
            with self.assertRaisesRegex(ValueError, "совпадает"):
                self.update("", BACKUP.replace("192.0.2.20", "alias.example"))
        with patch("vless.config.check", side_effect=ValueError("Xray")):
            with self.assertRaisesRegex(ValueError, "Xray"):
                self.update("", BACKUP.replace(".20:", ".22:"))
        self.assertEqual(before, self.path.read_bytes())
        self.assertFalse((self.base / "previous.json").exists())

    def test_unavailable_dns_on_unchanged_server(self):
        domain = MAIN.replace("192.0.2.10", "one.example.test")
        with patch("vless.config.socket.gethostbyname", return_value="192.0.2.10"):
            self.update(domain, BACKUP)
        with patch("vless.config.socket.gethostbyname", side_effect=socket.gaierror(socket.EAI_AGAIN, "")):
            self.update("", BACKUP.replace(".20:", ".25:"))
            with self.assertRaisesRegex(ValueError, "DNS"):
                self.update(domain.replace("one.example.test", "other.example.test"))
        self.assertEqual(config.read(self.path)["ips"], ["192.0.2.10", "192.0.2.25"])

    def test_rollback_uses_only_valid_addresses_from_previous_snapshot(self):
        domain = BACKUP.replace("192.0.2.20", "backup.example.test")
        with patch("vless.config.socket.gethostbyname", return_value="192.0.2.20"):
            self.update(MAIN, domain)
        self.update("", BACKUP.replace(".20:", ".25:"))
        original = self.path.read_bytes()
        previous = self.base / "previous.json"
        snapshot = config.read(previous)
        with patch("vless.config.socket.gethostbyname", side_effect=socket.gaierror(socket.EAI_AGAIN, "")):
            for ips in (None, [], ["192.0.2.10"], ["192.0.2.10", "127.0.0.1"],
                        ["192.0.2.10", "198.18.253.2"], ["192.0.2.10", "192.0.2.10"],
                        ["192.0.2.10", 123], ["192.0.2.10", "bad"]):
                with self.subTest(ips=ips):
                    config.save(previous, dict(snapshot, ips=ips))
                    with self.assertRaises(ValueError):
                        self.update(rollback=True)
                    self.assertEqual(self.path.read_bytes(), original)
            config.save(previous, snapshot)
            with patch("vless.config.check", side_effect=ValueError("Xray")):
                with self.assertRaisesRegex(ValueError, "Xray"):
                    self.update(rollback=True)
            self.assertEqual(self.path.read_bytes(), original)
            self.update(rollback=True)
        restored = config.read(self.path)
        self.assertEqual((restored["backup"], restored["ips"]), (domain, snapshot["ips"]))

    def test_rollback_does_not_mask_invalid_or_negative_dns_responses(self):
        domain = MAIN.replace("192.0.2.10", "old.example.test")
        with patch("vless.config.socket.gethostbyname", return_value="192.0.2.10"):
            self.update(domain, BACKUP)
        self.update(MAIN, BACKUP)
        original = self.path.read_bytes()
        for answer in ("invalid", "127.0.0.1", "192.0.2.20", socket.gaierror(socket.EAI_NONAME, "")):
            with self.subTest(answer=answer), patch("vless.config.socket.gethostbyname", side_effect=[answer]):
                with self.assertRaises(ValueError):
                    self.update(rollback=True)
                self.assertEqual(self.path.read_bytes(), original)
        with patch("vless.config.socket.gethostbyname", return_value="192.0.2.30"):
            self.update(rollback=True)
        self.assertEqual(config.read(self.path)["ips"], ["192.0.2.30", "192.0.2.20"])

    def test_sanitized_status_and_stale_state(self):
        self.update(MAIN, BACKUP)
        state = dict(active="vlbackup", generation=self.path.stat().st_mtime_ns,
                     stamp=time.monotonic(), latency={"vlmain": None, "vlbackup": 51})
        config.save(self.base / "state.json", state)
        view = config.status(self.base, self.base)
        self.assertTrue(view["running"])
        self.assertEqual(view["active"], "vlbackup")
        self.assertTrue(view["backup"]["ok"])
        self.assertFalse(view["main"]["ok"])
        for value in (UUID, "vless://", "secret", "server.example"):
            self.assertNotIn(value, json.dumps(view))
        config.save(self.base / "state.json", dict(state, stamp=state["stamp"] - 35))
        self.assertIsNone(config.status(self.base, self.base)["active"])

    def test_boundaries(self):
        self.update(MAIN, BACKUP)
        self.update(recover=0, mtu=1380)
        self.assertEqual(config.read(self.path)["recover"], 0)
        for change in (dict(mtu=1200), dict(mtu=1550), dict(recover=-1), dict(recover=86401)):
            with self.assertRaises(ValueError):
                self.update(**change)

    def test_forbid_wan_panel_even_if_private(self):
        with patch.object(ctl, "BASE", self.base), patch.object(
            ctl.subprocess, "check_output", return_value="3: eth3 inet 172.20.10.19/24 brd 172.20.10.255"
        ):
            with self.assertRaisesRegex(ValueError, "WAN"):
                ctl.web_setup("172.20.10.19", 4443)

    def test_absent_config(self):
        self.path.unlink()
        self.assertFalse(config.status(self.base, self.base)["running"])

    def test_two_tun_configs(self):
        self.update(MAIN, BACKUP)
        cfg = config.read(self.path)
        outputs = config.render(cfg, cfg["ips"])
        self.assertEqual(set(outputs), set(config.NAMES))
        for i, name in enumerate(config.NAMES):
            out = outputs[name]
            self.assertEqual(out["inbounds"][0]["settings"]["name"], name)
            self.assertEqual(out["outbounds"][0]["settings"]["address"], cfg["ips"][i])
            self.assertEqual(out["outbounds"][0]["streamSettings"]["sockopt"]["interface"], "eth3")

    def test_independent_mtu_and_legacy(self):
        self.update(MAIN, BACKUP, mtu=1380)
        before = config.read(self.path)
        with patch("vless.config.resolve", side_effect=AssertionError("unexpected DNS")):
            self.update(mtu_backup=1460)
        cfg = config.read(self.path)
        self.assertEqual(cfg["ips"], before["ips"])
        out = config.render(cfg, cfg["ips"])
        self.assertEqual(out["vlmain"]["inbounds"][0]["settings"]["mtu"], 1380)
        self.assertEqual(out["vlbackup"]["inbounds"][0]["settings"]["mtu"], 1460)
        self.update(mtu_main=1420, preferred="backup")
        cfg = config.read(self.path)
        self.assertEqual(config.mtu_for(cfg, "main"), 1420)
        self.assertEqual(config.preference(cfg), "backup")
        self.update(mtu=1400)
        cfg = config.read(self.path)
        self.assertEqual([config.mtu_for(cfg, k) for k in config.ROLES], [1400, 1400])
        self.assertNotIn("mtu_backup", cfg)

    def test_invalid_tuning_preserves_config(self):
        self.update(MAIN, BACKUP)
        before = self.path.read_bytes()
        for change in (dict(mtu_main=1279), dict(mtu_backup=1501), dict(mtu_main=True),
                       dict(mtu_backup="1400"), dict(mtu_main=1400.5), dict(recover=False),
                       dict(mtu=1400, mtu_backup=1450), dict(preferred="direct")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.update(**change)
            self.assertEqual(self.path.read_bytes(), before)

    def test_tuning_before_first_pair(self):
        self.update(mtu_main=1380, mtu_backup=1420)
        self.update(MAIN, BACKUP)
        cfg = config.read(self.path)
        self.assertEqual([config.mtu_for(cfg, k) for k in config.ROLES], [1380, 1420])

    def test_mtu_status_live_and_stale(self):
        self.update(MAIN, BACKUP, mtu_main=1280, mtu_backup=1500)
        state = dict(generation=self.path.stat().st_mtime_ns, stamp=time.monotonic(),
                     latency={"vlmain": 42, "vlbackup": 43},
                     mtu_actual={"vlmain": 1280, "vlbackup": 1490})
        config.save(self.base / "state.json", state)
        result = config.status(self.base, self.base)
        self.assertEqual((result["main"]["mtu"], result["main"]["mtu_actual"]), (1280, 1280))
        self.assertEqual((result["backup"]["mtu"], result["backup"]["mtu_actual"]), (1500, 1490))
        config.save(self.base / "state.json", dict(state, stamp=state["stamp"] - 30))
        self.assertIsNone(config.status(self.base, self.base)["backup"]["mtu_actual"])


    def test_apply_tuning_restores_on_failed_probe(self):
        self.update(MAIN, BACKUP)
        before = config.read(self.path)
        live = dict(running=True, main=dict(ok=True), backup=dict(ok=True))
        with patch("vless.config.status", return_value=live):
            with self.assertRaisesRegex(ValueError, "восстановлена"):
                config.apply_tuning(directory=self.base, runtime=self.base, timeout=0, mtu_backup=1450)
        self.assertEqual(config.read(self.path), before)
        self.assertFalse((self.base / "previous.json").exists())

    def test_apply_tuning_accepts_confirmed_runtime(self):
        self.update(MAIN, BACKUP)
        live = dict(running=True, main=dict(ok=True, mtu_actual=1400),
                    backup=dict(ok=True, mtu_actual=1460))
        with patch("vless.config.status", return_value=live):
            result = config.apply_tuning(directory=self.base, runtime=self.base, mtu_backup=1460)
        self.assertIn("HTTPS", result)
        self.assertEqual(config.mtu_for(config.read(self.path), "backup"), 1460)

    def test_apply_tuning_does_not_overwrite_concurrent_writer(self):
        self.update(MAIN, BACKUP)
        live = dict(running=True, main=dict(ok=True, mtu_actual=1400),
                    backup=dict(ok=True, mtu_actual=1400))
        def probe(*args):
            if config.mtu_for(config.read(self.path), "backup") == 1450:
                self.update(preferred="backup")
            return live
        with patch("vless.config.status", side_effect=probe):
            with self.assertRaisesRegex(ValueError, "параллельно"):
                config.apply_tuning(directory=self.base, runtime=self.base, mtu_backup=1450)
        cfg = config.read(self.path)
        self.assertEqual(config.preference(cfg), "backup")
        self.assertEqual(config.mtu_for(cfg, "backup"), 1450)

    def test_apply_tuning_unverified_when_offline(self):
        self.update(MAIN, BACKUP)
        result = config.apply_tuning(directory=self.base, runtime=self.base, mtu_backup=1480)
        self.assertIn("не проверялись", result)
        self.assertEqual(config.mtu_for(config.read(self.path), "backup"), 1480)


    def test_legacy_rail_adds_dns_without_replacing_keys(self):
        path = self.base / "rail.conf"
        original = ("[Interface]\nPrivateKey = private-test-key\nAddress = 10.255.254.2/32\n\n"
                    "[Peer]\nPublicKey = public-test-key\nAllowedIPs = 0.0.0.0/0\n"
                    "Endpoint = 192.0.2.1:51820\n")
        path.write_text(original, encoding="utf-8")
        with patch.object(ctl, "BASE", self.base), patch("builtins.print"):
            with patch.object(ctl.subprocess, "check_output", side_effect=AssertionError("keys regenerated")):
                ctl.rail_file()
                fixed = path.read_text()
                self.assertEqual(fixed, original.replace("Address = 10.255.254.2/32\n",
                                                          "Address = 10.255.254.2/32\nDNS = 1.1.1.1\n"))
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                before = path.stat().st_mtime_ns
                ctl.rail_file()
                self.assertEqual(path.stat().st_mtime_ns, before)

    def test_rail_preserves_explicit_dns(self):
        path = self.base / "rail.conf"
        original = "[Interface]\nAddress = 10.255.254.2/32\nDNS = 9.9.9.9\n\n[Peer]\n"
        path.write_text(original)
        with patch.object(ctl, "BASE", self.base), patch("builtins.print"):
            ctl.rail_file()
        self.assertEqual(path.read_text(), original)

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_new_rail_has_required_dns_and_disposable_keys(self):
        import base64
        path = self.base / "rail.conf"
        with patch.object(ctl, "BASE", self.base), patch("builtins.print"):
            ctl.rail_file()
        raw = path.read_text()
        self.assertIn("Address = 10.255.254.2/32\nDNS = 1.1.1.1\n", raw)
        self.assertEqual(raw.count("DNS ="), 1)
        self.assertIn("Endpoint = 192.0.2.1:51820", raw)
        for key in ("PrivateKey", "PublicKey"):
            value = next(line.split(" = ", 1)[1] for line in raw.splitlines() if line.startswith(key + " = "))
            self.assertEqual(len(base64.b64decode(value, validate=True)), 32)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)


    def test_three_targets_require_new_worker_but_existing_modes_still_downgrade(self):
        from vless import app_restore
        self.update(MAIN, BACKUP)
        for selection in (4, 5):
            config.update(check_target=selection, directory=self.base)
            with self.assertRaisesRegex(ValueError, "Quad9"):
                app_restore.compatible(self.base, "1.6.0-rc.73")
        config.update(check_target=3, directory=self.base)
        app_restore.compatible(self.base, "1.6.0-rc.73")

    def test_dns_preserves_downgrade_until_a_new_mode_is_enabled(self):
        from vless import app_restore
        self.update(MAIN, BACKUP)
        old = "1.6.0-rc.72"
        with patch("shutil.which", return_value="/test/ipset"):
            for policy in ({"router": True, "mac_exempt": True}, {"cloud": True, "router": False}):
                config.update_dns(policy, self.base)
                with self.assertRaisesRegex(ValueError, "DNS"):
                    app_restore.compatible(self.base, old)
                config.update_dns({"router": True, "cloud": True, "mac_exempt": False}, self.base)
                self.assertNotIn("mac_exempt", config.read(self.path)["dns"])
                self.assertFalse(config.status(self.base, self.base)["dns"]["mac_exempt"])
                app_restore.compatible(self.base, old)

    def test_doh_backoff_is_optional_and_guarded_for_rollback(self):
        from vless import app_restore
        self.update(MAIN, BACKUP)
        self.assertFalse(config.status(self.base, self.base)["dns"]["doh_backoff"])
        config.update_dns({"router": True, "doh_backoff": True}, self.base)
        self.assertTrue(config.status(self.base, self.base)["dns"]["doh_backoff"])
        app_restore.compatible(self.base, "1.6.0-rc.91")
        with self.assertRaisesRegex(ValueError, "DoH"):
            app_restore.compatible(self.base, "1.6.0-rc.90")
        config.update_dns({"router": True, "doh_backoff": False}, self.base)
        self.assertNotIn("doh_backoff", config.read(self.path)["dns"])
        app_restore.compatible(self.base, "1.6.0-rc.90")

    def test_dns_update_is_independent_and_default_off(self):
        self.assertFalse(config.status(self.base, self.base)["dns"]["router"])
        with self.assertRaises(ValueError):
            config.update_dns({"router": True}, self.base)
        self.update(MAIN, BACKUP, mtu_main=1380)
        before = config.read(self.path)
        with patch("vless.config.resolve", side_effect=AssertionError("unexpected DNS")), \
             patch("vless.config.check", side_effect=AssertionError("unexpected Xray check")):
            saved = config.update_dns({"router": True, "intercept": True,
                                       "clients": "192.168.84.50"}, self.base)
        after = config.read(self.path)
        self.assertEqual({k:v for k,v in after.items() if k != "dns"}, before)
        self.assertEqual(saved["clients"], "192.168.84.50/32")
        self.assertTrue(config.status(self.base, self.base)["dns"]["router"])
        with self.assertRaises(ValueError):
            config.update_dns({"primary": "127.0.0.1"}, self.base)
        self.assertEqual(config.read(self.path), after)
        self.update(recover=80)
        self.assertEqual(config.read(self.path)["dns"], saved)


    def test_routing_update_keeps_existing_server_pair_and_dns(self):
        self.assertEqual(config.status(self.base, self.base)["routing"]["mode"], "all")
        self.update(MAIN, BACKUP, mtu_main=1380)
        config.update_dns({"router": True}, self.base)
        before = config.read(self.path)
        with patch("shutil.which", return_value="/usr/sbin/ipset"), \
             patch("vless.config.resolve", side_effect=AssertionError("unexpected DNS")), \
             patch("vless.config.check", side_effect=AssertionError("unexpected Xray check")):
            saved = config.update_routing({"mode": "geoip", "countries": "CN HK",
                                           "direct_domains": "baidu.com"}, self.base)
        after = config.read(self.path)
        self.assertEqual({k:v for k,v in after.items() if k != "routing"}, before)
        self.assertEqual(saved["countries"], "cn hk")
        with self.assertRaises(ValueError):
            config.update_routing({"mode": "geoip"}, self.base)
        self.assertEqual(config.read(self.path), after)
        self.update(recover=80)
        self.assertEqual(config.read(self.path)["routing"], saved)
