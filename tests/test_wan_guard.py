"""Synthetic-only tests for explicit WAN controls, cache and ownership."""
import argparse
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import app_restore, backup, config, events, netfilter, pbr, profile_control, upgrade
from vless import wan_guard as guard, wan_filter as firewall, wan_policy as policy


def choice(**opts):
    return dict(policy.BASE, **opts)


class Guard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.run = self.root / "run"
        self.run.mkdir()
        config.save(self.root / "config.json", {"wan": "wan1", "ips": ["192.0.2.1"],
                                               "standbys": [{"ip": "192.0.2.2", "link": "test", "mtu": 1400}]})
        config.save(self.root / "profiles.json", {"1": {"ips": ["192.0.2.3", "192.0.2.4"]}})
        self.owner = "aabbccddeeff"
        self.cfg = choice(rate=7)
        self.item = dict(owner=self.owner, policy=self.cfg)
        self.settings = self.root / policy.FILE
        self.fw = firewall.Firewall(self.owner)

    def test_default_does_not_read_firewall_or_create_files(self):
        with patch.object(pbr, "_run") as call, patch.object(config, "save") as save:
            self.assertEqual(guard.summary(self.root, self.run), {"enabled": False})
            self.assertFalse(guard.tick(self.root, self.run, {}))
            guard.cleanup(self.root, self.run)
            self.assertFalse(any(self.run.iterdir()))
            self.assertFalse(self.settings.exists())
            call.assert_not_called()
            save.assert_not_called()
        self.assertIn(policy.FILE, upgrade.STATE)
        self.assertNotIn(policy.FILE, backup.PORTABLE_STATE)

    def test_uninstall_preserves_opt_in_for_restore(self):
        config.save(self.settings, self.item)
        cached = self.root / ("wan-geo-" + "a" * 16 + ".json")
        cached.write_text("fixture")
        with patch.object(guard, "_reconcile") as detach:
            guard.cleanup(self.root, self.run, preserve=True)
            detach.assert_called_once_with(self.root, self.run, dict(owner=self.owner, policy=None))
        self.assertEqual(policy.settings(self.root), self.item)
        self.assertEqual(cached.read_text(), "fixture")

    def test_input_boundaries_and_no_unrequested_broadening(self):
        invalid = ({}, {"rate": True}, {"rate": 1}, {"rate": 21}, {"rate": 2, "hours": 25},
                   {"closed": [False]}, {"closed": list(range(1, 17))}, {"closed": ["22"]},
                   {"closed": [0]}, {"ports": [25]}, {"countries": ["fr"]},
                   {"countries": ["xx"], "ports": [25]}, {"rate": 2, "allow": ["0.0.0.0/0"]},
                   {"rate": 2, "allow": ["192.0.2.0/24\n-A INPUT -j DROP"]},
                   {"ports": [80], "countries": ["de"], "closed": [80]}, {"closed": [22], "force": True})
        for opt in invalid:
            with self.subTest(opt=opt), self.assertRaises(ValueError):
                policy.validate(choice(**opt))
        result = policy.validate(choice(rate=3, closed=[2100, 2100], allow=["192.0.2.3", "192.0.2.3/32"]))
        self.assertEqual((result["closed"], result["allow"]), ([2100], ["192.0.2.3/32"]))
        for wan in ("lo", "br0", "wgclt1", "tlprt0", "vlmain", "eth1 -j RETURN"):
            config.save(self.root / "config.json", {"wan": wan})
            with self.assertRaises(ValueError):
                policy.interface(self.root)

    def test_cli_must_explicitly_confirm_an_edit(self):
        parser = argparse.ArgumentParser()
        guard.add_commands(parser)
        with patch.object(argparse.ArgumentParser, "error", side_effect=ValueError("not confirmed")):
            for args in (["apply", "--rate", "7"], ["off"], ["geo"], ["unban", "192.0.2.1"]):
                with self.assertRaises(ValueError):
                    parser.parse_args(args)
        result = parser.parse_args(["preview", "--rate", "7", "--geo-ports", "80,443", "--countries", "dE,FR"])
        result.cmd = "security"
        self.assertIsNone(events.cli_action(result))
        rule = policy.parse(result)
        self.assertEqual((rule["rate"], rule["ports"], rule["countries"]), (7, [80, 443], ["de", "fr"]))
        self.assertTrue(parser.parse_args(["status", "--json"]).json)
        self.assertTrue(parser.parse_args(["--json"]).json)

    def test_known_servers_and_recent_inbound_peers(self):
        nets = policy.exemptions(self.root, self.cfg)
        self.assertTrue({"192.0.2.%d/32" % i for i in range(1, 5)}.issubset(nets))
        self.assertIn("10.0.0.0/8", nets)
        paths = [Path("/s/wgsrv1"), Path("/s/wgclt1"), Path("/s/lo")]
        sample = ["a 900\nb 950\nc 705\nd 1001\n", "a 8.8.8.8:8000\nb [2001:db8::1]:8000\nc 1.1.1.1:8000\nd 9.9.9.9:8000\n"]
        with patch.object(Path, "iterdir", return_value=iter(paths)), patch.object(pbr, "_run", side_effect=sample) as read:
            self.assertEqual(policy.peers(1000), ["8.8.8.8"])
        self.assertEqual([x.args[-1] for x in read.call_args_list], ["latest-handshakes", "endpoints"])
        self.assertTrue(all(call.args[2] == "wgsrv1" for call in read.call_args_list))

    def test_ambiguous_destinations_decline_closed_ports(self):
        data = "*filter\n:UBIOS_WAN_LOCAL_USER - [0:0]\n-A UBIOS_WAN_LOCAL_USER %s -j ACCEPT\nCOMMIT\n"
        for condition, expected in (("-p tcp --dport 8000:8100", {5200}),
                                    ("-p tcp ! --dport 80", set()), ("-p tcp -m set --match-set users src", set()),
                                    ("-p udp --dport 5200", {5200, 8040}),
                                    ("-p tcp -m conntrack --ctstate ESTABLISHED", {5200, 8040})):
            self.assertEqual(policy._reserved({5200, 8040}, data % condition, "filter", "wan1"), expected)
        self.assertFalse(policy._reserved({123}, "*filter\nCOMMIT\n", "filter", "wan1"))
        with patch.object(policy, "closed", return_value=[]), patch.object(firewall.Firewall, "sync") as sync:
            with self.assertRaises(ValueError):
                guard.change(self.root, self.run, choice(closed=[5200]))
            sync.assert_not_called()

    def test_geo_cannot_use_wan_or_tiny_modified_or_private_data(self):
        src = ["11.0.%d.0/24" % i for i in range(51)]
        for err in (src[:49], src + [src[0]], src + ["10.0.0.0/8"], src + ["0.0.0.0/0"]):
            with self.assertRaises(ValueError):
                policy._checked(["de"], err, 10)
        with patch.object(policy.routelists, "download", return_value=src) as download:
            with self.assertRaises(ValueError):
                policy.fetch_geo(self.run, ["de"])
            download.assert_not_called()
            config.save(self.run / "state.json", dict(active="vlmain", pbr_ok=True))
            data = policy.fetch_geo(self.run, ["de"])
            self.assertEqual(download.call_args.args[0]["list_path"], "tunnel")
            self.assertEqual(download.call_args.args[1], "vlmain")
        policy.store_geo(self.root, data)
        self.assertFalse(policy.expired(data))
        self.assertEqual(policy.load_geo(self.root, ["de"]), data)
        self.assertIsNone(policy.load_geo(self.root, ["fr"]))
        data["networks"].pop()
        policy.store_geo(self.root, data)
        with self.assertRaises(ValueError):
            policy.load_geo(self.root, ["de"])

    def test_old_kit_and_unknown_owner_are_rejected(self):
        config.save(self.settings, self.item)
        with self.assertRaises(ValueError):
            app_restore.compatible(self.root, "1.6.0-rc.49")
        app_restore.compatible(self.root, "1.6.0-rc.50")
        for value in (dict(self.item, owner="other"), [], dict(self.item, extra=True)):
            config.save(self.settings, value)
            with self.assertRaises(ValueError):
                policy.settings(self.root)
        for owner in ("123456", "a" * 24, "bad\n--test", True):
            with self.assertRaises(ValueError):
                firewall.Firewall(owner)

    def test_unrecognized_rules_cannot_be_removed(self):
        for row in ("-A UVWI" + self.owner + " -j ACCEPT",
                    "-A INPUT -j UVWI" + self.owner,
                    "-A INPUT -m set --match-set " + self.fw.peer + " src -j DROP"):
            with patch.object(pbr, "rule_snapshot", return_value=row), patch.object(netfilter, "commit") as commit:
                with self.assertRaises(ValueError):
                    self.fw.remove()
                commit.assert_not_called()
        self.assertTrue(netfilter._safe_command("-F UVWI" + self.owner))
        self.assertFalse(netfilter._safe_command("-F UVWI" + self.owner + "0"))
        self.assertFalse(netfilter._safe_command("-F INPUT"))
        self.assertTrue(netfilter._safe_command("-N UVWI" + self.owner))
        self.assertFalse(netfilter._safe_command("-X INPUT"))
        self.assertFalse(pbr.inbound_hook(("-i wan1 -m comment --comment " + self.fw.tag + " -j ACCEPT").split()))

    def test_filter_rules_no_global_permissions_no_rate_on_router(self):
        sample = choice(rate=12, hours=2, closed=[33333], ports=[5432], countries=["de"])
        rules = self.fw._rules("wan1", sample, [33333], "safe", "country")
        local = [r for r in rules if r.startswith("-A UVWI")]
        transit = [r for r in rules if r.startswith("-A UVWF")]
        self.assertEqual(len([r for r in rules if r.startswith("-I ") and " 1 -i wan1 " in r]), 2)
        self.assertFalse(any("ACCEPT" in r or "REJECT" in r for r in rules))
        self.assertTrue(all("--dport 5432" in r for r in local if "country" in r))
        self.assertFalse(any("-m recent" in r for r in local))
        self.assertTrue(all("--ctorigdstport 5432" in r for r in transit if "country" in r))
        self.assertTrue(any("--hitcount 12" in r and "--timeout 7200" in r and "--ctstate DNAT" in r for r in transit))
        self.assertLess(next(i for i, r in enumerate(transit) if "--ctorigdstport 80 " in r),
                        next(i for i, r in enumerate(transit) if "--rsource" in r))

    def test_no_ip_in_web_and_expiring_unban_capability(self):
        config.save(self.settings, self.item)
        data = {"198.51.100.40": {"seconds": 23, "packets": 567}}
        with patch.object(firewall.Firewall, "_owned", return_value={self.fw.sets["rate"]}), \
                patch.object(firewall, "_save", return_value=data), \
                patch.object(guard.time, "time", return_value=3000) as now, \
                patch.object(firewall.Firewall, "release") as release:
            view = guard.summary(self.root, self.run)
            self.assertNotIn("198.51.", json.dumps(view))
            self.assertIn("198.51.100.40", json.dumps(guard.bans(self.root)))
            self.assertEqual(view["bans"][0]["label"], guard.bans(self.root)[0]["label"])
            token = view["bans"][0]["id"]
            approved = dict(id=token, confirm=True)
            now.return_value = 3121
            with self.assertRaises(ValueError):
                guard.unban(self.root, fields=approved)
            for args in (dict(id=token), dict(id=token, confirm=1), dict(approved, ip="8.8.8.8")):
                with self.assertRaises(ValueError):
                    profile_control._apply("security-unban", args)
            release.assert_not_called()
            now.return_value = 3061
            self.assertEqual(guard.unban(self.root, fields=approved), {"released": 1})
            release.assert_called_once_with("rate", "198.51.100.40")

    def test_crash_recovery_only_uses_committed_file(self):
        config.save(self.root / guard._PENDING, {"owner": self.owner})
        with patch.object(guard, "_reconcile") as sync:
            guard._recover(self.root, self.run)
            sync.assert_called_once_with(self.root, self.run, {"owner": self.owner, "policy": None})
            self.assertFalse((self.root / guard._PENDING).exists())
        config.save(self.settings, self.item)
        config.save(self.root / guard._PENDING, {"owner": self.owner})
        with patch.object(guard, "_reconcile") as sync:
            guard._recover(self.root, self.run)
            sync.assert_called_once_with(self.root, self.run, self.item)
        with patch.object(guard, "_reconcile", side_effect=[RuntimeError("kernel rejected"), None]) as sync:
            with self.assertRaises(RuntimeError):
                guard.change(self.root, self.run, choice(rate=20))
            self.assertEqual(guard.policy.settings(self.root), self.item)
            self.assertEqual(sync.call_args_list[-1].args[2], self.item)
            self.assertFalse((self.root / guard._PENDING).exists())
