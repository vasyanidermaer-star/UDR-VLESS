from concurrent.futures import Future
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from vless import config, ipv6, pbr, routeconfig, routing

CFG = dict(rail="wgclt1", table=178, mark="0x21660000/0x3ffe0000", wan="eth3")
NATIVE = dict(priority=32521, src="all", table="178", fwmark="0x21660000", fwmask="0x3ffe0000", protocol="0")
PAIR = dict(CFG, main="vless://example1", backup="vless://example2")


def guard_text(active):
    return "\n".join("-A FORWARD -m comment --comment " + pbr.firewall_tag(CFG) + "0." + k + " " + r
                     for k, r in pbr.forward6(CFG, active))


class TestIPv6(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def test_selected_profile_only_and_stale_changes(self):
        config.save(self.base / "config.json", PAIR)
        self.assertEqual(ipv6.mode(PAIR), "block")
        request = dict(profile="primary", current=ipv6.revision(PAIR), mode="route")
        for extra in (dict(mode=True), dict(profile="9"), dict(current="a"*64), dict(port=80)):
            with self.assertRaises(ValueError):
                ipv6.configure(dict(request, **extra), self.base)
        with patch.object(pbr, "detect", return_value=CFG), patch.object(ipv6, "_rules", return_value=[NATIVE]), \
                patch.object(pbr, "_run", return_value="[]"):
            ipv6.configure(request, self.base)
            changed = config.read(self.base / "config.json")
            self.assertEqual(changed, dict(PAIR, ipv6="route"))
            with self.assertRaises(ValueError):
                ipv6.configure(dict(request, mode="block"), self.base)
            ipv6.configure(dict(request, current=ipv6.revision(changed), mode="block"), self.base)
        self.assertEqual(config.read(self.base / "config.json"), PAIR)

    def test_reuses_native_rules_and_refuses_ambiguous_routes(self):
        with patch.object(ipv6, "_rules", return_value=[NATIVE]) as rules, patch.object(pbr, "_run") as run:
            self.assertEqual(ipv6.policy(CFG, "primary"), "unifi")
            ipv6.policy(CFG, "primary", remove=True)
            run.assert_not_called()
            for row in (dict(NATIVE, iif="br0"), dict(NATIVE, fwmask="0xff000000"), dict(NATIVE, src="fd00::/8"),
                        dict(NATIVE, table="179"), dict(NATIVE, table="179", priority=30780),
                        dict(NATIVE, suppress_prefixlen=0), dict(NATIVE, suppress_ifgroup=7)):
                rules.return_value = [row]
                with self.assertRaises(RuntimeError):
                    ipv6.policy(CFG, "primary")
            run.assert_not_called()

    def test_even_an_exact_rule_must_not_share_a_mark_with_another_table(self):
        other = dict(NATIVE, table="179", priority=100)
        with patch.object(ipv6, "_rules", return_value=[NATIVE, other]), patch.object(pbr, "_run") as run:
            with self.assertRaises(RuntimeError):
                ipv6.policy(CFG, "primary")
            run.assert_not_called()

    def test_private_rule_and_removal_are_exact(self):
        own = dict(NATIVE, priority=30780, protocol=ipv6.PROTO)
        with patch.object(ipv6, "_rules", side_effect=[[], [own], [own]]), patch.object(pbr, "_run") as run:
            self.assertEqual(ipv6.policy(CFG, "primary"), "managed")
            ipv6.policy(CFG, "primary", remove=True)
            add, remove = [item.args for item in run.call_args_list]
            self.assertEqual(add[:4], ("ip", "-6", "rule", "add"))
            self.assertEqual(remove[:4], ("ip", "-6", "rule", "del"))
            self.assertEqual(add[4:], remove[4:])
            self.assertIn("30780", add)
            self.assertIn(CFG["mark"], add)
            self.assertIn(ipv6.PROTO, add)

    def test_foreign_defaults_not_deleted(self):
        raw = [dict(dst="default", metric=5, protocol="4", dev="eth3")]
        with patch.object(pbr, "_run", return_value=json.dumps(raw)) as run:
            with self.assertRaises(RuntimeError):
                ipv6.routes(CFG, config.NAMES, "vlmain")
            ipv6.routes(CFG, config.NAMES, None, remove=True)
            self.assertEqual(run.call_count, 2)

    def test_route_switch_preserves_unreachable(self):
        raw = [dict(dst="default", metric=6, protocol="198", type=7),
               dict(dst="default", metric=5, protocol="198", dev="vlbackup")]
        both = [*raw, dict(raw[1], dev="vlmain")]
        with patch.object(pbr, "_run", side_effect=[json.dumps(raw), "", json.dumps(both), ""]) as run:
            ipv6.routes(CFG, config.NAMES, "vlmain")
            add, check, delete = [item.args for item in run.call_args_list[1:]]
            self.assertEqual(add[3:7], ("append", "default", "dev", "vlmain"))
            self.assertIn("show", check)
            self.assertEqual(delete[3:7], ("del", "default", "dev", "vlbackup"))
        for observed in (raw, both[1:], [*both, dict(both[-1], protocol="4", dev="wan")]):
            with patch.object(pbr, "_run", side_effect=[json.dumps(raw), "", json.dumps(observed)]) as run:
                with self.assertRaises(RuntimeError):
                    ipv6.routes(CFG, config.NAMES, "vlmain")
                self.assertFalse(any("del" in call.args for call in run.call_args_list))

    def test_effective_uses_actual_table_protocol_and_device(self):
        good = dict(dst="default", table=178, metric=5, dev="vlmain", protocol="198")
        with patch.object(ipv6, "lookup", return_value=good) as query:
            self.assertTrue(ipv6.effective(CFG, "vlmain"))
            for override in (dict(dev="eth3"), dict(protocol="196"), dict(table="201"), dict(metric=512)):
                query.return_value = dict(good, **override)
                self.assertFalse(ipv6.effective(CFG, "vlmain"))

    def test_protection_uses_exact_rules_and_rejects_late_drop(self):
        for active in (None, "vlmain", "vlbackup"):
            rules = guard_text(active)
            self.assertTrue(ipv6.verified_guard(CFG, rules, active))
            self.assertFalse(ipv6.verified_guard(CFG, "-A FORWARD -j ACCEPT\n" + rules, active))
            self.assertFalse(ipv6.verified_guard(CFG, rules.replace("DROP", "ACCEPT"), active))
        self.assertFalse(ipv6.verified_guard(CFG, guard_text(None), "vlmain"))
        specs = pbr.firewall_rules(CFG, "vlbackup", active6="vlmain")
        self.assertEqual(specs[1][3], pbr.forward6(CFG))

    def test_per_tunnel_sources_unique(self):
        addresses = {ipv6.address(slot, name) for slot in ipv6.SLOTS for name in ipv6.names_for(slot)}
        self.assertEqual(len(addresses), 18)

    def test_ipv6_never_opens_until_current_process_passes_probe(self):
        pool = Mock()
        probe1, probe2 = Future(), Future()
        pool.submit.side_effect = [probe1, probe2]
        route = dict(CFG, ipv6="route")
        mgr = ipv6.Manager("primary", self.base)
        with patch.object(pbr, "detect", return_value=CFG), patch.object(ipv6, "policy"), \
                patch.object(ipv6, "effective", return_value=True), patch.object(ipv6, "routes"), \
                patch.object(ipv6, "ensure_address"), patch.object(ipv6, "ancillary"), \
                patch.object(ipv6, "forget_flows"), patch.object(ipv6, "guard") as guard:
            self.assertEqual(mgr.reconcile(route, "vlmain", 41, pool)["status"], "checking")
            self.assertIsNone(mgr.active)
            probe1.set_result(91)
            self.assertEqual(mgr.reconcile(route, "vlmain", 41, pool)["latency_ms"], 91)
            guard.assert_called_with(CFG, "vlmain")
            self.assertEqual(mgr.reconcile(route, "vlmain", 42, pool)["status"], "checking")
            guard.assert_called_with(CFG, None)
            probe2.set_result(None)
            self.assertEqual(mgr.reconcile(route, "vlmain", 42, pool)["status"], "probe_failed")
            self.assertIsNone(mgr.active)
            self.assertEqual(mgr.reconcile(route, None, None, pool)["status"], "no_channel")

    def test_domain_and_device_marks_only_with_verified_tun(self):
        d = routeconfig.normalize(dict(tunnel_domains="example.com", devices="aa:bb:cc:dd:ee:ff vpn"))
        reg = dict(CFG, ipv6="route")
        def rules(cfg):
            return routing.decision_rules(d, cfg, ["br0"], [("wgsrv0", "10.8.0.0/24")], [], None, [], "vlmain")[2:]
        m, g = rules(reg)
        self.assertNotIn("-g UVR6V", " ".join(m["UVR6P"]))
        self.assertIn("-i wgsrv0 -j DROP", g["UVR6G"])
        m, _ = rules(dict(reg, _active6="vlmain"))
        self.assertIn("UVR_TUN6 dst -g UVR6V", " ".join(m["UVR6P"]))
        self.assertIn("aa:bb:cc:dd:ee:ff -g UVR6V", " ".join(m["UVR6P"]))
