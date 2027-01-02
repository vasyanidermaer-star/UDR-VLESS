"""Проверки PBR без root и без изменений маршрутов машины, запускающей тесты."""
import json
import shlex
import subprocess
import unittest
from unittest.mock import patch

from vless import dns, pbr


RULE = "32504:\tfrom all fwmark 0x21540000/0x3ffe0000 lookup 178.wgclt1\n"
MORE = "32505: from all fwmark 0x21520000/0x3ffe0000 lookup 179.wgclt2\n"
CFG = dict(rail="wgclt1", table=178, mark="0x21540000/0x3ffe0000", wan="eth3")
FILTER = ("iptables", "filter", "FORWARD")
V6 = ("ip6tables", "filter", "FORWARD")


class Router:
    """Понимает только разрешённые операции с выделенной таблицей и правилами."""
    def __init__(self):
        self.rules = "0: from all lookup local\n" + RULE + "32766: from all lookup main\n"
        self.wan = "eth3"
        self.routes = ["default dev wgclt1 metric 37", "192.168.1.0/24 dev br0"]
        self.second_routes = ["default dev wgclt2 metric 37"]
        self.chains = {FILTER: [("-j", "UBIOS_FORWARD")], V6: [("-j", "UBIOS_FORWARD")]}
        self.changes = []
        self.block = "6"

    def run(self, *args):
        if args == ("ip", "-4", "rule", "show"):
            return self.rules
        if args == ("ip", "-4", "route", "get", "1.1.1.1"):
            return "1.1.1.1 via 192.0.2.1 dev %s table 201.%s" % (self.wan, self.wan)
        if args[:6] == ("ip", "-4", "-N", "route", "show", "table"):
            return "\n".join({"178": self.routes, "179": self.second_routes}[args[6]])
        if args[0] == "ip":
            assert args[:3] == ("ip", "-4", "route")
            assert args[-4:-1] == ("proto", "196", "table")
            table = args[-1]
            routes = {"178": self.routes, "179": self.second_routes}[table]
            self.changes.append(args)
            if args[4:6] == ("blackhole", "default"):
                assert args[6:8] == ("metric", "6")
                line = self.block + " default proto 196 metric 6"
            else:
                names = {"178": ("vlmain", "vlbackup"), "179": ("vlr1m", "vlr1b")}
                assert args[4:6] == ("default", "dev") and args[6] in names[table]
                assert args[7:9] == ("metric", "5")
                line = "default dev %s proto 196 scope 253 metric 5" % args[6]
            if args[3] in ("add", "append"):
                assert line not in routes
                routes.append(line)
            else:
                assert args[3] == "del"
                routes.remove(line)
            return ""
        assert args[0] in ("iptables", "ip6tables") and args[1:4] == ("-w", "3", "-t")
        cmd, table, action, chain = args[0], args[4], args[5], args[6]
        entries = self.chains.setdefault((cmd, table, chain), [])
        if action == "-S":
            return "\n".join(["-P %s ACCEPT" % chain] +
                             [shlex.join(("-A", chain) + r) for r in entries])
        self.changes.append(args)
        if action == "-I":
            if (cmd, table, chain) != ("iptables", "mangle", "FORWARD"):
                assert args[7] == "1"
            index = int(args[7]) - 1
            assert 0 <= index <= len(entries)
            entries.insert(index, args[8:])
        else:
            assert action == "-D"
            entries.remove(args[7:])
        return ""

    def commit(self, tool, table, operations):
        for line in operations:
            self.run(tool, "-w", "3", "-t", table, *shlex.split(line))

    def has_route(self, dev):
        return any(line.startswith("default dev %s " % dev) for line in self.routes)

    def guarded(self):
        return any("DROP" in row and CFG["mark"] in row for row in self.chains[FILTER])


class PBRTest(unittest.TestCase):
    def setUp(self):
        self.r = Router()
        patcher = patch.object(pbr, "_run", self.r.run)
        patcher.start()
        self.addCleanup(patcher.stop)
        commit = patch.object(pbr.netfilter, "commit", self.r.commit)
        commit.start()
        self.addCleanup(commit.stop)

    @patch.object(pbr.netfilter, "can_reject", return_value=True)
    def test_vision_rejects_only_with_active_mark_and_route(self, available):
        link = "vless://12345678-1234-1234-1234-123456789abc@%s:443?security=tls&sni=example.com&flow=xtls-rprx-vision"
        cfg = dict(CFG, main=link % "192.0.2.2", backup=(link % "192.0.2.3") + "-udp443")
        for dev, active6 in (("vlmain", None), ("vlmain", "vlmain"), ("vlbackup", "vlbackup"), (None, None)):
            pbr.reconcile(cfg, dev, active6=active6)
            self.assertTrue(pbr.kill_switch(cfg, dev, active6=active6))
            for key, selected in ((FILTER, dev), (V6, active6)):
                rules = self.r.chains[key]
                rejected = [item for item in rules if "REJECT" in item]
                self.assertEqual(len(rejected), int(selected == "vlmain"))
                if rejected:
                    self.assertEqual(rejected[0], rules[0])
                    spec = pbr.split_comment(list(rules[0]))[1]
                    self.assertEqual(spec, ["-o", "vlmain", "-p", "udp", "-m", "mark", "--mark", CFG["mark"],
                                            "-m", "udp", "--dport", "443", "-j", "REJECT", "--reject-with",
                                            pbr.netfilter.UNREACHABLE[key[0]]])
            self.r.changes.clear()
            pbr.reconcile(cfg, dev, active6=active6)
            self.assertFalse(self.r.changes)
        self.assertNotIn("_vision", cfg)
        available.return_value = False
        pbr.reconcile(cfg, "vlmain", active6="vlmain")
        self.assertTrue(pbr.kill_switch(cfg, "vlmain", active6="vlmain"))
        self.assertFalse(any("REJECT" in r for k in (FILTER, V6) for r in self.r.chains[k]))

    @patch.object(pbr.netfilter, "can_reject", return_value=True)
    def test_vision_uses_the_selected_link_including_extra_standbys(self, available):
        link = "vless://12345678-1234-1234-1234-123456789abc@%s:443?security=tls&sni=example.com"
        cfg = dict(CFG, main=link % "192.0.2.2", backup=link % "192.0.2.3",
                   standbys=[dict(link=link % "192.0.2.4" + "&flow=xtls-rprx-vision", ip="192.0.2.4", mtu=1400)])
        names = ("vlr1m", "vlr1b", "vlr1e1")
        for dev in (*names, None, pbr.WAN):
            binding = pbr.firewall_policy(cfg, dev, names)
            self.assertEqual(binding.get("_vision"), dev if dev == "vlr1e1" else None)
            self.assertNotIn("vless://", str(binding))
            rules = pbr.firewall_rules(binding, dev, names)[0][3]
            self.assertEqual(any("REJECT" in spec for _, spec in rules), dev == "vlr1e1")
        available.assert_called_once_with("iptables")
        single = dict(CFG, main=cfg["standbys"][0]["link"], single=True)
        self.assertEqual(pbr.firewall_policy(single, "vlmain", ("vlmain",))["_vision"], "vlmain")

    def test_second_profile_fails_over_without_changing_primary(self):
        self.r.rules += MORE
        route = pbr.detect("wgclt2")
        names = ("vlr1m", "vlr1b")
        pbr.reconcile(CFG, "vlmain")
        primary = self.r.routes[:]
        pbr.reconcile(route, "vlr1m", names)
        second = self.r.second_routes[:]
        self.r.changes.clear()
        pbr.reconcile(CFG, "vlmain")
        pbr.reconcile(route, "vlr1m", names)
        self.assertEqual(self.r.changes, [])
        self.assertEqual(self.r.routes, primary)
        self.assertEqual(self.r.second_routes, second)
        pbr.reconcile(route, "vlr1b", names)
        self.assertTrue(any("dev vlr1b" in row for row in self.r.second_routes))
        pbr.reconcile(route, None, names)
        self.assertTrue(any("default proto 196 metric 6" in row for row in self.r.second_routes))
        self.assertTrue(any(route["mark"] in row and "DROP" in row for row in self.r.chains[FILTER]))
        self.assertEqual(self.r.routes, primary)
        pbr.cleanup(route, names)
        self.assertEqual(self.r.routes, primary)
        self.assertEqual(self.r.second_routes, ["default dev wgclt2 metric 37"])
        self.assertTrue(self.r.guarded())

    def test_rejects_overlapping_marks_with_different_masks(self):
        self.r.rules += MORE.replace("0x21520000/0x3ffe0000", "0x21500000/0x3ff00000")
        with self.assertRaises(RuntimeError):
            pbr.detect("wgclt1")

    def test_detect(self):
        self.assertEqual(pbr.detect(), CFG)
        self.r.rules += MORE
        with self.assertRaisesRegex(RuntimeError, "wgclt1, wgclt2"):
            pbr.detect()
        self.assertEqual(pbr.detect("wgclt2")["table"], 179)
        with self.assertRaises(RuntimeError):
            pbr.detect("wgclt3")
        self.r.rules = RULE + MORE.replace("179.", "178.")
        with self.assertRaises(RuntimeError):
            pbr.detect("wgclt1")
        self.r.rules = RULE.replace("0x21540000/0x3ffe0000", "0x6a0000/0x7e0000")
        self.assertEqual(pbr.detect()["mark"], "0x6a0000/0x7e0000")
        self.r.wan = "vlmain"
        with self.assertRaises(RuntimeError):
            pbr.detect()

    def test_only_global_default_capable_rules_are_eligible(self):
        for suffix in (" suppress_prefixlength 0", " suppress_ifgroup 5", " goto 34000"):
            self.r.rules = RULE.rstrip() + suffix
            self.assertFalse(pbr.rails())
            with self.assertRaises(RuntimeError):
                pbr.detect("wgclt1")
            self.assertTrue(pbr.rail_in_use(CFG))
        self.r.rules = RULE.rstrip() + " proto static\n" + MORE.replace("from all", "from 192.0.2.0/24")
        self.assertEqual(pbr.rails(), ["wgclt1"])
        self.assertEqual(pbr.detect(), CFG)

    def test_refuse_bad_input_before_changes(self):
        for table in (0, -1, 253, 254, 255, "main", True, 2**32):
            with self.subTest(table=table), self.assertRaises(RuntimeError):
                pbr.cleanup(dict(CFG, table=table))
        for mark in ("0x0", "0x1/0x0", "0x01/0xff; reboot", "", "0x100000000"):
            with self.subTest(mark=mark), self.assertRaises(RuntimeError):
                pbr.reconcile(dict(CFG, mark=mark), None)
        with self.assertRaises(RuntimeError):
            pbr.reconcile(CFG, "eth3")
        self.assertFalse(self.r.changes)

    def test_activation_failover_block_and_cleanup(self):
        initial = list(self.r.routes)
        pbr.reconcile(CFG, None)
        self.assertTrue(self.r.guarded())
        self.assertTrue(any("DROP" in row and CFG["mark"] in row for row in self.r.chains[V6]))
        self.assertIn("6 default proto 196 metric 6", self.r.routes)
        for dev in ("vlmain", "vlbackup", "vlmain", None):
            pbr.reconcile(CFG, dev)
            for name in ("vlmain", "vlbackup"):
                self.assertEqual(self.r.has_route(name), name == dev)
            if dev:
                self.assertIn(dev, self.r.chains[FILTER][0])
                self.assertIn("ACCEPT", self.r.chains[FILTER][0])
            else:
                self.assertIn("DROP", self.r.chains[FILTER][0])
            self.r.changes.clear()
            pbr.reconcile(CFG, dev)
            self.assertFalse(self.r.changes, "Повторная сверка не должна создавать правила")
        pbr.reconcile(CFG, "vlmain")
        pbr.cleanup(CFG)
        self.assertEqual(self.r.routes, initial)
        self.assertEqual(self.r.chains[FILTER], [("-j", "UBIOS_FORWARD")])
        self.assertEqual(self.r.chains[V6], [("-j", "UBIOS_FORWARD")])
        self.assertFalse(self.r.chains[("iptables", "mangle", "FORWARD")])
        self.assertFalse(self.r.chains[("iptables", "nat", "POSTROUTING")])
        self.r.changes.clear()
        pbr.cleanup(CFG)
        self.assertFalse(self.r.changes)

    def test_route_handover_keeps_old_path_on_rejection_or_disappearing_candidate(self):
        pbr._routes(CFG, "vlmain")
        prior = list(self.r.routes)
        for reject in (True, False):
            def refuse(*args):
                if args[:4] == ("ip", "-4", "route", "append"):
                    if reject:
                        raise RuntimeError("kernel rejected")
                    return ""
                return self.r.run(*args)
            with patch.object(pbr, "_run", side_effect=refuse), self.assertRaises(RuntimeError):
                pbr._routes(CFG, "vlbackup")
            self.assertEqual(self.r.routes, prior)
        self.r.changes.clear()
        pbr._routes(CFG, "vlbackup")
        self.assertEqual([(args[3], args[6]) for args in self.r.changes], [("append", "vlbackup"), ("del", "vlmain")])
        self.assertEqual(pbr.inspect_defaults(CFG, pbr.TUNNELS), (True, ["vlbackup"]))

    def test_kill_switch_checks_defaults_and_both_guard_bodies_read_only(self):
        for active in (None, "vlmain", "vlbackup"):
            pbr.reconcile(CFG, active, active6=active)
            self.r.changes.clear()
            self.assertIs(pbr.kill_switch(CFG, active, active6=active), True)
            self.assertIs(pbr.kill_switch(CFG, pbr.WAN), False)
            if active:
                self.assertIs(pbr.kill_switch(CFG, active), False)
            for family in (FILTER, V6):
                rows = self.r.chains[family]
                rows.insert(0, ("-j", "ACCEPT"))
                self.assertIs(pbr.kill_switch(CFG, active, active6=active), False)
                rows.pop(0)
                guard = next(i for i, row in enumerate(rows) if row[-1] == "DROP")
                original = rows[guard]
                rows[guard] = (*original[:-1], "ACCEPT")
                self.assertIs(pbr.kill_switch(CFG, active, active6=active), False)
                rows[guard] = original
                self.assertIs(pbr.kill_switch(CFG, active, active6=active), True)
            self.r.routes.remove("6 default proto 196 metric 6")
            self.assertIs(pbr.kill_switch(CFG, active, active6=active), False)
            self.assertEqual(self.r.changes, [])
        with patch.object(pbr, "_run", side_effect=RuntimeError):
            self.assertIsNone(pbr.kill_switch(CFG, None))

    def test_repairs_changed_body_with_same_comment_and_duplicates(self):
        pbr.reconcile(CFG, "vlmain")
        chain = self.r.chains[FILTER]
        expected = [r[4:] for r in chain]
        chain[2] = chain[2][:-1] + ("ACCEPT",)
        chain.insert(0, chain[0])
        pbr.reconcile(CFG, "vlmain")
        self.assertEqual([r[4:] for r in chain], expected)
        chain[2] = chain[2][:-1] + ("ACCEPT",)
        pbr.reconcile(CFG, "vlmain")
        self.assertTrue(self.r.guarded())
        self.r.changes.clear()
        pbr.reconcile(CFG, "vlmain")
        self.assertEqual(self.r.changes, [])

    def test_unifi_rebuild(self):
        self.r.block = "blackhole"
        pbr.reconcile(CFG, "vlmain")
        self.r.routes.clear()
        self.r.chains[FILTER].insert(0, ("-j", "OTHER"))
        self.r.chains[V6].clear()
        pbr.reconcile(CFG, "vlmain")
        self.assertIn("blackhole default proto 196 metric 6", self.r.routes)
        self.assertTrue(self.r.has_route("vlmain"))
        self.assertEqual(self.r.chains[FILTER][3:], [("-j", "OTHER"), ("-j", "UBIOS_FORWARD")])
        self.assertIn("DROP", self.r.chains[V6][0])

    def test_dns_forward_precedes_mss_across_unifi_rebuilds(self):
        chain = ("iptables", "mangle", "FORWARD")
        specs = ["-i br0 -p %s --dport 53 -j DROP" % proto for proto in ("udp", "tcp")]
        dns._sync(chain, specs)
        entries = self.r.chains[chain]
        for pos in (0, 1, 2, 4):
            with self.subTest(pos=pos):
                other = ("-j", "UBIOS_%d" % pos)
                entries.insert(pos, other)
                pbr.reconcile(CFG, "vlmain")
                dns._sync(chain, specs)
                self.assertEqual([r[-1] for r in entries[:2]], ["DROP", "DROP"])
                self.assertTrue(all("TCPMSS" in r for r in entries[2:6]))
                self.assertIn(other, entries[6:])
                self.assertTrue(self.r.guarded())
                self.r.changes.clear()
                pbr.reconcile(CFG, "vlmain")
                dns._sync(chain, specs)
                self.assertFalse(self.r.changes)
        dns._sync(chain, [])
        self.r.changes.clear()
        pbr.reconcile(CFG, "vlmain")
        self.assertFalse(self.r.changes)
        self.assertTrue(all("TCPMSS" in r for r in entries[:4]))

    def test_profile_drift(self):
        pbr.reconcile(CFG, "vlmain")
        self.r.rules = MORE
        self.r.changes.clear()
        with self.assertRaises(RuntimeError):
            pbr.reconcile(CFG, "vlbackup")
        self.assertIn("DROP", self.r.chains[FILTER][0])
        self.assertFalse(any(cmd[0] == "ip" for cmd in self.r.changes))
        self.r.rules = RULE.replace("178.", "179.")
        with self.assertRaises(RuntimeError):
            pbr.reconcile(CFG, "vlmain")
        self.r.rules = RULE
        self.r.wan = "eth2"
        with self.assertRaises(RuntimeError):
            pbr.reconcile(CFG, "vlmain")

    def test_conflicting_default_not_replaced(self):
        self.r.routes.append("default dev eth2 proto static metric 5")
        self.r.routes.append("6 default proto 98 metric 6")
        initial = list(self.r.routes)
        with self.assertRaises(RuntimeError):
            pbr.reconcile(CFG, "vlmain")
        self.assertTrue(self.r.guarded())
        pbr.cleanup(CFG)
        self.assertEqual(self.r.routes, initial)


class KernelRouteTest(unittest.TestCase):
    def test_resolved_result_on_unifi_44_requires_matching_fib(self):
        cfg = dict(table=178, mark="0x21660000/0x3ffe0000", wan="eth4")
        hit = dict(dst="192.0.2.1", dev="vlmain", table="178", prefsrc="198.18.253.1",
                   mark=0x21660000, flags=[], uid=0, cache=[])
        route = dict(dst="default", dev="vlmain", protocol="196", metric=5, flags=[])
        guard = dict(type="6", dst="default", protocol="196", metric=6, flags=[])
        for dev in ("vlmain", "vlbackup"):
            with patch.object(pbr, "_run", side_effect=[
                json.dumps([dict(hit, dev=dev)]), json.dumps([guard, dict(route, dev=dev)])
            ]) as command:
                self.assertTrue(pbr.effective_route(cfg, dev))
                command.assert_called_with("ip", "-j", "-4", "-N", "route", "show",
                                           "table", "178", "match", "192.0.2.1/32")
        for change in (dict(mark=0), dict(table=201), dict(cache=None), dict(dev="eth4"),
                       dict(type="blackhole"), dict(flags=["linkdown"]), dict(gateway="192.0.2.2"),
                       dict(dst="198.51.100.1"), dict(protocol="4"), dict(metric=900)):
            with self.subTest(change=change), patch.object(pbr, "_run", side_effect=[
                json.dumps([dict(hit, **change)]), json.dumps([route, guard])
            ]):
                self.assertFalse(pbr.effective_route(cfg, "vlmain"))
        for paths in ([], [guard], [route, route], [None], {"unexpected": True}, [dict(route, metric=4)],
                      [dict(route, flags=["linkdown"])], [dict(route, protocol="4")],
                      [dict(route, dev="vlbackup")], [dict(route, type="6")], [dict(route, table=201)],
                      [dict(route, nexthops=[])], [route, dict(guard, metric=4)], [dict(route, metric="5")],
                      [route, dict(route, dst="192.0.2.0/24")], [dict(route, gateway="198.51.100.1")]):
            with self.subTest(paths=paths), patch.object(pbr, "_run", side_effect=[
                json.dumps([hit]), json.dumps(paths)
            ]):
                self.assertFalse(pbr.effective_route(cfg, "vlmain"))

    def test_resolved_wan_requires_matching_gateway_and_protocol(self):
        cfg = dict(table=178, mark="0x21660000/0x3ffe0000", wan="eth4")
        via = "198.51.100.1"
        hit = dict(dst="1.1.1.1", dev="eth4", table="178", gateway=via, mark=0x21660000, cache=[], flags=[])
        path = dict(dst="default", dev="eth4", gateway=via, protocol="199", metric=4, flags=["onlink"])
        for gateway, changes, ok in ((via, {}, True), ("198.51.100.2", {}, False),
                                     (via, dict(gateway="198.51.100.2"), False),
                                     (via, dict(protocol="16"), False)):
            with patch.object(pbr, "_run", side_effect=[json.dumps([hit]), json.dumps([dict(path, **changes)])]):
                self.assertIs(pbr.effective_route(cfg, pbr.WAN, gateway), ok)

    def test_only_exact_router_address_can_skip_the_first_route_probe(self):
        cfg = {"table": 179, "mark": "0x200000/0x3ffe0000"}
        local = dict(type="2", dst="192.0.2.1", table="255", dev="wan0")
        expected = dict(dst="default", table="179", protocol=pbr.PROTO, dev="vlmain", metric=pbr.METRIC)
        with patch.object(pbr, "_run", side_effect=[json.dumps([r]) for r in (local, expected)]) as cmd:
            self.assertTrue(pbr.effective_route(cfg, "vlmain"))
            self.assertIn("198.51.100.1", cmd.call_args.args)
        for bad in (dict(local, type="6"), dict(local, table=179), dict(local, dst="192.0.2.0/24"),
                    dict(expected, dev="wan0"), dict(expected, table=254), dict(expected, type="blackhole")):
            with patch.object(pbr, "_run", return_value=json.dumps([bad])) as cmd:
                self.assertFalse(pbr.effective_route(cfg, "vlmain"))
                self.assertEqual(cmd.call_count, 1)
        with patch.object(pbr, "_run", side_effect=[json.dumps([r]) for r in
                          (local, dict(local, dst="198.51.100.1"))]):
            self.assertFalse(pbr.effective_route(cfg, "vlmain"))


class CommandTest(unittest.TestCase):
    @patch("vless.pbr.subprocess.run")
    def test_lock_timeout_not_treated_as_absence(self, run):
        run.return_value = subprocess.CompletedProcess([], 4, "", "xtables lock")
        with self.assertRaisesRegex(RuntimeError, "xtables lock"):
            pbr._firewall(CFG, "vlmain")
        run.assert_called_once()
        run.side_effect = subprocess.TimeoutExpired("ip", 8)
        with self.assertRaises(RuntimeError):
            pbr.detect()


if __name__ == "__main__":
    unittest.main()
