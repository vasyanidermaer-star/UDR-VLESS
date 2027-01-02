import ipaddress
import json
from pathlib import Path
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch

from vless import config, dnswire, routeconfig as policy, routing, routelists, routecheck


def query(domain="www.example.com", qtype=1):
    return (b"\x42\xab" + struct.pack("!5H", 0x0100, 1, 0, 0, 0)
            + b"".join(bytes([len(p)]) + p.encode() for p in domain.split("."))
            + b"\0" + struct.pack("!HH", qtype, 1))


def answer(msg, address, *, ttl=90):
    _, end = dnswire.question(msg)
    ip = ipaddress.ip_address(address)
    return (msg[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + msg[12:end]
            + b"\xc0\x0c" + struct.pack("!HHIH", 1 if ip.version == 4 else 28, 1, ttl, len(ip.packed))
            + ip.packed)


def single_wan_fixture():
    return """-A PREROUTING -j UBIOS_PREROUTING_JUMP
-A UBIOS_PREROUTING_JUMP -j UBIOS_PREROUTING_PBR
-A UBIOS_PREROUTING_JUMP -j UBIOS_WF_PRE_JUMP
-A UBIOS_PREROUTING_PBR -s 10.77.0.10/32 -j MARK --set-xmark 0x21660000/0x3ffe0000
-A UBIOS_PREROUTING_PBR -s 10.77.0.10/32 -j RETURN
-A UBIOS_WF_PRE_JUMP -j UBIOS_WF_RESTORE_MARK
-A UBIOS_WF_PRE_JUMP -j UBIOS_WF_IN_WANS
-A UBIOS_WF_PRE_JUMP -j UBIOS_WF_GROUP_0_SINGLE
-A UBIOS_WF_RESTORE_MARK -m connmark ! --mark 0x20000000/0x20000000 -j RETURN
-A UBIOS_WF_RESTORE_MARK -j CONNMARK --restore-mark --nfmask 0x3ffe0000 --ctmask 0x3ffe0000
-A UBIOS_WF_IN_WANS -m state ! --state NEW -j RETURN
-A UBIOS_WF_IN_WANS -i wan0 -j UBIOS_WF_IFACE_WAN0
-A UBIOS_WF_GROUP_0_SINGLE -m state ! --state NEW -j RETURN
-A UBIOS_WF_GROUP_0_SINGLE -p tcp -m tcp --dport 53 -m addrtype --dst-type LOCAL -j RETURN
-A UBIOS_WF_GROUP_0_SINGLE -p udp -m udp --dport 53 -m addrtype --dst-type LOCAL -j RETURN
-A UBIOS_WF_GROUP_0_SINGLE -m mark ! --mark 0x20000000/0x20000000 -j MARK --set-xmark 0x21940000/0x3ffe0000
-A UBIOS_WF_GROUP_0_SINGLE -j CONNMARK --save-mark --nfmask 0x3ffe0000 --ctmask 0x3ffe0000
"""


class SingleWAN(unittest.TestCase):
    cfg = dict(rail="wgclt1", table=179, mark="0x21660000/0x3ffe0000", wan="wan0")
    lookup = "1100:\tfrom all fwmark 0x21940000/0x3ffe0000 lookup 201.wan0\n"

    def test_require_unambiguous_automatic_wan_path(self):
        native = single_wan_fixture()
        detect = routing.single_wan_mark
        self.assertEqual(detect(self.cfg, native, self.lookup), "0x21940000/0x3fff0000")
        for other in (
            native + "-A PREROUTING -j THIRD_PARTY",
            native + "-A UBIOS_PREROUTING_PBR -j MARK --set-xmark 0x21940000/0x3ffe0000",
            native + "-A UBIOS_PREROUTING_PBR -g RETURN",
            native.replace("GROUP_0_SINGLE", "GROUP_1_MULTI"),
            native.replace("UBIOS_WF_RESTORE_MARK", "NO_RESTORE"),
            native.replace("! --state NEW", "--state NEW"),
            native.replace("-i wan0", "-i br0"),
            native.replace("-i wan0", "-i eth2"),
            native.replace("0x21940000", "0x21660000"),
            native.replace("0x21940000", "0x21940001"),
            native.replace("0x3ffe0000", "0x3fff0000"),
            native.replace("-j MARK --set-xmark 0x21660000/0x3ffe0000", "-j RETURN"),
        ):
            with self.subTest(rule=other):
                self.assertIsNone(detect(self.cfg, other, self.lookup))
        for rule in ("", self.lookup*2, self.lookup.replace("201.", "179."),
                     self.lookup.replace("wan0", "wan1"), self.lookup.replace("all ", "all iif br0 ")):
            with self.subTest(lookup=rule):
                self.assertIsNone(detect(self.cfg, native, rule))

    def test_extra_lan_only_new_connections_with_verified_marks(self):
        d = policy.normalize(dict(extra_subnets="10.77.0.11/32\n10.88.0.0/24", extra_mode="policy"))
        extras = [("br7", "10.77.0.11/32"), ("wgsrv1", "10.88.0.0/24")]
        def rules():
            return routing.decision_rules(d, self.cfg, ["br7", "br8"], extras, ["10.0.0.0/8"],
                                          None, [], "vlmain")[:2]
        self.assertNotIn("0x21940000", str(rules()))
        d["_single_wan"] = "0x21940000/0x3fff0000"
        mangle, guard = rules()
        selector = ("-i br7 -s 10.77.0.11/32 -m conntrack --ctstate NEW "
                    "-m mark --mark 0x21940000/0x3fff0000 -m connmark --mark 0x21940000/0x3fff0000")
        for table, chain, action in [(mangle, "UVR4C", "MARK --set-xmark " + self.cfg["mark"]),
                                      (guard, "UVR4Q", "DROP")]:
            special = [rule for values in table.values() for rule in values if "0x21940000" in rule]
            self.assertEqual(special, [selector + " -j " + action])
            before = table[chain][:table[chain].index(special[0])]
            self.assertTrue(any("-d 10.0.0.0/8" in rule for rule in before))
            self.assertFalse(any("! --mark" in rule for rule in before))


class Policy(unittest.TestCase):
    def test_discovered_vpn_routes_exclude_ambiguous_networks(self):
        routes = [
            {"dst": "10.8.0.0/24", "dev": "wgsrv1"},
            {"dst": "10.8.0.2", "dev": "wgsrv1"},
            {"dst": "10.9.0.2", "dev": "tlprt0"},
            {"dst": "10.0.0.0/24", "dev": "br0"},
            {"dst": "10.0.0.3", "dev": "tlprt1"},
            {"dst": "10.7.0.0/24", "dev": "wgsrv2"},
            {"dst": "10.7.0.2", "dev": "tlprt2"},
            {"dst": "10.6.0.0/24", "dev": "wgsrv1", "gateway": "10.8.0.2"},
            {"dst": "10.5.0.0/24", "dev": "tun9"},
            {"dst": "10.4.0.0/24", "dev": "wgclt2"},
            {"dst": "default", "dev": "wgsrv2"},
        ]
        cfg = {"wan": "eth3", "rail": "wgclt1", "routing": {"extra_subnets": "10.8.0.0/24"}}
        with patch.object(routing.config, "read", return_value=cfg), \
                patch.object(routing.socket, "if_nameindex", return_value=[(1, "br0")]), \
                patch.object(routing.pbr, "_run", return_value=json.dumps(routes)):
            self.assertEqual(routing.discover_vpn_subnets(Path("/unused")), [
                {"cidr": "10.5.0.0/24", "interface": "tun9", "configured": False, "kind": "tunnel"},
                {"cidr": "10.8.0.0/24", "interface": "wgsrv1", "configured": True, "kind": "wireguard"},
                {"cidr": "10.9.0.2/32", "interface": "tlprt0", "configured": False, "kind": "teleport"},
            ])
            settings = policy.normalize({"extra_subnets": "10.9.0.2 10.5.0.0/24"})
            _, extras, local, missing = routing.local_routes(cfg, settings)
        self.assertIn(("tlprt0", "10.9.0.2/32"), extras)
        self.assertIn(("tun9", "10.5.0.0/24"), extras)
        self.assertIn("10.9.0.2/32", local)
        self.assertEqual(missing, [])

    def test_vpn_bindings_are_normalized_and_checked(self):
        value = "10.8.0.4/24@wgsrv1,10.9.0.2@tlprt0 10.1.0.0/16 10.7.0.9@wgserver3"
        d = policy.normalize({"extra_subnets": value})
        self.assertEqual(d["extra_subnets"], "10.8.0.0/24@wgsrv1\n10.9.0.2/32@tlprt0\n"
                                            "10.1.0.0/16\n10.7.0.9/32@wgserver3")
        self.assertEqual(policy.normalize(d), d)
        for suffix in ("", "br0", "lo", "wgsrv+", "wgsrv1@tlprt0", "wgsrv1;", "tlprt١",
                       "wan0", "wgclt2", "vlmain", "wgserver12345678"):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                policy.normalize({"extra_subnets": "10.1.0.0/16@" + suffix})
        for bad in ("0.0.0.0/0@tlprt1", "@wgsrv1", "10.0.0.2 10.0.0.2/32@wgsrv0",
                    "10.8.0.1/24@tlprt7 10.8.0.2/24@wgsrv1",
                    "10.8.0.0/24@tlprt0 10.8.0.2/32@wgsrv0"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy.normalize({"extra_subnets": bad})
        with self.assertRaises(ValueError):
            policy.normalize({"tunnel_subnets": "10.8.0.1@tlprt0"})

    def test_missing_and_conflicting_routes_do_not_select_an_arbitrary_interface(self):
        cfg = {"wan": "wan0", "rail": "wgclt1"}
        subnet = "10.8.0.0/24"
        route = {"dst": subnet, "dev": "wgsrv1"}
        def find(rows, pin="@wgsrv1"):
            with patch.object(routing.socket, "if_nameindex", return_value=[(1, "br0")]), \
                    patch.object(routing.pbr, "_run", return_value=json.dumps(rows)):
                _, extras, _, missing = routing.local_routes(cfg, policy.normalize({"extra_subnets": subnet + pin}))
            return extras, missing
        for other in (dict(route, dev="br0"), dict(route, dev="tlprt0"),
                      dict(route, dst="10.8.0.7", dev="tlprt0"),
                      dict(route, dst="10.8.0.0/16", dev="br0")):
            with self.subTest(other=other):
                self.assertEqual(find([route, other], ""), ([], [subnet]))
                self.assertEqual(find([other, route]), ([], [subnet]))
        for wrong in (dict(route, flags=["linkdown"]), dict(route, flags=["dead"]),
                      dict(route, gateway="10.6.1.1"), dict(route, dev="br0"),
                      dict(route, dev="wgsrv2")):
            self.assertEqual(find([wrong]), ([], [subnet]))
        self.assertEqual(find([dict(route, dev="br0")], ""), ([("br0", subnet)], []))
        self.assertEqual(find([route, route, dict(route, dst="10.8.0.2")]), ([("wgsrv1", subnet)], []))

    def test_unavailable_vpn_sources_and_domain_inspection(self):
        cfg = dict(wan="wan0", rail="wgclt1", mark="0x200000/0x3ffe0000",
                   routing={"extra_subnets": "10.8.0.0/24@wgsrv1\n10.9.0.2"})
        d = policy.normalize(cfg["routing"])
        _, guard, _, v6 = routing.decision_rules(d, cfg, ["br0"], [], ["10.0.0.0/8"], None, [], "vlmain")
        self.assertIn("-i wgsrv+ -j UVR4U", guard["UVR4G"])
        self.assertNotIn("-i br0 -j UVR4U", guard["UVR4G"])
        self.assertIn("-s 10.8.0.0/24 -j DROP", guard["UVR4U"])
        self.assertIn("-s 10.9.0.2/32 -j DROP", guard["UVR4U"])
        self.assertIn("-i wgsrv1 -j DROP", v6["UVR6G"])
        self.assertFalse(any("@" in rule for chain in guard.values() for rule in chain))
        status = {"routing_status": {"ready": True, "missing": ["10.8.0.0/24", "10.9.0.2/32"],
                                     "effective_mode": "all"}, "active": "vlmain"}
        with patch.object(config, "read", return_value=cfg), patch.object(config, "status", return_value=status), \
                patch.object(routing, "set_names", return_value=set()), \
                patch.object(routecheck, "resolve", return_value=["8.8.8.8"]), \
                patch.object(routing.pbr, "_run", return_value="dev vlmain") as route:
            for src, expected in (("10.8.0.2", "blocked"), ("10.9.0.2", "unknown")):
                row = routecheck.check("example.com", source=src)["rows"][0]
                self.assertEqual(row["effective"], expected)
                self.assertIsNone(row["interface"])
            route.assert_not_called()
            status["routing_status"]["missing"] = []
            row = routecheck.check("example.com", mac="02:00:00:00:00:99", source="10.8.0.2")["rows"][0]
            self.assertEqual(row["effective"], "vpn")
            self.assertEqual(row["interface"], "vlmain")

    def test_validation(self):
        self.assertFalse(policy.enabled(policy.normalize()))
        d = policy.normalize(dict(mode="geoip", countries="HK CN,CN", direct_domains="Example.com.",
                                  tunnel_subnets="8.8.8.8", devices="AA:BB:CC:DD:EE:FF,vpn"))
        self.assertEqual(d["countries"], "cn hk")
        self.assertEqual(d["direct_domains"], "example.com")
        self.assertEqual(d["tunnel_subnets"], "8.8.8.8/32")
        self.assertEqual(d["devices"], "aa:bb:cc:dd:ee:ff vpn")
        for bad in ({"mode":"geoip"}, {"mode":"only_countries","countries":"zz"},
                    {"devices":"aa:bb:cc:dd:ee:ff bad"}, {"direct_subnets":"0.0.0.0/0"},
                    {"list_urls":"http://example.com"}, {"list_urls":"https://127.0.0.1/x"},
                    {"list_urls":"https://x:password@example.com/list"},
                    {"tunnel_domains":"evil.com;touch"}, {"mode":"unknown"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy.normalize(bad)

    def test_domain_priority(self):
        d = policy.normalize({"direct_domains":"example.com", "tunnel_domains":"a.example.com badexample.com"})
        self.assertEqual(policy.domain_kind("a.example.com", d), "direct")
        self.assertEqual(policy.domain_kind("badexample.com", d), "vpn")
        self.assertIsNone(policy.domain_kind("notexample.com", d))

    def test_native_keep(self):
        mark = "0x200000/0x3ffe0000"
        native = ("-A UBIOS_PREROUTING_PBR -s 10.0.0.2/32 -j MARK --set-xmark 0x210000/0x3fff0000\n"
                  "-A UBIOS_PREROUTING_PBR -d 8.8.8.8/32 -j MARK --set-xmark 0x210000/0x3fff0000\n"
                  "-A UBIOS_PREROUTING_PBR -m set --match-set UBIOS_dest dst -j MARK --set-xmark 0x210000/0x3fff0000\n"
                  "-A UBIOS_PREROUTING_PBR -d 9.9.9.9/32 -j MARK --set-xmark 0x400000/0x3ffe0000")
        self.assertEqual(routing.native_keep(mark, native, {"UBIOS4dest"}),
                         ["-d 8.8.8.8/32", "-m set --match-set UBIOS4dest dst"])
        self.assertIsNone(routing.native_keep(mark, native, set()))
        self.assertIsNone(routing.native_keep(mark, "", set()))
        self.assertIsNone(routing.native_keep(mark, native.replace("-d 8.8.8.8/32", "-p tcp --dport 443"), {"UBIOS4dest"}))

    def test_nested_native_pbr_and_new_local_set_spelling(self):
        mark = "0x21660000/0x3ffe0000"
        rules = ("-A PREROUTING -j UBIOS_PREROUTING\n"
                 "-A UBIOS_PREROUTING -j UBIOS_PREROUTING_PBR\n"
                 "-A UBIOS_PREROUTING_PBR -m set ! --match-set UBIOS4_local_networks dst -j UBIOS_PBR_1\n"
                 "-A UBIOS_PBR_1 -j MARK --set-xmark 0x21670000/0x3fff0000\n"
                 "-A UBIOS_PREROUTING_PBR -d 8.8.8.8/32 -g UBIOS_PBR_2\n"
                 "-A UBIOS_PBR_2 -j MARK --set-xmark 0x21670000/0x3fff0000\n"
                 "-A PREROUTING -j UVR4V\n"
                 "-A UVR4V -j MARK --set-xmark 0x21660000/0x3ffe0000")
        self.assertEqual(routing.native_keep(mark, rules, set()), ["-d 8.8.8.8/32"])
        self.assertIsNone(routing.native_keep(mark, rules.replace("UBIOS4_local_networks", "unknown"), set()))
        kept, reason = routing.native_keep_detail(mark, rules.replace("0x3fff0000", "0x21660000"), set())
        self.assertIsNone(kept)
        self.assertIn("маска", reason)
        self.assertIsNone(routing.native_keep(mark, "-A PREROUTING -j UVR4V\n-A UVR4V -j MARK --set-xmark 0x21660000/0x3ffe0000", set()))

    def test_unifi_617_internet_pbr_local_dns_companions(self):
        # Exact shape from the UDR7 UniFi OS 6.1.7 mangle rules.
        mark = "0x21660000/0x3ffe0000"
        chain = "UBIOS_PREROUTING_PBR"
        src = "-m set --match-set UBIOS_trafficroute_net4_1 src"
        local = "-m set --match-set UBIOS_local_network dst"
        broad = src + " " + local.replace("--match-set", "! --match-set")
        assignment = " -j MARK --set-xmark 0x21670000/0x3fff0000"
        base = ["-A PREROUTING -j UBIOS_PREROUTING_JUMP",
                "-A UBIOS_PREROUTING_JUMP -j " + chain]
        prefix = "-A " + chain + " "
        base += [prefix + broad + " -m comment --comment 00000001095216670481" + assignment,
                 prefix + broad + " -j RETURN"]
        companions = []
        for proto in ("tcp", "udp"):
            selectors = "-p " + proto + " " + src + " " + local + " -m " + proto + " --dport 53"
            companions += [prefix + selectors + " -m state --state NEW -m limit --limit 50/sec -j NFLOG --nflog-prefix \"test;TRAFFIC_ROUTE;NONE;wgclt1\"",
                           prefix + selectors + " -m comment --comment 00000000004294977298" + assignment,
                           prefix + selectors + " -j RETURN"]
        other = [prefix + broad.replace("net4_1", "net4_2") + assignment.replace("21670000","21690000"),
                 prefix + broad.replace("net4_1", "net4_2") + " -j RETURN"]
        rules = "\n".join(base + companions + other)
        kept, reason = routing.native_keep_detail(mark, rules, {"UBIOS_local_network"})
        self.assertEqual(kept, [])
        self.assertIn("DNS-правил: 2", reason)
        # Both protocols and both adjacent RETURNs are required, even if
        # the non-local MARK was recognized. The protocol order may vary.
        swapped = "\n".join(base + companions[3:] + companions[:3])
        self.assertEqual(routing.native_keep(mark, swapped, {"UBIOS_local_network"}), [])
        for partial in (companions[:3], companions[3:], companions[:-1],
                        companions[:3] * 2, companions + companions[:3]):
            with self.subTest(partial=partial):
                self.assertIsNone(routing.native_keep(mark, "\n".join(base + partial),
                                                      {"UBIOS_local_network"}))
        # Native explicit destinations are still preserved.
        explicit = prefix + "-d 8.8.8.8/32" + assignment
        self.assertEqual(routing.native_keep(mark, rules + "\n" + explicit,
                                             {"UBIOS_local_network"}), ["-d 8.8.8.8/32"])
        # Narrowing stays disabled if any unrecognized restricted route
        # targets the same PBR, even if a legitimate companion also exists.
        for modified in (rules.replace("--dport 53", "--dport 443", 2),
                         rules.replace(" -p tcp", " -p tcp -d 8.8.8.8/32"),
                         rules.replace("net4_1 src -m set --match-set", "net4_3 src -m set --match-set"),
                         rules.replace(" -m set --match-set UBIOS_local_network dst", " -m set --match-set UBIOS_public dst"),
                         "\n".join(base[:2] + companions),
                         "\n".join(base[:3] + companions),
                         rules.replace("21670000/0x3fff0000", "21660000/0x3ffe0000", 1),
                         rules + "\n" + prefix + "-p udp --dport 53" + assignment):
            with self.subTest(modified=modified):
                self.assertIsNone(routing.native_keep(mark, modified, {"UBIOS_local_network","UBIOS_public"}))

    def test_explicit_full_scope_is_not_default(self):
        cfg = {"mark": "0x21660000/0x3ffe0000", "routing": {"mode": "geoip", "countries": "cn"}}
        with patch("vless.routing.pbr._run", side_effect=RuntimeError("test")):
            self.assertIsNone(routing.read_keep(cfg, set()))
            cfg["routing"]["native_scope"] = "full"
            self.assertEqual(routing.read_keep(cfg, set()), [])
        with self.assertRaises(ValueError):
            policy.normalize({"native_scope": "unsafe"})

    def test_decision_order_and_empty_lists(self):
        cfg = {"mark":"0x200000/0x3ffe0000"}
        d = policy.normalize(dict(mode="geoip",countries="cn",direct_subnets="8.8.8.8",
                                  tunnel_domains="example.com",devices="aa:bb:cc:dd:ee:ff vpn"))
        r = routing.decision_rules(d,cfg,["br7"],[],["10.0.0.0/8"],"UVR_L_test",[],"vlbackup")
        chain = r[0]["UVR4C"]
        self.assertLess(next(i for i,x in enumerate(chain) if "--mac-source" in x),
                        next(i for i,x in enumerate(chain) if "8.8.8.8/32" in x))
        self.assertLess(next(i for i,x in enumerate(chain) if "8.8.8.8/32" in x),
                        next(i for i,x in enumerate(chain) if "UVR_TUN4" in x))
        self.assertIn("0x0/0x3fff0000", " ".join(r[0]["UVR4D"]))
        self.assertEqual(r[1]["UVR4B"],["! -o vlbackup -j DROP"])
        self.assertFalse(any("UVR_L_test" in x for x in routing.decision_rules(d,cfg,["br7"],[],[],None,[],None)[0]["UVR4C"]))

    def test_current_list_not_pruned_when_worker_finishes_during_reconcile(self):
        mgr=routing.Manager()
        cfg=dict(rail="wgclt1",table=179,mark="0x200000/0x3ffe0000",wan="eth3",
                 routing={"mode":"geoip","countries":"cn"})
        with patch("vless.routing.shutil.which",return_value="/sbin/ipset"), \
             patch("vless.routing.ensure_domains"), \
             patch("vless.routing.local_routes",return_value=(["br7"],[],[],[])), \
             patch.object(mgr.lists,"prepare",return_value=None), \
             patch.object(mgr.lists,"prune") as prune, \
             patch.object(mgr.chains,"sync"):
            mgr.reconcile(cfg,"vlmain",[])
            prune.assert_called_once_with(routelists.PREFIX+routelists.key_for(policy.normalize(cfg["routing"])))
        self.assertTrue(mgr.ready)

    def test_dns_answer_records(self):
        m=query()
        self.assertEqual(routing.answer_records(answer(m,"8.8.8.8")),
                         [(ipaddress.ip_address("8.8.8.8"),90)])
        self.assertEqual(routing.answer_records(answer(m,"192.168.1.1")),[])
        self.assertEqual(routing.answer_records(answer(query(qtype=28),"2001:4860:4860::8888")),
                         [(ipaddress.ip_address("2001:4860:4860::8888"),90)])
        mgr=routing.Manager()
        mgr.d=policy.normalize({"tunnel_domains":"example.com"})
        mgr.ready=True
        with patch("vless.routing.routelists.restore") as restore:
            mgr.learn(m,answer(m,"8.8.8.8"))
            self.assertIn("add UVR_TUN4 8.8.8.8 timeout 90 -exist",restore.call_args.args[0])
            mgr.protected={"9.9.9.9"}
            restore.reset_mock()
            mgr.learn(m,answer(m,"9.9.9.9"))
            restore.assert_not_called()


class Lists(unittest.TestCase):
    def test_clean_and_transaction(self):
        result=routelists.clean(b"# header\n8.8.8.8\n1.1.1.0/24\n10.0.0.0/8\n")
        self.assertEqual({str(x) for x in result},{"8.8.8.8/32","1.1.1.0/24"})
        for raw in (b"<html>",b"10.0.0.0/8",b"8.8.8.8\ninvalid",b"0.0.0.0/0"):
            with self.assertRaises(ValueError):
                routelists.clean(raw)
        d=policy.normalize({"mode":"geoip","countries":"cn hk"})
        self.assertEqual(len(policy.list_sources(d)),2)
        def fetch(url,*args):
            if "/hk/" in url: raise ValueError("network failed")
            return b"1.1.1.0/24\n"
        with self.assertRaises(ValueError):
            routelists.download(d,"vlmain",fetch)
        with tempfile.TemporaryDirectory() as tmp:
            directory=Path(tmp)
            cached=dict(key=routelists.key_for(d),timestamp=100,nets=["8.8.8.0/24"])
            config.save(directory/"route-lists.json",cached)
            manager=routelists.Lists(directory,directory)
            manager.key=cached["key"]
            with patch("vless.routelists.download",side_effect=ValueError("failed")), \
                 patch("vless.routelists.swap") as swap:
                manager._work(d,"vlmain",manager.key)
                swap.assert_not_called()
            self.assertEqual(config.read(directory/"route-lists.json"),cached)
            self.assertEqual(manager.error,"failed")


class Diagnose(unittest.TestCase):
    def test_devices(self):
        data=[dict(dst="192.168.84.50",lladdr="AA:BB:CC:DD:EE:FF",dev="br7"),
              dict(dst="192.0.2.3",lladdr="aa:bb:cc:dd:ee:01",dev="eth3")]
        with patch("vless.routecheck.pbr._run",return_value=json.dumps(data)):
            self.assertEqual(routecheck.devices(),[dict(ip="192.168.84.50",mac="aa:bb:cc:dd:ee:ff",interface="br7")])


    def test_controller_mailbox_and_writable_refresh_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "data"
            runtime = Path(tmp) / "run"
            directory.mkdir()
            runtime.mkdir()
            config.refresh_lists(directory)
            token = config.read(directory / "routes-refresh.json")["token"]
            self.assertEqual(len(token), 32)
            self.assertFalse((runtime / "routes-refresh.json").exists())
            stop = threading.Event()
            expected = {"domain": "example.com", "rows": []}
            trace = {"profile": "1", "role": "backup", "reached": False, "hops": [{"hop": 1, "rtt_ms": None}]}
            with patch("vless.routecheck.check", return_value=expected) as check, \
                    patch("vless.routecheck.wantrace.trace", return_value=trace) as probe:
                worker = threading.Thread(target=routecheck.serve_requests,
                                          args=(stop, directory, runtime), daemon=True)
                worker.start()
                try:
                    result = routecheck.request_check("example.com", directory=directory,
                                                      runtime=runtime, timeout=3)
                    self.assertEqual(result, expected)
                    check.assert_called_once_with(directory=directory, runtime=runtime,
                                                  domain="example.com", mac="", source="")
                    self.assertFalse((directory / "route-check-request.json").exists())
                    report = routecheck.request_trace("1", "backup", directory=directory,
                                                      runtime=runtime, timeout=3)
                    self.assertEqual(report, trace)
                    probe.assert_called_once_with(profile="1", role="backup", max_hops=24,
                                                  directory=directory)
                    self.assertFalse((directory / "route-check-request.json").exists())
                    with self.assertRaises(ValueError):
                        routecheck._run_request({"kind": "trace", "args": {
                            "profile": "1", "role": "backup", "show_addresses": True}}, directory, runtime)
                    with self.assertRaises(ValueError):
                        routecheck.request_check("evil;command", directory=directory, runtime=runtime, timeout=0)
                finally:
                    stop.set()
                    worker.join(2)
