"""Per-subnet exit choices for routed sites and remote-access VPNs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_config import MAIN, BACKUP, CFG, with_ipset
from vless import (app_restore, chain, config, monitor, pin_routes, reports, route_exits, route_sets,
                   routecheck, routeconfig as policy, routing, transfer)


CHANNEL = "channel:primary:wgclt2"
PIN = "vless:primary:wgclt2:" + chain.node_id(chain.links.parse_vless(BACKUP))
SITE = "10.80.1.0/24"
VTI = SITE + "@vti64"
PEER = "10.80.2.0/24@wgsts1000"


def selection(source=VTI, target=PIN):
    return dict(kind="vpn", value=source, target=target)


def plan(*rows, **kwargs):
    return policy.normalize(dict(assignments=list(rows), **kwargs))


class VpnExits(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = dict(CFG, main=MAIN, backup=BACKUP, ips=["192.0.2.10", "192.0.2.20"])
        self.path = self.root / "config.json"
        config.save(self.path, self.cfg)
        self.routes = [{"dev": "vti64", "dst": SITE, "gateway": "10.10.0.1"},
                       {"dev": "wgsts1000", "dst": "10.80.2.0/24", "gateway": "10.12.0.1"}]

    def test_normalize_pin_and_host_exceptions(self):
        data = plan(selection("10.80.1.3/24@vti64"), selection("10.80.1.3@vti64", "wan"),
                    selection(PEER, CHANNEL), extra_subnets=SITE)
        self.assertEqual(policy.normalize(data), data)
        self.assertEqual(policy.configured_vpns(data),
                         {SITE: "vti64", "10.80.1.3/32": "vti64", "10.80.2.0/24": "wgsts1000"})
        self.assertTrue(monitor.has_pins(dict(self.cfg, routing=data)))
        self.assertEqual(policy.vpn_targets(data)[SITE], selection())
        self.assertFalse(policy.list_sources(data))

    def test_malformed_overlapping_and_outgoing_inputs_never_change_settings(self):
        for source in ("", "0.0.0.0/0", "2001:db8::/32", "10.1.1.1/24 10.1.1.2", "10.2.3.4,10.2.3.5",
                       "10.2.3.4@wgclt1", "10.2.3.4@vlmain", "10.2.3.4@eth3", "10.1.2.3@br7",
                       "10.1.1.1@vti+", "10.1.1.1@tun7;", "10.1.2.3@wgsts1@xfrm0", "10.2.3.4@ppp٢",
                       "10.1.1.1@vti64\n-jDROP", "10.2.3.4@wgserver12345678"):
            with self.subTest(source=source), self.assertRaises(ValueError):
                plan(selection(source))
        for source in (VTI, SITE, SITE + "@wgsts1", "10.80.1.3@wgsrv1", "10.80.0.0/16@xfrm0"):
            with self.subTest(network=source), self.assertRaises(ValueError):
                plan(selection(), selection(source, "wan"))
        with self.assertRaises(ValueError):
            plan(selection(), extra_subnets=SITE + "@tlprt0")
        with self.assertRaises(ValueError):
            plan(*(selection("10.22.0.%d" % i) for i in range(32)), extra_subnets="10.24.0.0/24")

    def test_discovery_uses_routes_not_default_uplinks_and_retains_native_next_hops(self):
        rows = self.routes + [
            {"dev": "eth3", "dst": "default"}, {"dev": "wgclt1", "dst": "10.80.3.0/24"},
            {"dev": "br7", "dst": "10.80.4.0/24"}, {"dev": "vti1", "dst": "10.80.5.0/24", "flags": ["linkdown"]},
            {"dev": "tun1", "dst": "10.80.6.0/24"}, {"dev": "ppp0", "dst": "default"},
            {"dev": "ppp0", "dst": "10.80.7.0/24"}, {"dev": "xfrm0", "dst": "10.80.8.0/24"},
            {"dev": "vtun0", "dst": "10.80.9.0/24", "gateway": "10.12.10.2"},
            {"dev": "vti70", "dst": "198.51.100.0/24", "gateway": "10.12.10.3"}]
        cfg = dict(self.cfg, routing=plan(selection(), selection("10.80.2.10", CHANNEL)))
        config.save(self.path, cfg)
        wanted = {}
        with patch.object(routing.pbr, "_run", return_value=json.dumps(rows)), \
                patch.object(routing.socket, "if_nameindex", return_value=[(1, "br7")]):
            found = routing.discover_vpn_subnets(self.root)
            self.assertEqual([x["interface"] for x in found], ["vti64","wgsts1000","tun1","xfrm0","vtun0","vti70"])
            self.assertEqual([x["kind"] for x in found], ["ipsec","site","tunnel","ipsec","openvpn","ipsec"])
            self.assertTrue(found[0]["configured"])
            _, live, local, missing = routing.local_routes(cfg, cfg["routing"], returns=wanted)
            self.assertIn("198.51.100.0/24", local)
            self.assertEqual(live, [("wgsts1000", "10.80.2.10/32"), ("vti64", SITE)])
            self.assertEqual((wanted, missing), ({}, []))
            self.assertEqual(routing.local_routes(cfg, plan(selection("10.80.4.0/24")))[3], ["10.80.4.0/24"])

    def test_transit_and_split_default_are_never_client_lans(self):
        rows = self.routes + [
            {"dev":"vti64", "dst":"10.10.0.0/30"},
            {"dev":"wgsts1000", "dst":"10.12.0.0/24"},
            {"dev":"tun8", "dst":"0.0.0.0/1", "gateway":"10.22.1.1"},
            {"dev":"tun8", "dst":"128.0.0.0/1", "gateway":"10.22.1.1"},
            {"dev":"tun8", "dst":"10.22.1.0/24"}]
        with patch.object(routing.pbr, "_run", return_value=json.dumps(rows)):
            found = routing.discover_vpn_subnets(self.root)
            self.assertEqual([x["cidr"] for x in found], [SITE, "10.80.2.0/24"])
            _, live, local, missing = routing.local_routes(self.cfg, plan(selection(), selection("10.22.1.0/24")))
        self.assertIn("10.10.0.0/30", local)
        self.assertFalse({"0.0.0.0/1", "128.0.0.0/1"} & set(local))
        self.assertEqual(live, [("vti64", SITE)])
        self.assertEqual(missing, ["10.22.1.0/24"])

    def test_unobserved_sources_and_failed_host_rules_stay_closed_after_hotplug(self):
        d = plan(selection(SITE, "wan"), selection("10.80.1.3", PIN), selection("10.99.0.1"))
        cfg = dict(self.cfg, wan="ppp0")
        with patch.object(routing.socket, "if_nameindex", return_value=[]):
            _, guard, _, _ = routing.decision_rules(d, cfg, ["br7"], [("vti64", SITE)], [], None, [], "vlmain")
        for rule in ("-i vti+", "-i wgsts+", "-i wg4+", "-i tun+"):
            self.assertIn(rule + " -j UVR4U", guard["UVR4G"])
        for rule in ("-i ppp+", "-i wg+", "-i br7", "-i wgclt1"):
            self.assertNotIn(rule + " -j UVR4U", guard["UVR4G"])
        pending = guard["UVR4U"]
        self.assertLess(pending.index("-s 10.80.1.3/32 -j DROP"),
                        pending.index("-i vti64 -s " + SITE + " -j RETURN"))

    def test_conflict_or_wrong_tunnel_cannot_reroute_the_selected_prefix(self):
        for extra in ({"type":"blackhole","dst":"10.80.1.10"}, {"dst":SITE,"nexthops":[{"dev":"vti1"}]},
                      {"dev":"vti1","dst":SITE}, {"dev":"tun0","dst":"10.80.1.1"},
                      {"dev":"br7","dst":SITE}, {"dev":"wgsts1","dst":"10.80.1.0/25","gateway":"10.8.0.1"}):
            with patch.object(routing.pbr, "_run", return_value=json.dumps(self.routes+[extra])), \
                    patch.object(routing.socket, "if_nameindex", return_value=[(1, "br7")]):
                _, live, _, missing = routing.local_routes(self.cfg, plan(selection()))
                self.assertEqual((live,missing), ([],[SITE]))

    def test_no_ipset_download_for_sources_and_no_pin_without_validated_ingress(self):
        manager = route_exits.Exits(self.root)
        cfg = dict(self.cfg, _guard_confirmed=True, _exit_live=["vlbackup"])
        d = plan(selection())
        with patch.object(manager.pins, "reconcile", return_value={"vlbackup"}) as pins, \
                patch.object(route_sets.routelists, "download", side_effect=AssertionError):
            for ingress, state in (({}, "missing"), ({SITE:"vti64"}, "ready")):
                self.assertFalse(manager.prepare(cfg, {}, d, "vlmain", set(), False, True, ingress=ingress))
                self.assertEqual(manager.view[0]["state"], state)
                self.assertEqual(pins.call_args.args[0], {"vlbackup"} if ingress else set())
                self.assertFalse(manager.bank.busy())
            manager.prepare(cfg, {}, d, "vlmain", set(), False, False, ingress={SITE:"vti64"})
            self.assertEqual(manager.view[0]["state"], "blocked")

    def test_source_pins_only_authorize_correct_ingress_and_public_egress(self):
        d = plan(selection(), selection("10.80.1.3@vti64","wan"))
        mark, _ = pin_routes.binding("vlbackup")
        d["_vpn_exits"] = {SITE: dict(mark=mark, dev="vlbackup", pin=True), "10.80.1.3/32": {"wan":True}}
        extra = [("vti64", "10.80.1.3/32"), ("vti64",SITE)]
        m, g, _, g6 = routing.decision_rules(d, self.cfg, ["br7"], extra, ["10.0.0.0/8"], None, [], "vlmain")
        self.assertNotIn("-i vti64 -g UVR4C",m["UVR4P"])
        self.assertIn("-i vti64 -s 10.80.1.0/24 -g UVR4C",m["UVR4P"])
        pin = next(r for r in g["UVR4Q"] if "-j ACCEPT" in r)
        for clause in ("-o vlbackup", "-i vti64", "-s " + SITE, "--mark " + mark):
            self.assertIn(clause,pin)
        rules = m["UVR4C"]
        self.assertLess(rules.index("-d 10.0.0.0/8 -g UVR4D"),rules.index("-i vti64 -s 10.80.1.3/32 -g UVR4D"))
        self.assertIn("-i vti64 -j DROP",g6["UVR6G"])
        self.assertNotIn("-i wgclt2 -j DROP",g6["UVR6G"])
        _, guard, _, _ = routing.decision_rules(d, self.cfg, ["br7"], [], [], None, [], "vlmain")
        self.assertIn("-i vti64 -j UVR4U",guard["UVR4G"])
        self.assertIn("-s " + SITE + " -j DROP",guard["UVR4U"])

    def test_route_preview_and_reports_use_source_health_not_dns(self):
        row = selection()
        key = route_sets.name(row)
        mark, _ = pin_routes.binding("vlbackup")
        view = dict(set=key,state="ready",ingress="vti64",mark=mark,device="vlbackup")
        status = dict(ready=True,missing=[],exits=dict(rows=[view]),effective_mode="all")
        cfg = dict(self.cfg,routing=plan(row,selection("10.80.1.3@vti64","wan"),direct_subnets="8.8.8.8"))
        second = policy.vpn_targets(cfg["routing"])["10.80.1.3/32"]
        status["exits"]["rows"].append(dict(set=route_sets.name(second),state="ready",ingress="vti64"))
        config.save(self.path,cfg)
        with (patch.object(config,"status", return_value=dict(active="vlmain",routing_status=status)),
              patch.object(routing,"set_names",return_value=set()),
              patch.object(routing,"local_routes",return_value=([],[],[],[])),
              patch.object(routecheck,"resolve",return_value=["8.8.8.8"]),
              patch.object(routecheck,"contains",side_effect=AssertionError),
              patch.object(routing.pbr,"_run",return_value="dev vlbackup") as call,
              patch.object(reports.metrics, "primary_state",return_value=(cfg,{"routing":status}))):
            def check(src):
                return routecheck.check("site.example",source=src,directory=self.root,runtime=self.root)["rows"][0]
            self.assertEqual(check("10.80.1.2")["effective"],"vpn")
            self.assertEqual(call.call_args.args[-1],mark)
            self.assertEqual(check("10.80.1.3")["effective"],"direct")
            self.assertTrue(reports.vpn_check(self.root,self.root)["vpn_subnets"])
            view.update(state="blocked",mark=None,device=None)
            self.assertEqual(check("10.80.1.2")["effective"],"blocked")
            self.assertFalse(reports.vpn_check(self.root,self.root)["vpn_subnets"])
            status["missing"] = [SITE]
            self.assertEqual(check("10.80.1.2")["effective"],"blocked")

    @with_ipset
    def test_rollback_and_portable_settings_cannot_silently_discard_site_rules(self):
        d = plan(selection(), selection(PEER,CHANNEL))
        config.update_routing(d, self.root)
        app_restore.compatible(self.root, "1.6.0-rc.80")
        with self.assertRaises(ValueError):
            app_restore.compatible(self.root, "1.6.0-rc.79")
        bundle = transfer.export(self.root,"policy")
        self.assertEqual(transfer._policy(bundle,self.cfg)["routing"],d)
        portable = transfer.export(self.root,"settings")
        self.assertNotIn("assignments",portable["routing"])
        self.assertEqual(transfer._settings(portable,config.read(self.path))["routing"],d)
        config.update_routing({"extra_subnets":VTI},self.root)
        with self.assertRaises(ValueError):
            app_restore.compatible(self.root,"1.6.0-rc.79")
        config.update_routing({"extra_subnets":"10.8.0.0/24@tlprt0"},self.root)
        app_restore.compatible(self.root,"1.6.0-rc.79")
