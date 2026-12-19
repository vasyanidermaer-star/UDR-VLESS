from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from vless import config, profiles, routeconfig, router_policy as router, routing


ROUTE = dict(rail="wgclt1", mark="0x200000/0x3ffe0000", table=178, wan="eth3", ips=["8.8.8.8", "8.8.4.4"])
OTHER = dict(rail="wgclt2", mark="0x220000/0x3ffe0000", table=179, wan="eth3", ips=["192.0.2.1", "192.0.2.2"], enabled=True)
MARK = " -j MARK --set-xmark 0x210000/0x3fff0000"
PATH = "-A PREROUTING -j UBIOS_PREROUTING_PBR\n"
RULE = "-A UBIOS_PREROUTING_PBR "


class SelfRouting(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.runtime = self.base / "run"
        (self.runtime / "profile-1").mkdir(parents=True)
        config.save(self.base / profiles.REGISTRY, {"1": OTHER})
        config.save(self.base / "config.json", ROUTE)

    def test_explicit_opt_in(self):
        self.assertEqual(routeconfig.normalize()["router_pbr"], "off")
        self.assertTrue(routeconfig.enabled(routeconfig.normalize(dict(router_pbr="all"))))
        for bad in (True, "global", 1, None):
            with self.assertRaises(ValueError):
                routeconfig.normalize(dict(router_pbr=bad))

    def test_router_only_does_not_install_lan_rules(self):
        mgr = routing.Manager(self.base, self.runtime)
        cfg = dict(ROUTE, routing={"router_pbr": "primary"})
        with patch.object(mgr, "_cleanup_lan"), patch.object(mgr.origin, "reconcile") as origin, \
                patch.object(mgr.chains, "sync") as sync:
            mgr.reconcile(cfg, "vlmain", ROUTE["ips"])
            origin.assert_called_once_with(cfg, "vlmain", ROUTE["ips"], "primary")
            sync.assert_not_called()

    def test_only_exact_explicit_destinations_including_nested_intersection(self):
        snapshot = (PATH + RULE + "-i br0" + MARK + "\n" +
                    RULE + "-d 0.0.0.0/0" + MARK + "\n" +
                    RULE + "-d 10.1.0.0/16" + MARK + "\n" +
                    RULE + "-m set --match-set UBIOS_trafficroute_net4_1 src -m set ! --match-set UBIOS_local_network dst"
                    + MARK + "\n" +
                    RULE + "-d 8.0.0.0/8 -j UBIOS_MATCH\n" +
                    "-A UBIOS_MATCH -d 8.8.8.0/24 -m set --match-set UBIOS_server dst" + MARK + "\n" +
                    "-A UBIOS_MATCH -d 1.1.1.0/24" + MARK + "\n")
        terms, _ = routing.native_keep_detail(ROUTE["mark"], snapshot, {"UBIOS4_server"}, exact=True)
        self.assertEqual(terms, ["-d 8.8.8.0/24 -m set --match-set UBIOS4_server dst"])
        terms, _ = routing.native_keep_detail(ROUTE["mark"], snapshot, set(), exact=True)
        self.assertIsNone(terms)
        self.assertIsNone(router.conjunction(["-m set --match-set UBIOS_local_network dst"]))

    def test_does_not_promote_a_limited_or_partial_rule(self):
        for spec in ("-p tcp -m tcp --dport 443", "! -d 8.0.0.0/8", "-m set --match-set missing dst"):
            terms, _ = routing.native_keep_detail(ROUTE["mark"], PATH + RULE + spec + MARK, set(), exact=True)
            self.assertIsNone(terms)

    def test_all_tunnel_endpoints_and_attached_routes_are_excluded(self):
        config.save(self.runtime / "profile-1" / "endpoints.json", ["8.8.8.3", "192.0.2.2"])
        entries = {"primary": ROUTE, "1": OTHER}
        with patch("vless.pbr._run", return_value='[{"dst":"203.0.113.0/24"},{"dst":"default","gateway":"203.0.113.1"}]'):
            protected = router.exclusions(ROUTE, entries, self.runtime, ["8.8.8.2"])
        for ip in (*ROUTE["ips"], *OTHER["ips"], "8.8.8.3", "8.8.8.2", "203.0.113.1",
                   "203.0.113.0/24", "1.1.1.1", "9.9.9.9"):
            self.assertIn(ip, protected)

    def test_secondary_worker_state_must_be_fresh_and_correctly_bound(self):
        def paths(mode):
            return router._paths(ROUTE, "vlmain", self.base, self.runtime, mode)[1]

        self.assertEqual(paths("primary"), {"primary": "vlmain"})
        self.assertEqual(paths("all"), {"primary": "vlmain", "1": None})
        row = dict(generation=(self.base / profiles.REGISTRY).stat().st_mtime_ns,
                   active="vlr1m", stamp=time.monotonic(), pbr_ok=True)
        path = self.runtime / "profile-1" / "state.json"
        config.save(path, row)
        self.assertEqual(paths("all")["1"], "vlr1m")
        for bad in ({"generation": 1}, {"pbr_ok": False}, {"stamp": -100}, {"active": "vlmain"}):
            config.save(path, dict(row, **bad))
            self.assertIsNone(paths("all")["1"])

    def test_does_not_copy_internet_pbr(self):
        with patch("vless.pbr._run", return_value=PATH + RULE + "-i br7" + MARK), \
                patch("vless.routing.set_names", return_value=set()):
            matches, summary = router.scan({"primary": ROUTE}, {"primary": "vlmain"})
        self.assertEqual(matches, [])
        self.assertEqual(summary["primary"]["destinations"], 0)

    def test_guard_precedes_marks_and_survives_unknown_chain(self):
        chains = Mock()
        origin = router.Manager(self.base, self.runtime, chains)
        with patch.object(router, "exclusions", return_value=["8.8.8.8"]), \
                patch("vless.pbr._run", return_value=PATH + RULE + "-d 8.8.4.0/24" + MARK) as read, \
                patch("vless.routing.set_names", return_value=set()):
            origin.reconcile(ROUTE, "vlmain", [], "primary")
            self.assertEqual(origin.view["destinations"], 1)
            guard_call, mark_call = chains.sync.call_args_list
            self.assertEqual(guard_call.args[0], router.GUARD)
            self.assertEqual(mark_call.args[0], router.OUTPUT)
            guard = guard_call.args[1]
            self.assertIn("-d 8.8.8.8 -j RETURN", guard["UVS4G"])
            self.assertIn("-d 8.8.4.0/24 -o vlmain -j RETURN", guard["UVS4F"])
            self.assertEqual(guard["UVS4F"][-1], "-d 8.8.4.0/24 -j DROP")
            chains.reset_mock()
            read.return_value = ""
            origin.reconcile(ROUTE, None, [], "primary")
            self.assertTrue(origin.view["error"])
            chains.sync.assert_not_called()
            origin.reconcile(ROUTE, None, [], "off")
            self.assertEqual([call.args for call in chains.sync.call_args_list], [(router.OUTPUT,), (router.GUARD,)])

    def test_no_wan_or_broad_accept_under_failure(self):
        mark, guard = router.rules([("-d 8.8.4.0/24", ROUTE["mark"], None)], [])
        self.assertIn("--ctdir ORIGINAL", mark["UVS4M"][-1])
        self.assertFalse(any("ACCEPT" in line for lines in guard.values() for line in lines))
        self.assertEqual(guard["UVS4F"][-1], "-d 8.8.4.0/24 -j DROP")
        self.assertFalse(any("-o " in line for line in guard["UVS4F"]))
