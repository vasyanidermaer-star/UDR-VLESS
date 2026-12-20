import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import config, pbr, profiles, return_routes, routeconfig, routing

PRIMARY = dict(rail="wgclt1", table=179, mark="0x200000/0x3ffe0000", wan="wan0")
SECOND = dict(rail="wgclt2", table=180, mark="0x220000/0x3ffe0000", wan="wan0", enabled=True)
THIRD = dict(rail="wgclt3", table=181, mark="0x240000/0x3ffe0000", wan="wan0", enabled=True)


def observation(*routes):
    return ({(cfg["mark"], str(cfg["table"]), cfg["rail"]) for cfg in routes}, "1.1.1.1 via 192.0.2.1 dev wan0")


class MultiPBR(unittest.TestCase):
    def test_absent_table_at_boot_is_empty_only_for_read_operations(self):
        with patch.object(pbr.subprocess, "run") as call:
            call.return_value.returncode = 2
            call.return_value.stderr = "Error: ipv4: FIB table does not exist.\nDump terminated"
            self.assertEqual(return_routes._snapshot(179), [])
            with self.assertRaises(RuntimeError):
                return_routes._change("del", 179, "10.8.0.0/24", "wgsrv0")
            call.return_value.stderr = "Operation not permitted"
            with self.assertRaises(RuntimeError):
                return_routes._snapshot(179)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.registry = self.root / profiles.REGISTRY
        config.save(self.registry, {"1": SECOND, "2": THIRD})
        self.version = self.registry.stat().st_mtime_ns
        for slot in ("1", "2"):
            (self.root / ("profile-" + slot)).mkdir()
            self.publish(slot)

    def publish(self, slot, **changes):
        state = dict(generation=self.version, stamp=time.monotonic(), pbr_ok=True, kill_switch=True)
        config.save(self.root / ("profile-" + slot) / "state.json", {**state, **changes})

    def read(self, *routes):
        with patch.object(pbr, "discover", return_value=observation(PRIMARY, *routes)) as snapshot:
            accepted, skipped = routing.managed_profiles(self.root, self.root, PRIMARY)
        self.assertLessEqual(snapshot.call_count, 1)
        return set(accepted), set(skipped)

    def test_only_live_enabled_non_overlapping_profiles(self):
        self.assertEqual(self.read(SECOND, THIRD), ({"1", "2"}, set()))
        self.assertEqual(self.read(SECOND), ({"1"}, {"2"}))
        for changed in (dict(mark=PRIMARY["mark"]), dict(table=179), dict(rail="wgclt17"), dict(mark="0x600000/0x7e0000")):
            with self.subTest(changed=changed):
                accepted, skipped = self.read(dict(SECOND, **changed), THIRD)
                self.assertEqual((accepted, skipped), ({"2"}, {"1"}))
        self.assertEqual(self.read(SECOND, THIRD, dict(SECOND, rail="wgclt8")), ({"2"}, {"1"}))
        config.save(self.registry, {"1": dict(SECOND, enabled=False)})
        self.assertEqual(self.read(SECOND), (set(), set()))

    def test_worker_generation_freshness_and_guard(self):
        for changed in (dict(stamp=time.monotonic()-40), dict(stamp=time.monotonic()+120),
                        dict(generation=self.version-1), dict(pbr_ok=False), dict(kill_switch=False),
                        dict(kill_switch=None), dict(stamp=None), dict(pids=["invalid"]),
                        dict(latency=None), dict(ipv6="invalid")):
            self.publish("1", **changed)
            self.assertEqual(self.read(SECOND, THIRD), ({"2"}, {"1"}))
        self.publish("1", active=None, kill_switch=False, wan_until=time.monotonic()+10)
        self.assertEqual(self.read(SECOND, THIRD), ({"1", "2"}, set()))

    def test_borrower_must_also_confirm_the_current_owner_and_local_order(self):
        config.save(self.root / "config.json", PRIMARY)
        version = (self.root / "config.json").stat().st_mtime_ns
        config.save(self.registry, {"1": dict(SECOND, shared=["main", "backup"])})
        self.version = self.registry.stat().st_mtime_ns
        for stamp, order in ((version - 1, ["main", "backup"]), (version, ["backup", "main"])):
            self.publish("1", shared_order=order, owner_generation=stamp)
            self.assertEqual(self.read(SECOND), (set(), {"1"}))
        self.publish("1", shared_order=["main", "backup"], owner_generation=version)
        self.assertEqual(self.read(SECOND), ({"1"}, set()))

    def test_independent_native_destinations_and_unknown_rules(self):
        snapshot = ("-A PREROUTING -j UBIOS_PREROUTING_PBR\n"
                    "-A UBIOS_PREROUTING_PBR -d 8.8.8.8/32 -j MARK --set-xmark 0x230000/0x3fff0000\n"
                    "-A UBIOS_PREROUTING_PBR -p tcp -m tcp --dport 15 -j MARK --set-xmark 0x240000/0x3ffe0000")
        with patch.object(pbr, "rule_snapshot", return_value=snapshot):
            peers, view = routing.profile_policies({"1": SECOND, "2": THIRD}, True, set())
        self.assertTrue(view["1"]["narrowing"])
        self.assertFalse(view["2"]["narrowing"])
        self.assertIsNone(peers[THIRD["mark"]])
        d = routeconfig.normalize(dict(mode="geoip", countries="ru", devices="02:00:00:00:00:01 direct"))
        m, guard, m6, _ = routing.decision_rules(d, PRIMARY, ["br0"], [], [], "TEST_SET",
                                                 ["-d 9.9.9.9/32"], "vlmain", peers=peers)
        rules = m["UVR4C"]
        self.assertIn("-m mark --mark "+PRIMARY["mark"]+" -d 9.9.9.9/32 -j RETURN", rules)
        self.assertIn("-m mark --mark "+SECOND["mark"]+" -d 8.8.8.8/32 -j RETURN", rules)
        self.assertEqual(len([s for s in rules if "TEST_SET" in s]), 2)
        self.assertFalse(any(THIRD["mark"] in s and "TEST_SET" in s for s in rules))
        for route in (PRIMARY, SECOND, THIRD):
            self.assertIn("! --mark "+route["mark"], rules[0])
            self.assertIn("! --mark "+route["mark"], guard["UVR4Q"][0])
            self.assertTrue(any(route["mark"] in s for s in m6["UVR6D"]))
        self.assertLess(next(i for i, s in enumerate(rules) if "--mac-source" in s),
                        next(i for i, s in enumerate(rules) if "TEST_SET" in s))

    def test_different_masks_are_preserved(self):
        second = "0x220000/0x7ffe0000"
        d = routeconfig.normalize(dict(mode="blocked", tunnel_domains="example.com"))
        m, _, m6, _ = routing.decision_rules(d, PRIMARY, ["br0"], [], [], "TEST_SET", [], None,
                                             peers={second: []})
        self.assertIn("-m mark --mark "+second+" -j MARK --set-xmark 0x0/0x7fff0000", m["UVR4D"])
        self.assertEqual(m6["UVR6D"], m["UVR4D"])
        self.assertIn("-m mark --mark "+second+" -m set ! --match-set TEST_SET dst -g UVR4D", m["UVR4C"])
        self.assertEqual(m["UVR4V"][-1], "-j MARK --set-xmark 0x200000/0x7fff0000")
        with self.assertRaises(ValueError):
            routing.decision_rules(d, PRIMARY, [], [], [], None, [], None, peers={"0x200000/0x7ffe0000": []})

    def test_local_dns_uses_only_the_extra_flag(self):
        rules = routing.local_dns_rules([PRIMARY["mark"], SECOND["mark"], "0x210000/0x3fff0000"])
        self.assertEqual(len(rules), 12)
        for rule in rules:
            self.assertIn("--dst-type LOCAL", rule)
            self.assertIn("--ctdir ORIGINAL", rule)
            self.assertIn("--dport 53", rule)
            self.assertTrue(rule.endswith("--set-xmark 0x0/0x10000"))
        self.assertTrue(any("0x230000/0x3fff0000" in r for r in rules))

    def test_failure_removes_previous_direct_exceptions(self):
        manager = routing.Manager(self.root, self.root)
        (self.registry).write_bytes(b"bad")
        with patch.object(manager.chains, "sync") as sync:
            manager.reconcile(PRIMARY, "vlmain", [])
        self.assertTrue(manager.error)
        self.assertEqual([call.args for call in sync.call_args_list], [(routing.TABLES[0],), (routing.TABLES[2],)])


class ReturnRoutes(unittest.TestCase):
    cidr = "10.8.0.0/24"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / return_routes.FILE
        self.fib = []
        self.operations = []
        self.fail = False
        run = patch.object(pbr, "_run", side_effect=self.ip)
        run.start()
        self.addCleanup(run.stop)

    def ip(self, *args):
        if "show" in args:
            return json.dumps(self.fib)
        action, cidr, _, dev = args[3:7]
        self.assertIn(action, ("add", "del"))
        self.assertEqual(args[-2:], ("table", "179"))
        self.operations.append((action, cidr, dev))
        record = dict(dst=cidr, dev=dev, protocol=195, metric=195, scope=253)
        if action == "del":
            self.fib.remove(record)
        elif self.fail and dev == "tlprt9":
            raise RuntimeError("interface removed")
        else:
            self.fib.append(record)
        return ""

    def sync(self, dev="tlprt0"):
        return return_routes.reconcile(self.root, PRIMARY, {self.cidr: dev} if dev else {})

    def test_reassign_rollback_and_disable(self):
        self.sync()
        self.sync()
        self.assertEqual(len(self.operations), 1)
        self.fail = True
        self.assertEqual(self.sync("tlprt9"), [self.cidr])
        self.assertEqual(self.fib[0]["dev"], "tlprt0")
        self.fail = False
        self.sync("tlprt9")
        self.assertEqual(self.fib[0]["dev"], "tlprt9")
        self.sync(None)
        self.assertFalse(self.fib)
        self.assertFalse(self.path.exists())

    def test_foreign_routes_are_never_claimed_or_deleted(self):
        for dev in ("tlprt0", "wgsrv1"):
            self.fib = [dict(dst=self.cidr, dev=dev, protocol=195, metric=195, scope=253)]
            self.assertEqual(self.sync(), [] if dev == "tlprt0" else [self.cidr])
            self.sync(None)
            self.assertFalse(self.operations)
            self.assertFalse(self.path.exists())
        self.fib = []
        self.sync()
        self.fib[0]["protocol"] = 2
        self.sync(None)
        self.assertEqual(self.fib[0]["protocol"], 2)

    def test_observed_route_changed_or_conflicting_host(self):
        self.fib = [dict(dst="10.8.0.77", dev="wgsrv1")]
        self.assertEqual(self.sync(), [self.cidr])
        self.assertFalse(self.operations)
        for bad in ("br0", "eth0", "tlprt0;"):
            with self.assertRaises(ValueError):
                self.sync(bad)
        self.fib = []
        self.sync()
        with patch.object(pbr, "detect", return_value=SECOND):
            return_routes.reconcile(self.root)
        self.assertEqual(len(self.operations), 1)
        self.assertTrue(self.path.exists())
