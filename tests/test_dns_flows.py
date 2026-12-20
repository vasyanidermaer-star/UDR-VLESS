"""Only refresh proven stale DNS paths in the confirmed IPv4 scope."""
import json
import subprocess
import unittest
from unittest.mock import patch

from vless import dns, dns_flows as flows, dnswire


def addr(name, ip):
    return {"ifname": name, "addr_info": [dict(family="inet", local=ip, prefixlen=24)]}


ADDRESSES = [addr("br0", "10.0.0.1"), addr("br7", "10.7.0.1"), addr("eth4", "203.0.113.1"),
             addr("vlmain", "198.18.253.1")]
MAC = "02:22:11:33:44:55"


def row(src="10.0.0.10", dst="192.0.2.53", port=31553, sender="10.0.0.1", peer=None, reply=1053, peerport=None):
    return ("ipv4     2 udp      17 26 src=%s dst=%s sport=%d dport=53 "
            "src=%s dst=%s sport=%d dport=%d [ASSURED] mark=18 use=1" %
            (src, dst, port, sender, peer or src, reply, peerport or port))


def policy(target="proxy", *, clients="10.0.0.10", device=None, router=False):
    cfg = {"routing": {"devices": device or ""}}
    settings = dnswire.normalize(dict(router=router, intercept=True, intercept_target=target,
                                      clients=clients, mac_exempt=bool(device)))
    return flows.Policy.from_settings(cfg, settings, ["br0", "br7"])


OFF = flows.Policy(False)
PROXY = policy()
ROUTER = policy("router")
DIRECT = row(sender="192.0.2.53", reply=53)


def actions(before, after, *entries, addresses=ADDRESSES, neighbors=()):
    local, lans = flows._interfaces(addresses, before.bridges | after.bridges)
    return list(flows._stale(before, after, local, lans, flows._neighbors(neighbors), "\n".join(entries)))


class Selection(unittest.TestCase):
    def test_exact_original_and_reply_addresses_ports_zone_and_mark(self):
        self.assertEqual(actions(PROXY, ROUTER, row()), [
            ("conntrack", "-D", "-f", "ipv4", "-p", "udp", "--zone", "0", "--mark", "18",
             "--orig-src", "10.0.0.10", "--orig-dst", "192.0.2.53",
             "--orig-port-src", "31553", "--orig-port-dst", "53", "--reply-src", "10.0.0.1",
             "--reply-dst", "10.0.0.10", "--reply-port-src", "1053", "--reply-port-dst", "31553")])
        self.assertEqual(actions(PROXY, ROUTER, row(reply=53), DIRECT), [])
        self.assertEqual(len(actions(ROUTER, PROXY, row(reply=53), DIRECT, row())), 1)
        self.assertEqual(len(actions(ROUTER, OFF, row(reply=53))), 1)
        self.assertEqual(len(actions(OFF, PROXY, DIRECT, row())), 1)

    def test_skip_foreign_mappings_unrelated_clients_local_dns_and_other_protocols(self):
        entries = [row(src="10.0.0.11"), row(src="10.7.0.10", sender="10.7.0.1"), row(src="203.0.113.33"),
                   row(sender="10.7.0.1"), row(sender="203.0.113.1"), row(sender="192.0.2.11"),
                   row(reply=5353), row(port=53), row(port=65536), row(peerport=11111), row(peer="10.0.0.3"),
                   row(dst="10.0.0.1"), row(dst="203.0.113.1"), row(dst="127.0.0.1"), row(dst="224.0.0.22"),
                   row(dst="198.18.253.2"), row(dst="192.0.2.777"), row(dst="255.255.255.255"),
                   row().replace("dport=53 ", "dport=853 "), row().replace("udp", "tcp"),
                   row().replace("ipv4", "ipv6"), row() + " zone=7", row() + " zone-orig=7",
                   row() + " reply-zone=1", row().replace("mark=18", "mark=99999999999"),
                   row().replace("mark=18", ""), row() + " mark=0", row()[:70]]
        for entry in entries:
            with self.subTest(entry=entry):
                self.assertEqual(actions(PROXY, ROUTER, entry), [])
        self.assertEqual(actions(PROXY, ROUTER, row(), addresses=ADDRESSES + [addr("br7", "10.0.0.21")]), [])
        self.assertEqual(actions(PROXY, policy(clients="10.0.0.0/24"), row()), [])

    def test_ordinary_and_masqueraded_dns_must_have_a_matching_reply(self):
        expected = row(sender="192.0.2.53", peer="203.0.113.1", reply=53, peerport=43424)
        for entry in (expected, DIRECT):
            self.assertEqual(len(actions(OFF, ROUTER, entry)), 1)
            self.assertEqual(actions(ROUTER, OFF, entry), [])
        self.assertEqual(actions(OFF, ROUTER, row(), row(reply=53), DIRECT.replace("31553 [", "7777 ["),
                                 expected.replace("203.0.113.1", "203.0.113.2"),
                                 expected.replace("sport=53", "sport=5353")), [])

    def test_router_output_must_be_local_but_not_xray(self):
        enabled = flows.Policy(True)
        entry = row(src="203.0.113.1", sender="127.0.0.1")
        self.assertEqual(len(actions(enabled, OFF, entry)), 1)
        self.assertEqual(actions(enabled, OFF, entry.replace("203.0.113.1", "198.18.253.1"),
                                 row(), row(src="203.0.113.1"), row(sender="127.0.0.1")), [])
        self.assertEqual(len(actions(OFF, enabled, DIRECT.replace("10.0.0.10", "203.0.113.1"))), 1)
        self.assertEqual(actions(OFF, enabled, DIRECT, DIRECT.replace("10.0.0.10", "198.18.253.2")), [])

    def test_mac_changes_need_confirmed_lan_neighbor(self):
        known = dict(dev="br0", dst="10.0.0.10", lladdr=MAC.upper(), state=["REACHABLE"])
        for action in ("direct", "vpn"):
            exempt = policy(device=MAC + " " + action)
            self.assertEqual(len(actions(PROXY, exempt, row(), neighbors=[known])), 1)
            self.assertEqual(len(actions(exempt, PROXY, DIRECT, neighbors=[known])), 1)
            for device in ([], [dict(known, dev="br7")], [dict(known, state=["FAILED"])],
                           [dict(known, lladdr="02:00:00:00:00:01")]):
                self.assertEqual(actions(PROXY, exempt, row(), neighbors=device), [])


class Lifecycle(unittest.TestCase):
    def test_no_scan_on_startup_ordinary_tick_or_route_change(self):
        tracker = flows.Refresh()
        with patch.object(flows, "_run") as run:
            tracker.apply(PROXY)
            tracker.apply(policy())
            run.assert_not_called()
        self.assertEqual(tracker.updated, 0)
        self.assertFalse(tracker.incomplete)

    def test_commit_failure_cannot_discard_the_last_known_policy(self):
        mgr = dns.Manager()
        cfg = {"wan": "eth3", "mark": "0x1", "dns": {"intercept": True, "clients": "10.0.0.10"}}
        with patch.object(dns, "bridge_names", return_value=["br0", "br7"]), \
                patch.object(dns, "_sync") as sync, patch.object(dns, "_destroy_set"), \
                patch.object(mgr, "listeners"), patch.object(dns.cloud_dns, "sync", return_value=None), \
                patch.object(flows, "_run", side_effect=[json.dumps(ADDRESSES), row(), ""]) as run:
            mgr.reconcile(cfg, "vlmain", [])
            mgr.reconcile(cfg, "vlbackup", [])
            cfg["dns"]["intercept_target"] = "router"
            sync.side_effect = RuntimeError("unavailable")
            mgr.reconcile(cfg, "vlbackup", [])
            self.assertEqual(mgr.flows.current, PROXY)
            self.assertTrue(mgr.status()["error"])
            run.assert_not_called()
            sync.side_effect = None
            mgr.reconcile(cfg, "vlbackup", [])
            self.assertEqual(mgr.flows.current, ROUTER)
            self.assertEqual(mgr.status()["udp_refreshed"], 1)
            self.assertIsNone(mgr.status()["error"])
            self.assertNotIn("192.0.2.53", str(mgr.status()))
            self.assertEqual(run.call_count, 3)

    def test_failed_or_racing_command_never_broadens_and_retries_with_a_fresh_snapshot(self):
        tracker = flows.Refresh()
        tracker.apply(PROXY)
        for failure in (FileNotFoundError(), subprocess.TimeoutExpired("conntrack", 1),
                        subprocess.CalledProcessError(1, ["conntrack", "-D"])):
            with self.subTest(failure=failure), patch.object(flows, "_run", side_effect=[
                    json.dumps(ADDRESSES), row(), failure, json.dumps(ADDRESSES), row(reply=53)]) as run:
                tracker.apply(ROUTER)
                self.assertTrue(tracker.incomplete)
                tracker.apply(ROUTER)
                self.assertFalse(tracker.incomplete)
                self.assertEqual(run.call_count, 5)
                self.assertEqual(tracker.updated, 0)
                self.assertEqual(run.call_args_list[2].args[1:], actions(PROXY, ROUTER, row())[0])
                tracker = flows.Refresh()
                tracker.apply(PROXY)

    def test_bounded_work_and_no_continuous_polling_on_an_unsupported_gateway(self):
        tracker = flows.Refresh()
        tracker.apply(PROXY)
        with patch.object(flows, "_run", side_effect=FileNotFoundError) as run:
            for _ in range(10):
                tracker.apply(OFF)
            self.assertEqual(run.call_count, flows._TRIES)
            self.assertTrue(tracker.incomplete)
        with patch.object(flows, "_BATCH", 1), patch.object(flows, "_run", side_effect=[
                json.dumps(ADDRESSES), DIRECT + "\n" + DIRECT.replace("31553", "33001"), "",
                json.dumps(ADDRESSES), DIRECT.replace("31553", "33001"), ""]):
            tracker.apply(PROXY)
            self.assertEqual(tracker.updated, 1)
            self.assertTrue(tracker.incomplete)
            tracker.apply(PROXY)
            self.assertEqual(tracker.updated, 2)
            self.assertFalse(tracker.incomplete)
