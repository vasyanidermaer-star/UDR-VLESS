"""DNS parser, transport, selection, scoped firewall and lifecycle tests."""
from concurrent.futures import ThreadPoolExecutor
import http.server
import ipaddress
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from vless import diagnostics, dns, dnswire as wire


def query(domain="www.ui.com", ident=b"\x12\x34", qtype=1):
    return (ident + struct.pack("!5H", 0x0100, 1, 0, 0, 0)
            + b"".join(bytes([len(p)]) + p.encode() for p in domain.split("."))
            + b"\0" + struct.pack("!HH", qtype, 1))


def response(msg, ip="8.8.4.4"):
    q, end = wire.question(msg)
    return (msg[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + msg[12:end]
            + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 120, 4)
            + ipaddress.IPv4Address(ip).packed)


class Settings(unittest.TestCase):
    def test_validation(self):
        default = wire.normalize()
        self.assertFalse(default["router"])
        self.assertFalse(default["intercept"])
        self.assertEqual(default["mode"], "doh")
        for bad in ({"mode": "bad"}, {"primary": "127.0.0.1"}, {"primary": "198.18.253.1"},
                    {"router": 1}, {"cloud": True, "cloud_domains": ""}, {"clients": "0.0.0.0/0"},
                    {"mac_exempt": 1}, {"doh_backoff": 1},
                    {"primary_host": "bad\r\nHost: x"}, {"secondary": "ff00::1"},
                    {"encrypted_ips": "1.1.1.1"}, {"command": "evil"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                wire.normalize(bad)
        d = wire.normalize(dict(router=True, cloud=True,
                                clients="192.168.84.50, 192.168.85.4/24\n192.168.84.50",
                                cloud_domains="UI.COM ubnt.com", encrypted_ips="1.1.1.1"))
        self.assertEqual(d["clients"], "192.168.84.50/32\n192.168.85.0/24")
        self.assertEqual(d["cloud_domains"], "ui.com\nubnt.com")

    def test_question_and_bad_packets(self):
        msg = query()
        self.assertEqual(wire.question(msg)[0][0], (b"www", b"ui", b"com"))
        answer = response(msg)
        self.assertEqual(wire.validate_answer(msg, answer), 0x8180)
        self.assertEqual(wire.cloud_answers(answer), [("8.8.4.4", 120)])
        self.assertEqual(wire.cloud_answers(response(msg, "10.0.0.1")), [])
        self.assertEqual(wire.error_reply(msg)[3] & 15, 2)
        self.assertTrue(wire.error_reply(msg, 0, True)[2] & 2)
        self.assertEqual(wire.udp_limit(msg), 512)
        with self.assertRaises(ValueError):
            wire.validate_answer(msg, response(query(ident=b"xx")))
        for bad in (b"", msg[:12] + b"\xc0\x0c\0\1\0\1", msg[:12] + b"\xff"):
            with self.assertRaises(ValueError):
                wire.question(bad)

    def test_cloud_matching_is_by_label(self):
        d = wire.normalize(dict(router=True, cloud=True))
        self.assertTrue(wire.cloud_question(wire.question(query("www.ui.com"))[0], d))
        self.assertFalse(wire.cloud_question(wire.question(query("evilui.com"))[0], d))

    def test_edns_size(self):
        msg = bytearray(query())
        msg[10:12] = b"\0\1"
        msg += b"\0" + struct.pack("!HHIH", 41, 4096, 0, 0)
        self.assertEqual(wire.udp_limit(msg), 1232)


class Policy(unittest.TestCase):
    def test_rules_are_scoped_and_exclude_endpoints(self):
        cfg = {"mark": "0x21660000/0x3ffe0000"}
        d = wire.normalize(dict(router=True, intercept=True, block_dot=True, cloud=True,
                                clients="192.168.84.50", encrypted_ips="1.1.1.1 8.8.8.8"))
        rules = dns._specs(cfg, d, ["br7"], "vlbackup", {"8.8.8.8"})
        nat = " ".join(rules["iptables", "nat", "PREROUTING"])
        self.assertIn("-i br7 -s 192.168.84.50/32", nat)
        self.assertIn("! --dst-type LOCAL", nat)
        self.assertIn("--to-ports 1053", nat)
        self.assertIn("--dport 853", " ".join(rules["iptables", "mangle", "PREROUTING"]))
        self.assertFalse(rules["ip6tables", "mangle", "PREROUTING"])
        marks = " ".join(rules["iptables", "mangle", "OUTPUT"])
        self.assertIn("-d 1.1.1.1", marks)
        self.assertNotIn("-d 8.8.8.8", marks)
        self.assertIn("UDRVLESS_UI4", marks)
        self.assertIn("! -s 198.18.253.0/25", marks)
        out = " ".join(rules["iptables", "filter", "OUTPUT"])
        self.assertIn("! --mark 0x21660000/0x3ffe0000 -j DROP", out)
        self.assertNotIn("! -o vlbackup", out)
        self.assertTrue(all("--src-type LOCAL" in rule and "! -o vlbackup -j DROP" in rule
                            for rule in rules[dns.EGRESS]))
        off = dns._specs(cfg, d, ["br7"], None, {"8.8.8.8"})
        self.assertNotIn("! -o vlbackup", " ".join(off["iptables", "filter", "OUTPUT"]))
        self.assertTrue(all(not v for v in dns._specs(cfg, wire.normalize(), [], None, set()).values()))

    def test_original_dnsmasq_target(self):
        d = wire.normalize(dict(intercept=True, intercept_target="router", clients="192.168.84.50"))
        rules = dns._specs({"mark": "0x1"}, d, ["br0"], "vlmain", set())
        self.assertIn("--to-ports 53", " ".join(rules["iptables", "nat", "PREROUTING"]))
        self.assertNotIn("--to-ports 1053", " ".join(rules["iptables", "nat", "PREROUTING"]))
        self.assertFalse(rules["iptables", "filter", "INPUT"])

    def test_ipv6_scope(self):
        d = wire.normalize({"block_dot": True})
        rules = dns._specs({"mark": "0x1"}, d, ["br0"], None, set())
        self.assertIn("--dport 853", " ".join(rules["ip6tables", "mangle", "PREROUTING"]))
        self.assertIn("--dport 53", " ".join(rules["ip6tables", "mangle", "PREROUTING"]))

    def test_fallback_resolvers_follow_active_and_fail_closed(self):
        mgr = dns.Manager()
        mgr.settings = wire.normalize({"intercept": True, "clients": "192.168.84.50"})
        mgr.bridges = ["br0"]
        msg = query()
        with patch("vless.dns.wire.query_upstream", side_effect=[OSError(), response(msg)]) as upstream:
            mgr.active = "vlmain"
            self.assertEqual(mgr.answer(msg, "br0", "192.168.84.50"), response(msg))
            self.assertEqual([c.args[:2] for c in upstream.call_args_list],
                             [("vlmain", "1.1.1.1"), ("vlmain", "9.9.9.9")])
        with patch("vless.dns.wire.query_upstream", return_value=response(msg)) as upstream:
            mgr.active = "vlbackup"
            self.assertEqual(mgr.answer(msg, "br0", "192.168.84.50"), response(msg))
            self.assertEqual(upstream.call_args.args[0], "vlbackup")
            self.assertIsNone(mgr.answer(msg, "br0", "192.168.84.51"))
            self.assertIsNone(mgr.answer(msg, "eth3", "192.168.84.50"))
        with patch("vless.dns.wire.query_upstream") as upstream:
            mgr.active = None
            self.assertEqual(mgr.answer(msg, "br0", "192.168.84.50")[3] & 15, 2)
            upstream.assert_not_called()

    def test_prewarm_only_active_doh_resolver(self):
        manager = dns.Manager(use_ali=lambda _: True)
        manager.doh = Mock()
        manager.doh_changed = Mock()
        manager.wan = "eth3"

        def warm_once():
            stop = Mock()
            stop.is_set.side_effect = [False, True]
            manager.warm_doh(stop)

        manager.settings = wire.normalize({"router": True})
        warm_once()
        manager.active = "vlbackup"
        manager.settings = wire.normalize({"router": True, "mode": "dot"})
        warm_once()
        manager.settings = wire.normalize({"intercept": True, "intercept_target": "router"})
        warm_once()
        manager.doh.warm.assert_not_called()
        manager.settings = wire.normalize({"router": True})
        warm_once()
        manager.doh.warm.assert_called_once_with("vlbackup", "1.1.1.1", "cloudflare-dns.com")

    def test_rule_error_does_not_expose_upstream(self):
        mgr = dns.Manager()
        with patch("vless.dns._sync", side_effect=RuntimeError("test firewall error")):
            mgr.reconcile(dict(wan="eth3", mark="0x1", dns={"router": True}), "vlmain", [])
        self.assertIsNone(mgr.active)
        self.assertIn("firewall", mgr.status()["error"])

    def test_recreated_tun_with_same_name_discards_idle_tls(self):
        mgr = dns.Manager()
        cfg = dict(wan="eth3", mark="0x1", dns={"router": True})
        with patch.object(socket, "if_nametoindex", side_effect=[12, 12, 27, OSError("down")]), \
                patch.object(dns, "_sync"), patch.object(dns, "_destroy_set"), \
                patch.object(mgr, "listeners"):
            mgr.reconcile(cfg, "vlmain", [])
            original = mgr.doh
            conn = Mock()
            self.assertTrue(original._keep(("vlmain", "1.1.1.1", "dns.example"), conn))
            mgr.reconcile(cfg, "vlmain", [])
            self.assertIs(mgr.doh, original)
            self.assertEqual(mgr.status()["doh_idle"], 1)
            mgr.reconcile(cfg, "vlmain", [])
            self.assertIsNot(mgr.doh, original)
            self.assertTrue(original.closed)
            conn.close.assert_called_once_with()
            current = mgr.doh
            mgr.reconcile(cfg, "vlmain", [])
            self.assertTrue(current.closed)
            self.assertEqual(mgr.status()["doh_idle"], 0)

    def test_stalled_path_expires_only_idle_connections_before_the_next_post(self):
        mgr = dns.Manager()
        cfg = dict(wan="eth3", mark="0x1", dns={"router": True})
        live = ("vlmain", "1.1.1.1", "cloudflare-dns.com")
        h2 = ("vlmain", "9.9.9.9", "dns.quad9.net")
        wan = (("wan", "eth3"), "223.5.5.5", "dns.alidns.com")
        with patch.object(socket, "if_nametoindex", return_value=12), \
                patch.object(dns, "_sync"), patch.object(dns, "_destroy_set"), patch.object(mgr, "listeners"):
            mgr.reconcile(cfg, "vlmain", [])
            pool = mgr.doh
            self.addCleanup(pool.close)
            ready, backup, direct, busy = [Mock() for _ in range(4)]
            for key, conn in ((live, ready), (h2, backup), (wan, direct), (live, busy)):
                self.assertTrue(pool._keep(key, conn, http2=key == h2))
            def exchange(conn, *args, **kwargs):
                self.assertIs(conn, busy)
                mgr.reconcile(cfg, "vlmain", [], expire_idle=True)
                self.assertIs(pool, mgr.doh)
                self.assertEqual(mgr.active, "vlmain")
                self.assertIsNone(mgr.handoff)
                self.assertFalse(pool.closed)
                self.assertEqual(pool.status()["doh_idle"], 1)
                ready.close.assert_called_once_with()
                backup.close.assert_called_once_with()
                direct.close.assert_not_called()
                busy.close.assert_not_called()
                return b"good", True
            with patch.object(wire, "_idle_open", return_value=True), \
                    patch.object(wire, "_doh_exchange", side_effect=exchange) as post:
                self.assertEqual(pool.query(*live, b"example", time.monotonic() + 2), b"good")
                post.assert_called_once()
            self.assertEqual(pool.status()["doh_idle"], 2)
            self.assertFalse(pool.in_flight)

    def test_dot_only_warns_until_bridge_is_available(self):
        mgr = dns.Manager()
        cfg = dict(wan="eth3", mark="0x1", dns={"block_dot": True})
        with patch.object(dns, "bridge_names", side_effect=[[], ["br7"]]), \
             patch.object(dns, "_sync") as sync, patch.object(dns, "_destroy_set"):
            mgr.reconcile(cfg, "vlmain", [])
            self.assertIn("bridge", mgr.status()["error"])
            self.assertFalse(any(c.args[1] for c in sync.call_args_list))
            mgr.reconcile(cfg, "vlmain", [])
            self.assertIsNone(mgr.status()["error"])
            self.assertTrue(any("-i br7" in s and "--dport 853" in s
                                for c in sync.call_args_list for s in c.args[1]))


class Activation(unittest.TestCase):
    def setUp(self):
        self.mgr = dns.Manager()
        self.cfg = dict(wan="eth3", mark="0x1", dns={"router": True})
        for owner, name in ((socket, "if_nametoindex"), (dns, "_sync"), (dns, "_destroy_set"),
                            (dns.cloud_dns, "sync"), (self.mgr, "listeners")):
            item = patch.object(owner, name, return_value=17 if name == "if_nametoindex" else None)
            item.start()
            self.addCleanup(item.stop)
        upstream = patch.object(wire, "query_upstream", side_effect=lambda *a, **_: response(a[3]))
        self.upstream = upstream.start()
        self.addCleanup(upstream.stop)
        self.mgr.reconcile(self.cfg, None, [], preparing=True)
        self.pool = ThreadPoolExecutor(max_workers=5)
        self.addCleanup(self.pool.shutdown)
        self.addCleanup(self.mgr.close)

    def start(self, msg, iface="lo", source="127.0.0.1"):
        before = self.mgr.status()["waited"]
        task = self.pool.submit(self.mgr.answer, msg, iface, source)
        until = time.monotonic() + 1
        while self.mgr.status()["waited"] == before and not task.done() and time.monotonic() < until:
            time.sleep(.005)
        self.assertEqual(self.mgr.waited, before + 1)
        self.assertFalse(task.done())
        self.upstream.assert_not_called()
        return task

    def test_only_confirmed_activation_releases_ordinary_questions(self):
        msg = query("example.net")
        task = self.start(msg)
        self.mgr.reconcile(self.cfg, "vlex1", [])
        self.assertEqual(task.result(1), response(msg))
        self.assertEqual(self.upstream.call_args.args[0], "vlex1")
        self.assertIs(self.upstream.call_args.kwargs["doh_pool"], self.mgr.doh)
        self.assertIsNone(self.mgr.opening)
        self.assertEqual((self.mgr.requests, self.mgr.waited, self.mgr.resumed, self.mgr.failed), (1, 1, 1, 0))

    def test_route_transition_blocks_until_rules_commit(self):
        self.mgr.reconcile(self.cfg, "vlmain", [])
        started, release = threading.Event(), threading.Event()

        def sync(*_):
            started.set()
            self.assertTrue(release.wait(2))

        msg = query()
        with patch.object(dns, "_sync", side_effect=sync):
            change = self.pool.submit(self.mgr.reconcile, self.cfg, "vlbackup", [])
            try:
                self.assertTrue(started.wait(1))
                task = self.start(msg)
            finally:
                release.set()
            change.result(1)
        self.assertEqual(task.result(1), response(msg))
        self.assertEqual(self.upstream.call_args.args[0], "vlbackup")

    def test_error_outage_stop_new_scope_and_replaced_policy_wake_without_egress(self):
        msg = query()
        for case in ("firewall", "down", "stop", "resolver", "endpoints", "missing-tun", "ali"):
            with self.subTest(case=case):
                self.mgr.reconcile(self.cfg, None, [], preparing=True)
                task = self.start(msg)
                if case == "stop":
                    self.mgr.close()
                elif case == "firewall":
                    with patch.object(dns, "_sync", side_effect=RuntimeError("test")):
                        self.mgr.reconcile(self.cfg, "vlmain", [])
                elif case == "resolver":
                    self.mgr.reconcile(dict(self.cfg, dns=dict(router=True, mode="udp")), "vlmain", [])
                elif case == "endpoints":
                    self.mgr.protect_endpoints(["192.0.2.1"])
                    self.mgr.reconcile(self.cfg, "vlmain", [])
                elif case == "missing-tun":
                    with patch.object(socket, "if_nametoindex", side_effect=OSError()):
                        self.mgr.reconcile(self.cfg, "vlmain", [])
                elif case == "ali":
                    self.mgr.use_ali = lambda _: True
                    self.mgr.reconcile(self.cfg, "vlmain", [])
                else:
                    self.mgr.reconcile(self.cfg, None, [])
                self.assertEqual(task.result(1), wire.error_reply(msg))
                self.assertIsNone(self.mgr.opening)
                self.upstream.assert_not_called()
                self.assertEqual(self.mgr.resumed, 0)

    def test_revoked_client_permission_discards_question(self):
        cfg = dict(self.cfg, dns=dict(intercept=True, clients="192.168.84.50"))
        with patch.object(dns, "bridge_names", return_value=["br0"]):
            self.mgr.reconcile(cfg, None, [], preparing=True)
            task = self.start(query(), "br0", "192.168.84.50")
            cfg["dns"]["clients"] = "192.168.84.51"
            self.mgr.reconcile(cfg, "vlmain", [])
        self.assertIsNone(task.result(1))
        self.upstream.assert_not_called()

    def test_timeout_and_confirmed_outage_have_no_late_requests(self):
        msg = query()
        with patch.object(dns, "STARTUP_WAIT", .02):
            self.assertEqual(self.mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
        self.mgr.reconcile(self.cfg, None, [])
        self.assertEqual(self.mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
        self.mgr.reconcile(self.cfg, "vlmain", [])
        self.assertEqual((self.mgr.waited, self.mgr.resumed, self.mgr.failed), (1, 0, 2))
        self.assertEqual(self.mgr.failures["activation"], 1)
        self.assertEqual(self.mgr.failures["inactive"], 1)
        self.assertIsNone(self.mgr.status()["startup_ms"])
        self.upstream.assert_not_called()

    def test_cold_start_uses_one_longer_window_only_once(self):
        msg = query()
        gate = self.mgr.opening
        self.assertTrue(gate.startup)
        gate.start -= dns.ACTIVATION_WAIT + .2
        task = self.start(msg)
        self.mgr.reconcile(self.cfg, "vlex1", [])
        self.assertEqual(task.result(1), response(msg))
        elapsed = self.mgr.status()["startup_ms"]
        self.assertGreater(elapsed, dns.ACTIVATION_WAIT * 1000)
        self.assertGreaterEqual(self.mgr.status()["wait_max_ms"], 0)
        self.mgr.reconcile(self.cfg, None, [], preparing=True)
        self.assertFalse(self.mgr.opening.startup)
        self.mgr.opening.start -= dns.ACTIVATION_WAIT + .2
        self.assertEqual(self.mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
        self.mgr.reconcile(self.cfg, "vlmain", [])
        self.assertEqual(self.mgr.status()["startup_ms"], elapsed)
        self.assertEqual(self.mgr.failures["activation"], 1)
        self.upstream.assert_called_once()

    def test_late_arrivals_cannot_extend_activation_or_leave_after_timeout(self):
        gate = self.mgr.opening
        gate.start -= dns.STARTUP_WAIT + .5
        deadline = gate.begin()
        for kind in (1, 28, 65, 16):
            msg = query(qtype=kind)
            self.assertEqual(self.mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
            self.assertEqual(gate.begin(), deadline)
        self.mgr.reconcile(self.cfg, "vlmain", [])
        self.assertEqual(self.mgr.failures["activation"], 4)
        self.assertEqual(self.mgr.resumed, 0)
        self.upstream.assert_not_called()

    def test_first_boot_accepts_but_never_coalesces_extended_lookups(self):
        plain = query()
        opt = (plain[:10] + b"\0\1" + plain[12:] + struct.pack("!BHHIH", 0, 41, 1232, 0, 6)
               + b"\x00\x0c\x00\x02\x00\x00")
        barrier = threading.Barrier(4, timeout=2)

        def exchange(*args, **kwargs):
            barrier.wait()
            return response(args[3])

        self.upstream.side_effect = exchange
        requests = [query(qtype=16), query(qtype=16, ident=b"\xab\xcd"), opt, b"\xcd\xef" + opt[2:]]
        tasks = [self.start(msg) for msg in requests]
        self.mgr.reconcile(self.cfg, "vlex1", [])
        self.assertEqual([task.result(3) for task in tasks], [response(msg) for msg in requests])
        self.assertEqual((self.mgr.coalesced, self.mgr.resumed), (0, 4))
        self.assertCountEqual([c.args[3] for c in self.upstream.call_args_list], requests)
        self.assertTrue(all(c.args[0] == "vlex1" for c in self.upstream.call_args_list))

    def test_malformed_meta_and_policy_queries_never_wait(self):
        msg = query()
        opt = msg[:10] + b"\0\1" + msg[12:] + struct.pack("!BHHIH", 0, 41, 1232, 0, 4)
        for kind in (12, 16, 33, 64, 257):
            ordinary = query(qtype=kind)
            self.assertTrue(wire.ordinary(ordinary, *wire.question(ordinary)))
            self.assertFalse(wire.shareable(ordinary, *wire.question(ordinary)))
        for invalid in (query(qtype=0), query(qtype=249), query(qtype=252), query(qtype=255),
                        query(qtype=65535), msg + b"\0", msg[:-2] + b"\0\3", opt,
                        opt + b"\0\1\0\3", opt[:-1] + b"\2\0\1"):
            self.assertFalse(wire.ordinary(invalid, *wire.question(invalid)))
            self.assertEqual(self.mgr.answer(invalid, "lo", "127.0.0.1"), wire.error_reply(invalid))
        self.assertEqual(self.mgr.waited, 0)
        self.upstream.assert_not_called()

    def test_cloud_and_denied_clients_never_wait(self):
        self.assertIsNone(self.mgr.answer(query(), "br0", "192.168.84.50"))
        self.mgr.settings = wire.normalize(dict(router=True, cloud=True, cloud_domains="ui.com"))
        self.assertEqual(self.mgr.answer(query(), "lo", "127.0.0.1"), wire.error_reply(query()))
        self.assertEqual(self.mgr.waited, 0)
        self.upstream.assert_not_called()


class FirstDoHWrite(unittest.TestCase):
    def test_timeout_preference_does_not_follow_a_route_or_policy_change(self):
        self.cfg["dns"]["doh_backoff"] = True
        mgr = self.manager()
        msg = query()
        for change in ("tunnel", "policy", "tunnel_index"):
            with patch.object(wire, "query_upstream", side_effect=[TimeoutError(), response(msg)] * 2):
                for _ in range(2):
                    self.assertEqual(self.answer(mgr, msg), response(msg))
            self.assertEqual(mgr.status()["doh_paused"], 1)
            mgr.reconcile(self.cfg, mgr.active, [])
            self.assertEqual(mgr.status()["doh_paused"], 1)
            if change == "tunnel":
                mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
            elif change == "policy":
                self.cfg["dns"]["primary"] = "1.0.0.1"
                mgr.reconcile(self.cfg, mgr.active, [])
            else:
                socket.if_nametoindex.side_effect = lambda _: 27
                mgr.reconcile(self.cfg, mgr.active, [])
            self.assertEqual(mgr.status()["doh_paused"], 0)


    def setUp(self):
        for owner, name in ((socket, "if_nametoindex"), (dns, "_sync"), (dns, "_destroy_set"),
                            (dns.cloud_dns, "sync"), (dns.Manager, "listeners")):
            item = patch.object(owner, name)
            fake = item.start()
            if owner is socket:
                fake.side_effect = {"vlmain": 17, "vlbackup": 18, "vlex1": 19}.get
            self.addCleanup(item.stop)
        self.cfg = dict(wan="eth3", mark="0x1", dns={"router": True})

    def manager(self):
        mgr = dns.Manager(learn=Mock())
        mgr.reconcile(self.cfg, "vlmain", [])
        self.addCleanup(mgr.close)
        return mgr

    @staticmethod
    def answer(mgr, msg):
        return mgr.answer(msg, "lo", "127.0.0.1")

    def test_only_new_tunnel_receives_the_question_after_verified_failover(self):
        for qtype in (1, 28, 65):
            for interrupted in (False, True):
                mgr = self.manager()
                old, new = Mock(), Mock()
                msg = query("example.net", qtype=qtype)

                def dial(key, deadline):
                    if key[0] == "vlmain":
                        mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
                        if interrupted:
                            raise TimeoutError
                        return old
                    self.assertEqual(key[0], "vlbackup")
                    return new

                def send(conn, host, packet, *_args, **_kw):
                    self.assertIs(conn, new)
                    self.assertEqual(packet[2:], msg[2:])
                    return response(packet), False

                with patch.object(wire, "_doh_connect", side_effect=dial) as connections, \
                        patch.object(wire, "_doh_exchange", side_effect=send) as post:
                    self.assertEqual(self.answer(mgr, msg), response(msg))
                self.assertEqual(connections.call_count, 2)
                post.assert_called_once()
                if not interrupted:
                    old.close.assert_called_once()
                mgr.learn.assert_called_once_with(msg, response(msg))
                self.assertFalse(mgr.inflight)
                self.assertEqual((mgr.requests, mgr.failed, mgr.doh_handoffs, mgr.recovered), (1, 0, 1, 0))
                self.assertNotIn("example", str(mgr.status()))

    def test_http2_switch_retries_only_unsent_questions_and_never_ignores_certificate_failure(self):
        from vless import dohcurl
        self.cfg["dns"].update(primary="9.9.9.9", primary_host="dns.quad9.net")
        for stage in ("connecting", "tls_lost", "certificate", "sent"):
            with self.subTest(stage=stage):
                mgr = self.manager()
                msg = query("example.net")
                sent = []

                def post(ip, host, packet, deadline, connect, ready, limit):
                    self.assertEqual((ip, host), ("9.9.9.9", "dns.quad9.net"))
                    if mgr.active == "vlmain":
                        if stage == "sent":
                            ready()
                            sent.append(mgr.active)
                        mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
                        if stage == "certificate":
                            raise ssl.SSLCertVerificationError
                        if stage == "tls_lost":
                            raise ssl.SSLError
                        if stage == "sent":
                            raise OSError
                        ready()
                        self.fail("HTTP/2 write on retired route")
                    ready()
                    sent.append(mgr.active)
                    return 200, b"application/dns-message", response(packet), True, False

                with patch.object(dohcurl, "Connection") as connector:
                    connector.return_value.post.side_effect = post
                    answer = self.answer(mgr, msg)
                if stage in ("connecting", "tls_lost"):
                    self.assertEqual(answer, response(msg))
                    self.assertEqual(sent, ["vlbackup"])
                    self.assertEqual((mgr.failed, mgr.doh_handoffs), (0, 1))
                    mgr.learn.assert_called_once_with(msg, answer)
                else:
                    self.assertEqual(answer, wire.error_reply(msg))
                    self.assertEqual(sent, [] if stage == "certificate" else ["vlmain"])
                    self.assertEqual((mgr.failed, mgr.doh_handoffs), (1, 0))
                    mgr.learn.assert_not_called()
                self.assertFalse(mgr.inflight)

    def test_manual_switch_new_policy_direct_dns_and_followup_switch_cancel(self):
        for case in ("manual", "down", "wan", "resolver", "access", "direct", "endpoints", "replacement",
                     "second", "stop", "expired", "firewall", "txt", "cert"):
            with self.subTest(case=case):
                mgr = self.manager()
                msg = query("example.net", qtype=16 if case == "txt" else 1)

                def dial(key, deadline):
                    cfg, dev = self.cfg, "vlbackup"
                    if case == "wan":
                        cfg = dict(cfg, wan="eth4")
                    if case == "resolver":
                        cfg = dict(cfg, dns=dict(router=True, primary="8.8.8.8"))
                    if case == "down":
                        dev = None
                    if case == "replacement":
                        dev = "vlmain"
                        mgr.tun_index = 28
                    if case == "firewall":
                        with patch.object(dns, "_sync", side_effect=RuntimeError):
                            mgr.reconcile(cfg, dev, [], failover=True)
                    else:
                        mgr.reconcile(cfg, dev, [], failover=case != "manual")
                    if case == "access":
                        mgr.allowed = Mock(return_value=False)
                    if case == "direct":
                        mgr.use_ali = lambda q: True
                    if case == "endpoints":
                        mgr.protect_endpoints(["192.0.2.7"])
                    if case == "second":
                        mgr.reconcile(cfg, "vlex1", [], failover=True)
                    if case == "stop":
                        mgr.close()
                    if case == "expired":
                        mgr.handoff[1].start -= 5
                    if case == "cert":
                        raise ssl.SSLCertVerificationError
                    return Mock()

                with patch.object(wire, "_doh_connect", side_effect=dial) as connections, \
                        patch.object(wire, "_doh_exchange", side_effect=AssertionError):
                    self.assertEqual(self.answer(mgr, msg), wire.error_reply(msg))
                connections.assert_called_once()
                self.assertEqual((mgr.failures["changed"], mgr.doh_handoffs), (1, 0))
                mgr.learn.assert_not_called()

    def test_never_repeat_an_attempted_post_even_after_idle_retry(self):
        from vless import dohcurl
        for case in ("written", "cached", "secondary", "secondary_h2"):
            with self.subTest(case=case):
                self.cfg["dns"]["secondary_host"] = "backup.example" if case == "secondary" else "dns.quad9.net"
                mgr, msg = self.manager(), query("example.net")
                if case == "cached":
                    mgr.doh._keep(("vlmain", "1.1.1.1", "cloudflare-dns.com"), Mock())

                def dial(key, deadline):
                    self.assertEqual(key[0], "vlmain")
                    if case == "cached" or key[1] == "9.9.9.9":
                        mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
                    return Mock()

                def send(conn, host, packet, *_args, **_kw):
                    if case == "written":
                        mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
                        return response(packet), False
                    raise OSError("no response after a write")

                def h2_post(ip, host, packet, deadline, connect, ready, limit):
                    self.assertEqual(case, "secondary_h2")
                    mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
                    ready()
                    self.fail("attempted to write to a retired DoH endpoint")

                with patch.object(wire, "_doh_connect", side_effect=dial), \
                        patch.object(wire, "_idle_open", return_value=True), \
                        patch.object(dohcurl, "Connection") as h2, \
                        patch.object(wire, "_doh_exchange", side_effect=send) as post:
                    h2.return_value.post.side_effect = h2_post
                    self.assertEqual(self.answer(mgr, msg), wire.error_reply(msg))
                self.assertEqual(h2.return_value.post.call_count, int(case == "secondary_h2"))
                post.assert_called_once()
                self.assertEqual((mgr.failures["changed"], mgr.doh_handoffs), (1, 0))
                mgr.learn.assert_not_called()

    def test_wait_for_new_firewall_and_coalesce_on_each_tunnel(self):
        mgr = self.manager()
        started, rules, posted = threading.Event(), threading.Event(), threading.Event()
        end_dial, commit, respond = threading.Event(), threading.Event(), threading.Event()
        messages = [query("example.net", ident=struct.pack("!H", i)) for i in range(3)]

        def dial(key, deadline):
            if key[0] == "vlmain":
                started.set()
                self.assertTrue(end_dial.wait(4))
            else:
                self.assertTrue(commit.is_set())
                self.assertEqual(key[0], "vlbackup")
            return Mock()

        def apply(*_):
            rules.set()
            self.assertTrue(commit.wait(4))

        def send(conn, host, packet, *_args, **_kw):
            posted.set()
            self.assertTrue(respond.wait(4))
            return response(packet), False

        def joined(count):
            deadline = time.monotonic() + 1
            while mgr.status()["coalesced"] < count and time.monotonic() < deadline:
                time.sleep(.005)
            self.assertEqual(mgr.coalesced, count)

        with patch.object(wire, "_doh_connect", side_effect=dial) as connections, \
                patch.object(dns, "_sync", side_effect=apply), \
                patch.object(wire, "_doh_exchange", side_effect=send) as post, \
                ThreadPoolExecutor(max_workers=4) as pool:
            jobs = [pool.submit(self.answer, mgr, msg) for msg in messages]
            try:
                self.assertTrue(started.wait(2))
                joined(2)
                change = pool.submit(mgr.reconcile, self.cfg, "vlbackup", [], failover=True)
                self.assertTrue(rules.wait(2))
                end_dial.set()
                self.assertFalse(posted.wait(.05))
                commit.set()
                change.result(2)
                self.assertTrue(posted.wait(2))
                joined(4)
            finally:
                end_dial.set()
                commit.set()
                respond.set()
            self.assertEqual([job.result(2) for job in jobs], list(map(response, messages)))
        post.assert_called_once()
        self.assertEqual(connections.call_count, 2)
        self.assertEqual((mgr.requests, mgr.doh_handoffs, mgr.failed), (3, 3, 0))
        self.assertFalse(mgr.inflight)

    def test_initially_deferred_question_cannot_wait_on_another_transition(self):
        mgr = self.manager()
        mgr.reconcile(self.cfg, None, [], preparing=True)
        msg = query("example.net")

        def dial(key, deadline):
            mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
            return Mock()

        with patch.object(wire, "_doh_connect", side_effect=dial) as connections, \
                patch.object(wire, "_doh_exchange", side_effect=AssertionError), \
                ThreadPoolExecutor(max_workers=1) as pool:
            job = pool.submit(self.answer, mgr, msg)
            deadline = time.monotonic() + 1
            while not mgr.waited and time.monotonic() < deadline:
                time.sleep(.005)
            self.assertEqual(mgr.waited, 1)
            mgr.reconcile(self.cfg, "vlmain", [])
            self.assertEqual(job.result(2), wire.error_reply(msg))
        connections.assert_called_once()
        self.assertEqual((mgr.failures["changed"], mgr.doh_handoffs, mgr.resumed), (1, 0, 0))

    def test_second_connection_cannot_start_another_attempt_or_use_secondary(self):
        for case in ("timeout", "switch", "routing"):
            mgr, msg = self.manager(), query("example.net")

            def dial(key, deadline):
                if key[0] == "vlmain":
                    mgr.reconcile(self.cfg, "vlbackup", [], failover=True)
                elif case == "switch":
                    mgr.reconcile(self.cfg, "vlex1", [], failover=True)
                elif case == "timeout":
                    raise TimeoutError
                else:
                    mgr.learn.side_effect = RuntimeError
                return Mock()

            with patch.object(wire, "_doh_connect", side_effect=dial) as connections, \
                    patch.object(wire, "_doh_exchange", side_effect=lambda *a, **_: (response(a[2]), False)) as post:
                self.assertEqual(self.answer(mgr, msg), wire.error_reply(msg))
            self.assertEqual(connections.call_count, 2)
            self.assertEqual(post.call_count, int(case == "routing"))
            self.assertEqual(mgr.failures["changed" if case == "switch" else case], 1)
            self.assertEqual((mgr.failed, mgr.doh_handoffs), (1, 0))


class DoHBackoff(unittest.TestCase):
    def setUp(self):
        mgr = self.mgr = dns.Manager()
        mgr.active = "vlmain"
        mgr.settings = wire.normalize(dict(router=True, intercept=True, doh_backoff=True))
        mgr.bridges = ["br0", "br1"]
        self.addCleanup(mgr.close)
        self.msg = query("test.example")
        self.source = "192.168.10.11"

    def ask(self, results, expected, *, source=None, iface="br0", msg=None):
        msg = msg or self.msg
        answers = [response(msg) if r is True else r for r in results]
        with patch.object(wire, "query_upstream", side_effect=answers) as upstream:
            reply = self.mgr.answer(msg, iface, source or self.source)
        self.assertEqual([c.args[1] for c in upstream.call_args_list], expected)
        if True in results:
            self.assertEqual(reply, response(msg))
        else:
            self.assertEqual(reply, wire.error_reply(msg))
        return upstream

    def timeout(self, **kw):
        return self.ask([TimeoutError(), True], ["1.1.1.1", "9.9.9.9"], **kw)

    def pause(self):
        self.timeout()
        self.timeout()
        self.assertEqual(self.mgr.status()["doh_paused"], 1)

    def test_only_same_lan_source_after_two_timeouts_then_primary_again(self):
        with patch.object(dns.time, "monotonic", return_value=100) as now:
            self.timeout()
            now.return_value = 103
            self.timeout()
            self.assertEqual(self.mgr.status()["doh_pauses"], 1)
            for params in ({"source":"192.168.10.12"}, {"iface":"br1"}, {"msg":query(qtype=16)},
                           {"iface":"lo", "source":"127.0.0.1"}):
                self.ask([True], ["1.1.1.1"], **params)
            now.return_value = 117.99
            for kind in (1, 28, 65):
                call = self.ask([True], ["9.9.9.9"], msg=query("next.example", qtype=kind))
                self.assertEqual(call.call_args.args[0], "vlmain")
            state = self.mgr.status()
            self.assertEqual((state["doh_backup_answers"], state["recovered"], state["failed"]), (3, 2, 0))
            self.assertNotIn(self.source, str(state))
            self.assertNotIn("test.example", str(state))
            now.return_value = 118
            self.ask([True], ["1.1.1.1"])
            self.assertEqual(self.mgr.status()["doh_paused"], 0)

    def test_success_or_other_errors_and_failed_backup_reset_streak(self):
        for result in ([True], [OSError(), True], [ssl.SSLError(), True],
                       [ValueError(), True], [wire.UpstreamError("servfail"), True],
                       [TimeoutError(), TimeoutError()]):
            self.timeout()
            self.ask(result, ["1.1.1.1", "9.9.9.9"][:len(result)])
            self.timeout()
            self.ask([True], ["1.1.1.1"])
            self.assertEqual(self.mgr.status()["doh_pauses"], 0)
        self.assertEqual(self.mgr.failed, 1)
        self.assertEqual(self.mgr.failures["timeout"], 1)

    def test_failed_preferred_backup_returns_immediately_to_the_primary(self):
        self.pause()
        self.ask([TimeoutError(), True], ["9.9.9.9", "1.1.1.1"])
        self.assertEqual(self.mgr.status()["doh_paused"], 0)
        self.ask([True], ["1.1.1.1"])
        self.assertEqual((self.mgr.recovered, self.mgr.backoff.answers), (2, 0))

    def test_quiet_gap_and_parallel_followers_cannot_create_a_pause(self):
        with patch.object(dns.time, "monotonic", return_value=100) as now:
            self.timeout()
            now.return_value = 130
            self.timeout()
            self.ask([True], ["1.1.1.1"])
        mgr = self.mgr
        sending, finish = threading.Event(), threading.Event()

        def dispatch(dev, ip, host, msg, mode, **kwargs):
            if ip == "1.1.1.1":
                sending.set()
                self.assertTrue(finish.wait(5))
                raise TimeoutError
            return response(msg)

        with patch.object(wire, "query_upstream", side_effect=dispatch), ThreadPoolExecutor(4) as pool:
            jobs = []
            try:
                for i in range(4):
                    msg = query("test.example", struct.pack("!H", i + 1))
                    jobs.append((msg, pool.submit(mgr.answer, msg, "br0", self.source)))
                self.assertTrue(sending.wait(3))
                until = time.monotonic() + 2
                while mgr.coalesced < 3 and time.monotonic() < until:
                    time.sleep(.005)
                self.assertEqual(mgr.coalesced, 3)
            finally:
                finish.set()
            for msg, job in jobs:
                self.assertEqual(job.result(4), response(msg))
        self.assertEqual(mgr.status()["doh_pauses"], 0)
        self.timeout()
        self.ask([True], ["9.9.9.9"])

    def test_disabled_special_wan_inactive_and_deduplicated_resolvers(self):
        mgr = self.mgr
        for change in (dict(doh_backoff=False), dict(mode="udp"), dict(mode="dot")):
            mgr.settings = wire.normalize(dict({"router":True, "intercept":True, "doh_backoff":True}, **change))
            for _ in range(3):
                self.timeout()
            self.assertFalse(mgr.backoff.recent)
        mgr.settings = wire.normalize(dict(intercept=True, router=True, doh_backoff=True, cloud=True))
        self.pause()
        mgr.wan = "eth3"
        mgr.use_ali = lambda _: True
        self.ask([True], ["223.5.5.5"])
        mgr.use_ali = None
        with patch.object(mgr, "_update_cloud"):
            self.ask([True], ["9.9.9.9"], iface="lo", source="127.0.0.1", msg=query())
        mgr.active = None
        self.ask([], [])
        mgr.active = "vlmain"
        mgr.settings = wire.normalize(dict(intercept=True, doh_backoff=True,
                                           secondary="1.1.1.1", secondary_host="cloudflare-dns.com"))
        self.ask([TimeoutError()], ["1.1.1.1"])

    def test_history_is_bounded_and_late_results_do_not_restore_it(self):
        state = self.mgr.backoff
        state.LIMIT = 2
        for source in (1, 2, 3):
            state.recovered(source, None, 100)
        self.assertEqual(list(state.recent), [2, 3])
        previous = state.begin(3, 101)
        state.clear(3, previous)
        state.recovered(3, previous, 102)
        self.assertIsNone(state.begin(3, 103))
        self.assertIsNone(state.begin(2, 130))
        self.assertFalse(state.recent)


class ParallelQueries(unittest.TestCase):
    def setUp(self):
        self.manager = dns.Manager()
        self.manager.active = "vlmain"
        self.manager.settings = wire.normalize({"router": True, "mode": "doh"})

    def test_only_plain_queries_and_empty_opt_are_eligible(self):
        def eligible(msg):
            return wire.shareable(msg, *wire.question(msg))
        for kind in (1, 28, 65):
            msg = query(qtype=kind)
            self.assertTrue(eligible(msg))
            opt = msg[:10] + b"\0\1" + msg[12:] + struct.pack("!BHHIH",0,41,1232,0,0)
            self.assertTrue(eligible(opt))
            self.assertFalse(eligible(opt[:-2] + b"\0\4\0\3\0\0"))
            self.assertFalse(eligible(opt[:-10] + b"\0\xfa" + opt[-8:]))
            self.assertFalse(eligible(msg + b"\0"))
        self.assertFalse(eligible(query(qtype=16)))
        self.assertFalse(eligible(query(ident=b"\0\0")[:12] + b"\xc0\x00" + query()[-4:]))

    def test_simultaneous_queries_reuse_one_lookup_only_until_it_finishes(self):
        mgr = self.manager
        for change in (False, True):
            with self.subTest(change=change):
                release, started = threading.Event(), threading.Event()

                def issue(target, ip, host, msg, *args, **kwargs):
                    started.set()
                    self.assertTrue(release.wait(4))
                    return response(msg)

                messages = [query("example.net", ident=struct.pack("!H", i)) for i in range(5)]
                before = mgr.coalesced
                with (patch.object(wire, "query_upstream", side_effect=issue) as upstream,
                      ThreadPoolExecutor(max_workers=6) as pool):
                    futures = [pool.submit(mgr.answer, msg, "lo", "127.0.0.1") for msg in messages]
                    try:
                        self.assertTrue(started.wait(2))
                        deadline = time.monotonic() + 2
                        while mgr.status()["coalesced"] < before + 4 and time.monotonic() < deadline:
                            time.sleep(.005)
                        self.assertEqual(mgr.coalesced, before + 4)
                        self.assertEqual(upstream.call_count, 1)
                        if change:
                            with mgr.lock:
                                mgr.doh = wire.DoHPool()
                        self.assertNotIn("example", str(mgr.status()))
                    finally:
                        release.set()
                    expected = wire.error_reply if change else response
                    self.assertEqual([f.result(3) for f in futures], [expected(m) for m in messages])
                    self.assertFalse(mgr.inflight)
                    self.assertEqual(mgr.answer(messages[0], "lo", "127.0.0.1"), response(messages[0]))
                    self.assertEqual(upstream.call_count, 2)
        self.assertEqual(mgr.status()["failures"]["changed"], 5)

    def test_separate_clients_question_types_and_tun_instances(self):
        mgr, release = self.manager, threading.Event()
        seen = threading.Barrier(5, timeout=3)
        def issue(target, ip, host, msg, *args, **kwargs):
            seen.wait()
            self.assertTrue(release.wait(3))
            return response(msg)
        with (patch.object(wire, "query_upstream", side_effect=issue) as upstream,
              ThreadPoolExecutor(max_workers=4) as pool):
            msg = query()
            futures = [pool.submit(mgr.answer, packet, "lo", address) for packet, address in (
                (msg,"127.0.0.1"), (msg,"127.0.0.2"), (query(qtype=28),"127.0.0.1"), (query("WWW.ui.com"),"127.0.0.1"))]
            try:
                seen.wait()
            finally:
                release.set()
            self.assertTrue(all(f.result(3)[3] & 15 == 0 for f in futures))
            self.assertEqual(upstream.call_count, 4)
            self.assertEqual(mgr.coalesced, 0)

    def test_failures_are_counted_per_client_without_names_addresses_or_exception_text(self):
        mgr, msg = self.manager, query()
        for exc, category in ((TimeoutError, "timeout"), (ssl.SSLError, "tls"), (OSError, "network"),
                              (ValueError, "response")):
            with patch.object(wire, "query_upstream", side_effect=exc("secret")):
                self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
            self.assertEqual(mgr.status()["failures"][category], 1)
        with patch.object(wire, "query_upstream", side_effect=[TimeoutError(), response(msg)]):
            self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), response(msg))
        mgr.active = None
        self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
        state = mgr.status()
        self.assertEqual((state["failed"], state["recovered"], sum(state["failures"].values())), (5,1,5))
        for value in ("secret", "ui.com", "127.0.0.1"):
            self.assertNotIn(value, str(state))
        self.assertFalse(mgr.inflight)

    def test_final_upstream_replies_are_classified_without_client_or_domain(self):
        mgr, msg = self.manager, query("private.example.net")

        def received(rcode, truncated=False):
            def reply(_name, _ip, _host, wire_msg, _deadline):
                return wire.error_reply(wire_msg, code=rcode, truncated=truncated)
            return reply

        for expected, rc, cut in (("servfail", 2, False), ("refused", 5, False), ("truncated", 0, True)):
            with self.subTest(expected=expected), patch.object(mgr.doh, "query", side_effect=received(rc, cut)):
                self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
                self.assertEqual(mgr.failures[expected], 1)
        with patch.object(mgr.doh, "query", side_effect=received(3)):
            # An upstream NXDOMAIN is an ordinary answer, not a transport failure.
            self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg, code=3))
        with patch.object(wire, "query_upstream", side_effect=[wire.UpstreamError("refused"), response(msg)]):
            self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), response(msg))
        self.assertEqual((mgr.requests, mgr.failed, mgr.recovered), (5, 3, 1))
        self.assertEqual((mgr.failures["response"], sum(mgr.failures.values())), (0, 3))
        self.assertNotIn("private", str(mgr.status()))

    def test_doh_rate_limit_separate_from_other_http_and_malformed_replies(self):
        mgr, msg = self.manager, query()
        mgr.settings = wire.normalize(dict(router=True, secondary_host="fallback.example"))
        for code, category in ((429, "doh_limited"), (503, "doh_http"), (200, "response")):
            reply = Mock(status=code)
            reply.headers.get_content_type.return_value = "text/plain"
            with (patch.object(wire, "_doh_connect", return_value=Mock()),
                  patch.object(wire.http.client, "HTTPResponse", return_value=reply)):
                self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), wire.error_reply(msg))
                self.assertEqual(mgr.failures[category], 1)
                reply.read.assert_not_called()
                reply.close.assert_called()
        self.assertEqual((mgr.failed, sum(mgr.failures.values())), (3, 3))

    def test_cloud_set_error_does_not_change_the_tun_for_the_next_resolver(self):
        mgr, msg = self.manager, query()
        mgr.settings = wire.normalize({"router":True, "cloud":True})
        with (patch.object(wire, "query_upstream", return_value=response(msg)) as request,
              patch.object(mgr, "_update_cloud", side_effect=OSError())):
            self.assertEqual(mgr.answer(msg,"lo","127.0.0.1"), wire.error_reply(msg))
            self.assertGreater(request.call_count, 1)
            self.assertTrue(all(call.args[0] == "vlmain" for call in request.call_args_list))
            self.assertEqual(mgr.status()["failures"]["routing"], 1)


class CloudRouting(unittest.TestCase):
    """Keep simulated ipsets and rules alive through controller restarts."""
    mark = ("iptables", "mangle", "OUTPUT")
    guard = ("iptables", "filter", "OUTPUT")

    def setUp(self):
        self.cfg = dict(wan="eth3", mark="0x1", dns=dict(router=True, cloud=True))
        self.sets = {"UDRVLESS_UI4_custom": {"8.8.8.8"}}
        self.rules = {}
        self.fail_mark = False
        for item in (patch.object(dns.shutil, "which", return_value="/sbin/ipset"),
                     patch.object(dns.pbr, "_run", side_effect=self.ipset),
                     patch.object(dns, "_sync", side_effect=self.sync),
                     patch.object(dns.Manager, "listeners")):
            item.start()
            self.addCleanup(item.stop)

    def ipset(self, cmd, op, name, *args):
        self.assertEqual(cmd, "ipset")
        if op == "list":
            return "\n".join(self.sets)
        if op == "create":
            self.sets.setdefault(name, set())
        elif op == "del":
            self.sets[name].discard(args[0])
        elif op == "destroy":
            self.assertFalse(any(name in names for names in self.rules.values()))
            del self.sets[name]
        else:
            self.fail(op)

    def sync(self, key, specs):
        if self.fail_mark and key == self.mark:
            raise RuntimeError("MARK failed")
        self.rules[key] = {s.split("--match-set ")[1].split()[0]
                           for s in specs if "--match-set " in s}
        self.assertTrue(self.rules[key] <= self.sets.keys())

    def test_legacy_migration_and_restart_use_only_matching_domains(self):
        self.sets["UDRVLESS_UI4"] = {"8.8.4.4"}
        mgr = dns.Manager()
        mgr.reconcile(self.cfg, "vlmain", [])
        self.assertIsNone(mgr.error)
        self.assertNotIn("UDRVLESS_UI4", self.sets)
        self.assertEqual(self.sets[dns.UISET], set())
        self.cfg["dns"]["cloud_domains"] = "ui.com ubnt.com"
        mgr.reconcile(self.cfg, "vlmain", [])
        target, = self.rules[self.mark]
        self.assertNotIn(dns.UISET, self.sets)
        msg = query("www.ui.com")
        with patch.object(wire, "query_upstream", return_value=response(msg)), \
             patch.object(dns.subprocess, "run") as restore:
            restore.return_value.returncode = 0
            self.assertEqual(mgr.answer(msg, "lo", "127.0.0.1"), response(msg))
            self.assertEqual(restore.call_args.kwargs["input"], "add %s 8.8.4.4 timeout 120 -exist\n" % target)
        self.sets[target].add("8.8.4.4")
        self.cfg["dns"]["cloud_domains"] = "UBNT.COM ui.com"
        mgr = dns.Manager()
        mgr.reconcile(self.cfg, "vlbackup", [])
        self.assertEqual(self.sets[target], {"8.8.4.4"})
        self.assertEqual(self.rules[self.guard], {target})
        mgr.protect_endpoints(["8.8.4.4"])
        self.assertEqual(self.sets[target], set())
        self.cfg["dns"] = {}
        mgr.reconcile(self.cfg, None, [])
        self.assertEqual(self.sets, {"UDRVLESS_UI4_custom": {"8.8.8.8"}})

    def test_failed_mark_retains_previous_guard_until_retry(self):
        dns.Manager().reconcile(self.cfg, "vlmain", [])
        self.sets[dns.UISET].add("8.8.4.4")
        self.cfg["dns"]["cloud_domains"] = "example.com"
        self.fail_mark = True
        mgr = dns.Manager()
        mgr.reconcile(self.cfg, "vlmain", [])
        self.assertIn("MARK failed", mgr.error)
        self.assertIsNone(mgr.active)
        self.assertEqual(self.rules[self.mark], {dns.UISET})
        self.assertIn(dns.UISET, self.rules[self.guard])
        self.assertIn(dns.UISET, self.rules[dns.EGRESS])
        self.assertEqual(self.sets[dns.UISET], {"8.8.4.4"})
        self.fail_mark = False
        mgr.reconcile(self.cfg, "vlmain", [])
        self.assertIsNone(mgr.error)
        target, = self.rules[self.mark]
        self.assertEqual(self.rules[self.guard], {target})
        self.assertNotIn(dns.UISET, self.sets)
        self.assertEqual(self.sets[target], set())


class DoHConnections(unittest.TestCase):
    def setUp(self):
        self.pool = wire.DoHPool()
        self.addCleanup(self.pool.close)
        self.key = ("vlmain", "9.9.9.9", "dns.example")

    def test_retired_tls_dial_cannot_send_a_new_question(self):
        stale = Mock()

        def dial(*_):
            self.pool.close()
            return stale

        with patch.object(wire, "_doh_connect", side_effect=dial), \
                patch.object(wire, "_doh_exchange", return_value=(b"sent", False)) as post:
            with self.assertRaises(OSError):
                self.pool.query(*self.key, b"example", time.monotonic() + 2)
        post.assert_not_called()
        stale.close.assert_called_once()
        self.assertFalse(self.pool.in_flight)

    def test_retain_six_active_tun_three_wan_and_eight_overall(self):
        wan = (("wan", "eth3"), *self.key[1:])
        links = [Mock() for _ in range(11)]
        for conn in links[:7]:
            self.assertTrue(self.pool._keep(self.key, conn))
        links[0].close.assert_called_once_with()
        self.assertEqual(self.pool.status()["doh_idle"], 6)
        for conn in links[7:]:
            self.assertTrue(self.pool._keep(wan, conn))
        self.assertEqual(self.pool.status()["doh_idle"], 8)
        self.assertEqual(len(self.pool.idle[wan]), 3)
        links[1].close.assert_called_once_with()
        links[7].close.assert_called_once_with()
        for conn in links[2:7] + links[8:]:
            conn.close.assert_not_called()
        self.pool.discard_idle("vlmain")
        self.assertEqual(self.pool.status()["doh_idle"], 3)
        self.pool.close()
        self.assertEqual(self.pool.status()["doh_idle"], 0)
        for conn in links:
            conn.close.assert_called_once_with()

    def test_two_domains_reuse_all_six_sockets_and_track_parallel_demand(self):
        barrier = threading.Barrier(6, timeout=5)

        def post(conn, host, msg, deadline, *, keep_alive):
            barrier.wait()
            return response(msg), True

        links = [Mock() for _ in range(6)]
        with patch.object(wire, "_idle_open", return_value=True), \
                patch.object(wire, "_doh_connect", side_effect=links) as connect, \
                patch.object(wire, "_doh_exchange", side_effect=post), ThreadPoolExecutor(6) as pool:
            for wave in range(2):
                messages = [query(f"{prefix}{wave}.example", qtype=k)
                            for prefix in ("page", "static") for k in (1, 28, 65)]
                jobs = [pool.submit(self.pool.query, *self.key, q, time.monotonic() + 6) for q in messages]
                self.assertEqual([job.result() for job in jobs], [response(q) for q in messages])
                self.assertEqual(connect.call_count, 6)
                counts = self.pool.status()
                self.assertEqual(counts["doh_peak_in_flight"], 6)
                self.assertEqual(counts["doh_idle"], 6)
                self.assertEqual(counts["doh_new"], 6)
                self.assertEqual(counts["doh_parallel_new"], 5)
                self.assertEqual(counts["doh_reused"], 6 * wave)
                self.assertEqual(counts["doh_parallel_reused"], 5 * wave)
        self.assertFalse(self.pool.in_flight)

    @patch.object(wire, "_idle_open", return_value=True)
    def test_separate_by_tun_address_and_name_including_wan(self, ready):
        keys = [self.key, ("vlbackup", *self.key[1:]), ("vlmain", "1.1.1.1", "dns.example"),
                ("vlmain", "9.9.9.9", "other.example"), (("wan", "eth3"), *self.key[1:])]
        connections = [Mock() for _ in keys]
        for k, conn in zip(keys, connections):
            self.assertTrue(self.pool._keep(k, conn))
        with patch.object(wire, "_doh_connect", side_effect=AssertionError), \
                patch.object(wire, "_doh_exchange", return_value=(b"answer", True)) as exchange:
            for k, conn in zip(keys, connections):
                self.assertEqual(self.pool.query(*k, b"query", time.monotonic() + 2), b"answer")
                self.assertIs(exchange.call_args.args[0], conn)
        self.assertEqual(self.pool.reused, 5)
        self.assertEqual(self.pool.parallel_reused, 0)
        self.assertFalse(self.pool.in_flight)

    def test_warming_keeps_live_spares_without_extra_handshakes_or_dns_queries(self):
        conns = [Mock() for _ in range(4)]
        with patch.object(wire, "_idle_open", return_value=True), \
                patch.object(wire, "_doh_exchange", side_effect=AssertionError), \
                patch.object(wire, "_doh_connect", side_effect=conns) as dial:
            for i, t in enumerate((1, 9, 17, 25)):
                with patch.object(wire, "time") as clock:
                    clock.monotonic.return_value = t
                    self.pool.warm(*self.key)
                    self.pool.warm(*self.key)
                    clock.monotonic.return_value = t + 6
                    self.pool.warm(*self.key)
                    self.assertEqual(dial.call_count, i + 1)
                    self.assertEqual(self.pool.status()["doh_idle"], min(3, i + 1))
        conns[0].close.assert_called_once_with()
        for conn in conns[1:]:
            conn.close.assert_not_called()

    def test_slow_warm_never_displaces_foreground_or_crosses_route_change(self):
        for close in (False, True):
            with self.subTest(close=close):
                pool = wire.DoHPool()
                self.addCleanup(pool.close)
                warm, latest = Mock(), Mock()
                def dial(*_):
                    if close:
                        pool.close()
                    else:
                        self.assertTrue(pool._keep(self.key, latest))
                    return warm
                with patch.object(wire, "_doh_connect", side_effect=dial):
                    pool.warm(*self.key)
                warm.close.assert_called_once_with()
                latest.close.assert_not_called()
                self.assertEqual(pool.status()["doh_idle"], 0 if close else 1)
                self.assertEqual(pool.preconnected, 0)

    def test_expired_closed_and_in_use_connections_are_never_shared(self):
        expired, eof, ready = Mock(), Mock(), Mock()
        with patch.object(wire, "time") as clock:
            clock.monotonic.return_value = 10
            self.pool._keep(self.key, expired)
            clock.monotonic.return_value = 30
            self.pool._keep(self.key, ready)
            self.pool._keep(self.key, eof)
            clock.monotonic.return_value = 10 + wire.DOH_IDLE
            def during_request(conn, *_args, **kwargs):
                self.assertIs(conn, ready)
                self.assertEqual(self.pool.status()["doh_idle"], 0)
                self.assertEqual(self.pool.in_flight[self.key], 1)
                self.pool.close()  # A route change must discard the returned socket.
                return b"answer", True
            with patch.object(wire, "_idle_open", side_effect=lambda c: c is ready), \
                    patch.object(wire, "_doh_exchange", side_effect=during_request), \
                    patch.object(wire, "_doh_connect", side_effect=AssertionError):
                self.pool.query(*self.key, b"query", clock.monotonic() + 2)
                with self.assertRaises(OSError):
                    self.pool.query(*self.key, b"query", clock.monotonic() + 2)
        for conn in (expired, eof, ready):
            conn.close.assert_called_once_with()
        self.assertFalse(self.pool.in_flight)
        self.assertFalse(self.pool.idle)

    def test_lost_route_discards_in_flight_answer_without_learning(self):
        learner = Mock()
        manager = dns.Manager(learn=learner)
        manager.settings = wire.normalize({"router": True})
        manager.active = "vlmain"
        def exchange(*args, **kwargs):
            manager.doh.close()
            manager.doh = wire.DoHPool()
            return response(query())
        with patch.object(wire, "query_upstream", side_effect=exchange) as network:
            reply = manager.answer(query(), "lo", "127.0.0.1")
        self.assertEqual(reply[3] & 15, 2)
        network.assert_called_once()
        learner.assert_not_called()


class Transport(unittest.TestCase):
    def test_udp_truncation_uses_tcp_same_tun(self):
        msg = query()
        class Fake:
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass
            def sendall(self, data):
                self.data = data
            def settimeout(self, value):
                pass
            def recv(self, size):
                return wire.error_reply(self.data, 0, True)
        with patch("vless.dnswire.bound_socket", return_value=Fake()) as bound, \
             patch("vless.dnswire.stream_query", side_effect=lambda n,i,h,m,mode,deadline: response(m)) as tcp:
            self.assertEqual(wire.query_upstream("vlmain", "1.1.1.1", "cloudflare-dns.com", msg, "udp"),
                             response(msg))
            self.assertEqual(bound.call_args.args[:4], ("vlmain", "1.1.1.1", 53, socket.SOCK_DGRAM))
            self.assertEqual(tcp.call_args.args[:3], ("vlmain", "1.1.1.1", "cloudflare-dns.com"))
            self.assertEqual(tcp.call_args.args[4], "udp")

    @unittest.skipUnless(shutil.which("openssl"), "TLS tests need openssl")
    def test_real_doh_and_dot_tls(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert, key = Path(tmp)/"cert.pem", Path(tmp)/"key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=dns.example", "-addext", "subjectAltName=DNS:dns.example",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
            client = ssl.create_default_context(cafile=str(cert))
            peer_ports = []
            parallel = threading.Barrier(3, timeout=5)

            class HTTPS(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def handle_one_request(self):
                    # Closing an unused preconnected TLS socket may reset the
                    # idle read. Any reset after a request began is still an error.
                    self.raw_requestline = None
                    try:
                        super().handle_one_request()
                    except (ConnectionResetError, BrokenPipeError):
                        if self.raw_requestline is not None:
                            raise
                        self.close_connection = True

                def log_message(self, *args):
                    pass

                def do_POST(self):
                    if self.path != "/dns-query":
                        self.send_error(404)
                        return
                    raw = self.rfile.read(int(self.headers["Content-Length"]))
                    peer_ports.append(self.client_address[1])
                    if wire.question(raw)[0][0][0] in (b"burst", b"translate"):
                        parallel.wait()  # All three requests must own distinct live TLS sockets.
                    if wire.question(raw)[0][0][0] == b"translate" and wire.question(raw)[0][1] != 1:
                        out = raw[:2] + struct.pack("!5H", 0x8180, 1, 0, 0, 0) + raw[12:]
                    else:
                        out = response(raw)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/dns-message")
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                    if wire.question(raw)[0][0][0] == b"retire":
                        self.close_connection = True

            class DOT(socketserver.BaseRequestHandler):
                def handle(self):
                    size = struct.unpack("!H", wire.exact(self.request, 2))[0]
                    out = response(wire.exact(self.request, size))
                    self.request.sendall(struct.pack("!H", len(out)) + out)

            for mode, server_type, handler in (("doh", http.server.ThreadingHTTPServer, HTTPS),
                                                ("dot", socketserver.TCPServer, DOT)):
                with self.subTest(mode=mode), server_type(("127.0.0.1", 0), handler) as srv:
                    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
                    thread = threading.Thread(target=srv.serve_forever, daemon=True)
                    thread.start()
                    def loopback(name, ip, port, kind, deadline):
                        self.assertEqual(name, "vlbackup")
                        self.assertEqual(port, 443 if mode == "doh" else 853)
                        return socket.create_connection(srv.server_address, timeout=2)
                    try:
                        with patch("vless.dnswire.bound_socket", side_effect=loopback) as sockets, \
                             patch("vless.dnswire.tls_context", return_value=client):
                            msg = query("example.com")
                            self.assertEqual(wire.query_upstream("vlbackup", "9.9.9.9", "dns.example", msg, mode),
                                             response(msg))
                            with self.assertRaises(ssl.SSLError):
                                wire.query_upstream("vlbackup", "9.9.9.9", "wrong.example", msg, mode)
                            if mode == "doh":
                                pool = wire.DoHPool()
                                try:
                                    before = list(peer_ports)
                                    calls = sockets.call_count
                                    pool.warm("vlbackup", "9.9.9.9", "dns.example")
                                    pool.warm("vlbackup", "9.9.9.9", "dns.example")
                                    self.assertEqual(peer_ports, before)
                                    self.assertEqual(sockets.call_count, calls + 1)
                                    self.assertEqual(pool.preconnected, 1)
                                    pool_key = ("vlbackup", "9.9.9.9", "dns.example")
                                    _, older = pool.idle[pool_key][-1]
                                    pool.idle[pool_key][-1] = (time.monotonic() + wire.DOH_IDLE - wire.DOH_REFRESH - 1, older)
                                    pool.next_warm = 0
                                    pool.warm(*pool_key)
                                    self.assertEqual(peer_ports, before)
                                    self.assertIsNot(older, pool.idle[pool_key][-1][1])
                                    self.assertEqual(len(pool.idle[pool_key]), 2)
                                    self.assertGreaterEqual(older.fileno(), 0)
                                    pool.idle[pool_key][0] = (time.monotonic() - 1, older)
                                    self.assertEqual(pool.preconnected, 2)
                                    for name in ("first.example", "retire.example", "retry.example", "after.example"):
                                        q = query(name)
                                        self.assertEqual(wire.query_upstream("vlbackup", "9.9.9.9",
                                                           "dns.example", q, mode, doh_pool=pool), response(q))
                                    first, retired, retry, after = peer_ports[-4:]
                                    self.assertEqual(first, retired)
                                    self.assertNotEqual(retired, retry)
                                    self.assertEqual(retry, after)
                                    self.assertEqual(pool.reused, 3)
                                    self.assertEqual(older.fileno(), -1)
                                    with ThreadPoolExecutor(3) as executor:
                                        for wave in range(2):
                                            queries = [query("burst.example", ident=struct.pack("!H", typ), qtype=typ)
                                                       for typ in (1, 28, 65)]
                                            results = [executor.submit(wire.query_upstream, *pool_key, q,
                                                                       "doh", 7, doh_pool=pool) for q in queries]
                                            self.assertEqual([r.result() for r in results], [response(q) for q in queries])
                                            if not wave:
                                                opened = sockets.call_count
                                                ports = set(peer_ports[-3:])
                                                self.assertEqual(len(ports), 3)
                                            else:
                                                self.assertEqual(set(peer_ports[-3:]), ports)
                                                self.assertEqual(sockets.call_count, opened)
                                    self.assertEqual(pool.status(), {"doh_idle": 3, "doh_reused": 7, "doh_http2": 0,
                                                                     "doh_http2_reused": 0, "doh_new": 3,
                                                                     "doh_parallel_new": 2, "doh_peak_in_flight": 3,
                                                                     "doh_parallel_reused": 2, "doh_preconnected": 2})
                                    opened = sockets.call_count
                                    with patch.object(diagnostics, "_doh_target", return_value=((pool_key,), 4, 17)):
                                        report = diagnostics.doh_test()
                                    self.assertTrue(report["ok"], report)
                                    self.assertEqual(report["active"], "vlbackup")
                                    self.assertEqual([x["reused"] for x in report["rounds"]], [1, 3, 3])
                                    self.assertEqual(sockets.call_count, opened + 3)
                                    self.assertEqual(len(set(peer_ports[-9:])), 3)
                                    for row in report["rounds"]:
                                        self.assertEqual(row["max_ms"], max(row["samples"].values()))
                                        self.assertEqual(set(row["samples"]), {"A", "AAAA", "HTTPS"})
                                finally:
                                    pool.close()
                                with self.assertRaises(OSError):
                                    wire.query_upstream("vlbackup", "9.9.9.9", "dns.example",
                                                        msg, mode, doh_pool=pool)
                                # A complete TLS connection can return after its
                                # route has already retired. No HTTP body may follow.
                                prior_posts = list(peer_ports)
                                retired = wire.DoHPool()
                                original = wire._doh_connect

                                def retire(key, deadline):
                                    connection = original(key, deadline)
                                    retired.close()
                                    return connection

                                with patch.object(wire, "_doh_connect", side_effect=retire):
                                    with self.assertRaises(OSError):
                                        wire.query_upstream("vlbackup", "9.9.9.9", "dns.example",
                                                            msg, mode, doh_pool=retired)
                                self.assertEqual(peer_ports, prior_posts)
                    finally:
                        srv.shutdown()
                        thread.join(timeout=3)
