"""DoH protocol negotiation, safety boundaries and real TLS/HTTP/2 exchanges."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from vless import dns, dnswire as wire, dohcurl, monitor
from test_dns import query, response

QUAD9 = ("vlmain", "9.9.9.9", "dns.quad9.net")
OTHER = ("vlmain", "9.9.9.9", "resolver.example")


class Negotiation(unittest.TestCase):
    def setUp(self):
        self.pool = wire.DoHPool()
        self.addCleanup(self.pool.close)

    def test_explicit_refusal_only_for_a_tun_and_an_ordinary_question(self):
        for key, packet in (((("wan", "eth3"), "223.5.5.5", "dns.alidns.com"), query()),
                            (OTHER, query(qtype=252)), (OTHER, query() + b"\x00")):
            with self.subTest(key=key), patch.object(wire, "_doh_connect"), \
                    patch.object(wire, "_doh_exchange", side_effect=wire._RequiresHTTP2("doh_http")), \
                    patch.object(dohcurl, "Connection") as connector, self.assertRaises(wire.UpstreamError):
                self.pool.query(*key, packet, time.monotonic() + 2)
            connector.assert_not_called()
        self.assertFalse(self.pool.negotiated)

    def test_libraries_without_tls_http2_or_threadsafe_init_cannot_run(self):
        for flag in (1 << 2, 1 << 16, 1 << 30):
            with self.assertRaises(dohcurl.Unavailable):
                dohcurl._check_features(0x7fffffff ^ flag)
        dohcurl._check_features(0x7fffffff)

    def test_http2_unavailable_fails_closed_without_a_plaintext_or_wan_retry(self):
        mgr = dns.Manager()
        self.addCleanup(mgr.close)
        mgr.active = "vlmain"
        mgr.settings = wire.normalize(dict(router=True, primary="9.9.9.9", primary_host="dns.quad9.net"))
        with patch.object(dohcurl, "Connection", side_effect=dohcurl.Unavailable("private")), \
                patch.object(wire, "bound_socket", side_effect=AssertionError):
            self.assertEqual(mgr.answer(query(), "lo", "127.0.0.1"), wire.error_reply(query()))
        self.assertEqual(mgr.failures["doh_unsupported"], 1)
        self.assertNotIn("private", str(mgr.status()))

    def test_pooled_http1_retired_before_upgrade_and_old_warm_connection_discarded(self):
        old = Mock()
        self.assertTrue(self.pool._keep(OTHER, old))
        picked = Mock()
        self.assertTrue(self.pool._keep(OTHER, picked))
        now = time.monotonic()
        msg = query()
        def send(ip, host, packet, until, connect, ready, limit):
            self.assertEqual((ip, host, packet, until), (*OTHER[1:], msg, now + 3))
            self.assertEqual(limit, wire.MAX_DNS)
            ready()
            return 200, b"application/dns-message", response(packet), True, False
        with patch.object(wire, "_idle_open", return_value=True), \
                patch.object(wire, "_doh_exchange", side_effect=wire._RequiresHTTP2("doh_http")), \
                patch.object(dohcurl, "Connection") as dial:
            dial.return_value.post.side_effect = send
            self.assertEqual(self.pool.query(*OTHER, msg, now + 3), response(msg))
        for conn in (picked, old):
            conn.close.assert_called_once()
        self.assertFalse(self.pool._keep(OTHER, Mock(), warmed=True))
        self.assertFalse(self.pool._use_http2(("vlbackup", *OTHER[1:])))
        self.assertFalse(self.pool._use_http2(("vlmain", "1.1.1.1", OTHER[2])))
        self.assertFalse(self.pool._use_http2(("vlmain", OTHER[1], "dns.example")))
        self.assertNotIn(OTHER[2], str(self.pool.status()))

    def test_no_blind_retry_if_http1_or_http2_fails(self):
        for failure in (ssl.SSLError(), TimeoutError(), OSError(), http.client.BadStatusLine("x"),
                        wire.UpstreamError("doh_limited"), wire.UpstreamError("doh_http")):
            with self.subTest(error=type(failure)), patch.object(wire, "_doh_connect"), \
                    patch.object(wire, "_doh_exchange", side_effect=failure) as send, \
                    patch.object(dohcurl, "Connection") as dial, self.assertRaises(type(failure)):
                self.pool.query(*OTHER, query(), time.monotonic() + 3)
            send.assert_called_once()
            dial.assert_not_called()
        with patch.object(dohcurl, "Connection") as dial:
            dial.return_value.post.side_effect = OSError()
            with self.assertRaises(OSError):
                self.pool.query(*QUAD9, query(), time.monotonic() + 3)
            dial.return_value.post.assert_called_once()
            dial.return_value.close.assert_called_once()


@unittest.skipUnless(sys.platform == "linux" and shutil.which("openssl") and shutil.which("node"),
                     "requires Linux, OpenSSL and Node.js for a loopback-only HTTP/2 responder")
class HTTP2Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        root = Path(temp.name)
        key, cert, cls.trace = root / "key", root / "cert", root / "trace"
        cls.trace.touch()
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=dns.quad9.net", "-addext", "subjectAltName=DNS:dns.quad9.net,DNS:resolver.example",
                        "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
        args = ["node", str(Path(__file__).with_name("doh_fixture.mjs")), str(cert), str(key), str(cls.trace)]
        child = subprocess.Popen(args, stdout=subprocess.PIPE)
        def stop():
            child.terminate()
            try:
                child.wait(4)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
            child.stdout.close()
        cls.addClassCleanup(stop)
        if not select.select([child.stdout], [], [], 12)[0]:
            raise RuntimeError("local DoH fixture did not start")
        cls.port = int(child.stdout.readline())
        env = patch.dict(os.environ, SSL_CERT_FILE=str(cert), HTTPS_PROXY="http://127.0.0.1:1",
                         https_proxy="http://127.0.0.1:1", NO_PROXY="", no_proxy="")
        env.start()
        cls.addClassCleanup(env.stop)
        wire.tls_context.cache_clear()
        cls.addClassCleanup(wire.tls_context.cache_clear)

    def setUp(self):
        self.pool = wire.DoHPool()
        self.addCleanup(self.pool.close)
        self.start = self.trace.stat().st_size
        self.retire = None
        self.opened = []
        def loopback(name, ip, port, kind, deadline):
            self.assertEqual((name, port, kind), ("vlmain", 443, socket.SOCK_STREAM))
            self.assertIn(ip, ("9.9.9.9", "1.1.1.1"))
            self.opened.append(ip)
            sock = socket.create_connection(("127.0.0.1", self.port), timeout=wire.remaining(deadline))
            if self.retire == len(self.opened):
                self.pool.close()
            return sock
        swap = patch.object(wire, "bound_socket", side_effect=loopback)
        swap.start()
        self.addCleanup(swap.stop)

    def rows(self):
        return [json.loads(x) for x in self.trace.read_bytes()[self.start:].splitlines()]

    def ask(self, mode="ok", target=QUAD9, *, timeout=4, kind=1):
        pkt = query(mode + ".example", qtype=kind)
        data = wire.query_upstream(*target, pkt, "doh", timeout, doh_pool=self.pool)
        self.assertEqual(data, pkt[:2] + b"\x81\x80" + pkt[4:])

    def test_quad9_health_get_uses_http2_no_dns_body_and_no_extra_connection(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=3) as sock:
            ready = Mock()
            self.assertTrue(monitor._quad9_status(*QUAD9[1:], sock, time.monotonic() + 4, ready))
            ready.assert_called_once_with()
            self.assertEqual(sock.fileno(), -1)
        self.assertEqual([(x[0], x[2], x[3]) for x in self.rows()], [(2, "dns.quad9.net", "get")])
        self.assertFalse(self.opened)

    def test_quad9_reuses_tls_without_h1_or_background_queries(self):
        self.pool.warm(*QUAD9)
        self.assertFalse(self.opened)
        for kind in (1, 28, 65):
            self.ask(kind=kind)
        self.assertEqual(self.opened, ["9.9.9.9"])
        rows = self.rows()
        self.assertEqual([x[0] for x in rows], [2, 2, 2])
        self.assertEqual(len(set(x[1] for x in rows)), 1)
        self.assertEqual({x[2] for x in rows}, {"dns.quad9.net"})
        self.assertEqual((self.pool.http2, self.pool.http2_reused, self.pool.reused), (3, 2, 2))

    def test_parallel_reuse_respects_pool_limits_and_wire_ids(self):
        with ThreadPoolExecutor(3) as executor:
            for _ in range(2):
                start = threading.Barrier(3)
                def issue(kind):
                    start.wait(5)
                    self.ask("parallel", kind=kind)
                list(executor.map(issue, (1, 28, 65)))
        self.assertEqual((self.pool.http2, self.pool.http2_reused), (6, 3))
        self.assertEqual(len(self.opened), 3)
        self.assertEqual(self.pool.status()["doh_idle"], 3)
        self.pool.close()
        self.assertEqual(self.pool.status()["doh_idle"], 0)

    def test_custom_505_upgrades_once_and_is_scoped_to_the_same_generation(self):
        self.ask(target=OTHER)
        self.pool.warm(*OTHER)
        self.ask(target=OTHER, kind=28)
        self.assertEqual(len(self.opened), 2)
        self.pool.close()
        self.pool = wire.DoHPool()
        self.addCleanup(self.pool.close)
        self.ask("upgrade", OTHER)
        self.assertEqual([x[0] for x in self.rows()], [1, 2, 2, 1, 2])

    def test_single_lookup_and_actual_manager_failover_after_main_http_error(self):
        packet = query("fallback.example")
        wire.query_upstream(*OTHER, query("ok.example"), "doh")
        mgr = dns.Manager()
        self.addCleanup(mgr.close)
        mgr.active = "vlmain"
        mgr.settings = wire.normalize(dict(router=True, primary_host="resolver.example"))
        data = mgr.answer(packet, "lo", "127.0.0.1")
        self.assertEqual(data, packet[:2] + b"\x81\x80" + packet[4:])
        self.assertEqual((mgr.requests, mgr.failed, mgr.recovered), (1, 0, 1))
        self.assertEqual(mgr.status()["doh_http2"], 1)
        self.assertEqual(self.opened, ["9.9.9.9", "9.9.9.9", "1.1.1.1", "9.9.9.9"])
        self.assertEqual([x[0] for x in self.rows()], [1, 2, 1, 2])

    def test_no_retry_of_second_protocol_refusal_wrong_reply_content_or_redirect(self):
        for mode, error in (("bad", None), ("different", None), ("large", None), ("mime", None),
                            ("limited", "doh_limited"), ("redirect", "doh_http"), ("refuse", "doh_http"),
                            ("reject", "doh_http"), ("fail", "servfail")):
            before = len(self.rows())
            with self.subTest(mode=mode), self.assertRaises(ValueError) as raised:
                self.ask(mode)
            self.assertEqual(getattr(raised.exception, "reason", None), error)
            self.assertEqual(len(self.rows()), before + 1)
        with self.assertRaises(wire.UpstreamError):
            self.ask("reject", OTHER)
        self.assertEqual([x[0] for x in self.rows()[-2:]], [1, 2])

    def test_deadline_and_certificate_verification(self):
        wrong = ("vlmain", "1.1.1.1", "wrong.example")
        self.pool.negotiated.add(wrong)
        with self.assertRaises(ssl.SSLError):
            self.ask(target=wrong)
        self.assertFalse(self.rows())
        self.ask()
        before = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.ask("wait", timeout=.12)
        self.assertLess(time.monotonic() - before, .55)
        self.assertNotIn("wait", str(self.pool.status()))

    def test_route_change_during_handshake_never_writes_or_replays_a_post(self):
        self.retire = 1
        with self.assertRaises(wire.UnsentDoH):
            self.ask()
        self.assertFalse(self.rows())
        self.pool = wire.DoHPool()
        self.addCleanup(self.pool.close)
        self.retire = 3
        with self.assertRaises(OSError) as exc:
            self.ask(target=OTHER)
        self.assertNotIsInstance(exc.exception, wire.UnsentDoH)
        self.assertEqual([x[0] for x in self.rows()], [1])
        self.assertFalse(self.pool.in_flight)
        self.assertFalse(self.pool.idle)
