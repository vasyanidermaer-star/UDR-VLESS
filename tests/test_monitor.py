"""Выбор VLESS-канала, пробы и DNS без доступа к сети и часам роутера."""
import math
import os
import socket
import ssl
import tempfile
from pathlib import Path
import threading
import unittest
from unittest.mock import MagicMock, Mock, call, patch

from vless import monitor
from vless.monitor import BACKUP, MAIN, Failover


class FailoverTest(unittest.TestCase):
    def setUp(self):
        self.policy = Failover()

    def select(self, now, main, backup, expected, recover=60):
        latency = {MAIN: 50 if main else None, BACKUP: 50 if backup else None}
        active = self.policy.choose(latency, now, recover)
        self.assertEqual(active, expected, "момент %d" % now)
        self.assertEqual(self.policy.active, expected)

    def test_starts_on_main_when_both_are_up(self):
        self.select(0, True, True, MAIN)
        self.select(5, True, False, MAIN)
        self.select(10, True, True, MAIN)

    def test_only_consecutive_failures_trigger_switch(self):
        self.select(0, True, True, MAIN)
        self.select(5, False, True, MAIN)
        self.select(10, False, True, MAIN)
        self.select(15, True, True, MAIN)
        self.select(20, False, True, MAIN)
        self.select(25, False, True, MAIN)
        self.select(30, False, True, BACKUP)
        self.select(35, False, False, BACKUP)  # счётчик основного сброшен

    def test_return_on_exact_recovery_and_dwell_deadlines(self):
        start = 114.577883865
        deadline = start + 60
        for recovery, dwell in ((60, 0), (0, 60), (60, 60)):
            with self.subTest(recovery=recovery, dwell=dwell):
                policy = Failover()
                policy.active = BACKUP
                values = {MAIN: 50, BACKUP: 50}
                for when in (start, math.nextafter(deadline, -math.inf)):
                    self.assertEqual(policy.choose(values, when, recovery, min_dwell=dwell), BACKUP)
                self.assertEqual(policy.choose(values, deadline, recovery, min_dwell=dwell), MAIN)
                self.assertEqual(policy.reason, "preferred")

    def test_recovery_needs_uninterrupted_health(self):
        self.select(0, False, True, BACKUP)
        self.select(5, True, True, BACKUP)
        self.select(60, False, True, BACKUP)
        self.select(65, True, True, BACKUP)
        self.select(124, True, True, BACKUP)
        self.select(125, True, True, MAIN)

    def test_backup_failure_skips_remaining_recovery_delay(self):
        self.select(0, False, True, BACKUP)
        self.select(5, False, False, BACKUP)
        self.select(10, False, False, BACKUP)
        self.select(15, True, False, MAIN, recover=3600)
        self.select(20, False, True, MAIN)

    def test_zero_hold_returns_at_first_good_probe(self):
        self.select(0, False, True, BACKUP)
        self.select(5, True, True, MAIN, recover=0)

    def test_no_direct_fallback(self):
        self.select(0, False, False, None)
        self.select(5, False, True, BACKUP)
        self.select(10, False, False, BACKUP)
        self.select(15, False, False, BACKUP)
        self.select(20, False, False, None)
        self.select(25, False, False, None)
        self.select(30, True, False, MAIN)
        self.select(35, False, False, MAIN)
        self.select(40, False, False, MAIN)
        self.select(45, False, False, None)
        self.select(50, True, True, MAIN)


class PreferenceTest(unittest.TestCase):
    def test_backup_priority_failover_and_return(self):
        policy = Failover()
        both = {MAIN: 50, BACKUP: 50}
        main_only = {MAIN: 50, BACKUP: None}
        none = {MAIN: None, BACKUP: None}
        self.assertEqual(policy.choose(both, 0, 60, BACKUP), BACKUP)
        for now in (5, 10):
            self.assertEqual(policy.choose(main_only, now, 60, BACKUP), BACKUP)
        self.assertEqual(policy.choose(main_only, 15, 60, BACKUP), MAIN)
        self.assertEqual(policy.choose(both, 20, 60, BACKUP), MAIN)
        self.assertEqual(policy.choose(both, 79, 60, BACKUP), MAIN)
        self.assertEqual(policy.choose(both, 80, 60, BACKUP), BACKUP)
        for now in (85, 90):
            policy.choose(none, now, 60, BACKUP)
        self.assertIsNone(policy.choose(none, 95, 60, BACKUP))


class LatencyFailoverTest(unittest.TestCase):
    def setUp(self):
        self.policy = Failover()

    def choose(self, main, backup, now, **options):
        return self.policy.choose({MAIN: main, BACKUP: backup}, now, 30, **options)

    def test_quality_failover_requires_sustained_improvement_and_recovery(self):
        self.assertEqual(self.choose(600, 500, 0, limit=900), MAIN)
        cases = [
            (1200, 700, 5, MAIN), (1300, 750, 10, MAIN),
            (1200, 700, 15, MAIN), (None, 700, 20, MAIN), (1200, 700, 25, BACKUP),
            (710, 700, 30, BACKUP), (750, 700, 50, BACKUP),
            (700, 700, 55, BACKUP), (700, 700, 84, BACKUP), (700, 700, 85, MAIN),
        ]
        for main, backup, now, selected in cases:
            with self.subTest(now=now):
                self.assertEqual(self.choose(main, backup, now, limit=900), selected)
                if now == 25:
                    self.assertEqual(self.policy.reason, "quality")
        self.assertEqual(self.policy.reason, "preferred")

    def test_slow_channels_stay_available_and_hard_failover_still_works(self):
        self.assertEqual(self.choose(600, 600, 0, limit=900), MAIN)
        for now in (5, 10, 15, 20):
            self.assertEqual(self.choose(1300, 1100, now, limit=900), MAIN)
        for now in (25, 30, 35):
            selected = self.choose(None, 1100, now, limit=900)
        self.assertEqual(selected, BACKUP)
        self.assertEqual(self.policy.reason, "unavailable")
        for now in (40, 45, 50):
            selected = self.choose(None, None, now, limit=900)
        self.assertIsNone(selected)

    def test_quality_disabled_and_temporary_mtu_probe(self):
        for now in (0, 5, 10, 15):
            self.assertEqual(self.choose(1700, 100, now), MAIN)
        for now in (20, 25, 30, 35):
            self.assertEqual(self.choose(1700, 100, now, limit=900, trial=True), MAIN)
        for now in (40, 45):
            self.assertEqual(self.choose(1700, 100, now, limit=900), MAIN)
        self.policy.reset_quality()
        self.assertEqual(self.choose(1700, 100, 50, limit=900), MAIN)


class FailureHistoryTest(unittest.TestCase):
    def test_only_the_decisive_failed_checks_are_snapshotted(self):
        window = monitor.ProbeWindow()
        window.observe(0, None, ["tunnel_setup"])
        window.observe(5, 720, ["http_status"])
        for moment in (10, 15, 20):
            window.observe(moment, None, ["tls_handshake", "http_exchange"])
        before = window.details(24, "https")
        self.assertEqual(before["outage"], dict(checks=3, span_ms=14000, stages={"tls_handshake":3, "http_exchange":3}))
        self.assertIn("tunnel_setup", before["stages"])
        self.assertNotIn("outage", window.details(24, "backoff"))
        names = ("vlex1", BACKUP, MAIN)
        quality = {names[0]:before}
        event = monitor.events.switch_entry(names, names[0], BACKUP, "unavailable", quality, "auto")
        self.assertEqual((event["from_role"], event["to_role"]), ("main", "backup"))
        for why in ("test", "loss", "network", "manual", "restart", "temporary", "routing", "preferred"):
            self.assertNotIn("outage", monitor.events.switch_entry(names, names[0], BACKUP, why, quality))
        self.assertNotIn("outage", window.details(155, "https"))
        window.observe(160, 30, [])
        self.assertNotIn("outage", window.details(161, "https"))
        self.assertEqual(monitor.events.switches([event])[0]["outage"]["stages"]["http_exchange"], 3)
        self.assertEqual(event["from_role"], "main")

    def test_public_switch_history_bounds_and_old_records(self):
        row = {"time": 20, "from": "vlr1b", "to": None, "reason": "unavailable"}
        self.assertEqual(monitor.events.switches([row]), [row])
        detail = dict(checks=3, span_ms=14900, stages={"tcp_connect":5, "untrusted":1, "tun_socket":-2})
        extra = dict(row, from_role="backup", preferred="private", outage=detail, raw="private")
        items = [None, {}, dict(row, reason="private"), dict(row, to="192.0.2.1"), extra]
        history = monitor.events.switches(items)
        self.assertEqual(history, [dict(row, from_role="backup", outage=dict(detail, stages={"tcp_connect":5}))])
        self.assertEqual(len(monitor.events.switches([row] * 51)), 50)
        self.assertFalse(monitor.events.switches({"not": "an array"}))


class QualityWindowTest(unittest.TestCase):
    def test_idle_socket_warning_is_earlier_and_stricter_than_failover(self):
        for bad in ("tcp_connect", "tls_handshake", "http_exchange"):
            window = monitor.ProbeWindow()
            window.observe(2, None, [bad])
            self.assertFalse(window.stale_connections(2))
            window.observe(9, None, ["tcp_connect", bad])
            self.assertTrue(window.stale_connections(9))
            self.assertFalse(window.offline(9))
            self.assertFalse(window.stale_connections(48))
            window.observe(16, None, [bad])
            self.assertFalse(window.stale_connections(16))
            self.assertTrue(window.offline(16))
        for partial in (["http_status"], ["tls_certificate"], ["tun_socket"], [], ["tcp_connect", "http_status"]):
            window = monitor.ProbeWindow()
            window.observe(2, None, partial)
            window.observe(9, None, ["tcp_connect"])
            self.assertFalse(window.stale_connections(9))
            window.observe(16, 110, ["tls_handshake"])
            self.assertFalse(window.stale_connections(16))

    def test_only_real_samples_and_short_lived_history(self):
        window = monitor.ProbeWindow()
        for i in range(22):
            window.observe(i * 5, None if i % 3 == 0 else 10, [])
        self.assertEqual(window.stats(106), {"failed": 7, "samples": 20, "loss_pct": 35, "retry_in": 0})
        self.assertEqual(window.stats(227)["samples"], 0)

    def test_backoff_skips_only_down_standby_and_wakes_immediately(self):
        windows = {name: monitor.ProbeWindow() for name in (MAIN, BACKUP)}
        tunnels = {name: Mock() for name in windows}
        for tunnel in tunnels.values():
            tunnel.measure.return_value = (40, [], 40)
        for i in range(24):
            windows[BACKUP].observe(i * 5, None, ["tcp_connect"])
            if i + 1 in (12, 18, 24):
                self.assertEqual(windows[BACKUP].stats(i * 5)["retry_in"], {12: 15, 18: 30, 24: 60}[i+1])
        with monitor.ThreadPoolExecutor(max_workers=2) as pool:
            def check(now, **kw):
                return monitor.measure_pair(pool, tunnels, dict.fromkeys(windows), windows, MAIN, now, **kw)
            latencies, stages, checked = check(120)
            self.assertEqual(checked, {MAIN})
            self.assertEqual(stages[BACKUP], ["tcp_connect"])
            self.assertIsNone(latencies[BACKUP])
            self.assertEqual(windows[BACKUP].failed, 24)
            tunnels[BACKUP].measure.assert_not_called()
            tunnels[MAIN].measure.return_value = (None, ["tls_handshake"], 2000)
            self.assertEqual(check(125)[0][BACKUP], 40)
            self.assertEqual(windows[BACKUP].failed, 0)
            tunnels[MAIN].measure.return_value = (40, [], 40)
            windows[BACKUP].retry_at = 200
            self.assertEqual(check(130, force=True)[2], {MAIN, BACKUP})
            windows[BACKUP].retry_at = 200
            self.assertEqual(check(135, shared_groups=[(MAIN, BACKUP)])[2], {MAIN})
            self.assertEqual(check(140, shared_groups=[(BACKUP,)])[2], {MAIN, BACKUP})

    def test_unfinished_launch_has_a_distinct_source(self):
        w = monitor.ProbeWindow()
        self.assertEqual(w.source(False, None, opening=False, queued=False), "idle")
        self.assertEqual(w.source(False, None, opening=False, queued=True), "queued")
        self.assertEqual(w.source(False, None, opening=True, queued=True), "starting")
        self.assertEqual(w.source(False, None, opening=True, queued=False), "starting")
        self.assertEqual(w.source(True, None, opening=False, queued=True), "https")
        self.assertEqual(w.source(False, 37, opening=False, queued=True), "rx")
        w.observe(10, None, ["tunnel_setup"])
        self.assertEqual(w.source(False, None, opening=False, queued=True), "backoff")

    def test_unfinished_start_counts_as_neither_success_nor_loss(self):
        windows = {name: monitor.ProbeWindow() for name in (MAIN, BACKUP)}
        current, pending = Mock(), Mock()
        current.measure.return_value = (64, [], 75)
        pending.measure.return_value = None
        tunnels = {MAIN: current, BACKUP: pending}
        with monitor.ThreadPoolExecutor(max_workers=2) as pool:
            latency, failures, measured = monitor.measure_pair(
                pool, tunnels, dict.fromkeys(tunnels), windows, MAIN, 60, shared_groups=[(BACKUP,)])
            self.assertEqual(latency, {MAIN: 64, BACKUP: None})
            self.assertEqual(failures[BACKUP], [])
            self.assertEqual(measured, {MAIN})
            self.assertEqual(windows[MAIN].check_count, 1)
            self.assertEqual(windows[BACKUP].counters()[1:], [0, 0, 0, 0])
            self.assertFalse(windows[BACKUP].offline(60))
            self.assertEqual(pending.measure.call_count, 1)
            # Even a probe brought forward by active failure must finish
            # before its result can be counted or routed.
            current.measure.return_value = (None, ["tcp_connect"], 1000)
            windows[BACKUP].retry_at = 110
            latency, _, measured = monitor.measure_pair(
                pool, tunnels, dict.fromkeys(tunnels), windows, MAIN, 65)
            self.assertEqual(measured, {MAIN})
            self.assertEqual(pending.measure.call_count, 2)
            self.assertEqual(windows[BACKUP].check_count, 0)
            pending.measure.return_value = (100, [], 105)
            latency, _, measured = monitor.measure_pair(
                pool, tunnels, dict.fromkeys(tunnels), windows, MAIN, 70)
            self.assertEqual(measured, set(tunnels))
            self.assertEqual(latency[BACKUP], 100)
            self.assertEqual(windows[BACKUP].counters()[1:], [1, 0, 100, 0])

    def test_partial_failures_require_evidence_and_an_improvement(self):
        policy = Failover()
        def choose(now, errors, standby=0, size=10, trial=False):
            stats = {MAIN: dict(samples=size, failed=errors), BACKUP: dict(samples=size, failed=standby)}
            return policy.choose({MAIN: 50, BACKUP: 70}, now, 10, loss=25, quality=stats, trial=trial)
        for t in (0, 5, 10, 15):
            self.assertEqual(choose(t, 3, size=5), MAIN)
        for t in (20, 25, 30):
            self.assertEqual(choose(t, 4, standby=3), MAIN)
        for t in (35, 40, 45):
            self.assertEqual(choose(t, 4, trial=True), MAIN)
        self.assertEqual(choose(50, 3), MAIN)
        self.assertEqual(choose(55, 3), MAIN)
        self.assertEqual(choose(60, 3), BACKUP)
        self.assertEqual(policy.reason, "loss")
        self.assertEqual(choose(65, 2), BACKUP)
        self.assertEqual(choose(70, 2), BACKUP)
        self.assertEqual(choose(75, 2), MAIN)

    def test_unavailable_bypasses_missing_history(self):
        policy = Failover()
        policy.active = BACKUP
        for now in (5, 10, 15):
            policy.choose({MAIN: 800, BACKUP: None}, now, 90, limit=500, loss=10, quality={})
        self.assertEqual((policy.active, policy.reason), (MAIN, "unavailable"))


class VerifiedRouteTest(unittest.TestCase):
    @patch("vless.monitor.pbr.reconcile")
    @patch("vless.monitor.pbr.effective_route", side_effect=[False, True])
    def test_wrong_fib_uses_other_healthy_path(self, lookup, reconcile):
        policy = Failover()
        policy.active = BACKUP
        active, ok, reason = monitor.apply_route({}, policy, {MAIN: 30, BACKUP: 40})
        self.assertTrue(ok)
        self.assertEqual((active, policy.active, policy.reason), (MAIN, MAIN, "routing"))
        self.assertIn(BACKUP, reason)
        self.assertEqual(lookup.call_args_list, [call({}, BACKUP), call({}, MAIN)])
        self.assertEqual(reconcile.call_count, 2)

    @patch("vless.monitor.pbr.reconcile")
    @patch("vless.monitor.pbr.effective_route", return_value=False)
    def test_failure_falls_closed_and_forgets_phantom_active(self, lookup, reconcile):
        policy = Failover()
        policy.active = MAIN
        active, ok, _ = monitor.apply_route({}, policy, {MAIN: 30, BACKUP: None})
        self.assertIsNone(active)
        self.assertFalse(ok)
        self.assertIsNone(policy.active)
        self.assertEqual(reconcile.call_args_list, [call({}, MAIN, policy.names), call({}, None, policy.names)])

    @patch("vless.monitor.pbr.reconcile", side_effect=[RuntimeError("busy"), None])
    @patch("vless.monitor.pbr.effective_route", return_value=True)
    def test_kernel_refusal_falls_back_in_same_cycle(self, lookup, reconcile):
        policy = Failover()
        policy.active = MAIN
        self.assertEqual(monitor.apply_route({}, policy, {MAIN: 1, BACKUP: 2}), (BACKUP, True, "busy"))


class UpdatedIPsTest(unittest.TestCase):
    def test_preflight_with_unchanged_url_and_live_dns(self):
        old = dict(main="a", backup="b", ips=["1.1.1.1", "2.2.2.2"])
        live = ["3.3.3.3", "4.4.4.4"]
        self.assertEqual(monitor.updated_ips(old, dict(old, recover=30), live), live)
        new = dict(old, ips=["1.1.1.1", "5.5.5.5"])
        self.assertEqual(monitor.updated_ips(old, new, live), ["3.3.3.3", "5.5.5.5"])
        self.assertEqual(monitor.updated_ips(old, dict(new, main="c"), live), new["ips"])
        conflict = dict(old, ips=["1.1.1.1", "3.3.3.3"])
        self.assertEqual(monitor.updated_ips(old, conflict, live), conflict["ips"])


class TransientMTUTest(unittest.TestCase):
    def test_invalid_persistent_request_cannot_stop_monitor(self):
        cfg = {"mtu": 1400}
        with patch("vless.monitor.read", side_effect=RecursionError):
            self.assertEqual(monitor.transient_config(cfg, 1, MAIN), (cfg, None))
        job = dict(role="backup", mtu=1380, generation=1, token="a" * 32,
                   boot_id="current", deadline=10**400)
        with patch("vless.monitor.read", return_value=job), patch("vless.monitor.boot_id", return_value="current"):
            self.assertEqual(monitor.transient_config(cfg, 1, MAIN), (cfg, None))

    def test_only_inactive_current_unexpired_override(self):
        cfg = {"mtu": 1400}
        job = {"role": "backup", "mtu": 1380, "generation": 1, "token": "a" * 32,
               "deadline": 200, "boot_id": "current"}
        with patch("vless.monitor.read", return_value=job), patch("vless.monitor.boot_id", return_value="current"), \
             patch("vless.monitor.time.monotonic", return_value=100):
            effective, token = monitor.transient_config(cfg, 1, MAIN)
            self.assertEqual(effective["mtu_backup"], 1380)
            self.assertEqual(token, job["token"])
            self.assertEqual(cfg, {"mtu": 1400})
            self.assertEqual(monitor.transient_config(cfg, 1, BACKUP), (cfg, None))
            self.assertEqual(monitor.transient_config(cfg, 2, MAIN), (cfg, None))
            job["boot_id"] = "previous"
            self.assertEqual(monitor.transient_config(cfg, 1, MAIN), (cfg, None))
            job["boot_id"] = "current"
            job["deadline"] = 99
            self.assertEqual(monitor.transient_config(cfg, 1, MAIN), (cfg, None))


class ProbeTest(unittest.TestCase):
    @patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.invalid:3128", "ALL_PROXY": "socks5://proxy.invalid:1080"})
    @patch("vless.monitor._tls")
    @patch("vless.monitor.socket.socket")
    def test_bound_socket_tls_identity_no_proxy_or_lookup(self, factory, tls):
        raw = factory.return_value.__enter__.return_value
        conn = tls.return_value.wrap_socket.return_value.__enter__.return_value
        with patch("socket.getaddrinfo", side_effect=AssertionError("No DNS")):
            for name in (MAIN, BACKUP):
                conn.recv.side_effect = [b"HTTP/1", b".1 204 Success\r\n"]
                self.assertGreaterEqual(monitor.probe(name), 1)
                raw.setsockopt.assert_called_with(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                                   name.encode() + b"\0")
                raw.connect.assert_called_with(("1.1.1.1", 443))
                tls.return_value.wrap_socket.assert_called_with(raw, server_hostname="1.1.1.1")
                self.assertIn(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: 1.1.1.1\r\n", conn.sendall.call_args.args[0])
        self.assertEqual(factory.call_count, 2)

    @patch("vless.monitor.socket.socket")
    def test_no_unbound_retry(self, factory):
        raw = factory.return_value.__enter__.return_value
        raw.setsockopt.side_effect = OSError("device missing")
        self.assertIsNone(monitor.probe(MAIN))
        raw.connect.assert_not_called()

    @patch("vless.monitor.https_status")
    def test_network_and_certificate_failures(self, status):
        for failure in (False, OSError(), TimeoutError(), ssl.SSLCertVerificationError()):
            with self.subTest(failure=failure):
                status.side_effect = [failure] * len(monitor.TARGETS)
                self.assertIsNone(monitor.probe(BACKUP))
        status.side_effect = [TimeoutError(), True]
        self.assertIsNotNone(monitor.probe(BACKUP))
        self.assertEqual(status.call_args_list[-2:], [call(BACKUP, url) for url in monitor.TARGETS])

    @patch("vless.monitor._tls")
    @patch("vless.monitor.socket.socket")
    def test_only_complete_http_status(self, factory, tls):
        conn = tls.return_value.wrap_socket.return_value.__enter__.return_value
        for line in (b"", b"HTTP/1.1 200", b"HTTP/1.1 500 Error\r\n", b"X" * 4096, b"HTTP/1.1 2000\r\n"):
            conn.recv.side_effect = [line, b""]
            self.assertFalse(monitor.https_status(MAIN, monitor.TARGETS[0]))
        for line in (b"HTTP/1.0 301 Moved\r\n", b"HTTP/1.1 404 Not Found\r\n"):
            conn.recv.side_effect = [line]
            self.assertTrue(monitor.https_status(MAIN, monitor.TARGETS[0]))

    def test_certificate_validation_and_real_literal_ip(self):
        self.assertTrue(monitor._tls().check_hostname)
        self.assertEqual(monitor._tls().verify_mode, ssl.CERT_REQUIRED)
        for url in ("http://1.1.1.1/", "https://example.org/"):
            with self.assertRaises(ValueError):
                monitor.https_status(MAIN, url)

    @patch("vless.monitor._tls")
    @patch("vless.monitor.socket.socket")
    def test_records_failed_probe_stage_and_uses_healthy_fallback(self, factory, tls):
        raw = factory.return_value.__enter__.return_value
        handshake = tls.return_value.wrap_socket
        conn = handshake.return_value.__enter__.return_value
        conn.recv.return_value = b"HTTP/1.1 200 OK\r\n"
        cases = ((raw.setsockopt, OSError("private"), "tun_socket"),
                 (raw.connect, TimeoutError("private"), "tcp_connect"),
                 (handshake, ssl.SSLError("private"), "tls_handshake"),
                 (handshake, ssl.SSLCertVerificationError("private"), "tls_certificate"),
                 (conn.sendall, BrokenPipeError("private"), "http_exchange"),
                 (conn.recv, b"HTTP/1.1 503 Unavailable\r\n", "http_status"))
        for operation, failure, code in cases:
            with self.subTest(stage=code):
                operation.side_effect = [failure, operation.return_value]
                ms, stages = monitor.probe_result(MAIN)
                self.assertGreaterEqual(ms, 1)
                self.assertEqual(stages, [code])
                operation.side_effect = None

    def test_tunnel_setup_failure_does_not_run_https_probe(self):
        tunnel = monitor.Tunnel(MAIN)
        with patch.object(tunnel, "ensure", side_effect=RuntimeError("test")), \
                patch.object(monitor, "probe_result") as probe, patch("builtins.print"):
            self.assertEqual(tunnel.measure({}), (None, ["tunnel_setup"], None))
        probe.assert_not_called()


class InitialQueueTest(unittest.TestCase):
    def setUp(self):
        # The physical interface names may no longer follow the role order.
        self.order = (BACKUP, "vlex4", MAIN, "vlex2", "vlex1", "vlex3", "vlex5", "vlex6")
        self.configs = {name: {"mtu": 1400} for name in self.order}
        self.startup = monitor.ColdStart(self.configs)
        self.windows = {n: monitor.ProbeWindow() for n in self.order}
        self.tunnels = {n: Mock(config=None, opening=False) for n in reversed(self.order)}
        for tunnel in self.tunnels.values():
            tunnel.measure.return_value = (64, [], 74)
        self.pool = monitor.ThreadPoolExecutor(max_workers=8)
        self.addCleanup(self.pool.shutdown)

    def cycle(self, active=None, preferred=None, **options):
        return monitor.measure_pair(self.pool, self.tunnels, self.configs, self.windows, active, 50,
                                    startup=self.startup, preferred=preferred, **options)

    def test_two_secondary_slots_and_unrestricted_primary_and_running_paths(self):
        startup = monitor.ColdStart({MAIN: {}})
        tunnel = Mock(config=None, child=None, opening=False)
        with tempfile.TemporaryDirectory() as root:
            def slot(active=None, directory=Path(root)):
                return startup.turn(directory, active, {MAIN: tunnel}, {MAIN: {}}, {MAIN: self.windows[MAIN]})

            with slot() as first, slot() as second:
                self.assertTrue(first and second)
                with slot() as waiting, slot(directory=None) as primary, slot(MAIN) as active:
                    self.assertFalse(waiting)
                    self.assertTrue(primary and active)
                for field, value in (("child", Mock()), ("opening", True)):
                    with patch.object(tunnel, field, value), slot() as resuming:
                        self.assertTrue(resuming)
                self.assertFalse(self.windows[MAIN].check_count)
            # Even a probe raising the same exception as a busy lock
            # propagates, and the next launch can take the released slot.
            with self.assertRaisesRegex(BlockingIOError, "probe"):
                with slot() as admitted:
                    self.assertTrue(admitted)
                    raise BlockingIOError("probe")
            with slot() as first, slot() as second:
                self.assertTrue(first and second)

    def test_only_whole_profile_restart_restores_cold_allowance(self):
        self.configs = {n: {} for n in self.order[:2]}
        self.tunnels = {n: Mock(config=None, opening=False, child=None) for n in self.configs}
        self.windows = {n: monitor.ProbeWindow() for n in self.configs}
        self.startup = monitor.ColdStart(self.configs)
        for tunnel in self.tunnels.values():
            tunnel.config = {}
            tunnel.measure.return_value = (64, [], 74)
        self.cycle()
        for tunnel in self.tunnels.values():
            tunnel.config = None
            tunnel.measure.reset_mock()
        first, second = self.configs
        self.windows[first].failed = monitor.RESTART_AFTER

        def turn():
            return self.startup.turn(None, None, self.tunnels, self.configs, self.windows)

        with turn():
            self.assertFalse(self.startup.pending)
        self.windows[second].failed = monitor.RESTART_AFTER
        with patch.object(self.tunnels[second], "child", Mock()), turn():
            self.assertFalse(self.startup.pending)
        self.tunnels[first].measure.return_value = None
        self.tunnels[second].measure.return_value = (64, [], 74)
        with turn() as admitted:
            self.assertTrue(admitted)
            latency, _, measured = self.cycle()
        self.assertEqual(measured, {second})
        self.assertEqual(latency, {first: None, second: 64})
        self.assertEqual(self.windows[first].failed, monitor.RESTART_AFTER)
        self.assertEqual(self.windows[second].failed, 0)
        for tunnel in self.tunnels.values():
            tunnel.measure.assert_called_once_with({}, initial=True)

    @patch.object(monitor, "wait")
    def test_short_profile_keeps_parallel_checks(self, wait):
        for size in (1, 2, 3):
            order = self.order[:size]
            self.configs = {n: {} for n in order}
            self.tunnels = {n: Mock(config=None, opening=False) for n in order}
            for tunnel in self.tunnels.values():
                tunnel.measure.return_value = None
            self.startup = monitor.ColdStart(self.configs)
            self.assertFalse(self.cycle()[2])
            for tunnel in self.tunnels.values():
                tunnel.measure.assert_called_once_with({}, initial=True)
        wait.assert_not_called()

    def test_unstarted_sibling_keeps_allowance_only_until_tun_was_configured(self):
        left, right = self.order[:2]
        self.configs = {left: {}, right: {}}
        self.tunnels = {n: self.tunnels[n] for n in self.configs}
        self.startup = monitor.ColdStart(self.configs)
        a, b = self.tunnels.values()
        a.config = {}
        b.measure.return_value = (None, ["tunnel_setup"], None)
        self.assertEqual(self.cycle()[2], {left, right})
        self.assertEqual(set(self.startup.pending), {right})
        b.measure.reset_mock()
        b.measure.return_value = None
        self.assertEqual(self.cycle(active=left)[2], {left})
        b.measure.assert_called_once_with({}, initial=True)
        self.assertEqual(self.windows[right].failed, 1)

        def configured(*args, **kwargs):
            b.config = {}
            return None, ["tcp_connect"], 1000

        b.measure.side_effect = configured
        self.cycle(active=left)
        self.assertFalse(self.startup.pending)
        b.config = None
        b.measure.reset_mock()
        self.cycle(active=left)
        b.measure.assert_called_once_with({})

    @patch.object(monitor, "wait")
    def test_only_failed_tun_retries_can_be_serialized_under_load(self, wait):
        left, right = self.order[:2]
        self.configs = {left: {}, right: {}}
        self.tunnels = {n: self.tunnels[n] for n in self.configs}
        self.startup = monitor.ColdStart(self.configs)
        for tunnel in self.tunnels.values():
            tunnel.measure.return_value = (None, ["tunnel_setup"], None)
        wait.return_value.not_done = True
        self.assertEqual(self.cycle()[2], {left, right})
        self.assertEqual(self.cycle(preferred=right)[2], {right})
        self.assertEqual(self.cycle(preferred=right)[2], {left})
        self.assertEqual([self.windows[n].failed for n in self.configs], [2, 2])
        self.tunnels[left].opening = True
        self.assertEqual(self.cycle()[2], {left, right})
        self.windows[left].failures = ["tls_handshake"]
        self.tunnels[left].opening = False
        self.assertEqual(self.cycle()[2], {left, right})

    @patch.object(monitor, "wait")
    def test_new_channels_precede_repeated_failed_launches(self, wait):
        wait.return_value.not_done = True  # Simulate CPU contention without a real timeout.
        for tunnel in self.tunnels.values():
            tunnel.measure.return_value = (None, ["tunnel_setup"], None)
        first = self.order[-1]
        # All eight channels receive a turn, even if the preferred pair stalls.
        for index, expected in enumerate(((first, self.order[0]), self.order[1:3],
                                          self.order[3:5], self.order[5:7])):
            latency, _, measured = self.cycle(preferred=first, shared_groups=[self.order])
            self.assertEqual(measured, set(expected))
            self.assertEqual(latency, dict.fromkeys(self.order))
            self.assertEqual(sum(w.error_count for w in self.windows.values()), 2 * (index + 1))
        self.assertTrue(all(w.check_count == 1 for w in self.windows.values()))
        self.assertTrue(all(not w.offline(50) for w in self.windows.values()))

    def test_fast_chain_can_finish_in_one_pass(self):
        with patch.object(monitor.time, "monotonic", return_value=1):
            self.assertEqual(self.cycle()[2], set(self.order))
        for name, tunnel in self.tunnels.items():
            tunnel.measure.assert_called_once_with(self.configs[name], initial=True)
            tunnel.config = self.configs[name]
            tunnel.measure.reset_mock()
        self.assertEqual(self.cycle(active=self.order[0])[2], set(self.order))
        self.assertFalse(self.startup.pending)
        for name, tunnel in self.tunnels.items():
            tunnel.measure.assert_called_once_with(self.configs[name])

    @patch.object(monitor, "wait")
    def test_running_links_and_changed_configs_are_never_queued(self, wait):
        wait.return_value.not_done = True
        live, changed, removed, backoff = self.order[:4]
        self.tunnels[live].config = self.configs[live]
        self.tunnels[live].measure.return_value = (None, ["tcp_connect"], 1000)
        self.configs[changed] = {"mtu": 1350}
        self.tunnels[backoff].config = self.configs[backoff]
        self.windows[backoff].retry_at = 120
        for mapping in (self.configs, self.tunnels, self.windows):
            del mapping[removed]
        _, _, measured = self.cycle(active=live)
        # A failed active check must wake a previously started standby,
        # without also submitting all unstarted channels.
        self.assertEqual(measured, {live, changed, backoff, *self.order[4:6]})
        for name in (live, changed, backoff):
            self.tunnels[name].measure.assert_called_once_with(self.configs[name])
        self.assertEqual(set(self.startup.pending), set(self.order[4:]))

    @patch.object(monitor, "wait")
    def test_opening_pid_receives_next_poll_before_untried_channels(self, wait):
        wait.return_value.not_done = False
        active, pending = self.order[-2:]
        self.tunnels[active].config = self.configs[active]
        self.tunnels[pending].opening = True
        self.tunnels[pending].measure.return_value = None
        self.windows[pending].check_count = 1
        latency, _, measured = self.cycle(active=active, preferred=self.order[1])
        self.assertEqual(measured, {active, self.order[1]})
        self.assertEqual(latency[active], 64)
        self.assertIsNone(latency[pending])
        self.tunnels[pending].measure.assert_called_once()
        self.assertEqual(self.windows[pending].check_count, 1)
        self.assertEqual(sum(w.error_count for w in self.windows.values()), 0)


class TunnelStartupTest(unittest.TestCase):
    def setUp(self):
        self.done = threading.Event()
        self.now = 0
        self.tunnel = monitor.Tunnel(MAIN, startup_done=self.done)
        self.tunnel.dev = Mock()
        self.cfg = {"inbounds": [{"settings": {"mtu": 1400}}]}
        self.child = Mock()
        self.child.poll.return_value = None
        self.child.pid = 901
        self.visible = 20
        self.tunnel.dev.exists.side_effect = lambda: self.now >= self.visible
        self.tunnel.runtime = MagicMock()

        def advance(delta):
            self.now = round(self.now + delta, 3)

        def mock(obj, name, **options):
            manager = patch.object(obj, name, **options)
            self.addCleanup(manager.stop)
            return manager.start()

        self.sleep = mock(monitor.time, "sleep", side_effect=advance)
        mock(monitor.time, "monotonic", side_effect=lambda: self.now)
        mock(monitor, "save")
        mock(monitor.xray_worker, "command", return_value=["xray"])
        mock(monitor.subprocess, "Popen", return_value=self.child)
        self.setup = mock(monitor.subprocess, "run")

    def test_slow_initial_process_becomes_ready_before_https(self):
        self.visible = 6.4
        with patch.object(monitor, "timed_probe", return_value=(66, [], 74)) as probe:
            self.assertEqual(self.tunnel.measure(self.cfg), (66, [], 74))
        self.assertEqual(self.now, 6.4)
        self.assertTrue(self.done.is_set())
        self.assertEqual(self.setup.call_count, 3)
        self.assertEqual(self.tunnel.config, self.cfg)
        self.child.terminate.assert_not_called()
        probe.assert_called_once_with(MAIN)

    def test_first_configured_peer_ends_extra_wait(self):
        before = self.sleep.side_effect

        def step(dt):
            before(dt)
            if self.now >= 5.2:
                self.done.set()

        self.sleep.side_effect = step
        with self.assertRaisesRegex(RuntimeError, "Нет интерфейса"):
            self.tunnel.ensure(self.cfg)
        self.assertEqual(self.now, 5.2)
        self.child.terminate.assert_called_once()
        self.assertIsNone(self.tunnel.child)
        self.setup.assert_not_called()

    def _overlap(self):
        # The other worker in this profile has configured its TUN. Release
        # this pass promptly, but let the initial child finish opening.
        tick = self.sleep.side_effect

        def step(dt):
            tick(dt)
            if self.now >= 5.2:
                self.done.set()

        self.sleep.side_effect = step
        with patch.object(monitor, "timed_probe") as probe:
            self.assertIsNone(self.tunnel.measure(self.cfg))
        probe.assert_not_called()
        self.assertEqual(self.now, 5.2)
        self.child.terminate.assert_not_called()
        self.setup.assert_not_called()
        self.assertIsNone(self.tunnel.child)
        self.assertIsNone(self.tunnel.actual_mtu())
        self.assertIsNone(self.tunnel.received(self.cfg))

    def test_slow_sibling_finishes_with_same_pid_and_fresh_https(self):
        self._overlap()
        self.visible = 12.5
        with patch.object(monitor, "timed_probe", return_value=(66, [], 74)) as probe:
            self.now = 10
            self.assertIsNone(self.tunnel.measure(self.cfg))
            self.assertEqual(self.now, 10)
            probe.assert_not_called()
            self.now = 15
            self.assertEqual(self.tunnel.measure(dict(self.cfg), 2), (66, [], 74))
        probe.assert_called_once_with(MAIN, 2)
        self.assertIs(self.tunnel.child, self.child)
        self.assertEqual(self.tunnel.config, self.cfg)
        self.assertEqual(self.setup.call_count, 3)
        monitor.subprocess.Popen.assert_called_once()
        self.child.terminate.assert_not_called()

    def test_slow_sibling_does_not_extend_original_deadline(self):
        self._overlap()
        with patch.object(monitor, "timed_probe") as probe, patch("builtins.print"):
            self.now = 15.9
            self.assertIsNone(self.tunnel.measure(self.cfg))
            self.now = 16
            self.assertEqual(self.tunnel.measure(self.cfg), (None, ["tunnel_setup"], None))
        probe.assert_not_called()
        self.child.terminate.assert_called_once()
        self.assertIsNone(self.tunnel.child)
        monitor.subprocess.Popen.assert_called_once()

    def test_slow_sibling_is_reaped_on_shutdown_or_removal(self):
        self._overlap()
        self.tunnel.close()
        self.tunnel.close()
        self.child.terminate.assert_called_once()
        self.child.wait.assert_called_once()
        (self.tunnel.runtime / (MAIN + ".json")).unlink.assert_called_once()
        self.assertIsNone(self.tunnel.child)

    def test_slow_sibling_failed_before_next_pass(self):
        self._overlap()
        self.child.poll.return_value = 1
        with patch.object(monitor, "timed_probe") as probe, patch("builtins.print"):
            self.assertEqual(self.tunnel.measure(self.cfg), (None, ["tunnel_setup"], None))
        probe.assert_not_called()
        self.setup.assert_not_called()
        self.assertIsNone(self.tunnel.child)
        self.child.terminate.assert_not_called()
        monitor.subprocess.Popen.assert_called_once()

    def test_slow_sibling_cannot_be_reused_after_config_change(self):
        self._overlap()
        proc = monitor.subprocess.Popen.return_value = Mock(pid=902)
        proc.poll.return_value = None
        new = {"inbounds": [{"settings": {"mtu": 1350}}]}
        self.visible = 6.4
        with patch.object(monitor, "timed_probe", return_value=(None, ["http_status"], 30)) as probe:
            self.assertEqual(self.tunnel.measure(new), (None, ["http_status"], 30))
        self.child.terminate.assert_called_once()
        self.child.wait.assert_called_once()
        self.assertEqual(monitor.subprocess.Popen.call_count, 2)
        self.assertIs(self.tunnel.child, proc)
        self.assertEqual(self.tunnel.config, new)
        self.assertIn("1350", self.setup.call_args_list[1].args[0])
        probe.assert_called_once_with(MAIN)

    def test_new_standby_after_startup_is_not_deferred(self):
        self.done.set()
        with patch.object(monitor, "timed_probe") as probe, patch("builtins.print"):
            self.assertEqual(self.tunnel.measure(self.cfg), (None, ["tunnel_setup"], None))
        self.assertEqual(self.now, 4)
        self.child.terminate.assert_called_once()
        probe.assert_not_called()

    def test_regular_deadline_when_profile_has_started(self):
        self.done.set()
        with self.assertRaisesRegex(RuntimeError, "Нет интерфейса"):
            self.tunnel.ensure(self.cfg)
        self.assertEqual(self.now, 4)
        self.child.terminate.assert_called_once()
        self.setup.assert_not_called()

    def test_stalled_cold_start_is_bounded_and_never_appears_healthy(self):
        with patch.object(monitor, "timed_probe") as probe, patch("builtins.print"):
            self.assertEqual(self.tunnel.measure(self.cfg), (None, ["tunnel_setup"], None))
        self.assertEqual(self.now, 16)
        self.assertFalse(self.done.is_set())
        self.child.terminate.assert_called_once()
        self.assertIsNone(self.tunnel.child)
        probe.assert_not_called()

    def test_failed_process_does_not_consume_extra_time(self):
        self.child.poll.return_value = 1
        with self.assertRaisesRegex(RuntimeError, "не запустился"):
            self.tunnel.ensure(self.cfg)
        self.assertFalse(self.done.is_set())
        self.assertIsNone(self.tunnel.child)
        self.sleep.assert_not_called()

    def test_only_complete_tun_setup_closes_startup_window(self):
        self.visible = 1.5
        self.setup.side_effect = OSError("ip link")
        with self.assertRaises(OSError):
            self.tunnel.ensure(self.cfg)
        self.assertFalse(self.done.is_set())
        self.assertIsNone(self.tunnel.child)
        self.child.terminate.assert_called_once()

    def test_isolated_call_without_startup_context_keeps_original_deadline(self):
        self.tunnel.startup_done = None
        with self.assertRaisesRegex(RuntimeError, "Нет интерфейса"):
            self.tunnel.ensure(self.cfg)
        self.assertEqual(self.now, 4)
        self.child.terminate.assert_called_once()

    def test_retry_after_a_failed_start_still_has_extra_time(self):
        self.child.poll.return_value = 1
        with self.assertRaises(RuntimeError):
            self.tunnel.ensure(self.cfg)
        self.child.poll.return_value = None
        self.visible = 7
        self.tunnel.ensure(self.cfg)
        self.assertEqual(self.now, 7)
        self.assertTrue(self.done.is_set())
        self.tunnel.close()
        self.visible = 30
        with self.assertRaisesRegex(RuntimeError, "Нет интерфейса"):
            self.tunnel.ensure(self.cfg)
        self.assertEqual(self.now, 11)
        self.assertTrue(self.done.is_set())


class RefreshTest(unittest.TestCase):
    servers = [{"host": "main.example"}, {"host": "backup.example"}]
    ips = ["192.0.2.1", "192.0.2.2"]

    @patch("vless.monitor.resolve")
    def test_failed_lookups_keep_previous_addresses(self, resolve):
        resolve.side_effect = ValueError("DNS")
        self.assertEqual(monitor.refresh(self.servers, self.ips), self.ips)
        self.assertEqual(resolve.call_args_list, [call("main.example"), call("backup.example")])

    @patch("vless.monitor.resolve")
    def test_new_address_when_other_lookup_fails(self, resolve):
        resolve.side_effect = [ValueError("DNS"), "192.0.2.3"]
        self.assertEqual(monitor.refresh(self.servers, self.ips), ["192.0.2.1", "192.0.2.3"])
        self.assertEqual(self.ips, ["192.0.2.1", "192.0.2.2"])

    @patch("builtins.print")
    @patch("vless.monitor.resolve")
    def test_equal_ips_keep_previous_pair(self, resolve, _log):
        for results in (["192.0.2.4", "192.0.2.4"], [ValueError("DNS"), self.ips[0]]):
            resolve.side_effect = results
            self.assertEqual(monitor.refresh(self.servers, self.ips), self.ips)


if __name__ == "__main__":
    unittest.main()
