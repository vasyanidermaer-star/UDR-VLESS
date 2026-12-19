"""Independent TLS series, recovery and RX decisions use deterministic time."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from concurrent.futures import Future
from unittest.mock import Mock, patch

from vless import config, diagnostics, dohcurl, monitor, quality

A, B = monitor.NAMES
OPTIONS = config.COMPAT_CHECKS


def series(stamp, missed=0, ms=50):
    return {"network": dict(valid=True, stamp=stamp, samples=5, failed=missed, median_ms=ms)}


class Quality(unittest.TestCase):
    def setUp(self):
        self.policy = monitor.Failover()

    def step(self, now, first=0, second=0, stamp=None, ms=50, options=OPTIONS):
        sample = now if stamp is None else stamp
        views = {A: series(sample, first), B: series(sample, second)}
        return self.policy.choose({A: ms, B: 80}, now, options["recover"], A, quality=views,
                                  min_dwell=options["min_dwell"], network=options)

    def test_series_not_reused_and_distinct_from_availability(self):
        self.assertEqual(self.step(0), A)
        for t in range(10, 40, 5):
            self.assertEqual(self.step(t, 2, stamp=10), A)
        self.assertEqual(self.policy.series_count, 1)
        self.assertEqual(self.step(40, 2), A)
        self.assertEqual(self.step(70, 2), A)
        self.assertEqual(self.policy.series_count, 3)
        self.assertEqual(self.step(100, 2), A)
        self.assertEqual(self.step(120, 2, stamp=100), B)
        self.assertEqual(self.policy.reason, "network")
        for t in range(125, 725, 5):
            self.assertEqual(self.step(t), B)
        self.assertEqual(self.step(725), A)
        self.assertEqual(self.policy.reason, "preferred")

    def test_no_move_on_stale_data_bad_alternative_or_clean_interruption(self):
        self.step(0)
        for t in (30, 60, 90, 120):
            self.assertEqual(self.step(t, 3, 5), A)
        self.assertEqual(self.step(130, 3, stamp=15), A)
        for t, failures in ((160, 4), (190, 2), (220, 0), (250, 3), (280, 4)):
            self.assertEqual(self.step(t, failures), A)
        self.assertEqual(self.step(310, 2), B)

    def test_hard_failure_does_not_wait_and_return_does_not_use_dwell(self):
        self.step(0)
        for t in (5, 10, 15):
            active = self.step(t, ms=None)
        self.assertEqual(active, B)
        self.assertEqual(self.policy.reason, "unavailable")
        self.assertEqual(self.step(20, options=dict(OPTIONS, recover=0)), A)

    def test_invalid_or_inconclusive_tls_is_not_packet_loss(self):
        failure = monitor._ProbeError
        with patch.object(monitor, "https_status", side_effect=[True, failure("tcp_connect"), True,
                                                                failure("tls_handshake"), True]) as test:
            data = quality.series(B, 5, monitor.TARGETS[0], threading.Event())
            self.assertEqual((data["failed"], data["loss_pct"]), (2, 40))
            self.assertTrue(all(c.kwargs["tls_only"] for c in test.call_args_list))
        with patch.object(monitor, "https_status", side_effect=failure("tls_certificate")):
            data = quality.series(A, 5, monitor.TARGETS[1], threading.Event())
            self.assertFalse(data["valid"])
            self.assertIsNone(data["loss_pct"])
            self.assertEqual(data["failed"], 0)
        self.assertEqual(quality.verdict(series(0, 0, 500), dict(OPTIONS, network_ms=400), 10),
                         (True, False, 0))

    def test_doh_is_informational_and_pending_work_is_retired(self):
        pool = Mock()
        tasks = []
        def submit(fn, *args):
            tasks.append((fn, args, Future()))
            return tasks[-1][-1]
        pool.submit.side_effect = submit
        state = quality.Background()
        def step(now, pid=7, active=A):
            views = {A: {}, B: {}}
            state.sample(pool, now, OPTIONS, {A: pid, B: 2}, active, views)
            return views
        step(0)
        self.assertEqual([t[0] for t in tasks], [quality.series, quality.doh, quality.series])
        for fn, _, task in tasks:
            task.set_result(dict(ok=False, ms=550) if fn == quality.doh else series(0)["network"])
        views = step(5)
        self.assertFalse(views[A]["doh"]["ok"])
        self.assertTrue(quality.verdict(views[A], OPTIONS, 5)[1])
        step(25)
        self.assertEqual(len(tasks), 3)
        step(30)
        self.assertEqual(len(tasks), 5)
        step(60)
        self.assertEqual([t[0] for t in tasks].count(quality.doh), 2)
        old = tasks[3][-1]
        self.assertFalse(step(65, pid=11, active=B)[A])
        self.assertTrue(old.cancelled())
        self.assertEqual(tasks[-1][1], (B,))
        state.close()
        self.assertFalse(state.pending)

    def test_background_uses_proxy_resolvers_once_and_distinguishes_backup_failure(self):
        opts = dict(OPTIONS, network_interval=0)
        pool = Mock()
        pool.submit.side_effect = lambda *a: Future()
        sampler = quality.Background()
        self.addCleanup(sampler.close)
        dns = dict(intercept=True, primary="8.8.8.8", primary_host="dns.google")
        views = {A: {}, B: {}}
        sampler.sample(pool, 0, opts, {A: 7, B: 8}, A, views, dns=dns)
        self.assertEqual(pool.submit.call_count, 1)
        fn, dev, snapshot, stop = pool.submit.call_args.args
        self.assertEqual((fn, dev, snapshot), (quality.doh, A, dns))
        self.assertIsNot(snapshot, dns)
        dns["primary"] = "8.8.4.4"
        with patch.object(diagnostics, "doh_probe") as generic, \
                patch.object(diagnostics, "_timed_doh", side_effect=[(112, None), (None, "doh_http")]) as tests:
            sample = fn(dev, snapshot, stop)
            generic.assert_not_called()
        self.assertEqual([x.args[0] for x in tests.call_args_list],
                         [(A, "8.8.8.8", "dns.google"), (A, "9.9.9.9", "dns.quad9.net")])
        self.assertFalse(sample["ok"])
        self.assertEqual(sample["resolvers"]["primary"]["ms"], 112)
        self.assertEqual(sample["resolvers"]["secondary"]["error"], "doh_http")
        self.assertNotIn("dns.google", str(sample))
        self.assertNotIn("8.8.8.8", str(sample))
        sampler.pending[A, "doh"][0].set_result(sample)
        sampler.sample(pool, 5, opts, {A: 7, B: 8}, A, views, dns=snapshot)
        self.assertEqual(views[A]["doh"]["age_seconds"], 5)
        self.assertFalse(views[B])
        self.assertEqual(pool.submit.call_count, 1)
        self.assertEqual(quality.verdict(views[A], opts, 5), (False, True, None))
        views = {A: {}, B: {}}
        sampler.sample(pool, 6, opts, {A: 9, B: 8}, A, views, dns=dns)
        self.assertFalse(views[A])
        self.assertEqual(pool.submit.call_count, 2)
        task = sampler.pending[A, "doh"][0]
        sampler.sample(pool, 7, opts, {A: 9, B: 8}, B, views, dns=dns)
        self.assertTrue(task.cancelled())
        self.assertEqual(pool.submit.call_args.args[1], B)
        task, stop = sampler.pending[B, "doh"]
        sampler.retire_doh(B, {B: {"doh": sample}})
        self.assertTrue(task.cancelled())
        self.assertTrue(stop.is_set())
        self.assertFalse(sampler.pending)

    def test_background_uses_one_probe_for_identical_endpoints_and_stops_before_next(self):
        stop = threading.Event()
        settings = dict(router=True, primary="9.9.9.9", primary_host="dns.quad9.net")
        with patch.object(diagnostics, "doh_probe") as generic:
            with patch.object(diagnostics, "_timed_doh", return_value=(18, None)) as exchange:
                result = quality.doh(A, settings, stop)
                self.assertEqual(list(result["resolvers"]), ["primary"])
                self.assertTrue(result["ok"])
                exchange.assert_called_once()
            def retire(*args):
                stop.set()
                return 22, None
            with patch.object(diagnostics, "_timed_doh", side_effect=retire) as exchange:
                self.assertIsNone(quality.doh(A, dict(router=True), stop))
                self.assertIsNone(quality.doh(A, dict(router=True), stop))
                exchange.assert_called_once()
            generic.assert_not_called()

    def test_background_without_proxy_keeps_generic_check_only(self):
        with patch.object(diagnostics, "_timed_doh") as exchange, \
                patch.object(diagnostics, "doh_probe", return_value=True) as generic:
            for name, cfg in ((A, None), (A, dict(router=True, mode="dot")), (A, dict(intercept=True,
                              intercept_target="router")), ("vlr1m", dict(router=True))):
                result = quality.doh(name, cfg, threading.Event())
                self.assertTrue(result["ok"])
                self.assertNotIn("resolvers", result)
            self.assertEqual(generic.call_count, 4)
            exchange.assert_not_called()

    def test_probe_targets_and_bounded_options(self):
        self.assertEqual(quality.targets(1), monitor.TARGETS[::-1])
        with patch.object(monitor, "https_status", return_value=True) as test:
            monitor.probe_result(B, 3)
            test.assert_called_once_with(B, monitor.TARGETS[1])
        for key, (low, high, _, _) in config.ADVANCED_CHECKS.items():
            for value in (True, low-1, high+1):
                with self.assertRaises(ValueError):
                    config.checks({key: value})
        for row in ({"retry_after": 600}, {"network_interval": 1}):
            with self.assertRaises(ValueError):
                config.checks(row)
        self.assertEqual(config.checks(OPTIONS), OPTIONS)
        self.assertFalse(config.checks({})["network_interval"])

    def test_custom_probe_addresses_are_literal_bounded_and_authenticated(self):
        for invalid in (None, [], ["1.1.1.1"] * 2, ["8.8.8.8", "1.1.1.1", "9.9.9.9", "8.8.4.4"],
                        ["10.0.0.1"], ["127.0.0.1"], ["224.0.0.1"], ["198.18.253.1"], ["169.254.169.254"],
                        ["https://1.1.1.1"], ["1.1.1.1:443"], [1], [True], ["::1"], ["dns.example"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                config.checks({"compat_targets": invalid})
        cfg = {"compat_targets": ["8.8.4.4", "9.9.9.9"]}
        self.assertEqual(quality.selection(cfg, 3), 3)
        custom = quality.selection(cfg, 4)
        self.assertEqual(quality.targets(custom), ("https://8.8.4.4/", quality.QUAD9))
        with patch("vless.monitor.socket.socket") as factory, patch("vless.monitor._tls") as tls, \
                patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")):
            sock = factory.return_value.__enter__.return_value
            conn = tls.return_value.wrap_socket.return_value.__enter__.return_value
            conn.recv.return_value = b"HTTP/1.1 200 OK\r\n"
            self.assertIsNotNone(monitor.probe_result(B, custom)[0])
            sock.connect.assert_called_once_with(("8.8.4.4", 443))
            tls.return_value.wrap_socket.assert_called_once_with(sock, server_hostname="8.8.4.4")
            self.assertIn(b"GET / HTTP/1.1\r\nHost: 8.8.4.4\r\n", conn.sendall.call_args.args[0])

    def test_custom_group_checks_persisted_preflight_live_and_extra_addresses(self):
        from vless import chain
        from test_links import MAIN, WS
        target = "8.8.4.4"
        ips = ["1.0.0.1", "9.9.9.9"]
        row = dict(ip="8.8.8.8", mtu=1390, link=MAIN)
        cfg = dict(main=MAIN, backup=WS, ips=ips, check_target=4, compat_targets=[target], wan="eth3")
        for invalid in (dict(cfg,ips=[ips[0],target]), dict(cfg,standbys=[dict(row,ip=target)])):
            with self.assertRaisesRegex(ValueError, "адреса проверки"):
                config.checks(invalid)
            self.assertEqual(config.checks(dict(invalid, check_target=1))["check_target"], 1)
        with self.assertRaisesRegex(ValueError, "адреса проверки"):
            config.render(cfg, [target,ips[1]])
        with self.assertRaisesRegex(ValueError, "адреса проверки"):
            chain.validate_endpoints(dict(cfg, standbys=[row]), [*ips,target])
        before = dict(cfg, check_target=1)
        live = [target,"8.8.8.8"]
        self.assertEqual(monitor.updated_ips(before,cfg,live),[ips[0],live[1]])
        self.assertEqual(monitor.updated_ips(cfg,before,live),live)
        with patch.object(monitor, "resolve", side_effect=[target,"8.8.8.8"]), patch("builtins.print"):
            refreshed = monitor.refresh([{"host":"first.example"},{"host":"second.example"}],ips,targets=(target,))
        self.assertEqual(refreshed, [ips[0], live[1]])
        self.assertEqual(ips, ["1.0.0.1", "9.9.9.9"])

    def test_custom_group_cli_owner_scope_reset_and_consent(self):
        import ctl
        from test_links import MAIN, WS
        from test_multi_pbr import PRIMARY, SECOND, THIRD
        from vless import app_restore, diagnostics, profiles, transfer, wan
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "config.json"
            primary = dict(PRIMARY, main=MAIN, backup=WS, ips=["1.1.1.1","8.8.8.8"])
            config.save(path, primary)
            config.save(root / profiles.REGISTRY, {"1":dict(SECOND, shared=["main","backup"], recover=60),
                        "2":dict(THIRD, main=MAIN, backup=WS, ips=["1.1.1.1","8.8.8.8"])})
            saved = {k:wan.current(k, root) for k in ("primary","1","2")}
            config.save(root / wan.FILE, saved)
            config.save(root / wan.GUARDS, {k:dict(binding=b,mode="ipv4") for k,b in saved.items()})
            parser = ctl.argument_parser()
            def invoke(text):
                with redirect_stdout(io.StringIO()) as out, patch.object(ctl,"BASE",root):
                    ctl.dispatch(parser.parse_args(("targets " + text).split()))
                return json.loads(out.getvalue())
            with self.assertRaises(ValueError):
                invoke("set --profile 1 --ip 8.8.4.4")
            with self.assertRaises(ValueError):
                invoke("set --profile primary --ip 1.1.1.1")
            with patch.dict(os.environ, TARGETS="8.8.4.4 9.9.9.9"):
                new = invoke("set --profile primary --from-env")
            self.assertEqual(new, dict(owner="primary", selected=4, custom=True, group=["8.8.4.4", "9.9.9.9"]))
            self.assertEqual(invoke("status --profile 1"), new)
            self.assertEqual(set(wan.records(root)), {"2"})
            self.assertEqual(set(config.read(root / wan.GUARDS)), {"2"})
            self.assertNotIn("8.8.4.4", repr(transfer.export(root, "settings")))
            with patch.object(config, "BASE", root), patch.object(monitor, "timed_probe", return_value=(17, [], 18)) as probe:
                self.assertEqual(diagnostics.probe_details(A)["https_ms"], 17)
                probe.assert_called_once_with(A, ("8.8.4.4","9.9.9.9"))
            self.assertTrue(invoke("set --profile 2 --ip 9.9.9.9 --ip 8.8.4.4")["custom"])
            self.assertFalse(wan.records(root))
            self.assertFalse(config.read(root / wan.GUARDS))
            with self.assertRaisesRegex(ValueError, "адреса проверки"):
                app_restore.compatible(root, "1.6.0-rc.73")
            default = invoke("reset --profile primary")
            self.assertFalse(default["custom"])
            self.assertEqual(default["group"], ["1.1.1.1", "8.8.8.8", "9.9.9.9"])
            self.assertEqual(invoke("status --profile 1"), default)
            self.assertTrue(invoke("status --profile 2")["custom"])

    def test_two_site_custom_group_rotates_series_and_does_not_change_fallback_tracking(self):
        pool = Mock()
        pool.submit.side_effect = lambda *a: Future()
        sampler = quality.Background()
        self.addCleanup(sampler.close)
        targets = ("8.8.4.4", "9.9.9.9")
        opts = dict(OPTIONS, check_target=targets)
        sampler.sample(pool, 0, opts, {A:7}, None, {A:{"last_fallback":True}})
        self.assertEqual(pool.submit.call_args.args[3], quality.targets(targets))
        sampler.pending[A,"network"][0].set_result(None)
        sampler.sample(pool, 30, opts, {A:7}, None, {A:{}})
        self.assertEqual(pool.submit.call_args.args[3], quality.targets(targets)[::-1])

    def test_quad9_physical_and_secondary_get_use_the_pinned_socket_and_http_status(self):
        import socket
        import ssl
        for name in (B, "vlr1m"):
            with self.subTest(name=name), patch.object(dohcurl, "Connection") as factory, \
                    patch("vless.monitor.socket.socket") as sockets, patch("vless.monitor._tls") as tls, \
                    patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")):
                sock = sockets.return_value.__enter__.return_value
                client = factory.return_value
                def get(ip, host, opened, deadline, ready):
                    self.assertEqual((ip, host, opened), ("9.9.9.9", "dns.quad9.net", sock))
                    ready()
                    return 400
                client.probe.side_effect = get
                self.assertTrue(monitor.https_status(name, quality.QUAD9))
                sock.setsockopt.assert_called_once_with(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode()+b"\0")
                sock.connect.assert_called_once_with(("9.9.9.9", 443))
                client.close.assert_called_once_with()
                def timeout(*args):
                    args[-1]()
                    raise TimeoutError()
                for effect, expected in (([505], "http_status"), ([503], "http_status"),
                                         (TimeoutError(), "tls_handshake"), (timeout, "http_exchange"),
                                         (ssl.SSLCertVerificationError(), "tls_certificate")):
                    client.probe.side_effect = effect
                    self.assertEqual(monitor.probe_result(name, 5), (None, [expected]))
                self.assertEqual(client.close.call_count, 6)
                tls.assert_not_called()
                self.assertTrue(monitor.https_status(name, quality.QUAD9, tls_only=True))
                tls.return_value.wrap_socket.assert_called_once_with(sock, server_hostname="dns.quad9.net")
                self.assertEqual(factory.call_count, 6)

    @patch.object(dohcurl, "Connection", side_effect=dohcurl.Unavailable)
    def test_third_target_is_pinned_and_counts_as_one_https_check(self, unavailable):
        import socket
        self.assertEqual(quality.targets(0), monitor.TARGETS)
        self.assertEqual(quality.targets(4), (*monitor.TARGETS, quality.QUAD9))
        self.assertEqual(quality.targets(5), (quality.QUAD9,))
        with patch("vless.monitor.socket.socket") as factory, patch("vless.monitor._tls") as tls, \
                patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")):
            sock = factory.return_value.__enter__.return_value
            conn = tls.return_value.wrap_socket.return_value.__enter__.return_value
            sock.connect.side_effect = [TimeoutError(), TimeoutError(), None]
            conn.recv.return_value = b"HTTP/1.1 400 Bad Request\r\n"
            ms, errors = monitor.probe_result(B, 4)
            self.assertIsNotNone(ms)
            self.assertEqual(errors, ["tcp_connect", "tcp_connect"])
            self.assertEqual([x.args[0] for x in sock.connect.call_args_list],
                             [("1.1.1.1",443), ("8.8.8.8",443), ("9.9.9.9",443)])
            for call in sock.setsockopt.call_args_list:
                self.assertEqual(call.args, (socket.SOL_SOCKET, socket.SO_BINDTODEVICE, B.encode()+b"\0"))
            tls.return_value.wrap_socket.assert_called_once_with(sock, server_hostname="dns.quad9.net")
            self.assertIn(b"GET /dns-query HTTP/1.1\r\nHost: dns.quad9.net\r\n", conn.sendall.call_args.args[0])
            record = monitor.ProbeWindow()
            record.observe(1, ms, errors)
            stats = record.details(1, "https")
            self.assertEqual((stats["samples"], stats["failed"], stats["fallbacks"]), (1, 0, 1))

    def test_three_sites_degrade_and_recover_with_one_site_offline(self):
        self.assertEqual((OPTIONS["check_target"], OPTIONS["network_samples"]), (4, 3))
        def step(now, failed):
            views = {}
            for name, count in ((A, failed), (B, 1)):
                outcome = [monitor._ProbeError("tcp_connect")] * count + [True] * (3-count)
                urls = quality.targets(4)
                with patch.object(monitor, "https_status", side_effect=outcome) as send:
                    value = quality.series(name, 3, urls, threading.Event())
                self.assertEqual([c.args[1] for c in send.call_args_list], list(urls))
                views[name] = dict(network=dict(value, stamp=now))
            return self.policy.choose({A:25, B:40}, now, OPTIONS["recover"], A, quality=views,
                                      min_dwell=OPTIONS["min_dwell"], network=OPTIONS)
        for now in range(0, 181, 30):
            self.assertEqual(step(now, 1), A)
        for now in (210, 240):
            self.assertEqual(step(now, 2), A)
        self.assertEqual(step(270, 2), B)
        self.assertEqual(self.policy.reason, "network")
        for now in range(300, 900, 30):
            self.assertEqual(step(now, 1), B)
        self.assertEqual(step(900, 1), A)

    def test_rotation_and_queue_staleness(self):
        pool = Mock()
        pool.submit.side_effect = lambda *a: Future()
        sampler = quality.Background()
        self.addCleanup(sampler.close)
        def sample(now):
            views = {A: {}}
            sampler.sample(pool, now, dict(OPTIONS, network_samples=5), {A: 7}, None, views)
            return views[A]
        urls = quality.targets(4)
        sample(0)
        self.assertEqual(pool.submit.call_args.args[3], urls)
        sampler.pending[A, "network"][0].set_result(series(0)["network"])
        self.assertNotIn("network", sample(60))
        self.assertEqual(pool.submit.call_args.args[3], urls[2:]+urls[:2])
        sampler.pending[A, "network"][0].set_result(series(0)["network"])
        self.assertEqual(sample(65)["network"]["age_seconds"], 5)
        sample(90)
        self.assertEqual(pool.submit.call_args.args[3], urls[1:]+urls[:1])

    def test_backoff_uses_time_and_reset_and_rx_lifetime(self):
        record = monitor.ProbeWindow()
        for now, expected in ((0, 0), (115, 0), (120, 30), (599, 30), (600, 60)):
            record.observe(now, None, [], options=OPTIONS)
            self.assertEqual(record.stats(now)["retry_in"], expected)
        record.observe(602, 145, [], options=OPTIONS)
        self.assertEqual(record.stats(602)["retry_in"], 0)
        self.assertIsNone(record.failed_since)
        self.assertFalse(record.stats(800)["samples"])
        record.received = (795, (1, 2, 0, 0))
        self.assertTrue(record.can_defer(800, (1, 2, 100000, 32), 65536, 300))
        self.assertFalse(record.can_defer(800, (1, 2, 100000, 32), 65536, 60))
