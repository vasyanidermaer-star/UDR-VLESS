"""RX-assisted active checks must not create successful samples or defer hard failures."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from vless import config, monitor, profiles, profile_control

MAIN, BACKUP = monitor.MAIN, monitor.BACKUP


class Checks(unittest.TestCase):
    def setUp(self):
        self.windows = {key: monitor.ProbeWindow() for key in (MAIN, BACKUP)}
        self.tunnels = {key: Mock() for key in self.windows}
        for tunnel in self.tunnels.values():
            tunnel.measure.return_value = (124, [], 124)
        self.pool = monitor.ThreadPoolExecutor(max_workers=2)
        self.addCleanup(self.pool.shutdown)

    def cycle(self, now, size=64000, packets=50, *, pid=123, ifindex=5, **kwargs):
        self.tunnels[MAIN].received.return_value = (pid, ifindex, size, packets) if size is not None else None
        return monitor.measure_pair(self.pool, self.tunnels, dict.fromkeys(self.windows), self.windows,
                                    MAIN, now, rx_min=32768, **kwargs)

    def test_payload_defers_only_active_without_synthesizing_samples(self):
        self.assertEqual(self.cycle(0)[2], {MAIN, BACKUP})
        for i in range(1, 12):
            values, failures, jobs = self.cycle(5 * i, 64000 * (i+1), 50 * (i+1))
            self.assertEqual(jobs, {BACKUP})
            self.assertEqual((values[MAIN], failures[MAIN]), (124, []))
        data = self.windows[MAIN].details(55, "rx")
        self.assertEqual((data["samples"], data["skipped"], data["age_seconds"]), (1, 11, 55))
        self.assertEqual(data["last_total_ms"], 124)
        self.assertEqual(self.tunnels[MAIN].measure.call_count, 1)
        self.assertEqual(self.tunnels[BACKUP].measure.call_count, 12)
        self.assertIn(MAIN, self.cycle(60, 1000000, 650)[2])
        self.assertEqual(self.windows[MAIN].stats(60)["samples"], 2)

    def test_no_reuse_after_reset_or_ack_traffic_or_forced_check(self):
        self.cycle(0)
        self.assertIn(MAIN, self.cycle(5, 192000, 4000)[2])  # tiny packets
        self.assertIn(MAIN, self.cycle(10)[2])  # reset
        self.assertIn(MAIN, self.cycle(15, 128000, 100, pid=456)[2])
        self.assertIn(MAIN, self.cycle(20, 192000, 150, pid=456, ifindex=6)[2])
        self.assertIn(MAIN, self.cycle(25, None)[2])
        self.assertIn(MAIN, self.cycle(30)[2])
        self.assertIn(MAIN, self.cycle(35, 128000, 100, force=True)[2])
        self.assertIn(MAIN, self.cycle(55, 192000, 150)[2])
        self.assertIn(MAIN, self.cycle(60, 193000, 151)[2])
        self.assertIn(MAIN, self.cycle(70, 260000, 201, max_age=10)[2])

    def test_failed_checks_are_not_cached_and_fallback_is_distinct(self):
        self.tunnels[MAIN].measure.return_value = None, ["tls_handshake", "tcp_connect"], 4000
        for i in range(3):
            values, _, jobs = self.cycle(i*5, 64000 * (i+1), 50 * (i+1))
            self.assertIsNone(values[MAIN])
            self.assertIn(MAIN, jobs)
        self.tunnels[MAIN].measure.return_value = 240, ["tcp_connect"], 2240
        self.assertIn(MAIN, self.cycle(15, 256000, 200)[2])
        details = self.windows[MAIN].details(15, "https")
        self.assertEqual((details["failed"], details["fallbacks"]), (3, 1))
        self.assertEqual(details["fallback_stages"], {"tcp_connect": 1})
        self.assertEqual(details["last_total_ms"], 2240)
        self.assertTrue(details["last_fallback"])
        self.assertEqual(self.windows[MAIN].observed_ms, 240)
        expired = self.windows[MAIN].details(136, "backoff")
        self.assertIsNone(expired["last_total_ms"])
        self.assertFalse(expired["last_fallback"])
        self.assertEqual(expired["fallback_stages"], {})
        self.assertEqual(details["stages"], {"tls_handshake": 3, "tcp_connect": 3})
        self.assertEqual(self.windows[MAIN].details(136, "backoff")["stages"], {})

    def test_tunnel_must_be_running_and_same_config(self):
        tunnel = monitor.Tunnel(MAIN)
        self.assertIsNone(tunnel.received({}))
        with tempfile.TemporaryDirectory() as tmp:
            tunnel.dev = Path(tmp)
            tunnel.child = Mock(pid=345)
            tunnel.child.poll.return_value = None
            tunnel.config = {"active": 1}
            (tunnel.dev / "statistics").mkdir()
            for filename, value in (("ifindex", 5), ("flags", 1), ("statistics/rx_packets", 10),
                                    ("statistics/rx_bytes", 5000)):
                (tunnel.dev / filename).write_text(str(value))
            self.assertIsNone(tunnel.received({}))
            self.assertEqual(tunnel.received(tunnel.config), (345, 5, 5000, 10))
            (tunnel.dev / "flags").write_text("0")
            self.assertIsNone(tunnel.received(tunnel.config))

    def test_dwell_delays_quality_changes_and_recovery_only(self):
        policy = monitor.Failover()
        def choose(now, ms):
            return policy.choose({MAIN: ms, BACKUP: 100}, now, recover=5, limit=500, min_dwell=30)
        for t in (0, 5, 10, 15, 20, 25):
            self.assertEqual(choose(t, 900), MAIN)
        self.assertEqual(choose(30, 900), BACKUP)
        self.assertEqual(policy.reason, "quality")
        for t in (35, 40, 45, 50, 55):
            self.assertEqual(choose(t, 120), BACKUP)
        self.assertEqual(choose(60, 120), MAIN)
        self.assertEqual(choose(65, None), MAIN)
        self.assertEqual(choose(70, None), MAIN)
        self.assertEqual(choose(75, None), BACKUP)
        self.assertEqual(policy.reason, "unavailable")

    def test_background_work_cannot_raise_priority_or_change_parent(self):
        def observe(values):
            values.append(monitor.os.getpriority(monitor.os.PRIO_PROCESS, 0))

        initial = monitor.os.getpriority(monitor.os.PRIO_PROCESS, 0)
        values = []
        worker = monitor._background(observe, values)
        worker.join(timeout=3)
        self.assertEqual(values, [max(initial, 5)])
        self.assertEqual(monitor.os.getpriority(monitor.os.PRIO_PROCESS, 0), initial)

    def test_validation_defaults_and_scope(self):
        self.assertEqual(config.checks({}), config.CHECK_DEFAULTS)
        self.assertEqual(config.checks({"check_max_age": 3600})["check_max_age"], 3600)
        for bad in (dict(check_rx_min=1), dict(check_rx_min=True), dict(check_max_age=3601), dict(min_dwell=-1),
                    dict(recover=86401), dict(check_max_age=9), dict(min_dwell=1.5)):
            with self.assertRaises(ValueError):
                profile_control.validate("quality", dict(id="1", rail="wgclt2", **bad))
        with tempfile.TemporaryDirectory() as tmp, patch.object(config, "BASE", Path(tmp)):
            config.save(Path(tmp) / profiles.REGISTRY, {"1": {"enabled": True}, "2": {"enabled": False}})
            options = dict(recover=120, min_dwell=60, check_rx_min=65536, check_max_age=45)
            profiles.set_quality("1", **options)
            rows = profiles.read_registry(Path(tmp))
            self.assertEqual(config.checks(rows["1"]), dict(config.CHECK_DEFAULTS, **options))
            self.assertEqual(rows["2"], {"enabled": False})
