import io
import json
import math
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import ctl
from vless import chain, config, events, monitor, priority, profiles, switch_trial as drill


class FailoverTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.runtime = self.root / "run"
        self.runtime.mkdir()
        for obj, attr, value in ((config, "BASE", self.root), (config, "RUN", self.runtime),
                                 (drill.telemetry, "process", lambda pid: ((pid, "1234"), 0, 0)),
                                 (drill.telemetry, "interface", lambda name: (5, 0, 0)),
                                 (drill.pbr, "effective_route", lambda *a: True),
                                 (drill.pbr, "kill_switch", lambda *a, **k: True)):
            env = patch.object(obj, attr, value)
            env.start()
            self.addCleanup(env.stop)
        self.path = self.root / "config.json"
        self.cfg = {"main": "private-link", "backup": "second", "recover": 15, "min_dwell": 30}
        self.configure()

    def configure(self):
        config.save(self.path, self.cfg)
        self.generation = self.path.stat().st_mtime_ns
        self.names = chain.names("primary", self.cfg)
        self.policy = monitor.Failover(self.names)
        self.policy.active = self.names[0]
        self.latency = {name: 42 + i for i, name in enumerate(self.names)}
        self.pids = {name: 300 + i for i, name in enumerate(self.names)}
        self.state = dict(generation=self.generation, stamp=time.monotonic(), active=self.policy.active,
                          latency=self.latency, pids=self.pids, pbr_ok=True, kill_switch=True)
        config.save(self.runtime / "state.json", self.state)
        self.drill = drill.Trial()

    def begin(self):
        report = drill.preview()
        self.job = dict(id="c"*32, generation=self.generation, started=time.monotonic(), ticket=report["ticket"])
        config.save(self.runtime / drill.FILE, self.job)

    def advance(self, **overrides):
        params = dict(runtime=self.runtime, path=self.path, generation=self.generation, cfg=self.cfg, active6=None,
                      policy=self.policy, preferred=self.names[0], latency=self.latency, pids=self.pids, busy=False)
        params.update(overrides)
        self.drill.step(self.job, **params)
        return self.drill.receipt["status"]

    def test_preview_uses_failover_order_and_is_read_only(self):
        before = {p.name: p.read_bytes() for p in (self.runtime / "state.json", self.path)}
        preview = drill.preview()
        self.assertEqual(preview.pop("ticket"), drill.preview()["ticket"])
        self.assertEqual(preview, dict(mode="preview", source="main", target="backup",
                                       recover=15, min_dwell=30, cycles=monitor.FAILS))
        self.assertEqual(before, {p.name: p.read_bytes() for p in (self.runtime / "state.json", self.path)})
        self.assertFalse((self.runtime / drill.FILE).exists())
        self.cfg["preferred"] = "backup"
        self.configure()
        config.save(self.runtime / "state.json", dict(self.state, active=self.names[1]))
        self.assertEqual(drill.preview()["target"], "main")

    def test_extra_reserve_must_still_be_the_first_healthy_target(self):
        self.cfg.update(standbys=[dict(link="private", ip="192.0.2.1", mtu=1400)])
        self.configure()
        self.latency[self.names[1]] = None
        config.save(self.runtime / "state.json", self.state)
        self.assertEqual(drill.preview()["target"], "extra1")
        self.begin()
        self.assertEqual(self.advance(), "checking")
        self.latency[self.names[1]] = 8
        self.assertEqual(self.advance(), "cancelled")
        self.assertEqual(self.policy.active, self.names[0])

    def test_enabled_additional_profile_and_replaced_registry(self):
        runtime = self.runtime / "profile-1"
        runtime.mkdir()
        path = self.root / profiles.REGISTRY
        config.save(path, {"1":dict(self.cfg, enabled=True)})
        a, b = chain.names("1", self.cfg)
        config.save(runtime / "state.json", dict(self.state, generation=path.stat().st_mtime_ns,
                    active=a, latency={a:123,b:47}, pids={a:23,b:24}))
        with patch.object(profiles, "read_registry", return_value=config.read(path)):
            self.assertEqual(drill.preview("1")["target"], "backup")
            path.touch()
            config.save(runtime / "state.json", dict(self.state, generation=-1))
            with self.assertRaises(ValueError):
                drill.preview("1")

    def test_blocked_unverified_and_single_channels_refused(self):
        for changes in (dict(pbr_ok=False), dict(kill_switch=None), dict(kill_switch=False), dict(vision_pending=True),
                        dict(active=self.names[1]), dict(active=None, wan_until=time.monotonic()+10), dict(pids={}),
                        dict(latency={self.names[0]:45}), dict(temporary_priority={"role":"main"}), dict(mtu_test="x")):
            config.save(self.runtime / "state.json", dict(self.state, **changes))
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                drill.preview()
        self.cfg = dict(single=True, main="private-link")
        self.configure()
        with self.assertRaises(ValueError):
            drill.preview()

    def test_a_real_problem_never_becomes_a_synthetic_failure(self):
        self.begin()
        self.policy.choose(self.latency, time.monotonic(), 15)
        self.assertEqual(self.advance(), "checking")
        self.latency[self.names[0]] = None
        self.policy.choose(self.latency, time.monotonic(), 15)
        self.assertEqual(self.advance(), "cancelled")
        self.assertEqual(self.policy.failed, 1)
        self.latency[self.names[0]] = 20
        self.policy.choose(self.latency, time.monotonic(), 15)
        self.assertEqual(self.advance(), "cancelled")
        self.assertEqual(self.policy.active, self.names[0])
        self.assertEqual(self.policy.failed, 0)

    def test_guard_drift_pid_reuse_manual_changes_and_lost_intent_cancel(self):
        self.begin()
        with patch.object(drill.pbr, "kill_switch", return_value=False):
            self.assertEqual(self.advance(), "cancelled")
        for obj, method, result in ((drill.pbr, "effective_route", False), (priority, "current", {"role":"backup"}),
                                    (drill.telemetry, "interface", (8,0,0)),
                                    (drill.telemetry, "process", ((300, "777"), 0, 0))):
            self.drill = drill.Trial()
            self.assertEqual(self.advance(), "checking")
            with patch.object(obj, method, return_value=result):
                self.assertEqual(self.advance(), "cancelled")
        self.drill = drill.Trial()
        self.assertEqual(self.advance(busy=True), "cancelled")
        self.drill = drill.Trial()
        (self.runtime / drill.FILE).unlink()
        self.assertEqual(self.advance(), "cancelled")
        self.assertEqual(self.policy.active, self.names[0])

    def test_exact_expiry_at_fractional_uptime_for_both_sides(self):
        self.begin()
        # At this uptime subtracting the start from the deadline gives
        # 44.999999999999986, which must not grant an extra iteration.
        start = 114.577883865
        deadline = start + drill.TTL
        self.job["started"] = start
        config.save(self.runtime / drill.FILE, self.job)
        for when in (start, math.nextafter(deadline, -math.inf)):
            self.assertEqual(drill.pending(self.runtime, self.generation, when), self.job)
        for when in (math.nextafter(start, -math.inf), deadline, math.nextafter(deadline, math.inf)):
            self.assertIsNone(drill.pending(self.runtime, self.generation, when))
        ticket = self.job["ticket"]
        with (patch.object(drill, "time") as clock,
              patch.object(drill, "_preview", return_value=({"ticket": ticket}, self.generation, self.names[1]))):
            clock.monotonic.side_effect = [start, deadline]
            with self.assertRaisesRegex(ValueError, "вовремя"):
                drill.run("primary", ticket)
            clock.sleep.assert_not_called()
        self.assertFalse((self.runtime / drill.FILE).exists())

    def test_expiry_during_final_check_cannot_change_active_channel(self):
        self.begin()
        for _ in range(monitor.FAILS - 1):
            self.assertEqual(self.advance(), "checking")
        deadline = self.job["started"] + drill.TTL
        simulate = drill._simulate
        with patch.object(drill, "time") as clock:
            clock.monotonic.return_value = math.nextafter(deadline, -math.inf)

            def finish(*args):
                chosen = simulate(*args)
                clock.monotonic.return_value = deadline
                return chosen

            with patch.object(drill, "_simulate", side_effect=finish):
                self.assertEqual(self.advance(), "cancelled")
        self.assertEqual(self.policy.active, self.names[0])
        self.assertEqual(self.policy.failed, 0)
        self.assertIsNone(self.policy.reason)

    def test_withdrawn_request_is_rechecked_before_commit(self):
        self.begin()
        for _ in range(monitor.FAILS - 1):
            self.assertEqual(self.advance(), "checking")
        simulate = drill._simulate

        def cancel(*args):
            chosen = simulate(*args)
            (self.runtime / drill.FILE).unlink()
            return chosen

        with patch.object(drill, "_simulate", side_effect=cancel):
            self.assertEqual(self.advance(), "cancelled")
        self.assertEqual(self.policy.active, self.names[0])
        self.assertIsNone(self.policy.reason)

    def test_invalid_start_is_never_an_active_request(self):
        self.begin()
        for value in (True, None, "1", [], {}, -1, 10**400):
            config.save(self.runtime / drill.FILE, dict(self.job, started=value))
            self.assertIsNone(drill.pending(self.runtime, self.generation, 2))

    def test_bounded_request_cannot_be_replayed_or_forge_success(self):
        self.begin()
        now = self.job["started"]
        self.assertEqual(drill.pending(self.runtime, self.generation, now), self.job)
        for when in (now - 1, now + drill.TTL):
            self.assertIsNone(drill.pending(self.runtime, self.generation, when))
        self.assertIsNone(drill.pending(self.runtime, -1, now))
        for _ in range(monitor.FAILS-1):
            self.assertEqual(self.advance(), "checking")
            self.assertEqual(self.policy.active, self.names[0])
        self.assertEqual(self.advance(), "switched")
        self.assertEqual((self.policy.active, self.policy.reason), (self.names[1], "test"))
        self.assertEqual(self.policy.failed, 0)
        self.assertEqual(self.latency, dict(vlmain=42, vlbackup=43))
        self.assertEqual(self.drill.result(self.names[1], True, None)["status"], "cancelled")
        self.assertEqual(self.advance(), "cancelled")
        self.assertEqual(self.drill.receipt["cycles"], monitor.FAILS)
        self.assertEqual(self.policy.choose(self.latency, now+1, 15, min_dwell=30), self.names[1])
        self.assertEqual(self.policy.choose(self.latency, now+20, 15, min_dwell=30), self.names[1])
        self.assertEqual(self.policy.choose(self.latency, now+40, 15, min_dwell=30), self.names[0])

    def test_stale_ticket_failure_cancellation_and_timeout_clean_up(self):
        with self.assertRaisesRegex(ValueError, "изменились"):
            drill.run("primary", "0"*24)
        ticket = drill.preview()["ticket"]
        with patch.object(drill, "TTL", 0), self.assertRaisesRegex(ValueError, "вовремя"):
            drill.run("primary", ticket)
        with patch.object(drill.time, "sleep", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            drill.run("primary", ticket)
        self.assertFalse((self.runtime / drill.FILE).exists())

    def test_cli_preview_has_no_ticket_and_live_mode_is_explicit(self):
        parser = ctl.argument_parser()
        arg = parser.parse_args(["failover-test"])
        self.assertIsNone(events.cli_action(arg))
        with patch.object(drill, "run", return_value={"mode":"switched"}) as switch, redirect_stdout(io.StringIO()) as out:
            ctl.dispatch(arg)
            switch.assert_not_called()
            self.assertNotIn("ticket", json.loads(out.getvalue()))
            live = parser.parse_args(["failover-test","--switch"])
            self.assertEqual(events.cli_action(live), "failover-test")
            ctl.dispatch(live)
            self.assertEqual(switch.call_count, 1)
