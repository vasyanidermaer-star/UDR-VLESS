"""A deliberate one-server profile must fail closed, never impersonate a pair."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

from test_chain import link, ROUTE, UUID
from test_mqtt import settings as mqtt_settings
from vless import integrations, mqtt
from vless import (app_restore, chain, config, dashboard, ipv6, metrics, monitor, pbr, priority, profile_control,
                   profiles, restart, versions, wan, wantrace, web)


class Single(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.run = self.root / "run"
        self.run.mkdir()
        mock = patch.object(config, "check")
        self.check = mock.start()
        self.addCleanup(mock.stop)
        self.initial = config.update(route=ROUTE, directory=self.root)

    def now(self):
        return config.read(self.root / "config.json")

    def first(self):
        return config.update(link(1), single=True, directory=self.root)

    def test_explicit_mode_and_protection_from_silent_downgrade(self):
        for params in (dict(main=link(1)), dict(backup=link(2), single=True),
                       dict(main=link(1), backup=link(2), single=True), dict(main=link(1), single=1)):
            with self.assertRaises(ValueError):
                config.update(**params, directory=self.root)
        self.assertEqual(self.now(), self.initial)
        entry = self.first()
        self.assertTrue(config.configured(entry))
        self.assertEqual(entry["ips"], ["192.0.2.1"])
        self.assertEqual(chain.names("primary", entry), ("vlmain",))
        self.assertEqual(list(self.check.call_args.args[1]), ["vlmain"])
        with self.assertRaises(ValueError):
            config.swap_roles(self.root)
        with self.assertRaises(ValueError):
            config.update(preferred="backup", directory=self.root)
        with self.assertRaises(ValueError):
            app_restore.compatible(self.root, "1.6.0-rc.34")
        with self.assertRaises(ValueError):
            chain.names("primary", dict(entry, standbys=[{}]))
        pair = config.update(backup=link(2), directory=self.root)
        self.assertNotIn("single", pair)
        with self.assertRaises(ValueError):
            config.update(main=link(1), single=True, directory=self.root)
        self.assertEqual(self.now(), pair)
        self.assertEqual(monitor.updated_ips(entry, pair, entry["ips"]), pair["ips"])
        self.assertEqual(monitor.updated_ips(pair, entry, pair["ips"]), entry["ips"])
        self.assertEqual(config.update(rollback=True, directory=self.root), entry)
        self.assertEqual(config.update(rollback=True, directory=self.root), pair)

    def test_chain_upgrade_drop_and_history(self):
        first = self.first()
        config.save(self.root / wan.FILE, {"primary": wan.signature(first)})
        chain.edit(dict(profile="primary", current=chain.revision(first), action="append", link=link(2),
                        mtu=1370), self.root)
        pair = self.now()
        self.assertEqual(pair["mtu_backup"], 1370)
        self.assertEqual(pair["backup"], link(2))
        self.assertFalse(wan.records(self.root))
        chain.edit(dict(profile="primary", current=chain.revision(pair), action="remove", role="backup"), self.root)
        entry = self.now()
        self.assertTrue(entry["single"])
        self.assertFalse(entry["backup"])
        self.assertNotIn("mtu_backup", entry)
        self.assertEqual(entry["ips"], first["ips"])
        history = versions.listing(self.root)
        self.assertTrue(history[0]["single"])
        self.assertNotIn("backup", history[0])
        self.assertNotIn(UUID, json.dumps(history))
        versions.restore("primary", history[1]["version"], history[0]["version"], self.root)
        self.assertEqual(self.now(), pair)
        saved = versions.listing(self.root)
        versions.restore("primary", saved[1]["version"], saved[0]["version"], self.root)
        self.assertEqual(self.now(), entry)

    def test_one_xray_fails_closed_and_recovers(self):
        cfg = self.first()
        names = chain.names("primary", cfg)
        policy = monitor.Failover(names)
        self.assertEqual(policy.choose({"vlmain": 220}, 0, 60), "vlmain")
        for t in (1, 2):
            self.assertEqual(policy.choose({"vlmain": None}, t, 60), "vlmain")
        self.assertIsNone(policy.choose({"vlmain": None}, 3, 60))
        with patch.object(pbr, "reconcile") as route:
            selected, ok, _ = monitor.apply_route(cfg, policy, {"vlmain": None})
            self.assertIsNone(selected)
            self.assertTrue(ok)
            route.assert_called_once_with(cfg, None, names)
        self.assertEqual(policy.choose({"vlmain": 800}, 4, 60), "vlmain")
        self.assertIsNone(restart.prepare(policy, "main", {"vlmain": 200}))
        self.assertTrue(wan.eligible(cfg, {"vlmain": Mock(failed=3)}, {"vlmain": None}, 3))
        self.assertFalse(wan.listing(self.root, self.run)["primary"]["allowed"])
        self.assertEqual(ipv6.address("primary", "vlmain"), str(ipv6.SOURCES[1]))
        self.assertEqual(chain.render(cfg, cfg["ips"], names)["vlmain"]["outbounds"][0]["protocol"], "vless")

    def test_guarded_pause_checks_consent_dependency_and_current_kernel_state(self):
        cfg = self.first()
        generation = (self.root / "config.json").stat().st_mtime_ns
        state = dict(generation=generation, stamp=time.monotonic(), active="vlmain",
                     latency={"vlmain": 200}, pbr_ok=True, kill_switch=True)
        for changes in (dict(kill_switch=False),dict(kill_switch=None),dict(pbr_ok=False),dict(wan_until=1)):
            config.save(self.run / "state.json", dict(state, **changes))
            with self.assertRaises(ValueError):
                restart.request("primary", cfg["rail"], "main", self.root, self.run, allow_pause=True)
        config.save(self.run / "state.json", state)
        with patch.object(profiles, "read_registry", return_value={"1": dict(shared=["main"], enabled=True)}):
            with self.assertRaises(ValueError):
                restart.request("primary", cfg["rail"], "main", self.root, self.run, allow_pause=True)
        restart.request("primary", cfg["rail"], "main", self.root, self.run, allow_pause=True)
        order, stamp = restart.take(self.run, generation, 0, time.monotonic(), detailed=True)
        self.assertTrue(order["pause"])
        policy = monitor.Failover(("vlmain",))
        policy.active = "vlmain"
        target = restart.prepare(policy, order["role"], state["latency"], allow_pause=order["pause"])
        self.assertEqual(target, "vlmain")
        self.assertIsNone(policy.active)
        def allowed(guard=True, status="blocked", pause=True, ok=True):
            return restart.confirmed(target, None, ok, state["latency"], pause=pause, guard=guard, status6=dict(status=status))
        self.assertTrue(allowed())
        self.assertTrue(allowed(status="no_channel"))
        self.assertFalse(allowed(guard=None))
        self.assertFalse(allowed(status="guard_error"))
        self.assertFalse(allowed(ok=False))
        self.assertFalse(allowed(pause=False))

    def test_status_omits_phantom_reserve_and_guards_controls(self):
        cfg = self.first()
        state = dict(generation=(self.root / "config.json").stat().st_mtime_ns, stamp=time.monotonic(),
                     active="vlmain", latency={"vlmain": 236}, mtu_actual={"vlmain": 1400}, pbr_ok=True)
        config.save(self.run / "state.json", state)
        raw = config.status(self.root, self.run)
        self.assertIsNone(raw["backup"]["host"])
        self.assertNotIn("same_ip", raw)
        result = web._public(raw)
        self.assertTrue(result["single"])
        self.assertIsNone(result["backup"]["host"])
        self.assertNotIn(UUID, json.dumps(result))
        snap = metrics.snapshot(self.root, self.run)
        self.assertIn("без резерва", " ".join(dashboard.overview(snap)))
        self.assertNotIn('role="backup"', metrics.prometheus(snap))
        _, _, commands = mqtt.message(mqtt_settings(), integrations.snapshot(self.root, self.run))
        self.assertFalse(commands)
        self.assertEqual(len(chain.listing(self.root, self.run)["primary"]["channels"]), 1)
        with self.assertRaises(ValueError):
            restart.request("primary", cfg["rail"], "main", self.root, self.run)
        with self.assertRaises(ValueError):
            priority.set_priority("primary", cfg["rail"], "backup", 300, directory=self.root, runtime=self.run)
        with self.assertRaises(ValueError):
            wantrace.trace("backup", directory=self.root)

    def test_additional_profile_and_restore(self):
        self.first()
        route = dict(ROUTE, rail="wgclt3", table=180, mark="0x21640000/0x3ffe0000")
        fields = dict(id="1", rail="wgclt3", main=link(1), backup="", single=True, existing=False)
        with self.assertRaises(ValueError):
            profile_control.validate("set", dict(fields, single=False))
        with self.assertRaises(ValueError):
            profile_control.validate("set", dict(fields, backup=link(2)))
        with patch.object(config, "BASE", self.root), patch.object(pbr, "detect", return_value=route), \
                patch.object(pbr, "check_routes"), patch.object(pbr, "reconcile") as guard, \
                patch.object(pbr, "require_dedicated"):
            profile_control._apply("set", fields)
            entry = versions.current(self.root, "1")
            self.assertTrue(entry["single"])
            self.assertEqual(chain.names("1", entry), ("vlr1m",))
            guard.assert_called_once_with(route, None, ("vlr1m",))
            self.assertEqual(profiles.status(self.root, self.run)["1"]["roles"], ["main"])
            profile_control._apply("set", dict(fields, existing=True, backup=link(2), single=False, main=""))
            self.assertFalse(versions.current(self.root, "1").get("single"))
            self.assertTrue(self.now()["single"])
