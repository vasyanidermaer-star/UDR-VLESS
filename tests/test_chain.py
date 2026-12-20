"""Ordered standby management, secure previews and failover beyond a pair."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from vless import (app_restore, bot, notify, bench, bulkcheck, chain, config, delivery, dnswire, integrations, ipv6, metrics, monitor,
                   pbr, priority, profiles, reports, restart, versions, wan, wantrace, web)

UUID = "12345678-1234-1234-1234-123456789abc"
ROUTE = dict(rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan="eth3")


def link(index):
    return f"vless://{UUID}@192.0.2.{index}:443?security=tls#secret-{index}"


def extra(i, mtu=1400):
    return dict(link=link(i), ip=f"192.0.2.{i}", mtu=mtu)


class Standbys(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.runtime = self.root / "run"
        self.runtime.mkdir()
        checked = patch.object(config, "check")
        self.check = checked.start()
        self.addCleanup(checked.stop)
        self.original = config.update(link(1), link(2), route=ROUTE, directory=self.root)

    def now(self, slot="primary"):
        return versions.current(self.root, slot)

    def change(self, action="append", slot="primary", **fields):
        entry = self.now(slot)
        fields.setdefault("current", chain.revision(entry))
        if action in ("append", "replace"):
            fields.setdefault("mtu", 1390)
        chain.edit(dict(action=action, profile=slot, **fields), self.root)

    def test_independent_extra_role_history_restore_keeps_peer_and_priority(self):
        self.change(link=link(3), mtu=1321)
        self.change(link=link(4), mtu=1341)
        self.change("replace", role="extra1", link=link(5), mtu=1361)
        for n in range(versions.LIMIT + 2):
            config.update(mtu_main=1301 + n, directory=self.root)
        old = self.now()
        current, saved = versions.listing(self.root, "extra1")
        self.assertEqual((saved["host"], saved["mtu"]), ("192.0.2.3", 1321))
        self.assertEqual(len(versions.listing(self.root, "extra2")), 1)
        versions.restore("primary", saved["version"], current["version"], self.root, role="extra1")
        self.assertEqual(self.now(), dict(old, standbys=[extra(3, 1321), extra(4, 1341)]))

    def test_scoped_order_restore_and_private_export(self):
        config.save(self.root / wan.FILE, {"primary": wan.signature(self.original)})
        self.change(link=link(3))
        self.assertFalse(wan.records(self.root))
        first = self.now()
        self.assertEqual(chain.names("primary", first), ("vlmain", "vlbackup", "vlex1"))
        self.change(link=link(4), mtu=1380)
        self.change("up", role="extra2")
        self.assertEqual(chain.items(self.now()), [extra(4, 1380), extra(3, 1390)])
        self.change("replace", role="extra2", link=link(5))
        self.change("down", role="extra1")
        self.assertEqual(chain.items(self.now()), [extra(5, 1390), extra(4, 1380)])
        self.change("remove", role="extra1")
        history = versions.listing(self.root)
        self.assertEqual(history[0]["standbys"], 1)
        self.assertNotIn(UUID, json.dumps(history))
        previous = history[-2]
        path = self.root / "export.json"
        versions.export("primary", previous["version"], path, self.root)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(config.read(path)["standbys"], first["standbys"])
        versions.restore("primary", previous["version"], history[0]["version"], self.root)
        self.assertEqual(self.now(), first)
        self.change("remove", role="extra1")
        self.assertEqual(self.now(), self.original)
        config.update(rollback=True, directory=self.root)
        self.assertEqual(self.now(), first)

    def test_one_host_paired_ports_are_explicit_and_never_implicit_dns_collisions(self):
        same = link(1).replace(":443?", ":8443?")
        for first, second, grant in ((link(1), same, False), (link(1), link(1), True),
                                     (link(1), link(2), True), (link(1), same, 1),
                                     (link(1).replace("192.0.2.1","one.example"),
                                      same.replace("192.0.2.1","one.example"), True)):
            with self.assertRaises(ValueError):
                config.update(first, second, same_ip=grant, directory=self.root)
        with patch.object(config, "resolve", return_value="192.0.2.1"), self.assertRaises(ValueError):
            config.update(link(1).replace("192.0.2.1", "one.example"),
                          same.replace("192.0.2.1", "two.example"), directory=self.root)
        self.assertEqual(self.now(), self.original)
        pair = config.update(backup=same, same_ip=True, directory=self.root)
        self.assertEqual(pair["ips"], ["192.0.2.1"]*2)
        self.assertNotEqual(wan.signature(pair), wan.signature(self.original))
        self.assertTrue(config.status(self.root, self.runtime)["same_ip"])
        self.assertEqual([server["port"] for server in config.settings(pair)], [443,8443])
        self.assertEqual(monitor.refresh(chain.servers(pair),pair["ips"],same_ip=True), pair["ips"])
        with self.assertRaises(ValueError):
            app_restore.compatible(self.root, "1.6.0-rc.72")
        self.assertTrue(config.update(recover=80,directory=self.root)["same_ip"])
        with self.assertRaises(ValueError):
            config.update(backup=same.replace("8443","9001"),directory=self.root)
        self.assertNotIn("same_ip", config.update(backup=link(2),directory=self.root))
        self.assertTrue(config.update(rollback=True,directory=self.root)["same_ip"])
        self.change(link=link(3))
        with self.assertRaises(ValueError):
            self.change(link=link(1).replace("443", "7443"))
        self.change("remove", role="extra1")
        self.change("remove", role="backup")
        self.assertNotIn("same_ip", self.now())
        self.assertTrue(self.now()["single"])

    def test_two_ports_for_secondary_profile(self):
        route = dict(ROUTE, rail="wgclt4", table=181, mark="0x21120000")
        with patch.object(config,"BASE",self.root), patch.object(pbr,"detect",return_value=route), \
                patch.object(pbr,"check_routes"), patch.object(pbr,"reconcile"), patch.object(pbr, "require_dedicated"):
            primary = self.now()
            profiles.set_profile("8", route, link(3), link(3).replace(":443?",":8443?"), same_ip=True)
            self.assertTrue(self.now("8")["same_ip"])
            profiles.set_profile("8", route, "", link(4))
            self.assertNotIn("same_ip", self.now("8"))
            self.assertEqual(self.now(), primary)

    def test_bounds_and_same_ip_rejected_without_writing(self):
        for i in range(3, 9):
            self.change(link=link(i))
        before = self.now()
        for case in [dict(action="up", role="extra1"), dict(action="down", role="extra6"),
                     dict(action="remove", role="backup"), dict(link=link(9)),
                     dict(action="replace", role="extra1", link=link(4)),
                     dict(action="replace", role="extra1", link=link(1)),
                     dict(action="replace", role="extra1", link=link(4), mtu=True),
                     dict(action="replace", role="extra1", link=link(3).replace("192.0.2.3", "198.18.253.85")),
                     dict(action="replace", role="extra1", link="other://not-vless"),
                     dict(action="remove", role="extra1", current=chain.revision(self.original)),
                     dict(action="remove", role="extra1", wan="eth1")]:
            with self.subTest(case=case), self.assertRaises(ValueError):
                self.change(**case)
        self.assertEqual(self.now(), before)
        configs = chain.render(before, chain.addresses(before), chain.names("primary", before))
        self.assertEqual(len(configs), 8)
        for i, (name, cfg) in enumerate(configs.items(), 1):
            self.assertEqual(len(cfg["outbounds"]), 1)
            self.assertEqual(cfg["outbounds"][0]["protocol"], "vless")
            self.assertEqual(cfg["outbounds"][0]["settings"]["address"], f"192.0.2.{i}")
            self.assertEqual(cfg["inbounds"][0]["settings"]["name"], name)
        self.assertEqual(configs["vlex6"]["inbounds"][0]["settings"]["mtu"], 1390)

    def test_no_commit_on_failed_preflight_or_race(self):
        self.check.side_effect = ValueError("fixture")
        with self.assertRaises(ValueError):
            self.change(link=link(3))
        self.assertEqual(self.now(), self.original)
        concurrent = dict(self.original, recover=120)
        self.check.side_effect = lambda *_: config.save(self.root / "config.json", concurrent)
        with self.assertRaises(ValueError):
            self.change(link=link(3))
        self.assertEqual(self.now(), concurrent)

    def test_secondary_disabled_and_binding_preserved(self):
        cfg = dict(self.original, enabled=False, rail="wgclt4", table=181, mark="0x21120000")
        config.save(self.root / profiles.REGISTRY, {"8": cfg})
        self.change(slot="8", link=link(3))
        self.assertEqual(self.now("8"), dict(cfg, standbys=[extra(3, 1390)]))
        view = chain.listing(self.root, self.runtime)
        self.assertFalse(view["8"]["enabled"])
        self.assertEqual(view["8"]["channels"][2]["name"], "vlr8e1")
        self.assertNotIn("secret", json.dumps(view))
        self.assertEqual(self.now(), self.original)

    def test_state_public_metrics_and_controls(self):
        self.change(link=link(3))
        cfg = self.now()
        name = "vlex1"
        generation = (self.root / "config.json").stat().st_mtime_ns
        state = dict(generation=generation, active=name, latency={"vlmain": None, "vlbackup": 351, name: 280},
                     quality={name: dict(samples=10, failed=0, loss_pct=0)}, mtu_actual={name: 1390},
                     stamp=time.monotonic(), ipv6=dict(active=name))
        config.save(self.runtime / "state.json", state)
        listing = chain.listing(self.root, self.runtime)
        self.assertTrue(listing["primary"]["channels"][2]["active"])
        self.assertNotIn(UUID, json.dumps(listing))
        status = web._public(config.status(self.root, self.runtime))
        self.assertEqual(status["extra1"]["ms"], 280)
        self.assertNotIn(UUID, json.dumps(status))
        snapshot = integrations.snapshot(self.root, self.runtime)
        self.assertEqual(snapshot["profiles"]["primary"]["active"], "extra1")
        self.assertTrue(snapshot["profiles"]["primary"]["ipv6_active"])
        self.assertIn('profile="primary",role="extra1"', metrics.prometheus(snapshot))
        self.assertEqual(delivery.paths(False, self.root, self.runtime), [name, "vlbackup"])
        priority.set_priority("primary", cfg["rail"], "extra1", 300, directory=self.root, runtime=self.runtime)
        self.assertEqual(priority.current(self.runtime, generation, time.monotonic())["role"], "extra1")
        restart.request("primary", cfg["rail"], "extra1", self.root, self.runtime)
        self.assertEqual(restart.take(self.runtime, generation, 0, time.monotonic())[0], "extra1")
        with self.assertRaises(ValueError):
            priority.set_priority("primary", cfg["rail"], "extra2", 300, directory=self.root, runtime=self.runtime)
        self.change("remove", role="extra1")
        self.assertFalse(chain.listing(self.root, self.runtime)["primary"]["channels"][1]["active"])
        self.assertFalse(metrics.snapshot(self.root, self.runtime)["profiles"]["primary"]["ready"])

    def test_notification_and_rollback_compatibility(self):
        app_restore.compatible(self.root, "1.6.0-rc.33")
        self.change(link=link(3))
        with self.assertRaises(ValueError):
            app_restore.compatible(self.root, "1.6.0-rc.33")
        app_restore.compatible(self.root, "1.6.0-rc.34")
        with patch.object(notify, "enqueue") as enqueue:
            notify.on_event(dict(origin="monitor", operation="switch.extra1.unavailable",
                                 profile="primary"), self.root)
            self.assertIn("резерв 1", enqueue.call_args.args[2])
        self.assertIn("/restart primary extra1", json.dumps(bot._menu("primary", ["extra1"])))

    def test_bulk_trace_and_mtu(self):
        self.change(link=link(3))
        cfg = self.now()
        with patch.object(config, "BASE", self.root), patch.object(config, "resolve", return_value="192.0.2.9"), \
                patch.object(profiles, "read_registry", return_value={}), \
                patch.object(bulkcheck, "_sample", return_value={"ok": True}) as sample:
            report = bulkcheck.run(samples=1)
            self.assertEqual(sample.call_args.args[0], "vlex1")
            self.assertEqual(len(report["profiles"]["primary"]), 3)
        with patch.object(wantrace, "_route_uses_wan", return_value=False) as route:
            result = wantrace.trace("extra1", directory=self.root)
            self.assertEqual(result["error"], "wan_route_unavailable")
            route.assert_called_once_with("192.0.2.3", "eth3")
            with self.assertRaises(ValueError):
                wantrace.trace("extra2", directory=self.root)
        self.assertIn("if!vlr8e6", bench._download_command("vlr8e6", "192.0.2.9", 100, 4, "test"))
        mtu = chain.with_mtu(cfg, "extra1", 1300)
        self.assertEqual(chain.mtu_for(mtu, "extra1"), 1300)
        self.assertEqual(chain.mtu_for(cfg, "extra1"), 1390)
        self.assertEqual(chain.addresses(cfg), chain.addresses(mtu))

    def test_refresh_and_reordering_keep_live_dns(self):
        old = dict(self.original, standbys=[extra(3), extra(4)])
        new = dict(old, standbys=[extra(4), extra(3), extra(5)])
        live = [f"192.0.2.{i}" for i in (1, 2, 33, 44)]
        self.assertEqual(monitor.updated_ips(old, new, live),
                         [f"192.0.2.{i}" for i in (1, 2, 44, 33, 5)])
        with patch.object(monitor, "resolve", return_value="192.0.2.1"):
            self.assertEqual(monitor.refresh(chain.servers(old), live), live)


class ChainRouting(unittest.TestCase):
    def test_all_tun_and_probe_addresses_unique(self):
        names, ips, ulas = set(), set(), set()
        for slot in chain.SLOTS:
            group, mapped = chain.layout(slot, count=6)
            for i, name in enumerate(group):
                self.assertEqual(name, chain.device(slot, chain.ROLES[i]))
                self.assertTrue(chain.allowed(name))
                self.assertEqual(chain.primary(name), slot == "primary")
                self.assertNotIn(name, names)
                self.assertNotIn(mapped[name], ips)
                self.assertNotIn(ipv6.address(slot, name), ulas)
                names.add(name)
                ips.add(mapped[name])
                ulas.add(ipv6.address(slot, name))
                if slot == "primary":
                    self.assertEqual(mapped[name], dnswire.TUN_IP[name])
        self.assertEqual(len(ips), 72)
        for bad in ["wan0", "vlr9e6", "vlr1e7", "vlex0", "vlex7", "vlr1b\n", "vlmain:2", None]:
            self.assertFalse(chain.allowed(bad))

    def test_recover_independently_and_in_order(self):
        names = chain.layout("primary", count=2)[0]
        policy = monitor.Failover(names)

        def at(t, *items):
            return policy.choose(dict(zip(names, items)), t, 10)

        self.assertEqual(at(0, None, None, None, 20), names[3])
        self.assertEqual(at(1, None, 100, 80, 20), names[3])
        self.assertEqual(at(8, 90, None, 80, 20), names[3])
        self.assertEqual(at(11, 90, 100, 80, 20), names[2])
        self.assertEqual(at(18, 90, 100, 80, 20), names[0])
        for i in range(monitor.FAILS):
            at(19 + i, None, None, 80, 20)
        self.assertEqual(policy.active, names[2])
        self.assertEqual(policy.reason, "unavailable")
        self.assertEqual(restart.prepare(policy, "extra1", dict(zip(names, (None, None, 80, 20)))), names[2])
        self.assertEqual(policy.active, names[3])

    def test_failed_fib_and_no_untested_wan(self):
        names = chain.layout("1", count=2)[0]
        policy = monitor.Failover(names)
        policy.active = names[0]
        with patch.object(pbr, "reconcile") as route, \
                patch.object(pbr, "effective_route", side_effect=[False, False, True]):
            selected, ok, _ = monitor.apply_route(ROUTE, policy, dict.fromkeys(names, 120))
            self.assertEqual(selected, names[2])
            self.assertTrue(ok)
            self.assertEqual(route.call_count, 3)
        cfg = dict(ROUTE, main=link(1), backup=link(2), standbys=[extra(3), extra(4)])
        windows = {key: Mock(failed=3) for key in names}
        latency = dict.fromkeys(names)
        self.assertTrue(wan.eligible(cfg, windows, latency, 3))
        latency[names[3]] = 900
        self.assertFalse(wan.eligible(cfg, windows, latency, 3))
        windows.pop(names[3])
        latency.pop(names[3])
        self.assertFalse(wan.eligible(cfg, windows, latency, 3))

    def test_backoff_all_wake_in_parallel_on_active_failure(self):
        names = chain.layout("1", count=2)[0]
        tunnels = {name: Mock() for name in names}
        windows = {name: monitor.ProbeWindow() for name in names}
        for name in names:
            tunnels[name].measure.return_value = (410 if name == names[-1] else None, [], 410)
            windows[name].retry_at = 100
        with ThreadPoolExecutor(max_workers=4) as pool:
            latency, _, measured = monitor.measure_pair(pool, tunnels, dict.fromkeys(names), windows, names[0], 5)
        self.assertEqual(measured, set(names))
        self.assertEqual(latency[names[-1]], 410)

    def test_standby_time_counts_as_uptime_and_reports_switch(self):
        channels = {role: dict(ms=100, pid=i + 1, rx=10, tx=20) for i, role in enumerate(chain.ROLES)}
        item = {"active": "extra5", "channels": channels}
        bucket = {}
        reports.accumulate(bucket, {}, {"primary": item}, {"primary": dict(item, active="backup")})
        _, output = reports._combine([bucket])
        self.assertEqual(output["primary"]["extra5"], 1)
        self.assertEqual(output["primary"]["switches"], 1)
        self.assertEqual(output["primary"]["up_pct"], 100)
