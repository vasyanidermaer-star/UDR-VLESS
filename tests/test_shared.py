import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_links import MAIN, WS
from test_multi_pbr import PRIMARY, SECOND
from vless import bench, chain, config, diagnostics, ipv6, monitor, path_tools, pbr, priority, probes
from vless import profile_control, profiles, restart, shared, versions, wan, wantrace


class SharedChannels(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.runtime = self.base / "run"
        self.runtime.mkdir()
        self.owner = dict(PRIMARY, main=MAIN, backup=WS, ips=["203.0.113.10","203.0.113.20"])
        self.cfg = dict(SECOND, shared=["backup","main"], recover=60)
        self.path = self.base / "config.json"
        config.save(self.path, self.owner)
        config.save(self.base / profiles.REGISTRY, {"1": self.cfg})
        self.version = self.path.stat().st_mtime_ns
        self.session = shared.Session("1", self.base, self.runtime)
        self.names = ("vlbackup", "vlmain")
        self.now = time.monotonic()
        for target, result in (("vless.events.record", None), ("vless.pbr.reconcile", None),
                               ("vless.monitor.forget_ipv4", None),
                               ("vless.pbr.effective_route", True), ("vless.pbr.kill_switch", True)):
            mock = patch(target, return_value=result)
            mock.start()
            self.addCleanup(mock.stop)

    def publish(self, main=20, backup=60, **fields):
        state = dict(generation=self.version, stamp=self.now, active="vlmain", pbr_ok=True,
                     latency=dict(vlmain=main, vlbackup=backup), pids=dict(vlmain=123, vlbackup=124))
        config.save(self.runtime / "state.json", dict(state, **fields))

    def step(self):
        self.assertTrue(self.session.step(None, self.now))
        return config.read(self.session.worker / "state.json")

    def evidence(self, **override):
        state = dict(active=None, confirmed_down=list(self.names), quality={d: dict(source="https") for d in self.names})
        self.publish(None, None, **dict(state, **override))

    def grant(self):
        fields = dict(profile="1", current=wan.current("1", self.base), allowed=True, confirm_direct=True)
        with patch.object(pbr, "detect", return_value=pbr._validate(self.cfg)), \
                patch("shutil.which", return_value="/usr/sbin/ipset"), patch.object(wan, "gateway"):
            wan.configure(fields, self.base)
        return fields

    def test_shared_direct_permission_binds_real_servers_and_role_order(self):
        fields = self.grant()
        listing = wan.listing(self.base, self.runtime)
        self.assertTrue(listing["1"]["allowed"])
        self.assertEqual(listing["1"]["shared"], ["backup", "main"])
        self.assertFalse(listing["primary"]["allowed"])
        from vless import app_restore
        with self.assertRaisesRegex(ValueError, "WAN"):
            app_restore.compatible(self.base, "1.6.0-rc.73")
        swapped = dict(self.owner, main=WS, backup=MAIN)
        for owner in (swapped, dict(self.owner, main=MAIN + "x")):
            config.save(self.path, owner)
            self.assertFalse(wan.listing(self.base, self.runtime)["1"]["allowed"])
            with self.assertRaises(ValueError):
                wan.configure(fields, self.base)
        for change in (dict(shared=["main"]), dict(shared=["main", "backup"]), dict(only=True)):
            self.assertNotEqual(wan.signature(dict(self.cfg, **change), self.owner), fields["current"])
        versions.remember(self.base, "primary", self.owner, swapped)
        config.save(self.path, self.owner)
        self.assertFalse(wan.records(self.base))
        self.assertFalse(wan.listing(self.base, self.runtime)["1"]["allowed"])

    def test_borrower_can_see_pending_start_without_a_pid_or_wan_permission(self):
        for source in ("starting", "queued"):
            self.evidence(pids={"vlmain": 42}, quality={"vlmain": {"source": "https"},
                          "vlbackup": {"source": source, "ignored": "private"}})
            result = shared.owner_snapshot(self.base, self.runtime, self.now, self.names)
            self.assertFalse(result["confirmed_outage"])
            self.assertEqual(result["quality"]["vlbackup"], {"source": source})
            self.assertNotIn("vlbackup", result["pids"])
            self.assertIsNone(result["latency"]["vlbackup"])

    def test_shared_direct_needs_fresh_explicit_per_device_evidence(self):
        self.evidence()
        def proof(names=self.names):
            return shared.owner_snapshot(self.base, self.runtime, self.now, names)["confirmed_outage"]
        self.assertTrue(proof())
        for change in (dict(confirmed_down=None), dict(confirmed_down=["vlmain"]), dict(pids={"vlmain": 42}),
                       dict(quality={"vlmain": {"source": "https"}, "vlbackup": {"source": "cached"}}),
                       dict(latency={"vlmain": None}), dict(latency={"vlmain": None, "vlbackup": 31}),
                       dict(stamp=self.now - 11), dict(vision_pending=True)):
            self.evidence(**change)
            self.assertFalse(proof(), change)
        self.evidence(confirmed_down=["vlmain"], latency=dict(vlmain=None, vlbackup=22))
        self.assertTrue(proof(("vlmain",)))
        self.assertFalse(proof())

    def test_recovery_before_or_during_wan_activation_withdraws_lease(self):
        self.grant()
        args = (self.cfg, "1", self.names, self.base, self.session.path.stat().st_mtime_ns)
        opts = dict(runtime=self.runtime, owner_generation=self.version)
        def recover(*args):
            self.publish()
            return True
        self.evidence()
        self.assertIsNone(wan.activate(*args))
        with patch.object(pbr, "detect", return_value=pbr._validate(self.cfg)), patch.object(wan, "_owned", return_value=True), \
                patch.object(wan, "gateway"), patch.object(wan, "_protect"), patch.object(pbr, "reconcile_wan"), \
                patch.object(pbr, "_run") as run, patch.object(wan, "revoke") as revoke, \
                patch.object(pbr, "effective_route", side_effect=recover) as fib:
            self.assertIsNone(wan.activate(*args, **opts))
            run.assert_not_called()
            revoke.assert_called_once_with(self.cfg)
            self.evidence()
            fib.side_effect, fib.return_value = None, True
            run.side_effect = recover
            self.assertIsNone(wan.activate(*args, **opts))
            self.assertEqual(revoke.call_count, 2)

    def test_select_independent_of_owner_without_starting_xray(self):
        with patch.object(monitor, "Tunnel", side_effect=AssertionError("second Xray")):
            self.publish()
            state = self.step()
            self.assertEqual(state["active"], "vlbackup")
            self.assertEqual(state["shared_vision"], ["vlmain"])
            self.assertEqual(profiles.status(self.base,self.runtime)["1"]["active"], "main")
            self.now += 5
            self.publish(backup=None)
            self.assertEqual(self.step()["active"], "vlbackup")
            self.assertEqual(self.step()["active"], "vlbackup")
            self.assertEqual(self.session.policy.failed, 1)
            for name in ("vlbackup", "vlmain"):
                self.now += 5
                self.publish(backup=None)
                self.assertEqual(self.step()["active"], name)
            for delay, expected in ((5,"vlmain"),(59,"vlmain"),(1,"vlbackup")):
                self.now += delay
                self.publish()
                self.assertEqual(self.step()["active"], expected)
            self.assertEqual(config.read(self.path), self.owner)
            self.assertNotIn("vless://", json.dumps(self.step()))
            self.session.close()
            self.assertTrue((self.runtime / "state.json").exists())
            self.assertFalse((self.session.worker / "state.json").exists())

    def test_borrower_bridges_only_a_matching_live_owner_exchange(self):
        self.publish()
        self.assertEqual(self.step()["active"], "vlbackup")
        before = chain.revision(self.owner)
        after = chain.revision(chain.exchanged(self.owner, "main", "backup"))
        self.now += 1
        self.publish(generation="a"*32, role_snapshots=[before, after])
        self.assertEqual(self.step()["active"], "vlbackup")
        with self.assertRaises(ValueError):
            shared.owner_snapshot(self.base, self.runtime, self.now, self.names)
        self.now += 1
        self.publish(generation="a"*32, role_snapshots=["b"*64, after])
        self.assertIsNone(self.step()["active"])
        self.now += 1
        self.publish(generation="a"*32, role_snapshots=[before, after], pids={})
        self.assertIsNone(self.step()["active"])

    def test_stale_data_and_missing_role_close_only_the_borrower(self):
        self.publish()
        self.step()
        for changed in (dict(stamp=self.now-31), dict(stamp=self.now+5), dict(generation=self.version+1),
                        dict(pids={}), dict(mtu_test="trial")):
            self.now += 1
            self.publish(**changed)
            self.assertIsNone(self.step()["active"])
        self.now += 1
        self.publish(pids=dict(vlmain=123))
        self.assertEqual(self.step()["active"], "vlmain")
        self.assertEqual(config.read(self.runtime / "state.json")["active"], "vlmain")

    def test_no_second_set_of_device_rules_and_unique_ipv6_sources(self):
        rule = pbr.firewall_policy(dict(self.cfg, _shared_vision=["vlmain"]), "vlmain", self.names)
        with patch("vless.netfilter.can_reject",return_value=True):
            rules = pbr.firewall_rules(rule,"vlmain",self.names,active6="vlmain")
        self.assertTrue(any("REJECT" in spec for _,spec in rules[0][-1]))
        self.assertTrue(any("DROP" in spec for _,spec in rules[1][-1]))
        self.assertEqual(rules[2][-1], [])
        self.assertEqual(rules[3][-1], [])
        for name in chain.layout("primary",count=6)[0]:
            self.assertEqual(len({ipv6.address(slot,name) for slot in chain.SLOTS}),len(chain.SLOTS))

    def test_explicit_and_active_tools_follow_local_order_without_a_wan_request(self):
        config.save(self.path, dict(self.owner, mtu_backup=1375, check_target=4))
        self.version = self.path.stat().st_mtime_ns
        self.publish(mtu_actual={"vlmain":1400,"vlbackup":1375})
        self.step()
        fields = dict(profile="1", role="all", direct=False)
        snapshot = ((124, 101, self.version), 0)
        with patch.object(config, "BASE", self.base), patch.object(config, "RUN", self.runtime), \
                patch.object(bench, "snapshot", return_value=snapshot), \
                patch.object(diagnostics, "external_ip", return_value="1.1.1.1") as query, \
                patch.object(diagnostics, "dns_probe", return_value=True), \
                patch.object(diagnostics, "doh_probe", return_value=True), \
                patch.object(monitor, "timed_probe", return_value=(7, ["tls_handshake", "tcp_connect"], 4007)) as timed, \
                patch.object(wantrace, "_route_uses_wan", side_effect=AssertionError("WAN")):
            data = path_tools.run("path-ip", fields)
            self.assertTrue(data["ok"])
            self.assertEqual([x.args[0] for x in query.call_args_list], ["vlbackup","vlmain"])
            self.assertNotIn("1.1.1.1", json.dumps(data))
            self.assertEqual(probes.selected("active", "1"), ("main", "vlbackup"))
            self.assertEqual(probes.selected("backup", "1"), ("backup", "vlmain"))
            self.assertEqual(probes.ip("active", "1")["external_ip"], "1.1.x.x")
            query.assert_called_with("vlbackup")
            self.assertEqual(probes.ping("main", "1", 1)["fallbacks"], 1)
            timed.assert_called_with("vlbackup", 4)
            self.assertEqual(diagnostics.speed_context("main", "1")[1], 1375)
            self.assertTrue(diagnostics.diagnose("main", "1")["mtu_ok"])
            with patch.object(path_tools, "_tls", return_value=19) as tls:
                ping = dict(fields, role="backup", method="auto", count=2, target="1.1.1.1")
                self.assertTrue(path_tools.run("path-ping", ping)["ok"])
                self.assertEqual(tls.call_args.args[0], "vlmain")
            with patch.object(wantrace, "bound", return_value={"hops":[1], "reached":True}) as trace, \
                    patch.object(path_tools, "_tls", return_value=22):
                result = path_tools.run("path-trace", dict(fields,role="main",hops=5,target="8.8.8.8"))
                self.assertTrue(result["ok"])
                self.assertEqual(trace.call_args.args[1], "vlbackup")
            self.assertNotIn("vless://", json.dumps(result))

    def test_shared_results_rejected_if_process_or_reference_changed(self):
        self.publish()
        self.step()
        fields = dict(profile="1", role="main", direct=False)
        with patch.object(config, "BASE", self.base), patch.object(config, "RUN", self.runtime), \
                patch.object(bench, "snapshot", return_value=((124,1,self.version), 0)):
            ref = shared.probe_ref("1", "main")
            self.assertEqual(ref.owner_role, "backup")
            with self.assertRaises(ValueError):
                shared.probe_ref("1", "extra1")
            def replace_process(name):
                self.publish(pids={"vlmain":123,"vlbackup":125})
                return "1.1.1.1"
            with patch.object(diagnostics, "external_ip", side_effect=replace_process) as run:
                self.assertFalse(path_tools.run("path-ip",fields)["ok"])
                self.assertFalse(path_tools.run("path-ip",fields)["ok"])
                run.assert_called_once_with("vlbackup")
            self.publish()
            config.save(self.base / profiles.REGISTRY, {"1":dict(self.cfg, shared=["main","backup"])})
            with self.assertRaises(ValueError):
                ref.check()
            with patch.object(diagnostics, "external_ip") as run:
                self.assertFalse(path_tools.run("path-ip",fields)["ok"])
                run.assert_not_called()

    def test_role_order_is_checked_even_if_configuration_mtime_is_preserved(self):
        self.publish()
        self.step()
        path = self.base / profiles.REGISTRY
        stamp = path.stat().st_mtime_ns
        self.assertEqual(shared.probe_ref("1", "main", self.base, self.runtime).device, "vlbackup")
        config.save(path, {"1":dict(self.cfg, shared=["main","backup"])})
        os.utime(path, ns=(stamp,stamp))
        with self.assertRaisesRegex(ValueError, "свежего"):
            shared.probe_ref("1", "main", self.base, self.runtime)
        self.step()
        self.assertEqual(shared.probe_ref("1", "main", self.base, self.runtime).device, "vlmain")

    def test_fast_consecutive_commits_advance_worker_generations(self):
        for path in (self.path, self.base / profiles.REGISTRY):
            # A future clock value forces the same branch as a coarse clock tick.
            future = path.stat().st_mtime_ns + 5_000_000_000
            os.utime(path, ns=(future, future))
            generation = path.stat().st_mtime_ns
            for _ in range(10):
                config.save(path, config.read(path))
                self.assertGreater(path.stat().st_mtime_ns, generation)
                generation = path.stat().st_mtime_ns

    def test_owner_idle_channel_may_be_active_for_another_group(self):
        self.publish()
        args = ("primary", self.owner["rail"], "backup", self.base, self.runtime)
        with self.assertRaisesRegex(ValueError, "общих маршрутов"):
            restart.request(*args)
        state = self.step()
        self.assertEqual(state["active"], "vlbackup")
        for changes in ({}, dict(active="vlmain", ipv6=dict(active="vlbackup")),
                        dict(active="vlmain", stamp=self.now - 21), dict(active="vlmain", owner_generation=0)):
            config.save(self.session.worker / "state.json", dict(state, **changes))
            with self.assertRaisesRegex(ValueError, "общих маршрутов"):
                restart.request(*args)
        config.save(self.session.worker / "state.json", dict(state, active="vlmain"))
        restart.request(*args)
        self.assertEqual(config.read(self.runtime / restart.FILE)["role"], "backup")
        config.save(self.session.worker / "state.json", state)
        self.assertFalse(restart.unused_by_groups("primary", "backup", self.base, self.runtime, self.version))

    def test_mtu_trial_does_not_remove_an_unrelated_shared_route(self):
        config.save(self.base / profiles.REGISTRY, {"1":dict(self.cfg, shared=["main"])})
        self.publish()
        self.assertEqual(self.step()["active"], "vlmain")
        self.assertFalse(restart.independent("primary", "main", self.base))
        self.assertTrue(restart.independent("primary", "backup", self.base))
        self.now += 5
        self.publish(mtu_test="probe", mtu_device="vlbackup")
        self.assertEqual(self.step()["active"], "vlmain")
        self.now += 5
        self.publish(mtu_test="probe", mtu_device="vlmain")
        self.assertIsNone(self.step()["active"])
        with patch.object(config, "BASE", self.base), patch.object(config, "RUN", self.runtime), \
                patch.object(monitor, "BASE", self.base), patch.object(monitor, "boot_id", return_value="TEST"):
            with self.assertRaisesRegex(ValueError, "общим маршрутом"):
                diagnostics.state_for("main", self.version)
            msg = dict(generation=self.version, boot_id="TEST", token="a"*32, deadline=time.monotonic()+15,
                       mtu=1337, role="main", active="vlbackup")
            config.save(monitor.mtu_request(self.base, "primary"), msg)
            self.assertEqual(monitor.transient_config(self.owner, self.version, "vlbackup"), (self.owner, None))

    def test_cli_and_controller_create_only_references(self):
        fields = dict(id="1", rail="wgclt2", existing=False, shared=["backup","main"])
        config.save(self.base / profiles.REGISTRY, {})
        with patch.object(config, "BASE", self.base), patch.object(pbr, "detect",return_value=pbr._validate(SECOND)), \
                patch.object(pbr,"check_routes"),patch.object(pbr,"require_dedicated"):
            profile_control._apply("share",fields)
            with self.assertRaises(ValueError):
                profile_control._apply("share",fields)
            with self.assertRaises(ValueError):
                profiles.set_profile("1",SECOND,MAIN,WS)
            with self.assertRaises(ValueError):
                profiles.set_shared("1",SECOND,["extra1"])
            profile_control._apply("share",dict(fields,existing=True,shared=["main"]))
            record = profiles.read_registry(self.base)["1"]
        self.assertEqual(record["shared"],["main"])
        self.assertFalse(set(record) & {"main","backup","standbys","ips","follow"})
        self.assertNotIn("vless://",json.dumps(record))
        self.assertEqual(chain.names("1",record),("vlmain",))

    def test_only_reserves_every_standby_but_keeps_primary_main_and_physical_probes(self):
        from vless import restart, roles, wan
        route = pbr._validate(SECOND)
        config.save(self.base / wan.FILE, {"primary": wan.signature(self.owner)})
        self.publish()
        fields = dict(id="1", rail=route["rail"], existing=True, shared=["backup","main"], only=True)
        with patch.object(config, "BASE", self.base), patch.object(config, "RUN", self.runtime), \
                patch.object(pbr, "detect", return_value=route), patch.object(pbr, "check_routes"), \
                patch.object(pbr, "require_dedicated"), patch.object(wan, "revoke") as revoke:
            for value in (1, "yes", None, []):
                with self.assertRaises(ValueError):
                    profile_control.validate("share", dict(fields, only=value))
            with self.assertRaises(ValueError):
                profiles.set_shared("1", route, ["main"], only=True)
            profile_control._apply("share", fields)
            revoke.assert_called_once()
            self.assertFalse(wan.records(self.base))
            self.assertEqual(config.status(self.base, self.runtime)["route_only"], ["backup"])
            self.assertTrue(profiles.status(self.base, self.runtime)["1"]["only"])
            self.assertEqual(self.step()["active"], "vlbackup")
            reserved = profiles.route_only(profiles.read_registry(self.base))
            self.assertEqual(reserved, {"backup"})
            health = {"vlmain": None, "vlbackup": 10}
            policy = monitor.Failover()
            policy.active = "vlbackup"
            choices = monitor.route_candidates(policy, health, reserved)
            self.assertIsNone(policy.choose(choices, self.now, 0))
            self.assertEqual(health["vlbackup"], 10)
            self.assertEqual(monitor.apply_route(self.owner, policy, choices)[0], None)
            health["vlmain"] = 25
            self.assertEqual(policy.choose(monitor.route_candidates(policy, health, reserved), self.now, 0), "vlmain")
            with self.assertRaisesRegex(ValueError, "резерв выделен"):
                priority.set_priority("primary", self.owner["rail"], "backup", 300,
                                      directory=self.base, runtime=self.runtime)
            with self.assertRaisesRegex(ValueError, "резерв выделен"):
                roles.swap("primary", roles.revision(self.owner), self.base, self.runtime)
            with self.assertRaisesRegex(ValueError, "резерв выделен"):
                config.update(preferred="backup", directory=self.base)
            with self.assertRaisesRegex(ValueError, "другого доступного"):
                restart.request("primary", self.owner["rail"], "main", self.base, self.runtime)
            profiles.disable("1")
            self.assertEqual(profiles.route_only(profiles.read_registry(self.base)), {"backup"})
            profiles.set_shared("1", route, ["backup"])
            self.assertEqual(profiles.route_only(profiles.read_registry(self.base)), {"backup"})
            profiles.set_shared("1", route, ["backup"], only=False)
            self.assertFalse(profiles.route_only(profiles.read_registry(self.base)))
            self.assertEqual(config.read(self.path), self.owner)

    def test_overlapping_reservations_fail_closed_if_first_route_is_removed(self):
        rows = {"1":dict(self.cfg, only=True), "2":dict(self.cfg, only=True, shared=["extra1","backup"])}
        self.assertEqual(profiles.route_only(rows), {"backup", "extra1"})
        del rows["1"]
        self.assertEqual(profiles.route_only(rows), {"backup", "extra1"})
        for row in (dict(self.owner, only=True), dict(self.cfg, only=True, shared=["main"]), dict(self.cfg, only=1)):
            config.save(self.base / profiles.REGISTRY, {"1":row})
            with self.assertRaises(ValueError):
                profiles.read_registry(self.base)

    def test_cannot_inject_or_create_alias_chain(self):
        fields = dict(id="1",rail="wgclt2",existing=True,shared=["main"])
        profile_control.validate("share", fields)
        for key in ("main","backup","follow","ips"):
            with self.assertRaises(ValueError):
                profile_control.validate("share", dict(fields, **{key: MAIN}))
        for invalid in ("main", [], ["main","main"], ["1:main"], ["vlmain"], ["extra7"], [False], [None]):
            with self.assertRaises(ValueError):
                profile_control.validate("share",dict(fields,shared=invalid))
        config.save(self.base/profiles.REGISTRY,{"1":dict(self.cfg, main=MAIN)})
        with self.assertRaises(ValueError):
            profiles.read_registry(self.base)
        with self.assertRaises(ValueError):
            chain.names("primary",self.cfg)

    def test_local_priority_is_independent_and_reordering_expires_it(self):
        self.publish()
        self.step()
        generation = (self.base / profiles.REGISTRY).stat().st_mtime_ns
        request = dict(role="backup", until=self.now+120, generation=generation)
        config.save(self.session.worker / priority.FILENAME,request)
        self.assertEqual(self.step()["active"],"vlmain")
        self.assertNotEqual(priority.binding(self.cfg),priority.binding(dict(self.cfg,shared=["main","backup"])))
        self.assertNotIn("temporary_priority",config.read(self.runtime / "state.json"))
