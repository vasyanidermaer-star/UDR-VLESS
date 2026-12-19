"""An exchange must move the entire server but keep the running TUN unchanged."""
import json
import ctl
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_config import MAIN, BACKUP, CFG
from vless import chain, config, display, monitor, pbr, priority, profile_control, profiles, roles

EXTRA = MAIN.replace("192.0.2.10", "192.0.2.30")


class Exchange(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.run = self.base / "run"
        self.run.mkdir()
        self.path = self.base / "config.json"
        self.cfg = dict(CFG, main=MAIN, backup=BACKUP, mtu_main=1410, mtu_backup=1360,
                        preferred="auto", ips=["192.0.2.10", "192.0.2.20"],
                        standbys=[dict(link=EXTRA, ip="192.0.2.30", mtu=1350)],
                        display={"primary": {"channels": {"main":"One", "extra1":"Three"}}})
        config.save(self.path, self.cfg)

    def test_hot_pair_and_extra_have_identical_per_device_xray_configs(self):
        cfg = dict(self.cfg, follow={"main":"a", "backup":"b", "extra1":"c"})
        for slot in ("primary", "1", "8"):
            original = chain.render(cfg, chain.addresses(cfg), chain.names(slot, cfg))
            for role, target in (("main","backup"),("backup","main"),("extra1","backup"),("extra1","main")):
                new = chain.exchanged(cfg, role, target)
                self.assertEqual(chain.exchanged(new, role, target), cfg)
                self.assertEqual(chain.render(new, chain.addresses(new), chain.names(slot, new)), original)
                self.assertEqual(chain.link_at(new, target), chain.link_at(cfg, role))
                self.assertEqual(chain.mtu_for(new, target), chain.mtu_for(cfg, role))
                self.assertEqual(new["follow"][target], cfg["follow"][role])
                self.assertEqual(chain.device(slot, target, new), chain.device(slot, role, cfg))
        self.assertNotIn("tun_order", cfg)

    def test_every_pair_of_eight_roles_is_symmetric_and_preserves_every_physical_server(self):
        rows = [dict(link=MAIN.replace("192.0.2.10", "192.0.2." + str(ip)),
                     ip="192.0.2." + str(ip), mtu=1300+ip) for ip in range(31, 37)]
        cfg = dict(self.cfg, standbys=rows, follow={r: str(i) for i, r in enumerate(chain.ROLES)})
        for slot in ("primary", "1", "8"):
            original = chain.render(cfg, chain.addresses(cfg), chain.names(slot, cfg))
            for i, left in enumerate(chain.ROLES):
                for right in chain.ROLES[i+1:]:
                    with self.subTest(slot=slot, left=left, right=right):
                        new = chain.exchanged(cfg, left, right)
                        self.assertEqual(new, chain.exchanged(cfg, right, left))
                        self.assertEqual(chain.exchanged(new, right, left), cfg)
                        self.assertEqual(chain.render(new, chain.addresses(new), chain.names(slot, new)), original)
                        self.assertEqual(new["follow"][right], cfg["follow"][left])
                        self.assertEqual(chain.link_at(new, right), chain.link_at(cfg, left))
        self.assertNotIn("tun_order", cfg)
        protected = dict(cfg, same_ip=True, preferred="backup")
        self.assertEqual(chain.exchanged(protected, "extra6", "extra2")["preferred"], "backup")
        with self.assertRaises(ValueError):
            chain.exchanged(protected, "backup", "extra6")

    def test_reorder_spares_keeps_selected_device_and_expiry_only_on_commit(self):
        for manual in (True, False):
            for commit in (False, True):
                config.save(self.path, self.cfg)
                generation = self.path.stat().st_mtime_ns

                def publish(version, active):
                    config.save(self.run / "state.json", dict(generation=version, active=active,
                                stamp=time.monotonic(), pbr_ok=True, kill_switch=True,
                                latency={"vlmain":15, "vlbackup":75, "vlex1":53}))

                publish(generation, "vlex1")
                priority.set_priority("primary", CFG["rail"], "extra1", 0 if manual else 90,
                                      until_failure=manual, directory=self.base, runtime=self.run)
                before = priority.current(self.run, generation, time.monotonic(), self.cfg)

                def observe(_):
                    job = roles.pending(self.run, generation, time.monotonic())
                    if job:
                        self.assertEqual(job["keep"], "vlex1")
                        publish(job["ticket"], "vlex1" if commit else "vlmain")
                        if not commit:
                            (self.run / roles.FILE).unlink()
                    else:
                        publish(self.path.stat().st_mtime_ns, "vlex1")

                def swap():
                    return roles.swap("primary", chain.revision(self.cfg), self.base, self.run,
                                      timeout=1, assignment=("backup","extra1"), rail=CFG["rail"])

                with (patch.object(roles.time, "sleep", side_effect=observe),
                      patch.object(config, "check"), patch.object(roles.switch_trial, "_protected", return_value=True)):
                    if commit:
                        self.assertTrue(swap())
                    else:
                        with self.assertRaisesRegex(ValueError, "не подтверждён"):
                            swap()
                final = config.read(self.path)
                after = priority.current(self.run, self.path.stat().st_mtime_ns, time.monotonic(), final)
                self.assertEqual(after.get("id"), before.get("id"))
                self.assertEqual(after.get("until"), before.get("until"))
                self.assertEqual(after["role"], "backup" if commit else "extra1")
                self.assertEqual(chain.device("primary", after["role"], final), "vlex1")
                if not commit:
                    self.assertEqual(final, self.cfg)
                    self.assertEqual(before, after)

    def test_reorder_does_not_change_active_or_mask_a_real_failure(self):
        names = chain.names("primary", self.cfg)
        policy = monitor.Failover(names)
        policy.active, policy.chosen_at, policy.failed = names[2], 100, monitor.FAILS - 1
        updated = policy.reordered((names[0], names[2], names[1]))
        self.assertEqual((updated.active, updated.chosen_at), (names[2], 100))
        self.assertEqual(updated.choose(dict(zip(names, (42, 71, None))), 101, 60), names[0])
        self.assertIsNone(policy.reordered((names[1], names[0], names[2])).active)

    def test_shared_confirmation_expires_when_underlying_server_changes(self):
        entry = dict(rail="wgclt2", shared=["main","backup","extra1"], enabled=True)
        config.save(self.base / profiles.REGISTRY, {"1": entry})
        expected = chain.catalog(self.base)["1"]["current"]
        self.assertEqual(roles.snapshot(self.base, "1"), (entry, expected))
        changed = chain.exchanged(self.cfg, "backup", "extra1")
        config.save(self.path, changed)
        self.assertNotEqual(chain.catalog(self.base)["1"]["current"], expected)
        with self.assertRaisesRegex(ValueError, "изменился"):
            roles.swap("1", expected, self.base, self.run, assignment=("backup","extra1"))
        job = dict(expected=expected, role="backup", target="extra1")
        self.assertIsNone(roles.proposed_if_current(entry, job, changed))
        self.assertEqual(roles.proposed_if_current(entry, job, self.cfg)["shared"], ["main","extra1","backup"])

    def test_cached_endpoint_follows_the_moved_host_and_identity_is_stable(self):
        cfg = dict(self.cfg, main=MAIN.replace("192.0.2.10", "gw.example.com"))
        switched = chain.exchanged(cfg, "extra1", "main")
        self.assertEqual(monitor.updated_ips(cfg, switched, ["192.0.2.11", *chain.addresses(cfg)[1:]]),
                         ["192.0.2.30", "192.0.2.20", "192.0.2.11"])
        first = chain.catalog(self.base)["primary"]
        config.save(self.path, chain.exchanged(self.cfg, "extra1", "main"))
        second = chain.catalog(self.base)["primary"]
        self.assertNotEqual(first["current"], second["current"])
        self.assertEqual(first["channels"]["main"], second["channels"]["extra1"])
        for secret in ("vless://", "11111111-", "secret", "server.example"):
            self.assertNotIn(secret, json.dumps(first))
        self.assertEqual(display.public(self.base)["primary"]["channels"], {"main":"Three","extra1":"One"})
        display.update(self.base, "primary", {"channels":{"main":"DE"}})
        self.assertEqual(display.public(self.base)["primary"]["channels"]["main"], "DE")
        self.assertEqual(config.read(self.path)["display"]["primary"]["channels"]["extra1"], "DE")
        self.assertEqual(chain.names("1", {"shared":["main","backup"]}, base=self.base), ("vlex1","vlbackup"))
        self.assertEqual(chain.live_device("primary", "main", self.base), "vlex1")
        self.assertEqual(chain.exchanged({"shared":["main","backup"]}, "main", "backup"),
                         {"shared":["backup","main"]})

    def test_promoted_extra_survives_removing_and_restoring_the_old_main(self):
        swapped = chain.exchanged(self.cfg, "extra1", "main")
        config.save(self.path, swapped)
        with patch.object(config, "check"):
            chain.edit(dict(action="remove", profile="primary", current=chain.revision(swapped), role="extra1"),
                       self.base)
            pair = config.read(self.path)
            self.assertEqual(chain.names("primary", pair), ("vlex1", "vlbackup"))
            self.assertEqual(display.public(self.base)["primary"]["channels"]["main"], "Three")
            self.assertEqual(chain.shared_names(["main", "backup"], pair), ("vlex1", "vlbackup"))
            chain.edit(dict(action="remove", profile="primary", current=chain.revision(pair), role="backup"),
                       self.base)
            single = config.read(self.path)
            self.assertEqual(chain.names("primary", single), ("vlex1",))
            self.assertEqual(chain.device("primary", "main", single), "vlex1")
            self.assertEqual(display.public(self.base)["primary"]["channels"]["main"], "Three")
            chain.edit(dict(action="append", profile="primary", current=chain.revision(single),
                            link=MAIN, mtu=1410), self.base)
            restored = config.read(self.path)
            self.assertEqual(chain.names("primary", restored), ("vlex1", "vlmain"))
            self.assertEqual(chain.names("primary", chain.exchanged(restored, "backup", "main")),
                             ("vlmain", "vlex1"))

    def test_cli_swap_parses_two_roles_and_rechecks_snapshot(self):
        parser = ctl.argument_parser()
        with (patch.object(ctl, "BASE", self.base), patch.object(config, "RUN", self.run),
              patch.object(config, "BASE", self.base), patch.object(roles, "swap") as swap, patch("builtins.print")):
            current = chain.revision(self.cfg)
            ctl.dispatch(parser.parse_args(["swap","extra1","backup","--current",current]))
            swap.assert_called_once_with("primary", current, self.base, self.run,
                                         assignment=("extra1","backup"), rail=CFG["rail"], offline=True)
            swap.reset_mock()
            ctl.dispatch(parser.parse_args(["swap", "--list"]))
            for bad in (["swap", "extra1"], ["swap","main","backup","--list"]):
                with self.assertRaises(ValueError):
                    ctl.dispatch(parser.parse_args(bad))
            swap.assert_not_called()
            entry = dict(rail="wgclt2", shared=["main","backup","extra1"], enabled=True)
            config.save(self.base / profiles.REGISTRY, {"1": entry})
            for args in (["profiles","swap","1"], ["swap","--profile","1"]):
                ctl.dispatch(parser.parse_args([*args,"extra1","backup"]))
                swap.assert_called_once_with("1", chain.role_revision(entry, self.cfg), self.base, self.run,
                                             assignment=("extra1","backup"), rail="wgclt2", offline=True)
                swap.reset_mock()
                for extra in ([], ["--current", chain.role_revision(entry, self.cfg)]):
                    ctl.dispatch(parser.parse_args([*args, *extra]))
                    swap.assert_called_once_with("1", chain.role_revision(entry, self.cfg), self.base, self.run,
                                                 assignment=("main","backup"), rail="wgclt2", offline=True)
                    swap.reset_mock()

    def test_validate_order_and_request_before_mutation(self):
        fields = dict(id="primary", rail=CFG["rail"], current=chain.revision(self.cfg), role="extra1", target="main")
        profile_control.validate("assign", fields)
        for kw in (dict(role="main"), dict(role="x"), dict(target="extra7"), dict(id="0"),
                   dict(target=[]), dict(current="bad"), dict(offline=True)):
            with self.assertRaises(ValueError):
                profile_control.validate("assign", dict(fields, **kw))
        for order in ([True,0,*range(2,8)], [0]*8, "abcdefgh", [], [*range(7),8]):
            with self.assertRaises(ValueError):
                chain.names("primary", dict(self.cfg, tun_order=order))
        with self.assertRaises(ValueError):
            chain.exchanged(self.cfg, "extra2", "main")
        with self.assertRaises(ValueError):
            chain.exchanged(dict(self.cfg, same_ip=True), "extra1", "backup")
        self.assertEqual(config.read(self.path), self.cfg)

    def test_hot_change_with_failed_main_and_stale_submission(self):
        generation = self.path.stat().st_mtime_ns
        expected = chain.revision(self.cfg)
        def state(version, active):
            config.save(self.run / "state.json", dict(generation=version, active=active,
                        stamp=time.monotonic(), pbr_ok=True, kill_switch=True,
                        latency={"vlmain":None, "vlbackup":75, "vlex1":53}))
        state(generation, "vlbackup")
        def observe(_):
            job = roles.pending(self.run, generation, time.monotonic())
            if job:
                self.assertEqual(roles.proposed(self.cfg, job), chain.exchanged(self.cfg, "extra1", "main"))
                state(job["ticket"], "vlex1")
            else:
                state(self.path.stat().st_mtime_ns, "vlex1")
        with (patch.object(roles.time, "sleep", side_effect=observe),
              patch.object(config, "check"), patch.object(pbr, "effective_route", return_value=True),
              patch.object(pbr, "kill_switch", return_value=True)):
            self.assertTrue(roles.swap("primary", expected, self.base, self.run, timeout=1,
                                       assignment=("extra1","main"), rail=CFG["rail"]))
            self.assertEqual(config.read(self.path), chain.exchanged(self.cfg, "extra1", "main"))
            with self.assertRaisesRegex(ValueError, "изменился"):
                roles.swap("primary", expected, self.base, self.run, assignment=("extra1","main"))
        self.assertFalse((self.run / roles.FILE).exists())

    def test_invalid_or_stale_monitor_request_does_not_change_live_configuration(self):
        job = dict(role="extra1", target="main", expected=chain.revision(self.cfg))
        self.assertEqual(roles.proposed_if_current(self.cfg, job), chain.exchanged(self.cfg, "extra1", "main"))
        for bad in (dict(job, role="extra2"), dict(job, expected="a"*64), dict(job, target="extra1")):
            self.assertIsNone(roles.proposed_if_current(self.cfg, bad))
        self.assertEqual(config.read(self.path), self.cfg)

    def test_do_not_commit_while_ipv6_guard_is_being_changed(self):
        cfg = chain.exchanged(self.cfg, "backup", "main")
        state = dict(generation="test", active="vlbackup", stamp=time.monotonic(),
                     kill_switch=True, pbr_ok=True, latency={"vlbackup": 21})

        def ready(v6):
            config.save(self.run / "state.json", dict(state, ipv6=v6))
            return roles._healthy("primary", cfg, self.base, self.run,
                                  after="test", assignment=("backup", "main"))

        with patch.object(roles.switch_trial, "_protected", return_value=True) as guard:
            self.assertFalse(ready({"status": "checking"}))
            guard.assert_not_called()
            self.assertTrue(ready({"status": "routed", "active": "vlbackup"}))
            self.assertTrue(ready({"status": "probe_failed"}))

    def test_reserved_standby_cannot_be_moved_by_deleting_an_earlier_role(self):
        later = dict(link=EXTRA.replace("192.0.2.30", "192.0.2.40"), ip="192.0.2.40", mtu=1350)
        cfg = dict(self.cfg, standbys=[*self.cfg["standbys"], later])
        config.save(self.path, cfg)
        config.save(self.base / profiles.REGISTRY, {"1":dict(only=True, shared=["extra2"])})
        original = self.path.read_bytes()
        with patch.object(chain, "check"):
            for action, role in (("up","extra2"), ("down","extra1"), ("remove","extra1"), ("remove","extra2")):
                with self.assertRaisesRegex(ValueError, profiles.RESERVED):
                    chain.edit(dict(action=action, role=role, profile="primary", current=chain.revision(cfg)), self.base)
                self.assertEqual(self.path.read_bytes(), original)
        with self.assertRaises(ValueError):
            roles.swap("primary", chain.revision(cfg), self.base, self.run, assignment=([], "main"))

    def test_reservations_follow_logical_role(self):
        cfg = chain.exchanged(self.cfg, "extra1", "main")
        names = chain.names("primary", cfg)
        values = {name: 100 for name in names}
        self.assertEqual(profiles.eligible(values, {"extra1"}, names),
                         {"vlmain": None, "vlbackup": 100, "vlex1": 100})
        config.save(self.base / profiles.REGISTRY, {"1":dict(only=True, shared=["extra1"])})
        with self.assertRaises(ValueError):
            roles.swap("primary", chain.revision(self.cfg), self.base, self.run, assignment=("extra1", "main"))
