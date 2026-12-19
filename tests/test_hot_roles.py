"""An exchange must move the entire server but keep the running TUN unchanged."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from test_config import MAIN, BACKUP, CFG
from vless import chain, config, display, monitor, pbr, profile_control, profiles, roles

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

    def test_validate_order_and_request_before_mutation(self):
        fields = dict(id="primary", rail=CFG["rail"], current=chain.revision(self.cfg), role="extra1", target="main")
        profile_control.validate("assign", fields)
        for kw in (dict(role="main"), dict(role="x"), dict(target="extra2"), dict(id="0"),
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

    def test_reservations_follow_logical_role(self):
        cfg = chain.exchanged(self.cfg, "extra1", "main")
        names = chain.names("primary", cfg)
        values = {name: 100 for name in names}
        self.assertEqual(profiles.eligible(values, {"extra1"}, names),
                         {"vlmain": None, "vlbackup": 100, "vlex1": 100})
        config.save(self.base / profiles.REGISTRY, {"1":dict(only=True, shared=["extra1"])})
        with self.assertRaises(ValueError):
            roles.swap("primary", chain.revision(self.cfg), self.base, self.run, assignment=("extra1", "main"))
