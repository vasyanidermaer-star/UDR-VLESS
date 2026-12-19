"""A forwarding exception is local, optional and short-lived even if a worker fails."""
from contextlib import redirect_stderr, redirect_stdout
import fcntl
import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import ctl
from test_links import MAIN, WS
from test_multi_pbr import PRIMARY, SECOND
from vless import app_restore, backup, config, guard_policy as guard, ipv6, pbr, profiles, routing, upgrade, versions, wan


class GuardTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.path = self.base / "config.json"
        self.cfg = dict(PRIMARY, main=MAIN, backup=WS, ips=["203.0.113.10", "203.0.113.20"])
        self.runtime = self.base / "run"
        self.runtime.mkdir()
        config.save(self.path, self.cfg)
        self.generation = self.path.stat().st_mtime_ns
        self.session = guard.Session(self.base, "primary")
        self.detect = self.replace(pbr, "detect", PRIMARY)
        self.own = self.replace(guard, "_owned", True)
        self.run_cmd = self.replace(pbr, "_run", "")
        self.route = self.replace(pbr, "effective_route", True)
        self.verified = self.replace(pbr, "verified_forwarding", True)
        self.which = self.replace(guard.shutil, "which", "/sbin/ipset")

    def replace(self, module, name, result):
        context = patch.object(module, name, return_value=result)
        self.addCleanup(context.stop)
        return context.start()

    def fields(self, mode="ipv6", slot="primary"):
        row = wan.listing(self.base, self.runtime)[slot]["guard"]
        return dict(profile=slot, current=row["current"], mode=mode, confirm_native=mode != "strict")

    def grant(self, mode="ipv6"):
        guard.configure(self.fields(mode), self.base)
        return self.session.prepare(self.cfg, self.generation, True)

    def publish(self, effective):
        evidence = self.session.finish(effective, self.generation, "vlmain", config.NAMES)
        return dict(generation=self.generation, stamp=time.monotonic(), active="vlmain", pbr_ok=True,
                    kill_switch=False, **evidence)

    def test_strict_by_default_and_no_implicit_consent(self):
        self.assertNotIn(wan.GUARDS, backup.PORTABLE_STATE)
        self.assertIn(wan.GUARDS, upgrade.CRITICAL)
        self.assertEqual(self.session.prepare(self.cfg, self.generation, True), self.cfg)
        self.assertFalse(guard.records(self.base))
        fields = self.fields()
        for bad in (dict(mode=True), dict(mode="off"), dict(mode="strict"), dict(confirm_native=1),
                    dict(confirm_native=False), dict(profile=0), dict(profile="9"), dict(current="a"*64),
                    dict(mode=["both"]), dict(allow=True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                guard.configure(dict(fields, **bad), self.base)
        self.which.return_value = None
        with self.assertRaises(ValueError):
            guard.configure(fields, self.base)
        self.assertFalse((self.base / wan.GUARDS).exists())
        self.run_cmd.assert_not_called()

    def test_no_disk_option_or_inactive_path_relaxes_firewall(self):
        for families in ([4], [6], [4, 6], "ipv6", True, (5,)):
            policy = pbr.firewall_policy(dict(self.cfg, _native=families), "vlmain")
            self.assertFalse(pbr.native(policy))
        effective = self.grant("both")
        for path in (None, pbr.WAN, "eth0"):
            self.assertFalse(pbr.native(pbr.firewall_policy(effective, path)))
        self.assertFalse(pbr.native(pbr.startup_policy(effective, True)))
        self.assertFalse(pbr.native(self.session.prepare(self.cfg, self.generation, False)))
        self.assertFalse(wan.records(self.base))

    def test_each_family_and_external_egress_rules(self):
        for mode, families in guard.MODES.items():
            effective = self.grant(mode)
            self.assertEqual(pbr.native(effective), families)
            rules = pbr.firewall_policy(effective, "vlmain")
            self.assertEqual(pbr.kill_switch(effective, "vlmain"), not families)
            for family in (4, 6):
                tail = pbr._last_guard(rules, family)
                if family in families:
                    self.assertEqual(len(tail), 2)
                    self.assertTrue(tail[0][1].startswith("! -o wan0 -m mark --mark "))
                    self.assertIn("! --match-set " + pbr.native_set(effective, family) + " dst", tail[1][1])
                    self.assertNotEqual(pbr.native_set(effective, family), pbr.lease_name(effective))
                else:
                    self.assertEqual(len(tail), 1)
                    self.assertNotIn("wan0", tail[0][1])
                self.assertTrue(all(spec.endswith(" -j DROP") for _, spec in tail))
        self.assertNotIn("vless:", (self.base / wan.GUARDS).read_text())
        self.assertEqual((self.base / wan.GUARDS).stat().st_mode & 0o777, 0o600)

    def test_installation_verification_and_expiry(self):
        effective = self.grant("both")
        state = self.publish(effective)
        self.assertEqual(guard.live_mode(state), "both")
        self.assertEqual(guard.observed(self.cfg, "primary", self.base, state, self.generation), (4, 6))
        for family in (4, 6):
            name = pbr.native_set(self.cfg, family)
            for subnet in guard.RANGES[family]:
                self.run_cmd.assert_any_call("ipset", "add", name, subnet, "timeout", "30", "-exist")
        for bad in (dict(native_mode="bogus"), dict(native_mode="ipv6"), dict(vision_pending=True),
                    dict(mtu_test=True), dict(stamp=state["stamp"] - 30), dict(generation=0),
                    dict(pbr_ok=False), dict(native_until=state["stamp"] - 1), dict(active=None),
                    dict(native_until=state["stamp"] + 600), dict(native_error=True), dict(wan_until=1)):
            with self.subTest(bad=bad):
                self.assertFalse(guard.observed(self.cfg, "primary", self.base, dict(state, **bad), self.generation))
        self.run_cmd.side_effect = RuntimeError
        self.assertFalse(guard.observed(self.cfg, "primary", self.base, state, self.generation))

    def test_no_renewal_on_bad_route_rules_lock_or_consent_change(self):
        for failure in ("route", "firewall", "locked", "removed", "partial", "conflict"):
            with self.subTest(reason=failure), (self.base / ".config.lock").open("a") as lock:
                effective = self.grant("both")
                self.route.return_value = failure != "route"
                self.verified.return_value = failure != "firewall"
                if failure == "locked":
                    fcntl.flock(lock, fcntl.LOCK_EX)
                if failure == "removed":
                    guard.forget(self.base, {"primary"})
                if failure == "partial":
                    self.run_cmd.side_effect = [None, RuntimeError("failed"), None, None, None, None]
                self.run_cmd.reset_mock()
                self.assertFalse(self.session.finish(effective, self.generation, "vlmain", config.NAMES,
                                                     "vlmain" if failure == "conflict" else None))
                self.assertTrue(self.session.error)
                for family in (4, 6):
                    self.run_cmd.assert_any_call("ipset", "flush", pbr.native_set(self.cfg, family))
                self.run_cmd.side_effect = None

    def test_stale_binding_ipv6_or_policy_rejected(self):
        pending = self.fields()
        self.grant("ipv4")
        with self.assertRaisesRegex(ValueError, "Изменились"):
            guard.configure(pending, self.base)
        for cfg in (dict(self.cfg, main=WS), dict(self.cfg, wan="wan1"), dict(self.cfg, enabled=False)):
            self.assertFalse(pbr.native(self.session.prepare(cfg, self.generation, True)))
        self.assertFalse(pbr.native(self.session.prepare(self.cfg, self.generation - 1, True)))
        config.save(self.path, dict(self.cfg, ipv6="route"))
        with self.assertRaisesRegex(ValueError, "IPv6"):
            guard.configure(self.fields(), self.base)
        ipv6.configure(dict(profile="primary", current=ipv6.revision(config.read(self.path)), mode="block"), self.base)
        self.assertFalse(guard.records(self.base))

    def test_consent_does_not_follow_replaced_profiles_or_archives(self):
        self.grant()
        with self.assertRaisesRegex(ValueError, "строгую"):
            backup._check_destination(self.base, self.base)
        with self.assertRaisesRegex(ValueError, "строгую"):
            app_restore.compatible(self.base, "1.6.0-rc.73")
        versions.remember(self.base, "primary", self.cfg, dict(self.cfg, backup=MAIN))
        self.assertFalse(guard.records(self.base))
        self.assertFalse(pbr.native(self.session.prepare(self.cfg, self.generation, True)))
        app_restore.compatible(self.base, "1.6.0-rc.73")

    def test_borrower_pins_owner_revisions_and_does_not_authorize_dns_narrowing(self):
        cfg = dict(SECOND, shared=["backup", "main"], recover=60)
        path = self.base / profiles.REGISTRY
        config.save(path, {"1": cfg})
        version = path.stat().st_mtime_ns
        self.detect.return_value = pbr._validate(cfg)
        guard.configure(self.fields("ipv4", "1"), self.base)
        session = guard.Session(self.base, "1")
        self.assertFalse(pbr.native(session.prepare(cfg, version, True, owner_generation=self.generation - 1)))
        selected = session.prepare(cfg, version, True, owner_generation=self.generation)
        self.assertEqual(pbr.native(selected), (4,))
        evidence = session.finish(selected, version, "vlbackup", ("vlbackup", "vlmain"))
        self.assertEqual(evidence["native_mode"], "ipv4")
        self.assertNotIn("primary", guard.records(self.base))
        folder = self.runtime / "profile-1"
        folder.mkdir()
        config.save(folder / "state.json", dict(generation=version, owner_generation=self.generation,
                    active="vlbackup", stamp=time.monotonic(), pbr_ok=True, kill_switch=False, **evidence))
        with patch.object(pbr, "discover"):
            allowed, skipped = routing.managed_profiles(self.base, self.runtime, self.cfg)
            self.assertFalse(skipped)
            self.assertFalse(allowed["1"]["_guard_confirmed"])
        versions.remember(self.base, "primary", self.cfg, dict(self.cfg, main=WS, backup=MAIN))
        self.assertFalse(guard.records(self.base))
        self.assertFalse(session.finish(selected, version, "vlbackup", ("vlbackup", "vlmain")))

    def test_malformed_consent_and_foreign_ipsets(self):
        for record in ([], {"1": "ipv6"}, {"primary": dict(mode="strict", binding="b"*64)},
                       {"primary": dict(mode=["ipv6"], binding="f"*64)}, {"7": None}):
            config.save(self.base / wan.GUARDS, record)
            with self.assertRaises(ValueError):
                guard.records(self.base)
            self.assertFalse(pbr.native(self.session.prepare(self.cfg, self.generation, True)))
        config.save(self.base / wan.GUARDS, {})
        self.own.side_effect = RuntimeError("foreign")
        with self.assertRaisesRegex(ValueError, "недоступно"):
            guard.configure(self.fields(), self.base)
        self.run_cmd.assert_not_called()
        self.assertFalse(guard.records(self.base))

    def test_cli_no_abbreviated_or_implicit_grant(self):
        parser = ctl.argument_parser()
        with redirect_stderr(io.StringIO()):
            for command in ("guard ipv4 --profile primary", "guard both --profile primary --allow",
                            "guard strict --profile primary --allow-direct", "guard ipv6 --allow-direct"):
                with self.assertRaises(SystemExit):
                    parser.parse_args(command.split())
        with patch.object(ctl, "BASE", self.base), patch.object(config, "RUN", self.runtime):
            for command, expected in (("guard status", "strict"), ("guard both --profile primary --allow-direct", "both"),
                                      ("guard strict --profile primary", "strict")):
                with redirect_stdout(io.StringIO()) as output:
                    ctl.dispatch(parser.parse_args(command.split()))
                self.assertEqual(json.loads(output.getvalue())["primary"]["mode"], expected)
