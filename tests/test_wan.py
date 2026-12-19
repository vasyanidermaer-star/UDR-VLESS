"""Safety invariants of the separately consented emergency forwarding route."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import backup, config, monitor, pbr, reports, upgrade, versions, wan


ROUTE = dict(rail="wgclt1", mark="0x21640000/0x3ffe0000", table=178, wan="wan0")
PAIR = dict(ROUTE, main="vless://main-test", backup="vless://backup-test", recover=30)


class EmergencyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.path = self.base / "config.json"
        config.save(self.path, PAIR)
        self.generation = self.path.stat().st_mtime_ns
        self.args = (PAIR, "primary", config.NAMES, self.base, self.generation)
        self.grant = dict(profile="primary", current=wan.signature(PAIR), allowed=True, confirm_direct=True)

    def grant_access(self):
        with patch.object(pbr, "detect", return_value=ROUTE), patch("shutil.which", return_value="/usr/sbin/ipset"), \
                patch.object(wan, "gateway", return_value="192.0.2.1"):
            wan.configure(self.grant, self.base)

    def test_default_and_reject_implicit_acknowledgement(self):
        self.assertIsNone(wan.activate(*self.args))
        self.assertFalse(wan.listing(self.base, self.base)["primary"]["allowed"])
        self.assertNotIn(wan.FILE, backup.PORTABLE_STATE)
        self.assertIn(wan.FILE, upgrade.CRITICAL)
        for override in (dict(profile="0"), dict(profile=False), dict(allowed=1), dict(confirm_direct=1),
                         dict(confirm_direct=False), dict(current="a"*64), dict(device="eth0")):
            with self.assertRaises(ValueError):
                wan.configure(dict(self.grant, **override), self.base)
        self.assertFalse((self.base / wan.FILE).exists())

    def test_grant_invalidated_by_replacement_and_stale_generation(self):
        self.grant_access()
        self.assertTrue(wan.listing(self.base, self.base)["primary"]["allowed"])
        self.assertEqual((self.base / wan.FILE).stat().st_mode & 0o777, 0o600)
        self.assertNotIn("vless:", (self.base / wan.FILE).read_text())
        self.assertIsNone(wan.activate(PAIR, "primary", config.NAMES, self.base, self.generation - 1))
        self.assertIsNone(wan.activate(dict(PAIR, wan="eth0"), *self.args[1:]))
        self.assertIsNone(wan.activate(dict(PAIR, backup="changed"), *self.args[1:]))
        swapped = dict(PAIR, main=PAIR["backup"], backup=PAIR["main"])
        versions.remember(self.base, "primary", PAIR, swapped)
        self.assertTrue(wan.records(self.base))
        versions.remember(self.base, "primary", swapped, dict(PAIR, main="changed"))
        self.assertFalse(wan.records(self.base))
        self.assertIsNone(wan.activate(*self.args))

    def test_disable_revokes_and_unknown_entries_are_invalid(self):
        self.grant_access()
        with patch.object(wan, "revoke") as revoke:
            wan.configure(dict(self.grant, allowed=False, confirm_direct=False), self.base)
            revoke.assert_called_once_with(PAIR)
        for malformed in ([], {"1": True}, {"primary": "abc"}, {"9": "a" * 64}):
            config.save(self.base / wan.FILE, malformed)
            with self.assertRaises(ValueError):
                wan.activate(*self.args)

    def test_requires_three_real_failures_on_each_channel_and_no_trial(self):
        windows = {key: monitor.ProbeWindow() for key in config.NAMES}
        latency = dict.fromkeys(windows)
        for i in range(3):
            for window in windows.values():
                self.assertFalse(wan.eligible(PAIR, windows, latency, 3))
                window.observe(i, None, ["tcp_connect"])
        self.assertTrue(wan.eligible(PAIR, windows, latency, 3, now=2))
        self.assertFalse(wan.eligible(PAIR, windows, latency, 3, trial=True, now=2))
        self.assertFalse(wan.eligible(dict(PAIR, enabled=False), windows, latency, 3, now=2))
        self.assertFalse(wan.eligible(PAIR, windows, dict(latency, vlbackup=380), 3, now=2))
        self.assertFalse(wan.eligible(PAIR, windows, latency, 3, now=60))
        self.assertFalse(wan.eligible(PAIR, windows, latency, 3, now=1))
        for error in ("tls_certificate", "tunnel_setup", "tun_socket", "probe_unknown"):
            windows["vlmain"].observe(3, None, [error])
            self.assertFalse(wan.eligible(PAIR, windows, latency, 3, now=3))
        windows["vlmain"].observe(4, 400, [])
        self.assertFalse(wan.eligible(PAIR, windows, latency, 3, now=4))

    def test_no_permission_before_successful_fib_check(self):
        self.grant_access()
        with patch.object(pbr, "detect", return_value=ROUTE), patch.object(wan, "_owned", return_value=False), \
                patch.object(wan, "gateway", return_value="192.0.2.1"), patch.object(wan, "_protect") as protect, \
                patch.object(pbr, "_run") as run, patch.object(pbr, "reconcile_wan") as reconcile, \
                patch.object(pbr, "effective_route", return_value=False) as effective:
            with self.assertRaises(RuntimeError):
                wan.activate(*self.args)
            protect.assert_called_once_with(PAIR, True)
            reconcile.assert_called_once()
            self.assertEqual(len(run.call_args_list), 1)
            self.assertEqual(run.call_args.args[1], "create")
            effective.return_value = True
            until = wan.activate(*self.args)
            for net in wan.RANGES:
                run.assert_any_call("ipset", "add", pbr.lease_name(PAIR), net, "timeout", str(wan.LEASE), "-exist")
            self.assertTrue(wan.leased(dict(wan_until=until, pbr_ok=True)))
            self.assertFalse(wan.leased(dict(wan_until=until, pbr_ok=True, active="vlmain")))
            self.assertFalse(wan.leased(dict(wan_until=time.monotonic() - 1, pbr_ok=True)))

    def test_does_not_flush_foreign_ipsets(self):
        name = pbr.lease_name(PAIR)
        header = "create " + name + " hash:net family inet hashsize 1024 maxelem 4 timeout 20\n"
        for invalid in ("create " + name + " hash:ip\n", header + "add " + name + " 0.0.0.0/1 timeout 0\n",
                        header + "add " + name + " 10.0.0.0/8 timeout 1\n"):
            with patch("shutil.which", return_value="/usr/sbin/ipset"), \
                    patch.object(pbr, "_run", side_effect=[name, invalid]) as run, self.assertRaises(RuntimeError):
                wan.revoke(PAIR)
            self.assertEqual(run.call_count, 2)

    def test_gateway_and_route_must_match(self):
        gateway = dict(dst="default", table=201, dev="wan0", gateway="192.0.2.1")
        with patch.object(pbr, "_run", return_value=json.dumps([gateway])) as run:
            self.assertEqual(wan.gateway(ROUTE), "192.0.2.1")
            for changes in (dict(dev="vlmain"), dict(nexthops=[{}]), dict(table=178), dict(gateway="127.0.0.1")):
                run.return_value = json.dumps([dict(gateway, **changes)])
                with self.assertRaises(RuntimeError):
                    wan.gateway(ROUTE)
            run.return_value = json.dumps([dict(gateway, table=178, metric=4, protocol=199)])
            self.assertTrue(pbr.effective_route(ROUTE, pbr.WAN, "192.0.2.1"))
            self.assertFalse(pbr.effective_route(ROUTE, pbr.WAN, "192.0.2.2"))

    def test_ordinary_reconcile_removes_only_owned_wan_route(self):
        raw = ("default via 192.0.2.1 dev wan0 proto 199 metric 4 onlink\n"
               "blackhole default proto 196 metric 6\ndefault dev wgclt1 metric 37")
        with patch.object(pbr, "_run", return_value=raw) as run:
            pbr._routes(ROUTE, None)
            self.assertEqual(run.call_count, 2)
            self.assertIn("del", run.call_args.args)
            run.return_value = raw.replace("199", "197")
            with self.assertRaises(RuntimeError):
                pbr._routes(ROUTE, None)
            self.assertEqual(run.call_count, 3)
        rules = pbr.firewall_rules(ROUTE, pbr.WAN)
        self.assertIn("! --match-set", rules[0][-1][-1][1])
        self.assertTrue(all(rule.endswith("-j DROP") for row in rules[:2] for _, rule in row[-1]))

    def test_wan_counts_as_vless_downtime_with_older_reports(self):
        _, data = reports._combine([{"profiles": {"primary": dict(main=2)}},
                                    {"profiles": {"primary": dict(wan=1, blocked=1)}}])
        self.assertEqual(data["primary"]["up_pct"], 50)
