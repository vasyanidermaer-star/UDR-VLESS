"""Network operations cross a private local socket. These tests make no outbound connections."""
import json
import math
from pathlib import Path
import socket
import stat
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from vless import config, diagnostics, profile_control, subscriptions, tool_control as tools, vps


class NetworkToolsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        env = patch.object(config, "BASE", self.root)
        env.start()
        self.addCleanup(env.stop)
        stop = threading.Event()
        worker = threading.Thread(target=tools.serve, args=(stop, self.root), daemon=True)
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(stop.set)
        self.path = self.root / tools.SOCKET
        until = time.monotonic() + 2
        # bind() publishes the path before listen() accepts connections.
        while time.monotonic() < until:
            with socket.socket(socket.AF_UNIX) as ready:
                ready.settimeout(1)
                try:
                    ready.connect(str(self.path))
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(.01)
                    continue
                break
        else:
            self.fail("The network tools controller did not begin accepting connections.")

    def request(self, action, fields, progress=lambda m: None):
        return tools.request(action, fields, progress, runtime=self.root)

    def test_switch_endpoint_is_profile_only_and_requires_a_bound_ticket(self):
        ticket = "d" * 24
        with patch("vless.switch_trial.preview", return_value={"ticket": ticket}) as preview, \
                patch("vless.switch_trial.run", return_value={"mode": "switched"}) as switch:
            for action, fields in (("switch-check", {"profile": "9"}), ("switch-check", {"profile": "1", "role": "main"}),
                                   ("switch-test", {"profile": "1"}), ("switch-test", {"profile": "1", "ticket": "../x"}),
                                   ("switch-test", {"profile": "1", "ticket": ticket, "target": "wan"})):
                with self.assertRaises(ValueError):
                    self.request(action, fields)
            self.assertEqual(self.request("switch-check", {"profile":"1"}), {"ticket":ticket})
            self.assertEqual(self.request("switch-test", {"profile":"1", "ticket":ticket}), {"mode":"switched"})
            preview.assert_called_once_with("1")
            self.assertEqual(switch.call_count, 1)
            self.assertEqual(switch.call_args.args[:2], ("1", ticket))

    def test_doh_uses_only_configured_target(self):
        with patch.object(diagnostics, "doh_test", return_value={"ok": True}) as diag:
            for field in ("host", "name", "target", "ip", "type", "profile"):
                with self.assertRaises(ValueError):
                    self.request("dns-test", {field: "override"})
            diag.assert_not_called()
            self.assertEqual(self.request("dns-test", {}), {"ok": True})
            diag.assert_called_once_with()
            diag.reset_mock()
            target = {"profile": "1", "role": "backup"}
            for invalid in ({}, {"profile": "1"}, dict(target, profile="9"), dict(target, role="wan"),
                            dict(target, name="eth0"), dict(target, ip="1.1.1.1")):
                with self.assertRaises(ValueError):
                    self.request("dns-test-channel", invalid)
            diag.assert_not_called()
            self.assertEqual(self.request("dns-test-channel", target), {"ok": True})
            diag.assert_called_once_with(**target)

    def test_full_system_check_accepts_no_targets_or_paths(self):
        with patch("vless.inspection.panel_report", return_value={"ok":True}) as check:
            with self.assertRaises(ValueError):
                self.request("selftest", {"profile":"primary"})
            self.assertEqual(self.request("selftest", {}), {"ok":True})
            check.assert_called_once_with()

    def test_support_uses_only_fixed_local_checks(self):
        with patch("vless.support.cached", return_value={"schema":1}) as report:
            self.assertEqual(self.request("support", {}), {"schema":1})
            with self.assertRaises(ValueError):
                self.request("support", {"unit":"other"})
        report.assert_called_once_with("support", self.root)

    def test_isolated_socket_with_progress_and_fixed_targets(self):
        def tune(role, progress, profile):
            self.assertEqual((role, profile), ("extra1", "1"))
            progress("MTU 1400")
            progress("MTU 1350")
            return {"recommended": 1350}
        with patch.object(diagnostics, "tune", side_effect=tune):
            out = []
            self.assertEqual(self.request("mtu", dict(profile="1", role="extra1", confirm=True), out.append),
                             {"recommended": 1350})
            self.assertEqual(out, ["MTU 1400", "MTU 1350"])
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertFalse((self.root / profile_control.SOCKET).exists())

    def test_compare_two_vless_channels_over_local_socket_with_fixed_site(self):
        fields = dict(profile="1", role="backup", other="extra1")
        action = "translate-compare"
        with patch.object(tools.probes, "compare_translate", return_value={"ok": True}) as checked:
            for bad in (dict(fields, other="wan"), dict(fields, other="backup"), dict(fields, other=1),
                        dict(fields, other="active"), dict(fields, profile="9"), dict(fields, url="private"),
                        dict(fields, count=20), dict(fields, role="wan"), dict(fields, server="proxy")):
                with self.assertRaises(ValueError):
                    self.request(action, bad)
            checked.assert_not_called()
            self.assertEqual(self.request(action, fields), {"ok": True})
            checked.assert_called_once_with("backup", "extra1", "1")

    def test_reject_unsupported_or_unconfirmed_requests(self):
        pair = dict(profile="primary", role="main")
        for action, fields in (("xray", {}), ("mtu", pair), ("mtu", dict(pair, confirm=1)),
                               ("diagnose", dict(pair, role="wan")), ("ping", dict(pair, profile="9")),
                               ("bulk", {"url": "https://example.com"}), ("translate", dict(pair, count=2)),
                               ("speed", dict(pair, streams=True, mib=16)), ("verify-vps", {"wan": "eth3"}),
                               ("subscription-refresh", {"name": []})):
            with self.assertRaises(ValueError):
                self.request(action, fields)

    def test_both_control_sockets_use_the_same_exclusive_deadline(self):
        start = 4.000000027
        for control, method in ((profile_control, "_apply"), (tools, "execute")):
            for now, allowed in ((start, True), (math.nextafter(start + 5, -math.inf), True),
                                 (start + 5, False), (math.nextafter(start, -math.inf), False)):
                with self.subTest(socket=control.SOCKET, now=now):
                    client, server = socket.socketpair()
                    with (client, server, patch.object(control, "time") as clock,
                          patch.object(control, method, return_value={}) as run):
                        clock.monotonic.return_value = now
                        client.settimeout(2)
                        client.sendall(profile_control._line(dict(action="test", fields={}, created=start)))
                        control._Handler(server, None, None)
                        response = json.loads(client.recv(4096))
                        self.assertEqual(run.call_count, int(allowed))
                        self.assertEqual("error" in response, not allowed)

    def test_controller_rechecks_stale_and_oversized_input(self):
        fields = dict(profile="1", role="main")
        with patch.object(diagnostics, "diagnose") as run:
            for payload in (b"[]\n", b"a" * (profile_control.LIMIT + 1) + b"\n",
                            profile_control._line(dict(action="diagnose", fields=fields, created=time.monotonic() - 10)),
                            profile_control._line(dict(action="diagnose", created=time.monotonic(),
                                                       fields=dict(fields, interface="eth3")))):
                with socket.socket(socket.AF_UNIX) as conn:
                    conn.settimeout(2)
                    conn.connect(str(self.path))
                    conn.sendall(payload)
                    self.assertIn("error", json.loads(conn.recv(4096)))
            run.assert_not_called()

    def test_no_fallback_to_direct_when_controller_is_absent(self):
        with patch.object(subscriptions, "refresh") as download, self.assertRaises(ValueError):
            tools.request("subscription-refresh", {"name": "sample"}, runtime=self.root / "missing")
        download.assert_not_called()

    def test_subscription_check_only_accepts_a_saved_node_and_slot(self):
        fields = {"node": "demo/"+"a"*24, "profile": "primary"}
        with patch.object(subscriptions, "measure", return_value={"status": "ok"}) as probe:
            for bad in (dict(fields, wan="eth3"), dict(fields, url="https://other.invalid"),
                        dict(fields, node=3), dict(fields, profile=["1"])):
                with self.assertRaises(ValueError):
                    self.request("subscription-check", bad)
            probe.assert_not_called()
            self.assertEqual(self.request("subscription-check", fields), {"status": "ok"})
            probe.assert_called_once_with(fields["node"], "primary", self.root)

    def test_subscription_secrets_are_not_echoed(self):
        fields = dict(url="https://feed.example/?token=private", path="tunnel", name="example")
        with patch.object(subscriptions, "set_source", return_value={"secret": "private"}) as download:
            self.assertEqual(self.request("subscription-set", fields), {})
            download.assert_called_once_with("example", fields["url"], "tunnel", self.root)
            download.reset_mock()
            for bad in (dict(fields, compat=True), dict(fields, compat="untrusted"), dict(fields, port=8443),
                        dict(fields, refresh_on_failure=1)):
                with self.assertRaises(ValueError):
                    self.request("subscription-set", bad)
            download.assert_not_called()
            self.assertEqual(self.request("subscription-set", dict(fields, compat="v2rayn")), {})
            download.assert_called_once_with("example", fields["url"], "tunnel", self.root, compat="v2rayn")
        with patch.object(subscriptions, "refresh", side_effect=OSError("private")):
            with self.assertRaises(ValueError) as raised:
                self.request("subscription-refresh", {"name": "example"})
            self.assertNotIn("private", str(raised.exception))

    def test_vps_check_only_uses_known_wan_and_managed_link_format(self):
        config.save(self.root / "config.json",
                    dict(wan="eth3", rail="wgclt1", mark="0x21640000/0x3ffe0000", table=178))
        url = vps.make_link(dict(ip="192.0.2.1", port=443, sni="example.com"),
                            dict(uuid="12345678-1234-1234-1234-123456789abc", public_key="K" * 43,
                                 short_id="0123456789abcdef"))
        with patch.object(vps, "verify_link", return_value=345) as verify:
            for wan, link in (("lo", url), ("eth3", url.replace("192.0.2.1", "example.com")),
                              ("eth3", url.replace("192.0.2.1", "127.0.0.1"))):
                with self.assertRaises(ValueError):
                    self.request("verify-vps", {"wan": wan, "link": link})
            verify.assert_not_called()
            self.assertEqual(self.request("verify-vps", {"wan": "eth3", "link": url}), {"ms": 345})
            verify.assert_called_once_with(self.root, url, "eth3")
