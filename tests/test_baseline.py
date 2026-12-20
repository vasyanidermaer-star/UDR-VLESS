import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import baseline as reference, config, panel_checks as checks, pbr, reports, router_reconnect, tool_control


class Drift(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = dict(table=179, mark="0x1", wan="wan0", rail="wgclt1", main="vless://private-value",
                        routing=dict(extra_subnets="10.8.0.0/24"))
        config.save(self.root / "config.json", self.cfg)
        self.name = "vlmain"
        self.other = ""
        self.own = ""
        self.file = self.root / reference.FILE
        ctx = patch.object(pbr, "_run", side_effect=self.read)
        ctx.start()
        self.addCleanup(ctx.stop)

    def read(self, *args):
        if "rule" in args:
            return "50: from all fwmark 0x1 lookup 179.wgclt1\n"
        if "route" in args:
            return "default dev " + self.name + " proto 196 metric 5\n" + self.other
        return ('-A FORWARD -m comment --comment "udr-vless.179.0x1.7.v4" -o ' + self.name
                + ' -j ACCEPT\n' + self.own)

    def view(self, *, save=False, ok=True, show=False):
        result = dict(ok=ok, services={"udr-vless": {"state":"active"}}, boot=dict(cli="installed"))
        reference.compare(self.root, {"sha256":"d"*64}, result, dict(ok=ok, profiles={"primary":{"ok":ok}}),
                          save=save, show=show)
        return result

    def test_hashes_only_do_not_trust_incomplete_checks_or_normal_failover(self):
        self.assertNotIn("baseline", self.view())
        self.assertEqual(set(self.view(show=True)["fingerprints"]), set(reference.SECTIONS))
        self.assertFalse(self.file.exists())
        self.assertTrue(self.view(save=True)["ok"])
        content = self.file.read_bytes()
        for value in (b"private", b"vless://", b"10.8", b"wgclt", b"FORWARD", b"wan0"):
            self.assertNotIn(value, content)
        self.name = "vlbackup"
        self.assertTrue(self.view()["ok"])
        self.assertEqual(reference.normalized("udr-vless.179.0x1.21.accept --set-mss 1360"),
                         reference.normalized("udr-vless.179.0x1.0.accept --set-mss 1250"))
        self.other = "default dev wgclt1 metric 37\n"
        self.own = "-A UVR4G -j DROP\n"
        row = self.view()
        self.assertFalse(row["ok"])
        self.assertEqual(row["baseline"]["application"], ["firewall"])
        self.assertEqual(row["baseline"]["unifi"], ["foreign_routes"])
        with self.assertRaises(ValueError):
            self.view(save=True, ok=False)
        self.assertEqual(self.file.read_bytes(), content)
        self.assertTrue(self.view(save=True)["ok"])
        self.assertFalse(self.view(ok=False)["ok"])
        self.file.write_text('{"schema":"bad","secret":"never-echo"}')
        broken = self.view()
        self.assertEqual(broken["baseline"], {"error":True})
        self.assertFalse(broken["ok"])
        self.assertNotIn("never-echo", json.dumps(broken))

    def test_cannot_save_if_kernel_tables_missing(self):
        with patch.object(pbr, "_run", return_value=""), self.assertRaises(ValueError):
            self.view(save=True)
        self.assertFalse(self.file.exists())

    def test_only_exact_read_only_actions(self):
        for action in checks.CHECKS:
            tool_control.validate(action, {})
            with self.assertRaises(ValueError):
                tool_control.validate(action, {"target":"bad"})
        for bad in ("dedup", "save", "baseline", "repair"):
            with self.assertRaises(ValueError):
                tool_control.validate(bad, {})

    def test_guard_does_not_count_an_emergency_wan_as_protected(self):
        row = dict.fromkeys(("enabled","binding","guard_ipv4","guard_ipv6","blackhole",
                             "monitor","selected_route","effective_route"), True)
        with patch.object(checks.selftest, "report", return_value={"profiles":{"primary":row}}):
            self.assertTrue(checks.run("guard-check",self.root,self.root)["ok"])
            row["emergency_wan"] = True
            self.assertFalse(checks.run("guard-check",self.root,self.root)["ok"])
            row["emergency_wan"] = False
            for mode in ("ipv4", "ipv6", "both"):
                row["native_mode"] = mode
                result = checks.run("guard-check", self.root, self.root)
                self.assertFalse(result["ok"])
                report = result["profiles"]["primary"]
                self.assertEqual(report["native_mode"], mode)
                self.assertEqual(report["checks"]["guard_ipv4"], mode == "ipv6")
                self.assertEqual(report["checks"]["guard_ipv6"], mode == "ipv4")
            row.pop("native_mode")
            row["duplicates"] = {"forward":2}
            self.assertFalse(checks.run("guard-check",self.root,self.root)["ok"])

    def test_router_and_vpn_checks_do_not_export_flow_data(self):
        def run(action):
            return checks.run(action, self.root, self.root)
        with patch.object(router_reconnect, "_path", return_value=("off",None)):
            self.assertTrue(run("self-check")["disabled"])
        with patch.object(router_reconnect, "_path", return_value=("on",(1,"private",[1],{},{"mark":"primary"},{}))):
            self.assertFalse(run("self-check")["ok"])
            self.assertNotIn("private", json.dumps(run("self-check")))
        def routes(cfg,policy,returns):
            returns["10.8.0.0/24"]="tlprt8"
            return [],[],[],[]
        with patch.object(checks.routing,"local_routes",side_effect=routes), \
                patch.object(reports, "vpn_check",return_value={"vpn_subnets":True}), \
                patch.object(pbr,"detect",return_value=pbr._validate(self.cfg)), \
                patch.object(checks.return_routes,"_snapshot",return_value=[]) as live:
            self.assertFalse(run("subnets-check")["ok"])
            live.return_value=[(checks.ipaddress.IPv4Network("10.8.0.0/24"), {"dev":"tlprt8"})]
            data = run("subnets-check")
            self.assertTrue(data["ok"])
            self.assertNotIn("10.8.",json.dumps(data))
