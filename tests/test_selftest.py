import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import config, pbr, selftest

CFG = dict(rail="wgclt1", table=178, mark="0x21660000/0x3ffe0000", wan="eth3")


def rule(tool):
    suffix = "block" if tool == "iptables" else "block6"
    return ("-A FORWARD -m comment --comment " + pbr.firewall_tag(CFG) + "0." + suffix
            + " -m mark --mark " + CFG["mark"] + " -j DROP\n")


class SelfTest(unittest.TestCase):
    @patch.object(pbr, "_run")
    def test_guard_rejects_late_or_inverted_drop(self, read):
        read.return_value = rule("iptables")
        self.assertTrue(selftest.guards(CFG, "iptables", ".block"))
        read.return_value = rule("iptables").replace("--mark", "! --mark")
        self.assertFalse(selftest.guards(CFG, "iptables", ".block"))
        read.return_value = "-A FORWARD -j ACCEPT\n" + rule("iptables")
        self.assertFalse(selftest.guards(CFG, "iptables", ".block"))

    def test_failed_or_stale_route_is_reported_without_creds(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            app = root / "app"
            app.mkdir()
            (app / "VERSION").write_text("1.6.0-rc.5\n")
            primary = root / "config.json"
            config.save(primary, dict(CFG, main="vless://secret-token@private.example"))
            config.save(root / "state.json", dict(generation=primary.stat().st_mtime_ns,
                                                  active="vlmain", stamp=20))
            iplines = lambda tool, *_: rule(tool)
            shell = lambda *args: "Xray 26.11.9 hidden-build-host" if args[-1] == "version" else "active"
            with patch.object(selftest, "command", side_effect=shell), \
                    patch.object(selftest.time, "monotonic", return_value=25), \
                    patch.object(pbr, "detect", return_value=CFG), \
                    patch.object(pbr, "inspect_defaults", return_value=(True, ["vlmain"])) as defaults, \
                    patch.object(pbr, "_run", side_effect=iplines):
                result = selftest.report(root, root)
                self.assertTrue(result["ok"])
                self.assertEqual(result["profiles"]["primary"]["active"], "main")
                defaults.return_value = (False, ["vlmain"])
                self.assertFalse(selftest.report(root, root)["ok"])
                (root / "state.json").unlink()
                self.assertFalse(selftest.report(root, root)["profiles"]["primary"]["monitor"])
        rendered = json.dumps(result)
        for secret in ("secret-token", "private.example", "hidden-build-host", CFG["mark"], CFG["wan"]):
            self.assertNotIn(secret, rendered)
