from pathlib import Path
import gzip
import json
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import app_restore, config, tool_control, wan_geo, wan_guard, wan_panel, wan_policy


class WanPanelTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base, self.run = Path(temp.name), Path(temp.name) / "run"
        self.run.mkdir()
        config.save(self.base / "config.json", dict(wan="wan1", ips=["1.1.1.1","1.1.1.2"]))
        config.save(self.run / "state.json", dict(active="vlmain", pbr_ok=True))
        self.ports = [135]
        self.cfg = dict(wan_policy.DEFAULTS, rate=8, closed=[23,135], closed_hours=720, rate_hours=168)
        self.open = dict(operation="", action="edit", policy=None, expected="")
        for mock in (patch.object(wan_policy, "closed", side_effect=lambda cfg,wan:self.ports if cfg["closed"] else []),
                     patch.object(wan_policy, "peers", return_value=[]), patch.object(wan_guard,"_reconcile")):
            mock.start()
            self.addCleanup(mock.stop)
        self.addCleanup(setattr,wan_panel,"_review",None)

    def call(self, data):
        tool_control.validate("wan-policy",data)
        return wan_panel.execute(data, self.base, self.run)

    def preview(self, op="set", cfg=None):
        value = self.call(self.open)
        request = dict(action="preview", operation=op, policy=(cfg or self.cfg) if op=="set" else None,
                       expected=value["expected"])
        report = self.call(request)
        return report, dict(request, action="apply", expected=report["expected"])

    def test_separate_intervals_and_old_format(self):
        for key, bad in [("closed_hours",721),("rate_hours",169),("closed_hours",False),("rate_hours",0),
                         ("geo_tunnels",True),("geo_tunnels",1),("closed_hours",3.0)]:
            with self.assertRaises(ValueError):
                wan_policy.validate(dict(self.cfg, **{key:bad}))
        old = wan_policy.validate(dict(wan_policy.BASE, hours=12, rate=10))
        self.assertEqual(wan_policy.modern(old), dict(wan_policy.DEFAULTS, closed_hours=12, rate_hours=12, rate=10))
        self.assertEqual(self.call(self.open)["recommended"], [135])
        report, req = self.preview()
        self.assertEqual(report["skipped"], [23])
        self.assertIsNone(wan_policy.settings(self.base))
        with self.assertRaises(ValueError):
            self.call(dict(req, policy=dict(self.cfg,rate=4)))
        self.assertTrue(self.call(req)["applied"])
        with self.assertRaises(ValueError):
            self.call(req)
        self.assertEqual(wan_policy.settings(self.base)["policy"],self.cfg)
        with self.assertRaises(ValueError):
            app_restore.compatible(self.base,"1.6.0-rc.72")
        self.call(self.preview("off")[1])
        self.assertIsNone(wan_policy.settings(self.base))

    def test_no_stale_review_if_ports_wan_or_rules_change(self):
        report, req = self.preview()
        self.ports=[23]
        with self.assertRaises(ValueError):
            self.call(req)
        _, req = self.preview()
        config.save(self.base / "config.json", dict(wan="wan2"))
        with self.assertRaises(ValueError):
            self.call(req)
        _, req = self.preview()
        with patch.object(wan_panel.time,"monotonic",return_value=time.monotonic()+301), self.assertRaises(ValueError):
            self.call(req)
        self.assertIsNone(wan_policy.settings(self.base))

    def test_tunnel_lookup_uses_one_fixed_download_and_local_matching(self):
        with patch.object(wan_geo.routelists,"fetch",return_value=b"fixture") as fetch, \
                patch.object(wan_geo,"match",return_value=["de","fr"]) as match:
            a = wan_geo.derive(self.base,self.run)
            self.assertEqual(wan_geo.derive(self.base,self.run),a)
            fetch.assert_called_once_with(wan_geo.URL, "vlmain", "tunnel")
            self.assertEqual(match.call_args.args[1], [16843009,16843010])
        self.assertNotIn("1.1.1.",json.dumps(a))
        config.save(self.run / "state.json",dict(active="eth0",pbr_ok=True))
        with patch.object(wan_geo.routelists,"fetch") as fetch,self.assertRaises(ValueError):
            wan_geo.derive(self.base,self.run,force=True)
        fetch.assert_not_called()
        for data in [b"bad", gzip.compress(b"1\t12\tUS\n10\t30\tDE\n"),
                     gzip.compress(b"1\t3\tUK\n"), gzip.compress(b"f"*300)]:
            with self.assertRaises(ValueError):
                wan_geo.match(data,[2])

    def test_review_approved_countries_and_drop_stale_expansion(self):
        cfg=dict(self.cfg,countries=["de"],ports=[8443],geo_tunnels=True)
        def fetch(runtime,countries):
            return wan_policy._checked(countries,["11.0.%d.0/24"%i for i in range(53)],int(time.time()))
        with patch.object(wan_geo.routelists,"fetch",return_value=b"fixture"), \
                patch.object(wan_geo,"match",return_value=["fr"]), \
                patch.object(wan_policy,"fetch_geo",side_effect=fetch) as loader:
            result, req=self.preview(cfg=cfg)
            self.assertEqual(result["added"], ["fr"])
            self.assertEqual(loader.call_count,2)
            loader.reset_mock()
            self.call(req)
            loader.assert_not_called()
            self.call(self.preview("geo")[1])
        old=wan_policy.settings(self.base)
        self.assertEqual(wan_guard._effective(self.base,old)["countries"],["de","fr"])
        self.assertTrue(wan_policy.load_geo(self.base,["de"]))
        config.save(self.base / "config.json",dict(wan="wan1",ips=["8.8.8.8"]))
        self.assertTrue(wan_guard.tick(self.base,self.run,{}))
        self.assertEqual(wan_guard._effective(self.base,old)["countries"],["de"])
        self.assertEqual(wan_guard._reconcile.call_args.args[-1]["countries"],["de"])
