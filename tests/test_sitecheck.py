"""WAN comparisons require explicit consent and a pinned public HTTPS target."""
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import config, routecheck, sitecheck


class Site(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        file = self.root / "config.json"
        config.save(file, dict(rail="wgclt1", mark="0x1", wan="eth0", table=180, main="a", backup="b",
                               ips=["1.1.1.1", "8.8.8.8"]))
        self.state = dict(pbr_ok=True, kill_switch=True, stamp=time.monotonic(), active="vlmain",
                          pids={"vlmain": 42}, latency={"vlmain": 125}, generation=file.stat().st_mtime_ns)
        config.save(self.root / "state.json", self.state)

    def test_domain_only_and_consent(self):
        for name in ("local", "192.168.0.1", "127.1", "bad.invalid", "host.Local", "name.test:443",
                     "host.test/x", "name.example\r\nx-header: y", "https://example.com", None):
            with self.assertRaises(ValueError):
                sitecheck.validate(name, True)
        for flag in (1, "true", None, False):
            with self.assertRaises(ValueError):
                sitecheck.validate("example.com", flag)
        with self.assertRaises(ValueError):
            routecheck._run_request(dict(kind="compare", args=dict(domain="example.com",direct=True,port=80)),
                                    self.root, self.root)

    def test_no_requests_to_private_endpoint_or_expired_profile(self):
        with patch.object(sitecheck, "request") as fetch, patch.object(routecheck, "resolve") as resolve:
            for answer in ([], ["192.168.0.1"], ["1.1.1.1"], ["8.8.4.4", "169.254.169.254"], ["127.0.0.1"]):
                resolve.return_value = answer
                with self.assertRaises(ValueError):
                    sitecheck.compare("example.com", True, self.root, self.root)
            resolve.return_value = ["8.8.4.4"]
            for delta in (dict(stamp=time.monotonic()-60), dict(kill_switch=False), dict(generation=0),
                          dict(active="wan"), dict(pids={}), dict(wan_until=1), dict(pbr_ok=False)):
                config.save(self.root / "state.json", dict(self.state, **delta))
                with self.assertRaises(ValueError):
                    sitecheck.compare("example.com", True, self.root, self.root)
            fetch.assert_not_called()

    def test_resolve_once_and_ignore_a_changed_tunnel(self):
        with patch.object(sitecheck, "request", return_value={"status":200}) as fetch, \
                patch.object(routecheck, "resolve", return_value=["8.8.4.4","9.9.9.9"]) as resolve, \
                patch.object(sitecheck.wantrace, "_route_uses_wan", return_value=True):
            result = sitecheck.compare("Example.COM", True, self.root, self.root)
            resolve.assert_called_once_with("example.com.")
            self.assertEqual(result["wan"]["status"], 200)
            self.assertEqual({call.args[2] for call in fetch.call_args_list}, {"eth0","vlmain"})
            self.assertEqual({call.args[1] for call in fetch.call_args_list}, {"8.8.4.4"})
            actual = sitecheck.context(self.root, self.root)
            with patch.object(sitecheck, "context", side_effect=[actual,actual,("changed",)]):
                with self.assertRaisesRegex(ValueError, "маршрут"):
                    sitecheck.compare("example.com", True, self.root, self.root)
