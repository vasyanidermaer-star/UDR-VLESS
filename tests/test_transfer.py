"""Profile or policy import never replaces router identity or other profiles."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_versions import MAIN, BACKUP, UUID, CFG
from vless import chain, config, profiles, transfer, versions


class TransferXrayTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("XRAY_BIN"), "XRAY_BIN required")
    def test_preflight_rendered_configs_for_primary_and_additional_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve())
            cfg = config.update(MAIN, BACKUP, route=CFG, directory=root)
            config.save(root / profiles.REGISTRY, {"8": dict(cfg, rail="wgclt4", table=180,
                                                              mark="0x21120000", enabled=True)})
            server = transfer.Reviews()
            bundle = transfer.export(root, "primary")
            for i in range(6):
                bundle["channels"].append(dict(link=MAIN.replace(".10:", ".%d:" % (100+i)), mtu=1340+i))
            for slot in ("primary", "8"):
                view = server.preview(root, "session", slot, bundle)
                self.assertTrue(server.apply(root, "session", slot, bundle, view["ticket"], True))
                self.assertEqual(transfer.export(root, slot), bundle)
                self.assertFalse(any(p.name.startswith("tmp") for p in root.iterdir()))


class TransferTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        mock = patch.object(config, "check")
        self.addCleanup(mock.stop)
        self.check = mock.start()
        self.server = transfer.Reviews()
        self.start = config.update(MAIN, BACKUP, route=CFG, directory=self.root)
        self.other = dict(self.start, wan="eth5", rail="wgclt4", table=180, mark="0x21120000", enabled=False)
        config.save(self.root / profiles.REGISTRY, {"8": self.other})
        self.data = transfer.export(self.root, "primary")
        self.data["quality"].update(min_dwell=60, check_rx_min=16384, check_max_age=15, latency_limit_ms=800)
        self.session = "first-session"
        self.path = self.root / "config.json"

    def review(self, target="primary", data=None):
        return self.server.preview(self.root, self.session, target, self.data if data is None else data)

    def commit(self, view, data=None, **options):
        return self.server.apply(self.root, options.get("session", self.session), options.get("target", view["target"]),
                                 self.data if data is None else data, options.get("ticket", view["ticket"]),
                                 options.get("confirm", True))

    def test_only_portable_settings_and_all_eight_channels(self):
        for i in range(6):
            link = MAIN.replace(".10:", ".%d:" % (100+i))
            self.data["channels"].append(dict(link=link, mtu=1340+i))
        view = self.review("8")
        self.assertEqual(len(view["channels"]), 8)
        self.assertNotIn(UUID, json.dumps(view))
        self.assertNotIn("secret", json.dumps(view))
        self.assertNotIn(self.session, str(self.server.items))
        self.assertTrue(self.commit(view))
        self.assertEqual(self.data, transfer.export(self.root, "8"))
        self.assertEqual(versions.current(self.root, "primary"), self.start)
        other = versions.current(self.root, "8")
        for field in ("rail", "wan", "mark", "table", "enabled"):
            self.assertEqual(other[field], self.other[field])
            self.assertNotIn(field, self.data)
        self.assertEqual(len(chain.addresses(other)), 8)
        self.assertNotIn("ip", self.data["channels"][4])
        self.assertFalse(self.commit(self.review("8")))

    def test_unconfigured_primary_single_and_resolution_pinned_to_preview(self):
        config.save(self.path, dict(CFG, main="", backup="", ips=[]))
        self.data["channels"] = [{"link": MAIN.replace("192.0.2.10", "server.example"), "mtu": 1350}]
        with patch.object(config, "resolve", side_effect=["192.0.2.50"]) as lookup:
            view = self.review()
            self.assertEqual(view["previous"], 0)
            self.assertTrue(self.commit(view))
            lookup.assert_called_once_with("server.example")
        entry = versions.current(self.root, "primary")
        self.assertEqual(entry["ips"], ["192.0.2.50"])
        self.assertTrue(entry["single"])
        self.assertFalse((self.root / "previous.json").exists())
        self.assertEqual(config.checks(entry)["min_dwell"], 60)

    def test_policy_commit_is_atomic_and_does_not_change_credentials(self):
        bundle = transfer.export(self.root, "policy")
        self.assertNotIn(UUID, str(bundle))
        bundle["dns"].update(intercept=True, mode="doh")
        bundle["routing"].update(direct_domains="example.com", tunnel_subnets="8.8.8.8/32",
                                 list_urls="https://feed.example/list?private=secret")
        with patch("vless.transfer.shutil.which", return_value="/usr/sbin/ipset"):
            view = self.review("policy", bundle)
            self.assertNotIn("private", str(view))
            self.assertEqual(view["counts"]["direct_domains"], 1)
            self.assertEqual(config.read(self.path), self.start)
            with patch.object(config, "save", wraps=config.save) as save:
                self.assertTrue(self.commit(view, bundle))
                save.assert_called_once()
            self.assertFalse(self.commit(self.review("policy", bundle), bundle))
        after = config.read(self.path)
        self.assertEqual(after.pop("dns")["mode"], "doh")
        self.assertEqual(after.pop("routing")["direct_domains"], "example.com")
        self.assertEqual(after, self.start)
        with patch("vless.transfer.shutil.which", return_value=None), self.assertRaises(ValueError):
            self.review("policy", bundle)

    def test_no_unknown_keys_paths_or_mixed_sections(self):
        channels = self.data["channels"]
        for bundle in (dict(self.data, web="private"), dict(self.data, ips=["1.1.1.1"]),
                       dict(self.data, channels=[dict(channels[0], ip="1.1.1.1")]),
                       dict(self.data, channels=[dict(channels[0], mtu=True)]),
                       dict(self.data, quality=dict(self.data["quality"], wan="eth4")),
                       dict(self.data, quality=dict(self.data["quality"], min_dwell=-1)),
                       dict(self.data, channels=[]), dict(self.data, channels=channels*5),
                       dict(self.data, channels=channels+channels), transfer.export(self.root, "policy")):
            with self.assertRaises(ValueError):
                self.review(data=bundle)
        for target in ("../../web.auth", "1", "policy", 1, None):
            with self.assertRaises(ValueError):
                self.review(target)
        self.assertEqual(config.read(self.path), self.start)
        self.assertFalse(self.server.items)

    def test_review_bound_to_file_target_session_state_and_time(self):
        for options in ({"ticket": "x"*48}, {"target": "8"}, {"session": "other"}, {"confirm": 1},
                        {"data": dict(self.data, format="new")}):
            view = self.review()
            with self.assertRaisesRegex(ValueError, "сеанс"):
                self.commit(view, **options)
        with patch("vless.transfer.time.monotonic", return_value=0):
            view = self.review()
        with patch("vless.transfer.time.monotonic", return_value=301), self.assertRaises(ValueError):
            self.commit(view)
        view = self.review()
        self.assertEqual(config.read(self.path), self.start)
        config.save(self.path, dict(self.start, recover=81))
        with self.assertRaises(ValueError):
            self.commit(view)
        config.save(self.path, self.start)
        with self.assertRaises(ValueError):
            self.commit(view)
        view = self.review()
        with patch.object(transfer.maintenance, "pending", return_value={"id": "test"}), self.assertRaises(ValueError):
            self.commit(view)
        self.assertEqual(config.read(self.path), self.start)

    def test_failed_xray_and_race_during_final_check(self):
        self.check.side_effect = ValueError("config check")
        with self.assertRaises(ValueError):
            self.review()
        self.check.side_effect = None
        view = self.review()
        self.check.side_effect = lambda *a: config.save(self.path, dict(self.start, recover=77))
        with self.assertRaises(ValueError):
            self.commit(view)
        self.assertEqual(config.read(self.path), dict(self.start, recover=77))

    def test_adaptive_checks_in_history_including_defaults_and_legacy(self):
        self.commit(self.review())
        current, previous = [r for r in versions.listing(self.root) if r["profile"] == "primary"]
        versions.restore("primary", previous["version"], current["version"], self.root)
        self.assertEqual(config.read(self.path), self.start)
        self.commit(self.review())
        history = config.read(self.root / versions.FILE)
        del history["primary"][0]["adaptive"]
        config.save(self.root / versions.FILE, history)
        current, previous = [r for r in versions.listing(self.root) if r["profile"] == "primary"]
        versions.restore("primary", previous["version"], current["version"], self.root)
        self.assertEqual(config.read(self.path)["check_rx_min"], 16384)
