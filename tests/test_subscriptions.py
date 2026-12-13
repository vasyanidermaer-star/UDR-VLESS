import base64
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from vless import config, profiles, subscriptions, versions, vps


MAIN = "vless://12345678-1234-1234-1234-123456789abc@main.example:443?security=tls#"
BACKUP = "vless://12345678-1234-1234-1234-123456789abc@backup.example:443?security=tls#"
FEED = "https://feed.example/sub?token=test-token"
RAW = (MAIN + "🇳🇱 Amsterdam\n" + BACKUP + "🇩🇪 Berlin\n").encode()


class ReplacementTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.stop = threading.Event()
        self.rules = dict(rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan="eth3")
        self.ips = {"main.example": "1.1.1.1", "backup.example": "8.8.8.8",
                    "fast.example": "9.9.9.9", "slow.example": "8.8.4.4",
                    "same.example": "8.8.8.8", "inside.example": "192.168.1.1"}
        for patcher in (patch.object(config, "check"), patch.object(config, "resolve", side_effect=self.ips.get),
                        patch.object(subscriptions.routelists, "resolve_public", side_effect=self.ips.get)):
            patcher.start()
            self.addCleanup(patcher.stop)
        config.update(route=self.rules, directory=self.root)
        self.setup_source(RAW)
        selectors = ["demo/" + key for key in self.record["nodes"]]
        subscriptions.apply(*selectors, follow=True, directory=self.root)
        self.initial = versions.current(self.root, "primary")

    def setup_source(self, raw, feed=FEED):
        nodes, _ = subscriptions.parse(raw)
        self.record = dict(nodes=nodes, updated=100, url=feed, path="auto", skipped=0)
        config.save(self.root / subscriptions.REGISTRY, {"demo": self.record})

    def test_single_subscription_and_follow(self):
        selector = "demo/" + next(iter(self.record["nodes"]))
        with self.assertRaises(ValueError):
            subscriptions.apply(selector, "", single=True, follow=True, directory=self.root)
        config.save(self.root / "config.json", self.rules)
        subscriptions.apply(selector, "", single=True, follow=True, directory=self.root)
        self.assertEqual(set(versions.current(self.root, "primary")["follow"]), {"main"})
        self.changed()
        with patch.object(vps, "verify_link", return_value=123) as verify:
            subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertTrue(verify.called)
        entry = versions.current(self.root, "primary")
        self.assertTrue(entry["single"])
        self.assertFalse(entry["backup"])
        self.assertEqual(len(entry["ips"]), 1)
        self.assertNotIn("main.example", entry["main"])

    def changed(self, feed=FEED):
        lines = [BACKUP + "DE Berlin", MAIN.replace("main.", "slow.") + "Netherlands",
                 MAIN.replace("main.", "fast.") + "NL Rotterdam",
                 MAIN.replace("main.", "inside.") + "NL local",
                 MAIN.replace("main.", "same.") + "NL conflicts",
                 MAIN.replace("tls", "none") + "NL downgrade"]
        self.setup_source("\n".join(lines).encode(), feed)

    @patch.object(vps, "verify_link", side_effect=[850, 360])
    def test_disappearing_node_uses_best_verified_same_country(self, verify):
        self.changed()
        subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertEqual(verify.call_count, 2)
        selected = versions.current(self.root, "primary")
        self.assertIn("fast.example", selected["main"])
        self.assertEqual(selected["backup"], self.initial["backup"])
        self.assertEqual(selected["ips"], ["9.9.9.9", "8.8.8.8"])
        self.assertEqual(selected["rail"], self.initial["rail"])
        self.assertNotIn("test-token", repr(selected))
        subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertEqual(verify.call_count, 2)
        self.assertEqual(len(versions.listing(self.root)), 2)

    @patch.object(vps, "verify_link", side_effect=ValueError("TLS"))
    def test_source_change_bad_verification_and_backoff_preserve_pair(self, verify):
        self.changed(FEED + "2")
        subscriptions.reconcile_followed(self.root, self.stop, {})
        verify.assert_not_called()
        self.changed()
        attempts = {}
        subscriptions.reconcile_followed(self.root, self.stop, attempts)
        subscriptions.reconcile_followed(self.root, self.stop, attempts)
        self.assertEqual(verify.call_count, 2)
        self.assertEqual(versions.current(self.root, "primary"), self.initial)

    @patch.object(vps, "verify_link", return_value=200)
    def test_secondary_only_and_manual_edits_cancel_following(self, verify):
        config.save(self.root / profiles.REGISTRY, {"1": dict(self.initial, enabled=True, rail="wgclt4")})
        subscriptions.stop_following("primary", self.root)
        self.changed()
        subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertEqual(versions.current(self.root, "primary")["main"], self.initial["main"])
        self.assertNotEqual(versions.current(self.root, "1")["main"], self.initial["main"])
        self.assertEqual(verify.call_count, 2)
        self.assertNotIn("follow", versions.current(self.root, "primary"))

    def test_country_label_priority_and_boundaries(self):
        for label, expected in (("DE-1", "DE"), ("Server NLish", None), ("Нидерланды 03", "NL"),
                                ("Canada 🇳🇱", "NL"), ("United Kingdom", "GB"), ("PLATFORM", None)):
            self.assertEqual(subscriptions.country_for(label), expected)


class SubscriptionTest(unittest.TestCase):
    def test_base64_and_plain_lists_have_stable_selections(self):
        extra = (MAIN + "duplicate\nss://ignored\n").encode()
        nodes, skipped = subscriptions.parse(RAW + extra)
        encoded = base64.urlsafe_b64encode(RAW).rstrip(b"=")
        decoded, ignored = subscriptions.parse(encoded)
        self.assertEqual(nodes, decoded)
        self.assertEqual(skipped, 1)
        self.assertEqual(ignored, 0)
        self.assertEqual([row["country"] for row in nodes.values()], ["NL", "DE"])
        renamed, _ = subscriptions.parse((MAIN + "other label").encode())
        self.assertEqual(next(iter(nodes)), next(iter(renamed)))

    def test_rejects_empty_or_oversized_subscriptions(self):
        for raw in (b"", b"not a feed", b"a" * (subscriptions.MAX_BYTES + 1)):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                subscriptions.parse(raw)

    def test_redacted_inventory_selection_and_failed_refresh(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            path = directory / subscriptions.REGISTRY
            with patch.object(subscriptions.config, "status", return_value={"active": "vlmain"}), \
                    patch.object(subscriptions, "fetch", return_value=RAW) as fetch:
                self.assertEqual(subscriptions.set_source("example", FEED, "auto", directory)["nodes"], 2)
                fetch.assert_called_once_with(FEED, "vlmain", "auto")
                original = path.read_bytes()
                visible = subscriptions.list_nodes("example", directory=directory)["example"]["nodes"]
                self.assertEqual(len(subscriptions.list_nodes("example", "NL", directory)["example"]["nodes"]), 1)
                self.assertNotIn("test-token", repr(visible))
                self.assertTrue(all("url" not in row for row in visible))
                selectors = ["example/" + row["id"] for row in visible]
                self.assertEqual(subscriptions.pair(*selectors, directory),
                                 tuple(RAW.decode().splitlines()))
                fetch.return_value = b"unexpected body"
                with self.assertRaises(ValueError):
                    subscriptions.refresh("example", directory)
                self.assertEqual(path.read_bytes(), original)
                subscriptions.remove("example", directory)
                self.assertEqual(subscriptions.list_nodes(directory=directory), {})

    @patch.object(subscriptions.routelists, "resolve_public", return_value="8.8.8.8")
    @patch.object(subscriptions, "_curl", side_effect=[None, RAW])
    def test_tunnel_then_direct_without_url_in_arguments(self, curl, resolve):
        self.assertEqual(subscriptions.fetch(FEED, "vlmain", "auto"), RAW)
        resolve.assert_called_once_with("feed.example")
        for command, url in [call.args for call in curl.call_args_list]:
            self.assertEqual(url, FEED)
            self.assertNotIn(FEED, command)
            self.assertIn("feed.example:443:8.8.8.8", command)
            self.assertNotIn("-L", command)
        self.assertIn("if!vlmain", curl.call_args_list[0].args[0])
        self.assertNotIn("--interface", curl.call_args_list[1].args[0])

    @patch.object(subscriptions.routelists, "resolve_public", return_value="8.8.8.8")
    @patch.object(subscriptions, "_curl", return_value=None)
    def test_tunnel_only_does_not_fall_back_to_wan(self, curl, resolve):
        with self.assertRaises(ValueError):
            subscriptions.fetch(FEED, "vlmain", "tunnel")
        curl.assert_called_once()

    @patch.object(subscriptions.routelists, "resolve_public")
    def test_nonpublic_or_unsafe_urls_rejected_before_fetch(self, resolve):
        for url in ("http://feed.example", "https://192.168.0.1/feed", "https://feed.example/\"unsafe"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                subscriptions.fetch(url, None, "direct")
        resolve.assert_not_called()
