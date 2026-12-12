import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import subscriptions


MAIN = "vless://12345678-1234-1234-1234-123456789abc@main.example:443?security=tls#"
BACKUP = "vless://12345678-1234-1234-1234-123456789abc@backup.example:443?security=tls#"
FEED = "https://feed.example/sub?token=test-token"
RAW = (MAIN + "🇳🇱 Amsterdam\n" + BACKUP + "🇩🇪 Berlin\n").encode()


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
