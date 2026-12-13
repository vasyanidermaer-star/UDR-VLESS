import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import link_review, profiles


UID = "11111111-2222-3333-4444-555555555555"
BASE = f"vless://{UID}@edge.test:443?"
LINK = BASE + "type=grpc&security=reality&sni=secret.test&serviceName=private&sid=1234&pbk=" + "a" * 43 + "#label"
TLS = BASE + "type=ws&security=tls&path=%252Ftoken"


class TestReview(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.primary = self.base / "config.json"
        self.primary.write_text(json.dumps(dict(main=LINK, backup=TLS.replace("edge.", "second."))))
        self.registry = self.base / profiles.REGISTRY
        self.registry.write_text(json.dumps({"1": dict(main=TLS, backup=LINK.replace("edge.", "spare."),
            standbys=[dict(link=TLS.replace("edge.", "third."), ip="192.0.2.3", mtu=1400)])}))

    def preview(self, link, role="main", profile="primary"):
        paths = lambda: {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.base.iterdir()}
        before = paths()
        with patch("socket.getaddrinfo", side_effect=AssertionError), patch("socket.socket", side_effect=AssertionError):
            result = link_review.preview(self.base, dict(link=link, role=role, profile=profile))
        self.assertEqual(before, paths())
        for secret in (UID, "label", "1234", "secret", "private", "a" * 43, "token", "vless://"):
            self.assertNotIn(secret, json.dumps(result))
        return result

    def test_compare_without_revealing_keys_or_paths(self):
        same = self.preview(LINK + "-other")
        self.assertEqual(same["changed"], [])
        self.assertEqual(same["draft"], same["current"])
        for old, new, group in ((UID, "f" * 32, "credentials"), ("1234", "00", "credentials"),
                                ("secret.test", "new.test", "handshake"), ("private", "other", "transport")):
            self.assertEqual(self.preview(LINK.replace(old, new))["changed"], [group])
        view = self.preview(TLS.replace("edge.", "second."))
        self.assertTrue(view["duplicate"])
        self.assertEqual(view["draft"], dict(host="second.test", port=443, type="ws", security="tls",
                                             flow="", encrypted=False))
        self.assertEqual(set(view["changed"]), {"credentials", "transport", "handshake"})
        self.assertFalse(self.preview(TLS)["duplicate"])

    def test_primary_backup_numbered_and_standby(self):
        for slot, role, host in (("primary", "backup", "second.test"), ("1", "extra1", "third.test"),
                                 ("1", "backup", "spare.test"), ("1", "main", "edge.test")):
            self.assertEqual(self.preview(TLS, role, slot)["current"]["host"], host)
        self.assertIsNone(self.preview(TLS, "new", "1")["current"])
        self.assertIsNone(self.preview(TLS, "main", "8")["current"])
        self.primary.write_text(json.dumps({"main": "invalid"}))
        self.assertTrue(self.preview(TLS)["unreadable"])
        self.primary.unlink()
        self.assertIsNone(self.preview(TLS)["current"])

    def test_encryption_and_plaintext(self):
        self.assertFalse(self.preview(BASE)["draft"]["encrypted"])
        enc = "mlkem768x25519plus.native.0rtt." + "a" * 43
        self.assertTrue(self.preview(BASE + "encryption=" + enc)["draft"]["encrypted"])

    def test_strict_input_and_stale_standby(self):
        request = dict(link=TLS, role="main", profile="primary")
        for invalid in (None, {}, [], dict(request, profile=True), dict(request, role="extra2"),
                        dict(request, profile="9"), dict(request, role="new", profile="8"),
                        dict(request, url="https://invalid"), dict(request, link=[]), dict(request, role={}),
                        dict(request, link="vpn://key"), dict(request, link=LINK + "\n" + TLS)):
            with self.assertRaises(ValueError):
                link_review.preview(self.base, invalid)
