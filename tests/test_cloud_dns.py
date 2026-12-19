import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import cloud_dns, dns, dnswire


class SelectiveDNS(unittest.TestCase):
    def test_rules_and_names(self):
        d = dnswire.normalize({"cloud":True})
        rules = dns._specs({"mark":"0x1"}, d, [], "vlmain", set())
        self.assertEqual(rules["iptables","nat","OUTPUT"], [])
        self.assertFalse(any("--dport 53 " in rule for rule in rules[dns.OUTPUT_FILTER]))
        self.assertIn("127.0.0.1#", cloud_dns.render("UI.COM").decode())
        for unsafe in ("", "evil.conf\nno-resolv", "ui.com/8.8.8.8", "/foo", "a.b#4"):
            with self.assertRaises(ValueError):
                cloud_dns.render(unsafe)

    def test_no_resolver_for_other_questions_on_cloud_only_listener(self):
        manager = dns.Manager()
        self.addCleanup(manager.close)
        manager.settings = dnswire.normalize({"cloud":True})
        manager.active = "vlmain"
        with patch.object(dnswire, "query_upstream") as send:
            request = b"\x12\x34\x01\x00\x00\x01" + b"\x00"*6 + b"\x07notuixx\x03com\x00\x00\x01\x00\x01"
            reply = manager.answer(request, "lo", "127.0.0.1")
            self.assertEqual(dnswire.validate_answer(request, reply) & 15, 5)
            self.assertIsNone(manager.answer(request, "lo", "10.0.0.2"))
            send.assert_not_called()

    def test_no_replacement_without_exact_record(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            target = root / cloud_dns.NAME
            target.write_bytes(b"# foreign\n")
            with patch.object(cloud_dns, "RUN", root), \
                    patch.object(cloud_dns, "find", return_value=(99,1,root,root/"bin")), \
                    patch.object(cloud_dns, "_write") as write, patch.object(cloud_dns, "_restart") as restart:
                with self.assertRaises(ValueError):
                    cloud_dns.sync("ui.com")
                self.assertIsNone(cloud_dns.sync())
                self.assertEqual(target.read_bytes(),b"# foreign\n")
                write.assert_not_called()
                restart.assert_not_called()
