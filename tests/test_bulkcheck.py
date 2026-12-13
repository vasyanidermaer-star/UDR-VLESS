import subprocess
import unittest
from unittest.mock import patch

from vless import bench, bulkcheck


class BulkCheck(unittest.TestCase):
    def test_partial_http_200_is_a_timeout(self):
        size = 3 * bench.MIB
        proc = subprocess.CompletedProcess([], 28, b"200 1234567 12.000120 0.756")
        with patch("vless.bulkcheck.bench.snapshot", return_value=((1, 2, 3), 0)), \
                patch("vless.bulkcheck.subprocess.run", return_value=proc) as run:
            row = bulkcheck._sample("vlr1b", "192.0.2.3", size, 12)
        self.assertEqual(row, {"ok": False, "http": 200, "received": 1234567, "seconds": 12,
                               "first_byte_seconds": .756, "error": "timeout"})
        argv = run.call_args.args[0]
        self.assertIn("if!vlr1b", argv)
        self.assertIn("speed.cloudflare.com:443:192.0.2.3", argv)
        self.assertIn("*", argv)

    def test_only_enabled_profiles_and_aggregate_result(self):
        registry = {"1": {"enabled": True}, "2": {"enabled": False}}
        with patch("vless.bulkcheck.config.read", return_value={}), \
                patch("vless.bulkcheck.profiles.read_registry", return_value=registry), \
                patch("vless.bulkcheck.config.resolve", return_value="192.0.2.3") as resolve, \
                patch("vless.bulkcheck._sample", side_effect=[{"ok": True}, {"ok": True}, {"ok": True},
                                                              {"ok": False}]) as sample:
            result = bulkcheck.run(samples=1)
            self.assertFalse(result["ok"])
            self.assertEqual(list(result["profiles"]), ["primary", "1"])
            self.assertEqual([call.args[0] for call in sample.call_args_list],
                             ["vlmain", "vlbackup", "vlr1m", "vlr1b"])
            with self.assertRaises(ValueError):
                bulkcheck.run("2")
        resolve.assert_called_once()

    def test_channel_restart_invalidates_a_complete_sample(self):
        proc = subprocess.CompletedProcess([], 0, b"200 1048576 2.000 0.600")
        with patch("vless.bulkcheck.bench.snapshot", side_effect=[((1, 1, 1), 0), ((2, 2, 1), 0)]), \
                patch("vless.bulkcheck.subprocess.run", return_value=proc):
            sample = bulkcheck._sample("vlmain", "192.0.2.3", bench.MIB, 12)
        self.assertEqual(sample["error"], "tunnel_changed")
        self.assertEqual(sample["received"], bench.MIB)
        self.assertFalse(sample["ok"])
