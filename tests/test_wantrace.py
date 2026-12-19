import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from vless import config, profiles, wantrace


PAIR = {
    "rail": "wgclt2", "table": 179, "mark": "0x21680000/0x3ffe0000", "wan": "eth3",
    "main": "vless://12345678-1234-1234-1234-123456789abc@main.example:443?security=none",
    "backup": "vless://12345678-1234-1234-1234-123456789abc@backup.example:8443?security=none",
    "ips": ["192.0.2.2", "192.0.2.3"],
}


class WanTraceTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        config.save(self.root / "config.json", PAIR)
        config.save(self.root / profiles.REGISTRY, {"1": dict(PAIR, enabled=True)})

    @patch.object(wantrace.subprocess, "run")
    @patch.object(wantrace.pbr, "_run", return_value='[{"dev":"eth3"}]')
    def test_selects_saved_backup_port_and_keeps_default_result_private(self, route, launch):
        launch.return_value = subprocess.CompletedProcess([], 0, stdout=(
            "traceroute to 192.0.2.3 (192.0.2.3), 5 hops max\n"
            " 1  10.77.0.1  1.415 ms\n 2  *\n 3  192.0.2.3  3.000 ms\n"))
        result = wantrace.trace("backup", "1", 5, directory=self.root)
        route.assert_called_once_with("ip", "-j", "-4", "route", "get", "192.0.2.3", "oif", "eth3")
        self.assertEqual(launch.call_args.args[0], ["traceroute", "-4", "-n", "-T", "-i", "eth3",
                         "-p", "8443", "-q", "1", "-N", "1", "-w", "1", "-m", "5", "192.0.2.3"])
        self.assertEqual(launch.call_args.kwargs["timeout"], 10)
        self.assertTrue(result["reached"])
        self.assertEqual(result["hops"][1], {"hop": 2, "rtt_ms": None})
        report = json.dumps(result)
        for secret in ("192.0.2.3", "10.77.0.1", "eth3", "backup.example", "12345678"):
            self.assertNotIn(secret, report)
        visible = wantrace.trace("backup", "1", 5, True, self.root)
        self.assertEqual(visible["target"], "192.0.2.3")
        self.assertEqual(visible["port"], 8443)
        self.assertEqual(visible["hops"][-1]["address"], "192.0.2.3")

    def test_annotated_destination_and_malformed_output_are_not_success(self):
        rows, reached = wantrace._hops(" 1  *\n 2  192.0.2.2  3.2 ms !H\n", "192.0.2.2", 16, False)
        self.assertFalse(reached)
        self.assertEqual(rows[1]["annotation"], "!H")
        rows, reached = wantrace._hops(" 1  999.0.0.1  0.1 ms\n", "192.0.2.2", 16, False)
        self.assertFalse(reached)
        self.assertEqual(rows, [])

    @patch.object(wantrace.subprocess, "run")
    @patch.object(wantrace.pbr, "_run", return_value='[{"dev":"vlmain"}]')
    def test_missing_wan_and_disabled_profile_skip_probes(self, route, launch):
        self.assertEqual(wantrace.trace("main", directory=self.root)["error"], "wan_route_unavailable")
        with self.assertRaises(ValueError):
            wantrace.trace("main", "2", directory=self.root)
        with self.assertRaises(ValueError):
            wantrace.trace("main", max_hops=31, directory=self.root)
        launch.assert_not_called()

    @patch.object(wantrace.pbr, "_run", return_value='[{"dev":"eth3"}]')
    def test_missing_tool_timeout_and_exit_error_do_not_leak_stderr(self, route):
        errors = ((FileNotFoundError(), "traceroute_missing"),
                  (subprocess.TimeoutExpired([], 1), "traceroute_timeout"),
                  (subprocess.CompletedProcess([], 1, stdout="", stderr="private"), "traceroute_failed"))
        for reply, error in errors:
            with self.subTest(error=error), patch.object(wantrace.subprocess, "run") as launch:
                if isinstance(reply, BaseException):
                    launch.side_effect = reply
                else:
                    launch.return_value = reply
                result = wantrace.trace("main", directory=self.root)
                self.assertEqual(result["error"], error)
                self.assertFalse(result["reached"])
                self.assertNotIn("private", json.dumps(result))
