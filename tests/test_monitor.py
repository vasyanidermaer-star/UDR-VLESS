"""Выбор VLESS-канала, пробы и DNS без доступа к сети и часам роутера."""
import os
import subprocess
import unittest
from unittest.mock import call, patch

from vless import monitor
from vless.monitor import BACKUP, MAIN, Failover


class FailoverTest(unittest.TestCase):
    def setUp(self):
        self.policy = Failover()

    def select(self, now, main, backup, expected, recover=60):
        active = self.policy.choose(main, backup, now, recover)
        self.assertEqual(active, expected, "момент %d" % now)
        self.assertEqual(self.policy.active, expected)

    def test_starts_on_main_when_both_are_up(self):
        self.select(0, True, True, MAIN)
        self.select(5, True, False, MAIN)
        self.select(10, True, True, MAIN)

    def test_only_consecutive_failures_trigger_switch(self):
        self.select(0, True, True, MAIN)
        self.select(5, False, True, MAIN)
        self.select(10, False, True, MAIN)
        self.select(15, True, True, MAIN)
        self.select(20, False, True, MAIN)
        self.select(25, False, True, MAIN)
        self.select(30, False, True, BACKUP)
        self.select(35, False, False, BACKUP)  # счётчик основного сброшен

    def test_recovery_needs_uninterrupted_health(self):
        self.select(0, False, True, BACKUP)
        self.select(5, True, True, BACKUP)
        self.select(60, False, True, BACKUP)
        self.select(65, True, True, BACKUP)
        self.select(124, True, True, BACKUP)
        self.select(125, True, True, MAIN)

    def test_backup_failure_skips_remaining_recovery_delay(self):
        self.select(0, False, True, BACKUP)
        self.select(5, False, False, BACKUP)
        self.select(10, False, False, BACKUP)
        self.select(15, True, False, MAIN, recover=3600)
        self.select(20, False, True, MAIN)

    def test_zero_hold_returns_at_first_good_probe(self):
        self.select(0, False, True, BACKUP)
        self.select(5, True, True, MAIN, recover=0)

    def test_no_direct_fallback(self):
        self.select(0, False, False, None)
        self.select(5, False, True, BACKUP)
        self.select(10, False, False, BACKUP)
        self.select(15, False, False, BACKUP)
        self.select(20, False, False, None)
        self.select(25, False, False, None)
        self.select(30, True, False, MAIN)
        self.select(35, False, False, MAIN)
        self.select(40, False, False, MAIN)
        self.select(45, False, False, None)
        self.select(50, True, True, MAIN)


def response(code, rc=0):
    return subprocess.CompletedProcess(["curl"], rc, code.encode("ascii"), b"")


class ProbeTest(unittest.TestCase):
    @patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.invalid:3128", "ALL_PROXY": "socks5://proxy.invalid:1080"})
    @patch("vless.monitor.subprocess.run")
    def test_bound_interface_no_proxy_or_curlrc(self, run):
        run.return_value = response("204")
        for name in (MAIN, BACKUP):
            self.assertGreaterEqual(monitor.probe(name), 1)
            args = run.call_args.args[0]
            self.assertEqual(args[:2], ["curl", "-q"])
            self.assertEqual(args[args.index("--interface") + 1], "if!" + name)
            self.assertEqual(args[args.index("--noproxy") + 1], "*")
            self.assertIn("-4", args)
            self.assertNotIn("--insecure", args)
            self.assertNotIn("-k", args)
            self.assertTrue(args[-1].startswith("https://"))
            self.assertGreater(run.call_args.kwargs["timeout"], 0)
        self.assertEqual(run.call_count, 2)

    @patch("vless.monitor.subprocess.run")
    def test_http_000_is_not_success(self, run):
        run.return_value = response("000")
        self.assertIsNone(monitor.probe(MAIN))
        self.assertEqual([c.args[0][-1] for c in run.call_args_list], list(monitor.TARGETS))

    @patch("vless.monitor.subprocess.run")
    def test_nonzero_exit_and_network_errors(self, run):
        for failure in (response("200", 7), response("503"), OSError(), subprocess.TimeoutExpired("curl", 3)):
            with self.subTest(failure=failure):
                run.side_effect = [failure] * len(monitor.TARGETS)
                self.assertIsNone(monitor.probe(BACKUP))

    @patch("vless.monitor.subprocess.run")
    def test_second_target_can_confirm_tunnel(self, run):
        run.side_effect = [subprocess.TimeoutExpired("curl", 3), response("200")]
        self.assertIsNotNone(monitor.probe(BACKUP))
        self.assertEqual(run.call_count, 2)
        self.assertNotEqual(run.call_args_list[0].args[0][-1], run.call_args_list[1].args[0][-1])


class RefreshTest(unittest.TestCase):
    servers = [{"host": "main.example"}, {"host": "backup.example"}]
    ips = ["192.0.2.1", "192.0.2.2"]

    @patch("vless.monitor.resolve")
    def test_failed_lookups_keep_previous_addresses(self, resolve):
        resolve.side_effect = ValueError("DNS")
        self.assertEqual(monitor.refresh(self.servers, self.ips), self.ips)
        self.assertEqual(resolve.call_args_list, [call("main.example"), call("backup.example")])

    @patch("vless.monitor.resolve")
    def test_new_address_when_other_lookup_fails(self, resolve):
        resolve.side_effect = [ValueError("DNS"), "192.0.2.3"]
        self.assertEqual(monitor.refresh(self.servers, self.ips), ["192.0.2.1", "192.0.2.3"])
        self.assertEqual(self.ips, ["192.0.2.1", "192.0.2.2"])

    @patch("builtins.print")
    @patch("vless.monitor.resolve")
    def test_equal_ips_keep_previous_pair(self, resolve, _log):
        for results in (["192.0.2.4", "192.0.2.4"], [ValueError("DNS"), self.ips[0]]):
            resolve.side_effect = results
            self.assertEqual(monitor.refresh(self.servers, self.ips), self.ips)


if __name__ == "__main__":
    unittest.main()
