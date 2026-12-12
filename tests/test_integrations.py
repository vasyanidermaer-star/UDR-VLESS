"""The machine API cannot impersonate the panel or change persistent profiles."""
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import config, integrations, monitor, restart, profile_control, backup


class Credentials(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_hash_expiry_scope_and_revocation(self):
        with patch.object(time, "time", return_value=2000000000) as now:
            token = integrations.issue("coffee", "read", 1, self.root)
            path = self.root / integrations.FILE
            headers = ["Bearer " + token]
            self.assertEqual(integrations.scope(headers, self.root), "read")
            self.assertNotIn(token, path.read_text())
            self.assertNotIn(integrations.FILE, backup.PORTABLE_STATE)
            self.assertNotIn("sha256", integrations.listing(self.root)[0])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            for invalid in ([], headers * 2, ["Bearer " + token + "X"], ["Basic " + token]):
                self.assertIsNone(integrations.scope(invalid, self.root))
            with self.assertRaises(ValueError):
                integrations.issue("coffee", "control", 15, self.root)
            now.return_value += 86400
            self.assertIsNone(integrations.scope(headers, self.root))
            integrations.revoke("coffee", self.root)
            self.assertEqual(integrations.listing(self.root), [])
            key = integrations.issue("coffee", "control", 7, self.root)
            self.assertEqual(integrations.scope(["Bearer " + key], self.root), "control")
            self.assertIsNone(integrations.scope(headers, self.root))
            integrations.revoke("coffee", self.root)
            self.assertIsNone(integrations.scope(["Bearer " + key], self.root))

    def test_malformed_credential_inputs(self):
        for name, scope, days in [("admin!", "read", 90), ("bot", "admin", 3), ("bot", "read", True),
                                  ("bad", "control", 0), ("bad", "control", 3651)]:
            with self.assertRaises(ValueError):
                integrations.issue(name, scope, days, self.root)
        config.save(self.root / integrations.FILE, {"hi": "not a record"})
        self.assertIsNone(integrations.scope(["Bearer udrv1_" + "Z" * 43], self.root))

    def test_restart_expiry_route_and_binding(self):
        path = self.root / "config.json"
        config.save(path, {"main": "sensitive", "rail": "wgclt2"})
        generation = path.stat().st_mtime_ns
        state = dict(generation=generation, stamp=time.monotonic(), active="vlmain",
                     latency={"vlmain": 70, "vlbackup": None})
        config.save(self.root / "state.json", state)
        for rail in ("wgclt1", "wgclt2"):
            with self.assertRaises(ValueError):
                restart.request("primary", rail, "main", self.root, self.root)
        state["latency"]["vlbackup"] = 30
        config.save(self.root / "state.json", state)
        restart.request("primary", "wgclt2", "main", self.root, self.root)
        with self.assertRaises(ValueError):
            restart.request("primary", "wgclt2", "backup", self.root, self.root)
        now = time.monotonic()
        role, stamp = restart.take(self.root, generation, 0, now)
        self.assertEqual(role, "main")
        self.assertIsNone(restart.take(self.root, generation, stamp, now)[0])
        self.assertIsNone(restart.take(self.root, generation, 0, now + 60)[0])
        self.assertIsNone(restart.take(self.root, generation + 1, 0, now)[0])
        policy = monitor.Failover()
        policy.active = "vlmain"
        self.assertIsNone(restart.prepare(policy, role, {"vlbackup": None}))
        self.assertEqual(policy.active, "vlmain")
        self.assertEqual(restart.prepare(policy, role, state["latency"]), "vlmain")
        self.assertEqual(policy.active, "vlbackup")
        self.assertEqual(policy.reason, "restart")
        self.assertNotIn("sensitive", str(integrations.snapshot(self.root, self.root)))

    def test_no_arbitrary_actions(self):
        fields = {"id": "primary", "rail": "wgclt2", "role": "main"}
        with patch.object(profile_control, "request") as operation:
            for name in ("disable", "remove", "swap", "set", "quality", "reboot"):
                with self.assertRaises(ValueError):
                    integrations.operate("api", name, fields, self.root)
            with self.assertRaises(ValueError):
                integrations.operate("api", "restart", dict(fields, link="other"), self.root)
            operation.assert_not_called()
            self.assertTrue(integrations.operate("api", "restart", fields, self.root)["accepted"])
            self.assertEqual(operation.call_count, 1)
