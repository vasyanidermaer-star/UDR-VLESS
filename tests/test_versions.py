"""Stale writes, export privacy, and recovery of single-profile pairs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import config, profiles, versions

UUID = "12345678-1234-1234-1234-123456789abc"
MAIN = f"vless://{UUID}@192.0.2.10:443?security=tls#secret-main"
BACKUP = f"vless://{UUID}@192.0.2.20:443?security=tls#secret-backup"
CFG = dict(rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan="eth3")


class VersionTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        mock = patch.object(config, "check")
        self.check = mock.start()
        self.addCleanup(mock.stop)
        self.start = config.update(MAIN, BACKUP, route=CFG, directory=self.root)

    def test_scoped_restore_and_non_overwriting_export(self):
        updated = config.update(MAIN.replace(".10:", ".11:"), mtu_backup=1370, directory=self.root)
        items = versions.listing(self.root)
        self.assertNotIn(UUID, json.dumps(items))
        self.assertNotIn("secret", json.dumps(items))
        current, previous = items
        self.assertIsNone(current["time"])
        self.assertEqual(current["main"]["host"], "192.0.2.11")
        target = self.root / "private.json"
        versions.export("primary", previous["version"], target, self.root)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(config.read(target)["main"], MAIN)
        self.assertNotIn("mark", config.read(target))
        with self.assertRaises(ValueError):
            versions.export("primary", current["version"], target, self.root)
        self.assertEqual(config.read(target)["main"], MAIN)
        with self.assertRaises(ValueError):
            versions.restore("primary", previous["version"], "stale", self.root)
        self.assertEqual(versions.current(self.root, "primary"), updated)
        versions.restore("primary", previous["version"], current["version"], self.root)
        self.assertEqual(versions.current(self.root, "primary"), self.start)
        self.assertEqual((self.root / versions.FILE).stat().st_mode & 0o777, 0o600)

    def test_history_bounded_per_profile_and_binding(self):
        for mtu in range(1300, 1315):
            config.update(mtu=mtu, directory=self.root)
        self.assertEqual(len(versions.listing(self.root)), versions.LIMIT + 1)
        old = versions.current(self.root, "primary")
        config.save(self.root / "config.json", dict(old, rail="wgclt8"))
        self.assertEqual(len(versions.listing(self.root)), 1)

    def test_profile_restore_preserves_disabled_state_and_binding(self):
        other = dict(self.start, rail="wgclt3", enabled=False, table=180, mark="0x21120000")
        config.save(self.root / profiles.REGISTRY, {"2": other})
        versions.replace(self.root, "2", other, dict(other, mtu_main=1337))
        primary, active, old = versions.listing(self.root)
        self.assertEqual(primary["profile"], "primary")
        versions.restore("2", old["version"], active["version"], self.root)
        self.assertEqual(versions.current(self.root, "2"), other)
        self.assertEqual(versions.current(self.root, "primary"), self.start)

    def test_xray_failure_and_racing_change_never_publish(self):
        self.check.side_effect = ValueError("test")
        with self.assertRaises(ValueError):
            versions.replace(self.root, "primary", self.start, dict(self.start, mtu=1320))
        self.assertEqual(versions.current(self.root, "primary"), self.start)
        self.check.side_effect = None
        changed = config.update(recover=80, directory=self.root)
        with self.assertRaises(ValueError):
            versions.replace(self.root, "primary", self.start, dict(self.start, mtu=1320))
        self.assertEqual(versions.current(self.root, "primary"), changed)
