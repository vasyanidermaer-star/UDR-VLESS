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

    def test_restore_one_role_preserves_untouched_link_mtu_ip_and_pbr(self):
        before = config.update(MAIN.replace(".10:", ".11:"), BACKUP.replace(".20:", ".21:"),
                               mtu_main=1338, mtu_backup=1450, recover=321, directory=self.root)
        current, previous = versions.listing(self.root)
        with patch.object(config, "resolve", return_value="192.0.2.10") as resolve:
            versions.restore("primary", previous["version"], current["version"], self.root, role="main")
            resolve.assert_called_once_with("192.0.2.10")
        restored = versions.current(self.root, "primary")
        for key in ("backup","mtu_backup","recover","mark","table","wan","rail"):
            self.assertEqual(restored[key],before[key])
        self.assertEqual(restored["ips"], ["192.0.2.10","192.0.2.21"])
        self.assertEqual(restored["main"], MAIN)
        self.assertEqual(config.mtu_for(restored,"main"), config.mtu_for(self.start,"main"))
        with self.assertRaises(ValueError):
            versions.restore("primary", current["version"], versions._id(restored), self.root, role="extra1")

    def test_history_bounded_per_profile_and_binding(self):
        for mtu in range(1300, 1315):
            config.update(mtu=mtu, directory=self.root)
        self.assertEqual(len(versions.listing(self.root)), versions.LIMIT + 1)
        old = versions.current(self.root, "primary")
        config.save(self.root / "config.json", dict(old, rail="wgclt8"))
        self.assertEqual(len(versions.listing(self.root)), 1)

    def test_channel_history_survives_frequent_peer_edits_and_stays_private(self):
        alt = BACKUP.replace(".20:", ".21:")
        config.update(backup=alt, mtu_backup=1375, directory=self.root)
        for n in range(versions.LIMIT + 3):
            config.update(mtu_main=1301 + n, directory=self.root)
        self.assertEqual(len(versions.listing(self.root)), versions.LIMIT + 1)
        self.assertEqual(len(versions.listing(self.root, role="main")), versions.LIMIT + 1)
        current, previous = versions.listing(self.root, role="backup")
        self.assertEqual((current["host"], current["mtu"]), ("192.0.2.21", 1375))
        self.assertEqual(previous["host"], "192.0.2.20")
        self.assertNotIn(UUID, json.dumps(versions.catalog(self.root)))
        self.assertNotIn("#secret", json.dumps(versions.catalog(self.root)))
        stored = config.read(self.root / versions.FILE)
        older = stored[versions.OLDER]["primary"]["channels"]
        self.assertEqual([row["link"] for row in older], [BACKUP])
        self.assertNotIn("pair", older[0])
        old = versions.current(self.root, "primary")
        self.assertEqual(current["version"], versions._id(old))
        for role, expected in ((None, current["version"]), ("main", current["version"]), ("backup", "stale")):
            with self.assertRaises(ValueError):
                versions.restore("primary", previous["version"], expected, self.root, role=role)
        with self.assertRaises(ValueError):
            versions.export("primary", previous["version"], self.root / "bad.json", self.root)
        self.assertFalse((self.root / "bad.json").exists())
        self.assertEqual(old, versions.current(self.root, "primary"))
        versions.restore("primary", previous["version"], current["version"], self.root, role="backup")
        restored = versions.current(self.root, "primary")
        for key in ("main", "mtu_main", "rail", "mark", "table", "wan"):
            self.assertEqual(old[key], restored[key])
        self.assertEqual(restored["backup"], BACKUP)
        self.assertEqual(restored["mtu_backup"], config.mtu_for(self.start, "backup"))
        self.assertEqual(restored["ips"], self.start["ips"])
        # Recording the rollback moved the oldest main snapshot out of the
        # profile list. Its last distinct MTU must still be available.
        rows = config.read(self.root / versions.FILE)[versions.OLDER]["primary"]["channels"]
        self.assertEqual([(row["role"], row["mtu"]) for row in rows], [("main", 1303)])
        self.assertEqual([row["mtu"] for row in versions.listing(self.root, "main")],
                         list(range(1303 + versions.LIMIT, 1302, -1)))
        self.assertEqual([row["host"] for row in versions.listing(self.root, "backup")],
                         ["192.0.2.20", "192.0.2.21"])

    def test_channel_history_uses_distinct_link_and_mtu_per_binding(self):
        for n in range(versions.LIMIT + 2):
            config.update(mtu_backup=1340 + n, directory=self.root)
        for n in range(versions.LIMIT + 2):
            config.update(recover=100 + n, directory=self.root)
        old = versions.listing(self.root, "backup")
        self.assertEqual([row["mtu"] for row in old], list(range(1341 + versions.LIMIT, 1340, -1)))
        self.assertEqual(len(versions.listing(self.root, "main")), 1)
        self.assertEqual(versions.listing(self.root, "extra1"), [])
        current = versions.current(self.root, "primary")
        config.save(self.root / "config.json", dict(current, rail="wgclt8"))
        self.assertEqual(len(versions.listing(self.root, "backup")), 1)
        with self.assertRaises(ValueError):
            versions.restore("primary", old[-1]["version"], old[0]["version"], self.root, role="backup")
        versions.forget(self.root, "primary")
        self.assertEqual(config.read(self.root / versions.FILE), {})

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
