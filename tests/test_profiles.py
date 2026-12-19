from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import config, monitor, profiles


class ProfileTest(unittest.TestCase):
    def test_tunnel_names_and_addresses_are_unique(self):
        names, addresses = set(config.NAMES), set(config.TUN_IP.values())
        for profile in profiles.IDS:
            pair, ips = profiles.layout(profile)
            self.assertFalse(names.intersection(pair))
            self.assertFalse(addresses.intersection(ips.values()))
            names.update(pair)
            addresses.update(ips.values())
        with self.assertRaises(ValueError):
            profiles.layout("../1")

    def test_failover_uses_the_profile_pair(self):
        names, _ = profiles.layout("1")
        failover = monitor.Failover(names)
        self.assertEqual(failover.choose(dict.fromkeys(names, 50), 0, 60), names[0])
        for step in range(1, monitor.FAILS + 1):
            active = failover.choose({names[0]: None, names[1]: 50}, step, 60)
        self.assertEqual(active, names[1])

    def test_status_omits_urls_and_endpoint_addresses(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            cfg = {"enabled": True, "rail": "wgclt2", "table": 179, "mark": "0x21680000/0x3ffe0000",
                   "main": "private", "backup": "private", "ips": ["192.0.2.1", "192.0.2.2"]}
            config.save(root / profiles.REGISTRY, {"1": cfg})
            state = root / "profile-1"
            state.mkdir()
            generation = (root / profiles.REGISTRY).stat().st_mtime_ns
            config.save(state / "state.json", {"active": "vlr1b", "stamp": 20, "generation": generation})
            with patch.object(config, "BASE", root), patch.object(config, "RUN", root), \
                    patch.object(profiles.time, "monotonic", return_value=25):
                result = profiles.status()["1"]
        self.assertEqual(set(result), {"enabled", "rail", "table", "mark", "active", "latency_limit_ms", "loss_limit_pct", "quality", "following",
                                      "temporary_priority", "active_ok", "latency_ms", "kill_switch", *config.CHECK_BOUNDS})
        self.assertEqual(result["active"], "backup")
        self.assertFalse(result["active_ok"])
        self.assertEqual(result["latency_limit_ms"], 0)

    def test_summary_never_pairs_timings_with_a_new_or_expired_profile(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            config.save(root / profiles.REGISTRY, {"1": {"enabled": True, "rail": "wgclt2", "table": 179,
                                                        "mark": "0x21680000/0x3ffe0000"}})
            generation = (root / profiles.REGISTRY).stat().st_mtime_ns
            state = root / "profile-1"
            state.mkdir()
            values = dict(active="vlr1b", pbr_ok=True, kill_switch=True, stamp=20, generation=generation,
                          latency={"vlr1m": 122, "vlr1b": 0, "other": 69},
                          history=[{"time": 12, "from": "vlr1m", "to": "vlr1b", "reason": "unavailable"}])
            with patch.object(profiles.time, "monotonic", return_value=25):
                config.save(state / "state.json", values)
                row = profiles.status(root, root)["1"]
                self.assertEqual(row["latency_ms"], {"main": 122, "backup": 0})
                self.assertEqual(row["history"], values["history"])
                self.assertTrue(row["active_ok"])
                self.assertIs(row["kill_switch"], True)
                for changed in (dict(stamp=-100), dict(generation=generation-1)):
                    config.save(state / "state.json", dict(values, **changed))
                    row = profiles.status(root, root)["1"]
                    self.assertEqual(row["latency_ms"], {"main": None, "backup": None})
                    self.assertFalse(row["active_ok"])
                    self.assertIsNone(row["kill_switch"])
                    self.assertNotIn("history", row)

    def test_quality_setting_is_scoped_to_one_profile(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            config.save(root / profiles.REGISTRY, {"1": {"enabled": True}, "2": {"enabled": False}})
            with patch.object(config, "BASE", root):
                profiles.set_quality("1", 900)
                profiles.set_quality("1", loss_limit_pct=30)
                for bad in (True, 101, -1, "10", None):
                    with self.assertRaises(ValueError):
                        profiles.set_quality("1", loss_limit_pct=bad)
                with self.assertRaises(ValueError):
                    profiles.set_quality("1", 2001)
                with self.assertRaises(ValueError):
                    profiles.set_quality("3", 900)
            self.assertEqual(profiles.read_registry(root),
                             {"1": {"enabled": True, "latency_limit_ms": 900, "loss_limit_pct": 30}, "2": {"enabled": False}})

    def test_detach_keeps_config_when_native_rule_is_present(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            path = root / profiles.REGISTRY
            config.save(path, {"1": {"enabled": False}})
            with patch.object(config, "BASE", root), patch.object(config, "RUN", root), \
                    patch.object(profiles.pbr, "rail_in_use", return_value=True), \
                    patch.object(profiles.pbr, "cleanup") as cleanup:
                with self.assertRaises(ValueError):
                    profiles.remove("1")
                cleanup.assert_not_called()
                self.assertIn("1", profiles.read_registry(root))

    def test_swap_keeps_disabled_profile_and_main_configuration(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            primary = {"main": "unrelated-profile"}
            config.save(root / "config.json", primary)
            entry = {"rail": "wgclt2", "wan": "eth3", "table": 179, "enabled": False,
                     "mark": "0x21680000/0x3ffe0000", "ips": ["192.0.2.10", "192.0.2.20"],
                     "mtu_backup": 1320, "preferred": "backup"}
            for role, address in zip(config.ROLES, entry["ips"]):
                entry[role] = "vless://12345678-1234-1234-1234-123456789abc@" + address + ":443?security=tls"
            config.save(root / profiles.REGISTRY, {"1": entry})
            with patch.object(config, "BASE", root), patch.object(config, "check") as check:
                profiles.swap_roles("1")
                check.assert_called_once()
            after = profiles.read_registry(root)["1"]
            self.assertEqual(config.read(root / "config.json"), primary)
            self.assertFalse(after["enabled"])
            self.assertEqual(after["mark"], entry["mark"])
            self.assertEqual(after["main"], entry["backup"])
            self.assertEqual(after["mtu_main"], 1320)
            self.assertEqual(after["preferred"], "auto")
