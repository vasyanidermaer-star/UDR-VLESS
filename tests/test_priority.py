import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import config, priority


class TestPriority(unittest.TestCase):
    def test_hold_is_bound_to_channels_not_registry_mtime_and_revocation_is_conditional(self):
        from vless import profile_control
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "run"
            run.mkdir()
            cfg = {"rail": "wgclt1", "main": "main", "backup": "backup"}
            path = root / "config.json"
            config.save(path, cfg)
            gen = path.stat().st_mtime_ns
            config.save(run / "state.json", dict(generation=gen, stamp=98, active="vlmain", kill_switch=True, pbr_ok=True,
                                                 latency={"vlmain": 70, "vlbackup": 100}))
            with patch.object(priority.time, "monotonic", return_value=100):
                def request(role, active=True, seconds=0):
                    priority.set_priority("primary", cfg["rail"], role, seconds, directory=root, runtime=run,
                                          until_failure=active)
                for role, seconds, active in (("auto", 0, True), ("main", 1, True), ("main", 0, 1),
                                              ("main", False, True), ("unknown", 0, True), ("main", 0, False)):
                    with self.assertRaises(ValueError):
                        profile_control.validate("priority", dict(id="primary", rail=cfg["rail"], role=role,
                                                                  seconds=seconds, until_failure=active))
                request("backup")
                held = priority.current(run, gen, 900000)
                self.assertEqual(priority.public(held), dict(role="backup", until_failure=True, remaining_seconds=None))
                self.assertNotIn("binding", priority.public(held))
                self.assertEqual(priority.current(run, gen+1, 900000, dict(cfg, recover=120)), held)
                self.assertIsNone(priority.current(run, gen+1, 900000, dict(cfg, backup="new")))
                request("backup")
                self.assertFalse(priority.withdraw(run, held))
                other = priority.current(run, gen, 101)
                self.assertTrue(priority.withdraw(run, other))
                self.assertIsNone(priority.current(run, gen, 102))
                request("main")
                priority.reconcile(run, dict(cfg, main="other"))
                self.assertIsNone(priority.current(run, gen, 103))
                request("backup")
                request("main", False, 120)
                self.assertIsNone(priority.current(run, gen, 221))
                self.assertEqual(priority.current(run, gen, 101)["role"], "main")
                request("backup")
                request("auto", False)
                self.assertIsNone(priority.current(run, gen, 101))
            self.assertEqual(config.read(path), cfg)

    def test_manual_selection_rechecks_guard_and_concurrent_drill_before_write(self):
        from vless import switch_trial
        with tempfile.TemporaryDirectory() as tmp, patch.object(priority.time, "monotonic", return_value=100):
            base = Path(tmp)
            runtime = base / "run"
            runtime.mkdir()
            path = base / "config.json"
            config.save(path, {"rail":"wgclt1", "main":"one", "backup":"two"})
            generation = path.stat().st_mtime_ns
            state = dict(generation=generation, stamp=99, active="vlmain", kill_switch=True, pbr_ok=True,
                         latency={"vlmain": 70, "vlbackup": 100})

            def activate():
                priority.set_priority("primary", "wgclt1", "backup", 0, directory=base, runtime=runtime,
                                      until_failure=True)

            for change in (dict(kill_switch=False), dict(kill_switch=None), dict(pbr_ok=False), dict(wan_until=115),
                           *(dict(latency={"vlbackup": ms}) for ms in (-1, float("inf"), False, "100"))):
                config.save(runtime / "state.json", dict(state, **change))
                with self.assertRaises(ValueError):
                    activate()
                self.assertIsNone(priority.current(runtime, generation, 100))
            config.save(runtime / "state.json", state)
            config.save(runtime / switch_trial.FILE, dict(generation=generation, started=99,
                                                         id="a"*32, ticket="f"*24))
            with self.assertRaises(ValueError):
                activate()
            (runtime / switch_trial.FILE).unlink()
            activate()
            config.save(runtime / "state.json", dict(state, kill_switch=False))
            priority.set_priority("primary", "wgclt1", "auto", 0, directory=base, runtime=runtime)
            self.assertIsNone(priority.current(runtime, generation, 100))

    def test_worker_restart_retains_only_manually_held_choices(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run = root / "run"
            run.mkdir()
            workers = root / "manual"
            with patch.object(priority, "LIVE", run), patch.object(priority, "MANUAL", workers):
                held = {"role": "main", "generation": 1, "id": "0"*32, "until_failure": True}
                priority._write(run, held)
                self.assertEqual(workers.stat().st_mode & 0o777, 0o700)
                self.assertEqual((workers / "primary.json").stat().st_mode & 0o777, 0o600)
                run.rename(root / "retired")
                run.mkdir()
                self.assertEqual(priority.current(run, 1, 100000), held)
                priority.clear(root)
                self.assertIsNone(priority.current(run, 1, 100000))

    def test_primary_priority_is_temporary_and_needs_recent_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            runtime = root / "run"
            runtime.mkdir()
            path = root / "config.json"
            config.save(path, {"rail": "wgclt1"})
            generation = path.stat().st_mtime_ns
            before = path.read_bytes()
            state = {"generation": generation, "stamp": 99, "active": "vlmain",
                     "latency": {"vlmain": 70, "vlbackup": None}}
            config.save(runtime / "state.json", state)
            with patch.object(priority.time, "monotonic", return_value=100):
                with self.assertRaises(ValueError):
                    priority.set_priority("primary", "wgclt1", "backup", 60, directory=root, runtime=runtime)
                state["latency"]["vlbackup"] = 80
                state["mtu_test"] = "running"
                config.save(runtime / "state.json", state)
                with self.assertRaises(ValueError):
                    priority.set_priority("primary", "wgclt1", "backup", 60, directory=root, runtime=runtime)
                state["mtu_test"] = None
                config.save(runtime / "state.json", state)
                priority.set_priority("primary", "wgclt1", "backup", 60, directory=root, runtime=runtime)
                view = priority.public(priority.current(runtime, generation, 100))
                self.assertEqual(view, {"role": "backup", "remaining_seconds": 60})
                self.assertIsNone(priority.current(runtime, generation + 1, 100))
                self.assertIsNone(priority.current(runtime, generation, 160))
                priority.set_priority("primary", "wgclt1", "auto", 0, directory=root, runtime=runtime)
            self.assertFalse((runtime / priority.FILENAME).exists())
            self.assertEqual(path.read_bytes(), before)
