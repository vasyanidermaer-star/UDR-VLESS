import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import config, priority


class TestPriority(unittest.TestCase):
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
