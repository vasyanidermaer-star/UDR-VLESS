"""Bounded, per-TUN throughput comparisons without external traffic."""
import contextlib
import io
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import call, patch

from vless import bench, config, profiles


class Benchmark(unittest.TestCase):
    @patch("vless.bench.subprocess.run")
    def test_verify_https_bound_tun_and_exact_size(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, b"200 1234")
        bench.download("vlbackup", "192.0.2.12", 1234)
        cmd = run.call_args.args[0]
        self.assertEqual(cmd[:2], ["curl", "-q"])
        self.assertEqual(cmd[cmd.index("--interface") + 1], "if!vlbackup")
        self.assertEqual(cmd[cmd.index("--noproxy") + 1], "*")
        self.assertEqual(cmd[cmd.index("--resolve") + 1], "speed.cloudflare.com:443:192.0.2.12")
        self.assertEqual(cmd[-1], "https://speed.cloudflare.com/__down?bytes=1234")
        self.assertNotIn("-k", cmd)
        for result in ((7, b"200 1234"), (0, b"200 4"), (0, b"302 1234")):
            run.return_value = subprocess.CompletedProcess([], *result)
            with self.assertRaises(ValueError):
                bench.download("vlmain", "192.0.2.12", 1234)
        with self.assertRaises(ValueError):
            bench.download("eth3", "192.0.2.12", 1234)

    @patch("vless.bench.config.resolve", return_value="192.0.2.12")
    @patch("vless.bench.snapshot")
    @patch("vless.bench.download")
    @patch("vless.bench.time.monotonic", side_effect=[1, 3, 5, 6])
    def test_simultaneous_requests_equal_bytes_cpu_and_wall_time(self, clock, download, snapshot, resolve):
        barrier = threading.Barrier(4, timeout=4)
        download.side_effect = lambda name, ip, size: barrier.wait() if size == bench.MIB else None
        snapshot.side_effect = [(1, v) for v in (0, 0, 1, 1, 3.5)]
        result = io.StringIO()
        with contextlib.redirect_stdout(result):
            bench.run("backup", 4, 4)
        resolve.assert_called_once()
        self.assertEqual(download.call_args_list,
                         [call("vlbackup", "192.0.2.12", count * bench.MIB) for count in (4, 1, 1, 1, 1)])
        for text in ("16.78 Мбит/с", "33.55 Мбит/с", "50.0%", "250.0%", "2.00×"):
            self.assertIn(text, result.getvalue())

    @patch("vless.bench.config.resolve", return_value="192.0.2.12")
    @patch("vless.bench.snapshot", side_effect=[(1, 0), (1, 0), (2, 0)])
    @patch("vless.bench.download")
    def test_restart_and_limits(self, download, snapshot, resolve):
        for args in (("main", 100, 8), ("backup", 4, 2048), ("eth3", 4, 4)):
            with self.assertRaises(ValueError):
                bench.run(*args)
        download.assert_not_called()
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "изменился"):
            bench.run("main")
        download.assert_called_once()

    def test_running_process_identity_and_expired_state(self):
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(config, RUN=Path(tmp), BASE=Path(tmp)):
            conf = config.BASE / "config.json"
            config.save(conf, {})
            state = dict(pids={"vlmain": os.getpid()}, stamp=time.monotonic(), generation=conf.stat().st_mtime_ns)
            config.save(config.RUN / "state.json", state)
            identity, used = bench.snapshot("vlmain")
            self.assertEqual(identity[0], os.getpid())
            self.assertGreaterEqual(used, 0)
            with self.assertRaises(ValueError):
                bench.snapshot("vlbackup")
            config.save(config.RUN / "state.json", dict(state, stamp=state["stamp"] - 50))
            with self.assertRaises(ValueError):
                bench.snapshot("vlmain")

    def test_secondary_worker_uses_registry_generation_and_own_runtime(self):
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(config, RUN=Path(tmp), BASE=Path(tmp)):
            registry = config.BASE / profiles.REGISTRY
            config.save(registry, {"1": {"enabled": True}})
            runtime = config.RUN / "profile-1"
            runtime.mkdir()
            state = {"pids": {"vlr1b": os.getpid()}, "stamp": time.monotonic(),
                     "generation": registry.stat().st_mtime_ns}
            config.save(runtime / "state.json", state)
            identity, _ = bench.snapshot("vlr1b")
            self.assertEqual(identity[2], registry.stat().st_mtime_ns)
            state["generation"] -= 1
            config.save(runtime / "state.json", state)
            with self.assertRaises(ValueError):
                bench.snapshot("vlr1b")
