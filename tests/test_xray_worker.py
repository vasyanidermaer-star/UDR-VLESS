import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import chain, telemetry, xray_worker as worker


class WorkerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = root = Path(tmp.name)
        for setting in (patch.object(worker, "ROOT", root / "cgroups"), patch.object(worker, "PROC", root / "proc"),
                        patch.dict(os.environ, UDR_XRAY_MEMORY_MIB="192")):
            setting.start()
            self.addCleanup(setting.stop)
        self.parent = worker.ROOT / worker.UNIT
        self.parent.mkdir(parents=True)
        self.control = self.parent / "cgroup.subtree_control"
        self.control.write_text("pids")
        (self.parent / "cgroup.controllers").write_text("memory pids")
        self.member("self", "supervisor")
        self.cfg = self.root / "vlmain.json"
        self.child = self.parent / "xray-vlmain"
        self.child.mkdir()
        (self.child / "cgroup.procs").write_text("")
        (self.child / "memory.max").write_text("max")

    def member(self, pid, leaf):
        directory = worker.PROC / str(pid)
        directory.mkdir(exist_ok=True, parents=True)
        (directory / "cgroup").write_text("0::/" + worker.UNIT + "/" + leaf + "\n")

    def test_only_declared_channels_inside_service(self):
        self.assertEqual(worker._DEVICES, {chain.device(slot, role) for slot in chain.SLOTS for role in chain.ROLES})
        for slot in chain.SLOTS:
            for role in chain.ROLES:
                name = chain.device(slot, role)
                self.assertEqual(worker._group(name), "xray-" + name)
        for name in ("", "../vlmain", "vlmain/..", "vlr0m", "vlr9e6", "vlr3e7", "vlbackup2", "eth0"):
            with self.assertRaises(ValueError):
                worker.enter(name)

    def test_manual_disabled_or_incompatible_execution_keeps_direct_command(self):
        cmd = worker.command(worker.BINARY, self.cfg)
        self.assertEqual(cmd, [sys.executable, "-ISB", str(Path(worker.__file__).absolute()), str(self.cfg)])
        direct = [str(worker.BINARY), "run", "-c", str(self.cfg)]
        self.assertEqual(worker.command(Path("/tmp/test"), self.cfg)[0], "/tmp/test")
        for value in ("0", "", "-1", "128", "4097", "2048MiB", "0192 ", "٠١٩٢", "192\n", "00192"):
            with patch.dict(os.environ, UDR_XRAY_MEMORY_MIB=value):
                self.assertEqual(worker.command(worker.BINARY, self.cfg), direct)
                self.assertFalse(worker.enter("vlmain"))
        with patch.dict(os.environ, UDR_XRAY_MEMORY_MIB="384"):
            self.assertEqual(worker._limit(), 384 * worker.MIB)
        self.member("self", "other")
        self.assertFalse(worker.enter("vlmain"))
        self.assertEqual(worker.command(worker.BINARY, self.cfg), direct)
        (worker.PROC / "self" / "cgroup").unlink()
        self.assertEqual(worker.command(worker.BINARY, self.cfg), direct)
        self.assertEqual(self.control.read_text(), "pids")

    def test_no_memory_controller_or_existing_process_is_left_alone(self):
        (self.parent / "cgroup.controllers").write_text("pids")
        self.assertFalse(worker.enter("vlmain"))
        self.assertEqual(self.control.read_text(), "pids")
        (self.parent / "cgroup.controllers").write_text("memory")
        (self.child / "cgroup.procs").write_text("123\n")
        self.assertFalse(worker.enter("vlmain"))
        self.assertEqual((self.child / "cgroup.procs").read_text(), "123\n")
        self.assertEqual((self.child / "memory.max").read_text(), "max")
        (self.parent / "xray-vlbackup").symlink_to(self.child)
        self.assertFalse(worker.enter("vlbackup"))

    def test_join_only_self_after_setting_verified_limit(self):
        with patch.object(worker, "_member", side_effect=[True, True]) as member:
            self.assertTrue(worker.enter("vlmain"))
            self.assertEqual(member.call_args_list[-1].args, ("self", "xray-vlmain"))
        self.assertEqual(self.control.read_text(), "+memory")
        self.assertEqual((self.child / "memory.max").read_text(), str(192 * 1024**2))
        self.assertEqual((self.child / "cgroup.procs").read_text(), "0")

    def test_exec_never_uses_user_command_or_extra_arguments(self):
        for error in (OSError("unavailable"), ValueError("invalid"), None):
            with patch.object(worker, "enter", side_effect=error) as enter, patch.object(os, "execv") as launch:
                worker.run(self.cfg)
                enter.assert_called_once_with("vlmain")
                launch.assert_called_once_with(worker.BINARY, [str(worker.BINARY), "run", "-c", str(self.cfg)])

    def test_limit_must_use_existing_control_file_and_never_follow_a_link(self):
        cap = self.child / "memory.max"
        cap.unlink()
        with self.assertRaises(FileNotFoundError):
            worker.enter("vlmain")
        self.assertFalse(cap.exists())
        marker = self.root / "unchanged"
        marker.write_text("unchanged")
        cap.symlink_to(marker)
        with self.assertRaises(OSError):
            worker.enter("vlmain")
        self.assertEqual(marker.read_text(), "unchanged")
        self.assertEqual((self.child / "cgroup.procs").read_text(), "")

    def test_cold_launch_does_not_import_optional_python_modules(self):
        # A separate interpreter really starts up per TUN. Check its isolated
        # entry point with a synthetic cgroup and intercept the final exec.
        code = """
import os, sys
sys.path.insert(0, sys.argv[1])
before = set(sys.modules)
import xray_worker as worker
worker.PROC, worker.ROOT, path = sys.argv[2:5]
calls = []
os.execv = lambda *a: calls.append(a)
worker.run(path)
assert calls == [(worker.BINARY, [worker.BINARY, "run", "-c", path])]
assert not ({"site", "re", "pathlib"} & (set(sys.modules) - before))
assert sys.flags.no_site and sys.flags.isolated and sys.flags.dont_write_bytecode
"""
        cmd = worker.command(worker.BINARY, self.cfg)
        subprocess.run([*cmd[:2], "-c", code, str(Path(cmd[2]).parent),
                        str(worker.PROC), str(worker.ROOT), str(self.cfg)], check=True, timeout=10)
        self.assertEqual((self.child / "memory.max").read_text(), str(192 * 1024**2))
        self.assertEqual((self.child / "cgroup.procs").read_text(), "0")

    def test_usage_must_match_process_and_never_uses_unverified_default(self):
        self.member(123, "xray-vlmain")
        (self.child / "memory.max").write_text(str(192 * worker.MIB))
        (self.child / "memory.current").write_text("23450")
        (self.child / "memory.events").write_text("low 0\noom 3\noom_kill 2\n")
        self.assertEqual(worker.usage("vlmain", 123), dict(memory_limit_bytes=192 * worker.MIB,
                         memory_current_bytes=23450, oom_kills=2))
        self.assertEqual(worker.usage("vlbackup", 123), {})
        self.member(123, "supervisor")
        self.assertEqual(worker.usage("vlmain", 123), {})
        self.member(123, "xray-vlmain")
        (self.child / "memory.max").write_text("max")
        self.assertIsNone(telemetry.safe(worker.usage, "vlmain", 123))
