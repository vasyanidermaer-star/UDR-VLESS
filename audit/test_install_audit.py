"""Installer recovery tests. Run from the repository root with PYTHONPATH=.:tests."""
import errno
import subprocess
import tempfile
import unittest
from argparse import Namespace
from functools import partial
from pathlib import Path
from unittest.mock import patch

import ctl
from test_config import CFG
from vless import config, upgrade


class InstallAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = self.root / "base"
        self.base.mkdir(mode=0o700)

    def test_busy_port_leaves_first_install_retryable(self):
        """A failed bind must not leave the config that blocks a fresh install."""
        args = Namespace(cmd="setup", rail=CFG["rail"], web="192.168.10.1",
                         port=4443, vps=False)
        # config.update captures BASE at import time, so redirect the default too.
        update_here = partial(config.update, directory=self.base)
        with patch.object(ctl, "BASE", self.base), \
             patch.object(config, "BASE", self.base), \
             patch.object(config, "update", update_here), \
             patch.object(ctl, "choose_rail", return_value=CFG.copy()), \
             patch.object(ctl, "service"), \
             patch.object(ctl.subprocess, "check_output", return_value=""), \
             patch.object(ctl.socket, "socket") as socket_factory:
            bind = socket_factory.return_value.__enter__.return_value.bind
            bind.side_effect = OSError(errno.EADDRINUSE, "Address already in use")
            with self.assertRaises((OSError, ValueError, RuntimeError)):
                ctl.setup(args)
            bind.assert_called_once_with((args.web, args.port))

        self.assertFalse((self.base / "config.json").exists(),
                         "install.sh refuses to retry while config.json exists")
        self.assertFalse((self.base / "web.json").exists())

    def test_failed_service_state_query_aborts_before_stop(self):
        """A failed systemd query is not evidence that the controller is stopped."""
        stage = self.root / "stage"
        units = self.root / "units"
        units.mkdir()
        config.update(route=CFG.copy(), directory=self.base)
        for directory, version in ((self.base, "old"), (stage, "new")):
            app = directory / "app"
            (app / "systemd").mkdir(parents=True)
            (app / "VERSION").write_text(version)
            for name in ("xray", "udr-vless"):
                (directory / name).write_text(version)
                (directory / name).chmod(0o700)
            for name in upgrade.SERVICES:
                unit = name + ".service"
                (app / "systemd" / unit).write_text(version)
                if directory == self.base:
                    (units / unit).write_text(version)

        operations = []

        def systemctl(command, **kwargs):
            self.assertEqual(command[0], "systemctl")
            if command[1] in ("is-active", "show"):
                result = subprocess.CompletedProcess(
                    command, 1, stdout=b"", stderr=b"Failed to connect to bus")
                if kwargs.get("check"):
                    result.check_returncode()
                return result
            operations.append(command[1:])
            return subprocess.CompletedProcess(command, 0, stdout=b"", stderr=b"")

        with patch.object(upgrade.subprocess, "run", side_effect=systemctl) as run, \
             patch.object(upgrade.time, "sleep"):
            with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                upgrade.install_update(self.base, stage, units)
            self.assertTrue(run.called)
        self.assertEqual(operations, [], "service state is unknown, do not stop services")
        self.assertEqual((self.base / "app" / "VERSION").read_text(), "old")


if __name__ == "__main__":
    unittest.main()
