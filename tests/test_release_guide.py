"""Check the read-only CLI grammar without shell expansion or router access."""
import unittest
from unittest.mock import patch

import ctl
from tools import check_release


class Examples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = ctl.argument_parser()
        cls.options = {"--uninstall", "--purge", "--restore", "--verify", "--update", "--rail-file"}

    def parse(self, command):
        return check_release.check_command(command, self.parser, self.options)

    def test_examples_are_not_executed(self):
        with patch.object(ctl, "dispatch", side_effect=AssertionError), patch("subprocess.run", side_effect=AssertionError):
            for cmd in ("udr-vless selftest --full --explain", "udr-vless purge --dry-run",
                        'udr-vless update verify --version "$VERSION" --sha256 "$SHA256"',
                        'bash install.sh --proxy "$PROXY" --web 192.168.10.1 --port 4443',
                        "XRAY_ZIP=/tmp/xray.zip bash install.sh --update", "bash install.sh --verify &&",
                        "udr-vless profiles quality 1 --recover 120", "udr-vless translate main --count 3"):
                with self.subTest(cmd=cmd):
                    self.assertTrue(self.parse(cmd))
        self.assertFalse(self.parse("uname -a"))

    def test_reject_stale_usage(self):
        for cmd in ("udr-vless command-removed", "udr-vless selftest --not-a-flag",
                    "udr-vless profiles quality", "udr-vless uninstall --purge",
                    "bash install.sh --proxy", "bash install.sh --update --web 192.168.10.1",
                    "udr-vless purge --confirm"):
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                self.parse(cmd)
