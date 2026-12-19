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

    def test_installer_examples_pin_the_current_source_and_checksum_before_execution(self):
        release = {"version":"1.0.0", "sha256":"a"*64}
        url = "https://raw.githubusercontent.com/org/repo/release-1.0.0/install.sh"
        archive = "https://github.com/org/repo/archive/refs/heads/release-1.0.0.tar.gz"
        pin = "echo '" + release["sha256"] + "  install.sh' | sha256sum -c -"
        online = f"```bash\ncurl {url}\n{pin}\nbash install.sh --update\n```\n"
        offline = f"{archive}\n```sh\ntar -xf file.tar.gz\n{pin}\nbash install.sh --verify\n```\n"
        check_release.verify_readme(online + offline, release, "org/repo")
        for text in (online.replace(pin, "") + offline, online + offline.replace("a"*64, "b"*64),
                     online + online.replace(url,url.replace("1.0.0","1.0.1")) + offline,
                     online.replace(pin, "").replace("--update", "--update\n"+pin) + offline,
                     online + offline.replace(archive, archive.replace("1.0.0","1.0.1"))):
            with self.assertRaises(ValueError):
                check_release.verify_readme(text, release, "org/repo")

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
