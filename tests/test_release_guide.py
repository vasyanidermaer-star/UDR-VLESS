"""Check the read-only CLI grammar without shell expansion or router access."""
import hashlib
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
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

    def test_service_arguments_are_exactly_the_public_parser_values(self):
        for command in [["boot", "recover"], ["run"], ["panel"], *[["run-profile", p] for p in ctl.profiles.IDS]]:
            with self.subTest(command=command):
                self.assertEqual(ctl._service_args(command), self.parser.parse_args(command))
        for command in ([], ["status"], ["run", "--help"], ["panel", "start"], ["run-profile"],
                        ["boot", "recover", "x"], ["boot", "recover", "--help"], ["boot", "status"],
                        ["run-profile", "9"], ["run-profile", "../1"], ["run-profile", "1", "2"]):
            self.assertIsNone(ctl._service_args(command))

    def test_manual_recovery_uses_same_checked_dispatch_without_starting_the_panel(self):
        code = """
import argparse, os, runpy, sys
from unittest.mock import patch
path = sys.argv[1]
sys.path.insert(0, os.path.dirname(path))
from vless import firmware
sys.argv = [path, 'boot', 'recover']
with patch.object(firmware, 'recover') as recover, patch.object(os, 'geteuid') as uid, \\
     patch.object(argparse, 'ArgumentParser', side_effect=AssertionError('unexpected parser')), \\
     patch('vless.events.record') as record:
    uid.return_value = 1000
    try:
        runpy.run_path(path, run_name='__main__')
    except SystemExit as exc:
        assert 'root' in str(exc)
    else:
        raise AssertionError('missing root check')
    recover.assert_not_called()
    uid.return_value = 0
    recover.return_value = {'phase': 'retry'}
    try:
        runpy.run_path(path, run_name='__main__')
    except SystemExit as exc:
        assert exc.code == 1
    else:
        raise AssertionError('accepted failed recovery')
    recover.assert_called_once_with()
    recover.return_value = {'phase': 'ready'}
    runpy.run_path(path, run_name='__main__')
    assert recover.call_count == 2
    assert [c.args for c in record.call_args_list] == [('cli', 'boot.recover', False), ('cli', 'boot.recover', True)]
    assert 'vless.web' not in sys.modules
"""
        subprocess.run([sys.executable, "-IB", "-c", code, ctl.__file__], check=True, timeout=30,
                       stdout=subprocess.DEVNULL)

    def test_service_path_keeps_permissions_and_worker_lock_without_building_cli(self):
        # Exercise the actual __main__ path without starting any service or
        # touching the machine's /run, systemd or network.
        code = """
import argparse, os, runpy, sys
from unittest.mock import patch
path = sys.argv[1]
sys.path.insert(0, os.path.dirname(path))
from vless import monitor, profiles
assert 'vless.web' not in sys.modules
assert all('vless.'+m not in sys.modules for m in ('subscriptions', 'profile_control', 'routecheck', 'routing', 'dns'))
sys.argv = [path, 'run-profile', '8']
with patch.object(profiles, 'worker_lock') as lock, patch.object(monitor, 'run') as start, \\
     patch.object(argparse, 'ArgumentParser', side_effect=AssertionError('unexpected parser')):
    with patch.object(os, 'geteuid', return_value=1000):
        try:
            runpy.run_path(path, run_name='__main__')
        except SystemExit as exc:
            assert 'root' in str(exc)
        else:
            raise AssertionError('missing root check')
        start.assert_not_called()
        lock.assert_not_called()
    with patch.object(os, 'geteuid', return_value=0):
        runpy.run_path(path, run_name='__main__')
        lock.assert_called_once_with('8')
        lock.return_value.__enter__.assert_called_once()
        start.assert_called_once_with('8')
        lock.return_value.__exit__.assert_called_once()
        assert 'vless.web' not in sys.modules
        sys.argv = [path, 'run']
        runpy.run_path(path, run_name='__main__')
        start.assert_called_with()
        from vless import web
        sys.argv = [path, 'panel']
        with patch.object(web, 'serve') as serve, patch('vless.config.read', return_value={}):
            runpy.run_path(path, run_name='__main__')
            serve.assert_called_once()
"""
        subprocess.run([sys.executable, "-IB", "-c", code, ctl.__file__], check=True, timeout=30)

    def test_main_download_extracts_only_verified_regular_files(self):
        source = (check_release.ROOT / "install.sh").read_text()
        script = source.split('fetch_kit() {', 1)[1].split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        payload = {"VERSION": b"demo\n", "vless/static/app.js": b"demo"}
        for arch in ("amd64", "arm64"):
            for kind in ("nexus", "connect"):
                payload["vless/" + kind + "-" + arch] = b"fixture"
        digest = lambda b: hashlib.sha256(b).hexdigest()
        manifest = "".join(f"{digest(blob)}  {name}\n" for name, blob in payload.items()).encode()
        files = dict(payload, **{"SHA256SUMS": manifest, "install.sh": source.encode(), "ignored.md": b"file"})
        for variant in ("good", "manifest", "version", "installer", "duplicate", "link"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                dest = root / "src"
                dest.mkdir()
                with tarfile.open(root / "kit.tar.gz", "w:gz") as archive:
                    for name, blob in files.items():
                        item = tarfile.TarInfo("UDR-VLESS-main/" + name)
                        if {"manifest": "SHA256SUMS", "version": "VERSION", "installer": "install.sh"}.get(variant) == name:
                            blob += b"x"
                        if variant == "link" and name == "VERSION":
                            item.type = tarfile.SYMTYPE
                            item.linkname = "../outside"
                            archive.addfile(item)
                            continue
                        item.size = len(blob)
                        archive.addfile(item, io.BytesIO(blob))
                        if variant == "duplicate" and name == "VERSION":
                            archive.addfile(item, io.BytesIO(blob))
                result = subprocess.run([sys.executable, "-IB", "-", root, digest(manifest), check_release.ROOT / "install.sh"],
                                        input=script, text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode == 0, variant == "good", result.stderr)
                if variant == "good":
                    self.assertFalse((dest / "ignored.md").exists())
                    self.assertEqual((dest / "vless/static/app.js").read_bytes(), b"demo")
                self.assertFalse((root / "outside").exists())

    def test_installer_examples_pin_the_current_source_and_checksum_before_execution(self):
        release = {"version":"1.0.0", "sha256":"a"*64}
        url = "https://raw.githubusercontent.com/org/repo/release-1.0.0/install.sh"
        archive = "https://github.com/org/repo/archive/refs/heads/release-1.0.0.tar.gz"
        pin = "echo '" + release["sha256"] + "  install.sh' | sha256sum -c -"
        online = f"```bash\ncurl {url}\n{pin}\nbash install.sh --update\n```\n"
        offline = f"{archive}\n```sh\ntar -xf file.tar.gz\n{pin}\nbash install.sh --verify\n```\n"
        check_release.verify_readme(online + offline, release, "org/repo")
        main = (online + offline).replace("release-1.0.0", "main")
        check_release.verify_readme(main, release, "org/repo", ref="main")
        with self.assertRaises(ValueError):
            check_release.verify_readme(online + offline, release, "org/repo", ref="main")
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
