"""Interactive UI fixtures, never use a real shell profile or /data."""
import io
import os
from pathlib import Path
import pty
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from vless import backup, login_screen as login, menu, upgrade


class Menu(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = self.root / "installed"
        self.base.mkdir()
        self.profile = self.root / "profile.d/udr-vless.sh"
        self.profile.parent.mkdir()
        self.hush = self.root / "home/.hushlogin"
        self.hush.parent.mkdir()

    def screen(self, mode, quiet=False):
        return login.configure(mode, quiet, self.base, self.profile, self.hush)

    def test_explicit_summary_dashboard_quiet_restore_and_detach(self):
        self.assertIn(login.FILE, upgrade.STATE)
        self.assertNotIn(login.FILE, backup.PORTABLE_STATE)
        self.assertEqual(self.screen("summary")["profile"], "managed")
        self.assertFalse(self.hush.exists())
        self.assertEqual(self.screen("dashboard", True)["hushlogin"], "managed")
        self.assertEqual(self.profile.read_bytes(), login.SCRIPT)
        self.assertEqual(self.hush.read_bytes(), login.MARK)
        self.profile.unlink()
        login.restore(self.base, self.profile, self.hush)
        self.assertEqual(self.profile.read_bytes(), login.SCRIPT)
        login.detach(self.base, self.profile, self.hush)
        self.assertFalse(self.profile.exists() or self.hush.exists())
        login.restore(self.base, self.profile, self.hush)
        self.assertTrue(self.profile.exists() and self.hush.exists())
        self.screen("off")
        self.assertFalse(self.profile.exists() or self.hush.exists() or (self.base/login.FILE).exists())

    def test_foreign_profile_and_existing_hushlogin_never_modified(self):
        self.hush.write_bytes(b"personal")
        self.profile.write_text("custom")
        with self.assertRaises(ValueError):
            self.screen("dashboard", True)
        self.assertEqual(self.profile.read_text(), "custom")
        self.profile.unlink()
        self.assertEqual(self.screen("summary", True)["hushlogin"], "foreign")
        self.profile.unlink()
        self.profile.symlink_to(self.hush)
        self.screen("off")
        self.assertTrue(self.profile.is_symlink())
        self.assertEqual(self.hush.read_bytes(), b"personal")
        with self.assertRaises(ValueError):
            login.configure("dashboard", True, self.base)

    def test_menu_cancellation_unknown_command_and_error_keep_session(self):
        with patch("sys.stdin.isatty", return_value=True), patch("sys.stdout", new=io.StringIO()) as out, \
                patch.object(menu, "_command", return_value=0) as cli, \
                patch("builtins.input", side_effect=["8","n","9","n","untrusted","1","0"]):
            with patch.object(out, "isatty", return_value=True):
                menu.run(self.base)
            cli.assert_called_once_with(str(self.base/"udr-vless"), "dashboard")
        with patch("sys.stdin.isatty", return_value=False), self.assertRaises(ValueError):
            menu.run(self.base)

    def test_menu_update_rechecks_selection_and_needs_typed_approval(self):
        review = dict(version="1.6.1", newer=True, ci="success", channel="branch", branch="dev/snippet",
                      sha256="d"*64, commit="1"*40)
        answer = dict(validated=True, release=review)
        with patch.object(menu, "_json", return_value=answer) as fetch, patch.object(menu, "_command", return_value=0) as cli, \
                patch("builtins.print"), patch("builtins.input", side_effect=["y","", "y","UPDATE"]):
            self.assertFalse(menu._update("cmd"))
            cli.assert_not_called()
            self.assertTrue(menu._update("cmd"))
            self.assertEqual(cli.call_args.args[3:], fetch.call_args.args[3:])
            self.assertIn("dev/snippet", cli.call_args.args)
            self.assertIn("1"*40, cli.call_args.args)
            self.assertIn("tunnel", cli.call_args.args)

    def test_noninteractive_login_hook_is_silent_and_interactive_runs_once(self):
        marker = self.root / "called"
        cmd = self.base / "udr-vless"
        cmd.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >>' + str(marker) + '\n')
        cmd.chmod(0o700)
        self.screen("summary")
        code = login.SCRIPT.decode().replace("/data/udr-vless", str(self.base)).replace("$(id -u)", "0")
        env = dict(PATH="/usr/bin:/bin",SSH_CONNECTION="fixture",SSH_TTY="fixture")
        result = subprocess.run(["bash","-c",code], env=env, capture_output=True, check=True)
        self.assertEqual(result.stdout+result.stderr, b"")
        self.assertFalse(marker.exists())
        master, slave = pty.openpty()
        try:
            for params in ({"SSH_ORIGINAL_COMMAND":"scp"}, {"SSH_CONNECTION":""}, {}):
                subprocess.run(["bash","--noprofile","--norc","-ic", code + "\n" + code], env=dict(env,**params),
                               stdin=slave, stdout=slave, stderr=subprocess.PIPE, timeout=6, check=True)
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(marker.read_text(), "ssh-login show\n")

    def test_installer_reopens_menu_only_with_terminal_and_no_flags_unlocks_installer(self):
        command = self.base / "udr-vless"
        marker = self.root / "called"
        command.write_text('#!/bin/bash\nflock -n ' + str(self.base/"install.lock") +
                           ' true && printf "%s\\n" "$*" >>' + str(marker) + '\n')
        command.chmod(0o700)
        (self.base/"config.json").write_text('{"existing":true}')
        folder = self.base / "app/vless"
        folder.mkdir(parents=True)
        (folder/"menu.py").write_text("# fixture")
        script = (Path(__file__).resolve().parents[1] / "install.sh").read_text()
        script = script.replace("BASE=/data/udr-vless", "BASE=" + str(self.base))
        script = script.replace("[[ $EUID == 0 ]]", "true")
        script = script.replace("[[ -d /data && -d /run/systemd/system && -c /dev/net/tun ]]", "true")
        self.assertNotEqual(subprocess.run(["bash", "-c",script], capture_output=True).returncode, 0)
        master, slave = pty.openpty()
        try:
            for args in (["--web", "10.0.0.1"], []):
                proc = subprocess.run(["bash","-c", script, "installer", *args], stdin=slave, stdout=slave,
                                      stderr=subprocess.PIPE, timeout=6)
                self.assertEqual(proc.returncode == 0, not args, proc.stderr)
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(marker.read_text(), "menu\n")
        self.assertEqual((self.base / "config.json").read_text(), '{"existing":true}')
