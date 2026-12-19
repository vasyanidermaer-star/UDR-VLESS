"""VPS safeguards with an isolated filesystem. Never run a real package or service change."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from vless import remote as host


class VPSProtection(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.etc = root / "etc"
        self.jail = self.etc / "fail2ban/jail.d/95-udr-vless.local"
        self.periodic = self.etc / "apt/apt.conf.d/90udr-vless-periodic"
        for path in self.jail, self.periodic:
            path.parent.mkdir(parents=True, mode=0o755)
        self.packages = set()
        self.units = set()
        self.automatic = False
        self.existing_jail = False
        self.reboot = False
        self.config_ok = True
        self.tamper = False
        self.changes = []
        self.simulation = b"Inst fail2ban (1.0 Debian:stable)\nConf fail2ban (1.0 Debian:stable)\n"
        self.report = dict(audit=dict(credential="1" * 64, active=True, listening=True, config=True, unit=True))
        for ctx in (patch.object(host.shutil, "which", return_value="/usr/sbin/iptables"),
                    patch.dict(os.environ, {"SSH_CONNECTION":"192.0.2.1 5555 192.0.2.2 2222"}),
                    patch.multiple(host, ETC=self.etc, JAIL_FILE=self.jail, APT_FILE=self.periodic, LOCK=root / "lock",
                                   TRIAL=root/"pending.conf", platform_check=lambda:None, command=self.command),
                    patch.object(host, "audit", return_value=self.report),
                    patch.object(host, "_snapshot", return_value="b" * 64), patch.object(host.time, "sleep")):
            ctx.start()
            self.addCleanup(ctx.stop)

    def launch(self, token="-"):
        def install(args, **kw):
            self.assertEqual(args, [*host.APT, "install", *(p for p in host.PACKAGES if p not in self.packages)])
            self.assertEqual(kw["env"]["DEBIAN_FRONTEND"], "noninteractive")
            self.assertEqual(kw["umask"], 0o022)
            self.assertIn("--no-remove", args)
            self.assertIn("--no-upgrade", args)
            self.assertNotIn("upgrade", args)
            self.packages.update(host.PACKAGES)
            self.changes.append("install")
        with patch.object(host.subprocess, "run", side_effect=install):
            return host.protect(443, "www.example.org", 2222, token)["protection"]

    def command(self, *args, error="SERVICE", check=True):
        rc, data = 0, b""
        if args[0] == "dpkg-query":
            data = b"installed" if args[-1] in self.packages else b""
            rc = 0 if data else 1
        elif args == ("dpkg","--audit"):
            pass
        elif args[0] == "apt-get":
            self.assertIn("--simulate", args)
            self.assertIn("--no-remove", args)
            data = self.simulation
        elif args == ("apt-config","dump"):
            data = b'Acquire::http::Proxy "private";\n'
            if self.reboot:
                data += b'Unattended-Upgrade::Automatic-Reboot "true";\n'
            if self.automatic or self.periodic.is_file():
                data += host.PERIODIC.encode()
        elif args[0] == "systemctl":
            self.assertIn(args[-1], (*host.DAILY,host.BAN))
            if args[1] in ("is-active","is-enabled"):
                rc = 0 if args[-1] in self.units else 3
            else:
                self.assertEqual(args[1:3], ("enable", "--now"))
                self.changes.append(args[-1])
                self.units.add(args[-1])
        elif args == ("fail2ban-client", "status", "sshd"):
            rc = 0 if self.jail.is_file() or self.existing_jail else 1
        elif args == ("fail2ban-client", "-t"):
            if self.tamper:
                self.jail.write_text("owner edits")
            rc = 0 if self.config_ok else 1
        elif args == ("fail2ban-client", "reload", "--if-exists", "sshd"):
            self.changes.append("reload")
        else:
            self.fail(str(args))
        if check and rc:
            raise host.Failure(error)
        return subprocess.CompletedProcess(args, rc, stdout=data, stderr=b"")

    def test_preview_apply_and_repeat(self):
        preview = self.launch()
        self.assertNotIn("private", str(preview))
        self.assertEqual(preview["missing"],list(host.PACKAGES))
        self.assertFalse(self.changes)
        self.assertFalse(self.jail.exists() or self.periodic.exists())
        state = self.launch(preview["ticket"])
        self.assertEqual(state["missing"],[])
        self.assertTrue(all(state[k] for k in ("sshd","fail2ban","timers","periodic","managed_jail","managed_apt")))
        self.assertEqual(self.changes,["install",host.BAN,*host.DAILY])
        self.assertEqual(self.jail.read_text(),host._jail_text(2222))
        self.assertEqual(self.periodic.read_text(),host.PERIODIC)
        self.changes.clear()
        self.assertEqual(self.launch(state["ticket"]),state)
        self.assertFalse(self.changes)

    def test_protect_uses_actual_server_port_even_without_sudo_environment(self):
        args = ["2222", "-", "443", "www.example.org"]
        self.assertEqual(host.parse_protection(args + ["2222"]), (443, "www.example.org", 2222, "-"))
        for port in ("22", "", "2222 ", "unexpected"):
            with self.assertRaisesRegex(host.Failure, "PROTECT_PORT"):
                host.parse_protection(args + [port])
        with self.assertRaisesRegex(host.Failure, "ARGUMENTS"):
            host.parse_protection(args)

    def test_running_daemon_without_jail_requires_a_supported_action(self):
        self.units.add(host.BAN)
        plan = self.launch()
        with patch.object(host.shutil, "which", return_value=None):
            with self.assertRaisesRegex(host.Failure, "PROTECT_FIREWALL"):
                self.launch()
        with patch.object(host.shutil, "which", side_effect=lambda name: name == "nft"):
            with self.assertRaisesRegex(host.Failure, "PROTECT_CHANGED"):
                self.launch(plan["ticket"])
            self.assertFalse(self.changes)
            self.launch(self.launch()["ticket"])
            self.assertIn("banaction = nftables-multiport", self.jail.read_text())
            self.assertEqual(self.changes, ["install", "reload", *host.DAILY])

    def test_preserve_working_policy_and_existing_jail(self):
        self.packages.update(host.PACKAGES)
        self.automatic = self.existing_jail = True
        self.units.add(host.BAN)
        (self.jail.parent / "custom.local").write_text("owner settings")
        result = self.launch(self.launch()["ticket"])
        self.assertTrue(result["sshd"])
        self.assertFalse(result["managed_jail"])
        self.assertFalse(self.jail.exists() or self.periodic.exists())
        self.assertEqual(self.changes,list(host.DAILY))

    def test_plan_rejects_replaced_packages_wrong_port_and_custom_settings(self):
        preview = self.launch()
        self.simulation += b"Inst libsystemd0 (1.0 Debian:stable)\n"
        with self.assertRaisesRegex(host.Failure,"PROTECT_CHANGED"):
            self.launch(preview["ticket"])
        for flag in (b"Remv foo",b"Inst foo [1.0] (2.0 Debian:stable)",b"Purg foo",b""):
            self.simulation = flag
            with self.assertRaisesRegex(host.Failure,"APT_PLAN"):
                self.launch()
        with patch.dict(os.environ, {"SSH_CONNECTION":"192.0.2.1 5151 192.0.2.2 22"}), self.assertRaisesRegex(host.Failure,"PROTECT_PORT"):
            self.launch()
        self.reboot = True
        with self.assertRaisesRegex(host.Failure,"PROTECT_REBOOT"):
            self.launch()
        self.reboot = False
        self.jail.write_text("owner")
        with self.assertRaisesRegex(host.Failure,"PROTECT_CONFLICT"):
            self.launch()
        self.assertEqual(self.jail.read_text(),"owner")
        self.assertFalse(self.changes)

    def test_no_following_symlinks_or_blind_rollback(self):
        self.jail.symlink_to(self.etc / "elsewhere")
        with self.assertRaisesRegex(host.Failure,"PROTECT_CONFLICT"):
            self.launch()
        self.jail.unlink()
        self.config_ok = False
        with self.assertRaisesRegex(host.Failure,"PROTECTION"):
            self.launch(self.launch()["ticket"])
        self.assertFalse(self.jail.exists() or self.periodic.exists())
        self.assertEqual(self.changes,["install"])
        self.tamper = True
        with self.assertRaisesRegex(host.Failure,"PROTECTION"):
            self.launch(self.launch()["ticket"])
        self.assertEqual(self.jail.read_text(),"owner edits")

    @unittest.skipUnless(shutil.which("apt-config"), "APT unavailable")
    def test_read_only_real_apt_parser_with_isolated_config(self):
        conf = self.etc / "test-apt.conf"
        empty = self.etc / "empty"
        empty.mkdir()
        conf.write_text('Dir::Etc::parts "' + str(empty) + '";\nDir::Etc::main "/dev/null";\n' + host.PERIODIC)
        def read(*args, **kwargs):
            self.assertEqual(args, ("apt-config","dump"))
            return subprocess.run(list(args), env=dict(os.environ,APT_CONFIG=str(conf)), capture_output=True, check=True)
        with patch.object(host, "command", side_effect=read):
            self.assertEqual(host._apt_settings(), (True, False))
            conf.write_text(conf.read_text()+'APT::Periodic::Enable "0";\nUnattended-Upgrade::Automatic-Reboot "true";\n')
            self.assertEqual(host._apt_settings(), (False, True))
