"""Opt-in key-only policy with an independent, narrowly scoped rollback timer."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import config, fleet, ssh, ssh_policy as worker, vps
from test_fleet import response
from test_vps import MAIN, REPLY, ROUTE, SPEC


class KeyOnly(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        rows = {}
        self.server = fleet.add(rows, SPEC)
        config.save(self.root / fleet.FILE, rows)
        config.save(self.root / "config.json", dict(ROUTE, main=vps.make_link(SPEC, REPLY), backup=MAIN,
                                                    ips=[SPEC["ip"], "192.0.2.11"]))
        self.ticket = "e" * 64
        self.plan = dict(operation="key-only-check", id=self.server)
        self.seen = []
        self.failure = None
        self.enabled = False
        mock = patch.object(ssh, "deploy", side_effect=self._deploy)
        self.deploy = mock.start()
        self.addCleanup(mock.stop)

    def _deploy(self, spec, base, script, *, action, **kwargs):
        self.assertEqual(spec["password"], "")
        self.seen.append((action, kwargs))
        if action == "audit":
            return response()
        if action == self.failure:
            return dict(error="not safe to show to browser")
        self.assertIn(b"sshd_config", script)
        strict = self.enabled or action != "ssh-check"
        return dict(ssh=dict(key_only=strict, password=not strict, interactive=False,
                             ticket=self.ticket, ssh_port=spec["ssh_port"]))

    def apply(self):
        preview = fleet.run(self.plan, self.root)
        self.assertFalse(preview["ssh"]["key_only"])
        self.assertNotIn(self.ticket, str(preview))
        return dict(self.plan, operation="key-only", confirm=True, console=True, expected=preview["expected"])

    def test_requires_fresh_pinned_connection_and_confirmed_console(self):
        fields = self.apply()
        self.seen.clear()
        for bad in (dict(fields, confirm=1), dict(fields, console=False), dict(fields, ssh_password="no"),
                    dict(fields, expected=[]), {k: v for k, v in fields.items() if k != "console"}):
            with self.assertRaises(ValueError):
                fleet.run(bad, self.root)
        self.assertFalse(self.seen)
        result = fleet.run(fields, self.root)
        self.assertTrue(result["ssh"]["key_only"])
        self.assertEqual([k for k, v in self.seen], ["audit", "ssh-check", "ssh-begin", "ssh-confirm"])
        self.assertEqual(self.seen[-1][1], self.seen[-2][1])
        self.assertEqual(self.seen[-1][1]["expected"], self.ticket)
        self.assertRegex(self.seen[-1][1]["transaction"], "^[0-9a-f]{32}$")
        self.assertNotIn(self.seen[-1][1]["transaction"], str(result))

    def test_changed_plan_bad_binding_and_missing_ack(self):
        fields = self.apply()
        self.ticket = "1" * 64
        with self.assertRaisesRegex(ValueError, "изменились"):
            fleet.run(fields, self.root)
        self.assertFalse(any(k == "ssh-begin" for k, _ in self.seen))
        fields = self.apply()
        self.failure = "ssh-confirm"
        with self.assertRaisesRegex(ValueError, "3 минуты"):
            fleet.run(fields, self.root)
        self.failure = "ssh-check"
        with self.assertRaisesRegex(ValueError, "консоли") as exc:
            fleet.run(self.plan, self.root)
        self.assertNotIn("not safe", str(exc.exception))
        self.failure = None
        self.enabled = True
        self.assertTrue(fleet.run(self.plan, self.root)["ssh"]["key_only"])
        self.deploy.side_effect = None
        self.deploy.return_value = response(credential="f"*64)
        with self.assertRaisesRegex(ValueError, "привязки"):
            fleet.run(self.plan, self.root)

    def test_remote_shape_and_arguments(self):
        for result in (dict(ssh_port=22), dict(ssh_port=22, key_only=True, password=True,
                                            interactive=False, ticket=self.ticket)):
            self.deploy.side_effect = [response(), {"ssh": result}]
            with self.assertRaisesRegex(ValueError, "отчёт"):
                fleet.run(self.plan, self.root)
        self.assertEqual(ssh._response(0, b'{"ssh":{}}', "ssh-confirm"), {"ssh": {}})
        with self.assertRaises(ValueError):
            ssh._response(0, b'{"protection":{}}', "ssh-confirm")


class Worker(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.main = self.root / "sshd_config"
        self.folder = self.root / "sshd_config.d"
        self.folder.mkdir(mode=0o755)
        self.cfg = self.folder / "30-cloud.conf"
        self.cfg.write_text("PasswordAuthentication yes\n")
        self.cfg.chmod(0o644)
        self.target = self.folder / worker.TARGET.name
        self.main.write_text(f"Include {self.folder}/*.conf\nPort 2200\n")
        self.main.chmod(0o644)
        self.nonce = "0"*32
        self.source = self.root / ("udr-vless-key-" + self.nonce + ".conf")
        self.commands = []
        self.unusable = False
        self.methods = "any"
        self.strict_ready = False
        for item in (patch.multiple(worker, RUN=self.root, CONFIG=self.main, FOLDER=self.folder, TARGET=self.target),
                     patch.object(worker, "_platform"), patch.object(worker, "command", side_effect=self.cmd)):
            item.start()
            self.addCleanup(item.stop)

    def cmd(self, *args, **kwargs):
        self.commands.append(args)
        if args == (worker.SSHD, "-T"):
            strict = self.strict_ready or self.source.exists() and self.target.exists()
            password = "no" if strict else "yes"
            method = "publickey" if strict else self.methods
            return (f"port 2200\npasswordauthentication {password}\nkbdinteractiveauthentication no\n"
                    f"authenticationmethods {method}\npermitemptypasswords no\npubkeyauthentication yes\n").encode()
        if "reload" in args and self.unusable:
            raise worker.PolicyError("SSH_POLICY")
        return b""

    def run_step(self, action="ssh-check", ticket=None):
        return worker.run([action, "2200", self.nonce if ticket else "-", ticket or "-", "2200"])

    def start(self):
        ticket = self.run_step()["ticket"]
        self.assertFalse(self.target.exists())
        self.run_step("ssh-begin", ticket)
        self.assertEqual(self.source.read_bytes(), worker.FINAL)
        self.assertIn(b"Include ", self.target.read_bytes())
        return ticket

    def fire_timer(self, attempt=-1):
        args = [a for a in self.commands if "systemd-run" in a[0]][attempt]
        argv = args[args.index("-c")+1:]
        with patch.object(worker.sys, "argv", list(argv)), patch.object(worker.subprocess, "run") as call:
            exec(compile(argv[0], "<rollback>", "exec"), {})
            return [x.args[0] for x in call.call_args_list]

    def test_rollback_on_disconnect_and_durable_only_after_second_login(self):
        self.start()
        self.assertTrue(self.fire_timer())
        self.assertFalse(self.target.exists())
        self.assertFalse(self.source.exists())
        ticket = self.start()
        self.assertTrue(self.run_step("ssh-confirm", ticket)["key_only"])
        self.assertEqual(self.target.read_bytes(), worker.FINAL)
        self.assertFalse(self.source.exists())
        self.assertFalse(self.fire_timer())
        self.assertEqual(self.target.read_bytes(), worker.FINAL)
        self.assertEqual(self.cfg.read_text(), "PasswordAuthentication yes\n")

    def test_timer_does_not_replace_manual_changes_or_approve_stale_configuration(self):
        ticket = self.start()
        self.cfg.write_text("# changed\n")
        with self.assertRaisesRegex(worker.PolicyError, "SSH_CHANGED"):
            self.run_step("ssh-confirm", ticket)
        self.target.write_text("# changed separately\n")
        self.assertFalse(self.fire_timer())
        self.assertEqual(self.target.read_text(), "# changed separately\n")

    def test_expiring_timer_failure_to_reload_and_missing_volatile_include(self):
        ticket = self.start()
        with patch.object(worker.time, "monotonic", return_value=10**11), self.assertRaises(worker.PolicyError):
            self.run_step("ssh-confirm", ticket)
        self.source.unlink()
        with self.assertRaises(worker.PolicyError):
            self.run_step("ssh-confirm", ticket)
        self.assertTrue(self.fire_timer())
        # A retry has a new nonce, even if both trials start in the same second.
        self.nonce = "1" * 32
        self.source = self.root / ("udr-vless-key-" + self.nonce + ".conf")
        self.unusable = True
        with self.assertRaises(worker.PolicyError):
            self.run_step("ssh-begin", ticket)
        self.assertFalse(self.source.exists())
        self.assertFalse(self.fire_timer(0))
        self.assertTrue(self.target.exists())
        self.assertTrue(self.fire_timer())
        self.assertFalse(self.target.exists())

    def test_custom_ssh_mfa_mismatched_port_and_foreign_paths(self):
        with self.assertRaisesRegex(worker.PolicyError, "PROTECT_PORT"):
            worker.run(["ssh-check", "2200", "-", "-", "22"])
        for bad in ("Match User admin", "Include /etc/another/ssh.conf", "mATch=all"):
            self.cfg.write_text(bad + "\n")
            with self.assertRaisesRegex(worker.PolicyError, "SSH_UNSUPPORTED"):
                self.run_step()
        self.cfg.write_text("# Original\n")
        self.methods = "publickey,password"
        with self.assertRaisesRegex(worker.PolicyError, "SSH_UNSUPPORTED"):
            self.run_step()
        self.methods = "any"
        self.target.symlink_to(self.cfg)
        with self.assertRaisesRegex(worker.PolicyError, "SSH_UNSUPPORTED"):
            self.run_step()
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(self.cfg.read_text(), "# Original\n")

    def test_timer_must_be_armed_before_install(self):
        ticket = self.run_step()["ticket"]
        with patch.object(worker, "_armed", side_effect=worker.PolicyError("WATCHDOG")), self.assertRaises(worker.PolicyError):
            self.run_step("ssh-begin", ticket)
        self.assertFalse(self.target.exists())
        self.assertFalse(self.source.exists())
        self.assertFalse(any("reload" in args for args in self.commands))


if __name__ == "__main__":
    unittest.main()
