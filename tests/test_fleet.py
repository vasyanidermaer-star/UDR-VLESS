"""Managed endpoints are explicit, pinned, and independent of channel ordering."""
import fcntl
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest.mock import patch

from vless import config, fleet, profiles, remote, ssh, vps
from test_vps import MAIN, REPLY, SPEC, ROUTE


def response(client=REPLY, **overrides):
    data = dict.fromkeys(fleet.CHECKS, True)
    data.update(credential=remote.credential_hash(client), version=remote.VERSION, free_mib=42)
    data.update(overrides)
    return dict(audit=data)


class Fleet(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.link = vps.make_link(SPEC, REPLY)
        self.pair = dict(ROUTE, main=self.link, backup=MAIN, ips=[SPEC["ip"], "192.0.2.11"])
        config.save(self.root / "config.json", self.pair)
        self.fields = dict(operation="register", profile="primary", role="main", name="West",
                           ip=SPEC["ip"], user="root", ssh_port=22, fingerprint=SPEC["fingerprint"],
                           ssh_password=SPEC["password"])

    def call(self, operation, **args):
        return fleet.run(dict(operation=operation, **args), self.root)

    @patch.object(ssh, "deploy", return_value=response())
    def test_repeat_registration_checks_release_and_server_before_commit(self, deploy):
        first = fleet.run(self.fields, self.root)["id"]
        self.assertEqual(self.call("forget", id=first)["servers"], [])
        args = dict(version="28.1.1", arch="arm64", sha256="d"*64)
        build = dict(args, binary="a"*64)
        fields = dict(self.fields, **args)
        deploy.reset_mock()
        with patch("vless.vps_release.reattach", return_value=build) as approve:
            for request in (dict(self.fields, arch="arm64"), dict(fields, build=build)):
                with self.assertRaises(ValueError):
                    fleet.run(request, self.root)
            approve.assert_not_called()
            deploy.assert_not_called()
            for change in (dict(version=remote.VERSION), dict(arch="amd64"), dict(active=False),
                           dict(credential="f"*64)):
                deploy.return_value = response(**dict(dict(version="28.1.1", arch="arm64"), **change))
                with self.assertRaises(ValueError):
                    fleet.run(fields, self.root)
                self.assertEqual(fleet.records(self.root), {})
            deploy.return_value = response(version="28.1.1", arch="arm64")
            result = fleet.run(fields, self.root)
            approve.assert_called_with(self.root, config.RUN, **args)
            self.assertEqual(deploy.call_args.args[0]["build"], build)
            self.assertEqual(result["id"], first)
            self.assertEqual(fleet.records(self.root)[first]["build"], build)
            self.assertTrue(result["audit"]["healthy"])
            self.assertNotIn(SPEC["password"], str(fleet.records(self.root)))

    @patch.object(ssh, "deploy", return_value=response())
    def test_explicit_import_audit_role_changes_and_forget(self, deploy):
        self.assertEqual(self.call("list")["servers"], [])
        self.assertEqual(len(self.call("list")["channels"]), 1)
        result = fleet.run(self.fields, self.root)
        self.assertTrue(result["audit"]["healthy"])
        self.assertEqual(deploy.call_args.kwargs, {"action": "audit"})
        server_id = result["id"]
        path = self.root / fleet.FILE
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        for text in (path.read_text(), str(result), str(self.call("list"))):
            for private in (SPEC["password"], *REPLY.values(), remote.credential_hash(REPLY), "vless://"):
                self.assertNotIn(private, text)
        config.save(self.root / "config.json", dict(self.pair, main=MAIN, backup=self.link, ips=self.pair["ips"][::-1]))
        config.save(self.root / profiles.REGISTRY, {"1": dict(self.pair, rail="wgclt2", enabled=False)})
        current = self.call("rename", id=server_id, name="New")["servers"][0]
        self.assertEqual(current["name"], "New")
        self.assertEqual([x["role"] for x in current["bindings"]], ["backup", "main"])
        self.assertFalse(current["bindings"][1]["enabled"])
        deploy.return_value = response(active=False)
        self.assertFalse(self.call("audit", id=server_id, ssh_password="")["audit"]["healthy"])
        deploy.return_value = response(credential="f" * 64)
        self.assertFalse(self.call("audit", id=server_id, ssh_password="")["audit"]["bindings"][0]["matches"])
        self.assertEqual(self.call("forget", id=server_id)["servers"], [])
        self.assertEqual(config.read(self.root / "config.json")["backup"], self.link)

    @patch.object(ssh, "deploy", return_value=response())
    def test_security_plan_is_bound_to_matching_registered_channels_and_hides_credentials(self, deploy):
        server = fleet.run(self.fields, self.root)["id"]
        credential = remote.credential_hash(REPLY)
        plan = dict(credential=credential, ticket="a"*64, missing=["fail2ban"], ssh_port=22, managed_apt=False,
                    managed_jail=False, fail2ban=False, sshd=False, timers=True, periodic=True)
        deploy.return_value = {"protection":plan}
        pre = self.call("protect-check", id=server)
        self.assertFalse(pre["protection"]["ok"])
        self.assertNotIn(credential, str(pre))
        self.assertNotIn(plan["ticket"], str(pre))
        self.assertEqual(deploy.call_args.args[0]["password"], "")
        args = dict(id=server, confirm=True, expected=pre["expected"])
        deploy.reset_mock()
        for bad in (dict(args, ssh_password="x"), dict(args, command="id"), dict(args, expected="not-a-plan"),
                    dict(args, confirm=1)):
            with self.assertRaises(ValueError):
                self.call("protect", **bad)
        deploy.assert_not_called()
        for changes in (dict(credential="f"*64), dict(ticket="c"*64), dict(sshd=True),
                        dict(unexpected="secret"), dict(missing=["other-package"]), dict(ssh_port=443)):
            deploy.return_value = {"protection":dict(plan, **changes)}
            with self.assertRaises(ValueError):
                self.call("protect", **args)
            self.assertEqual(deploy.call_args.kwargs["action"], "protect-check")
        done = dict(plan, sshd=True, fail2ban=True, missing=[], ticket="f"*64)
        deploy.side_effect = [{"protection":plan}, {"protection":done}]
        result = self.call("protect", **args)
        self.assertTrue(result["protection"]["ok"])
        self.assertEqual(deploy.call_args.kwargs, {"action":"protect","expected":plan["ticket"]})
        self.assertNotIn(credential, str(result))
        config.save(self.root / "config.json", {})
        deploy.reset_mock()
        with self.assertRaises(ValueError):
            self.call("protect", **args)
        deploy.assert_not_called()

    @patch.object(ssh, "deploy", return_value=response())
    def test_strict_input_and_channel_ownership_before_ssh(self, deploy):
        for changes in ({"role": "backup"}, {"ip": "192.0.2.33"}, {"host": "other.example"},
                        {"role": "extra1"}, {"profile": "0"}, {"user": "bad user"}, {"fingerprint": "bad"},
                        {"ssh_port": "22;false"}, {"name": "\n"}, {"ssh_password": "\r"}):
            with self.assertRaises(ValueError):
                fleet.run(dict(self.fields, **changes), self.root)
        deploy.assert_not_called()
        for value in (None, {}, {"error": SPEC["password"]}, {"audit": {}}, response(credential="b" * 64),
                      response(free_mib=True), response(version="unknown"), response(extra=SPEC["password"]),
                      response(active=1)):
            deploy.return_value = value
            with self.assertRaises(ValueError) as failure:
                fleet.run(self.fields, self.root)
            self.assertNotIn(SPEC["password"], str(failure.exception))
        self.assertFalse((self.root / fleet.FILE).exists())

    @patch.object(ssh, "deploy", return_value=response())
    def test_config_changed_during_registration_and_competing_writers(self, deploy):
        def replace(*_args, **_kw):
            config.save(self.root / "config.json", dict(self.pair, mtu=1401))
            return response()
        deploy.side_effect = replace
        with self.assertRaises(ValueError):
            fleet.run(self.fields, self.root)
        for path in (".vps.lock", "install.lock"):
            with (self.root / path).open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with self.assertRaises(ValueError):
                    fleet.run(self.fields, self.root)
        self.assertFalse((self.root / fleet.FILE).exists())

    def test_cli_protection_requires_matching_confirmation_and_never_prompts_for_ssh(self):
        import ctl
        from vless import events
        parser = ctl.argument_parser()
        args = ["vps", "protect", "a" * 16]
        apply = ["--apply", "b" * 64]
        with patch.object(fleet, "run", return_value={}) as run, patch.object(ctl, "secret") as secret, \
                patch("builtins.print"):
            for extra in (apply, ["--confirm"]):
                with self.assertRaises(ValueError):
                    ctl.dispatch(parser.parse_args(args + extra))
            run.assert_not_called()
            for extra in ([], apply + ["--confirm"]):
                parsed = parser.parse_args(args + extra)
                ctl.dispatch(parsed)
                fields = dict(operation="protect-check", id=args[2])
                if extra:
                    fields.update(operation="protect", confirm=True, expected=apply[1])
                self.assertEqual(run.call_args.args[0], fields)
                self.assertEqual(events.cli_action(parsed), "vps.protect" if extra else None)
            secret.assert_not_called()

    @patch.object(ssh, "deploy", return_value=response())
    def test_addkey_only_for_confirmed_target_and_uses_key_for_verification(self, deploy):
        identifier = fleet.run(self.fields, self.root)["id"]
        deploy.reset_mock()
        plan = self.call("key-preview", id=identifier)
        self.assertIn(self.fields["ip"], plan["target"])
        self.assertTrue(plan["public_key"].startswith("ssh-ed25519 "))
        self.assertNotIn(SPEC["password"], str(plan))
        payload = dict(id=identifier, confirm=True, expected=plan["expected"], ssh_password="synthetic-only")
        for change in (dict(confirm=False), dict(ssh_password=""), dict(expected="0"*64), dict(key="injected")):
            with self.assertRaises(ValueError):
                self.call("addkey", **dict(payload, **change))
        self.call("rename", id=identifier, name="Test")
        with self.assertRaises(ValueError):
            self.call("addkey", **payload)
        deploy.assert_not_called()
        payload["expected"] = self.call("key-preview", id=identifier)["expected"]
        deploy.side_effect = [dict(added=True), response(), dict(added=False), response()]
        for added in (True, False):
            self.assertEqual(self.call("addkey", **payload), dict(id=identifier, added=added, verified=True))
            send, verify = deploy.call_args_list[-2:]
            self.assertEqual(send.kwargs, dict(action="addkey", expected=plan["public_key"].split()[1]))
            self.assertEqual(verify.kwargs, dict(action="audit"))
            self.assertEqual(verify.args[0]["password"], "")
        self.assertNotIn(payload["ssh_password"], (self.root / fleet.FILE).read_text())
        deploy.side_effect = [dict(added=True), ValueError("sensitive")]
        with self.assertRaisesRegex(ValueError, "authorized_keys"):
            self.call("addkey", **payload)
        config.save(self.root / "config.json", {})
        with self.assertRaises(ValueError):
            self.call("key-preview", id=identifier)

    def test_authorize_preserves_existing_options_and_refuses_symlinks(self):
        from vless import ssh_authorize
        blob = self.call("key")["public_key"].split()[1]
        home, foreign = self.root / "home", self.root / "foreign"
        home.mkdir()
        folder = home / ".ssh"
        folder.mkdir(mode=0o700)
        path = folder / "authorized_keys"
        foreign.write_bytes(b"existing")
        path.symlink_to(foreign)
        with self.assertRaises(OSError):
            ssh_authorize.authorize(str(home), blob)
        self.assertEqual(foreign.read_bytes(), b"existing")
        path.unlink()
        path.write_bytes(b"existing")
        self.assertTrue(ssh_authorize.authorize(str(home), blob))
        self.assertFalse(ssh_authorize.authorize(str(home), blob))
        self.assertEqual(path.read_text(), "existing\nrestrict ssh-ed25519 " + blob + " udr-vless\n")
        original = 'command="restricted" ssh-ed25519 ' + blob + " personal\n"
        path.write_text(original)
        self.assertFalse(ssh_authorize.authorize(str(home), blob))
        self.assertEqual(path.read_text(), original)
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            ssh_authorize.authorize(str(home), blob)
        with self.assertRaises(ValueError):
            ssh_authorize.authorize(str(home), "x"*68)

    @patch.object(ssh, "deploy", return_value=response())
    def test_vps_route_checks_target_and_preserves_choice_across_registration(self, deploy):
        identifier = fleet.run(self.fields, self.root)["id"]
        row = self.call("list")["servers"][0]
        fields = dict(id=identifier, via="primary/backup", confirm=True, expected=row["route_revision"])
        with patch.object(ssh, "scan", return_value=dict(fingerprint="wrong")) as check:
            with self.assertRaises(ValueError):
                self.call("route", **fields)
            self.assertNotIn("via", self.call("list")["servers"][0])
            check.return_value = {"fingerprint": SPEC["fingerprint"]}
            after = self.call("route", **fields)["servers"][0]
            check.assert_called_with(SPEC["ip"], 22, self.root, selected="primary/backup")
            self.assertEqual(after["via"], "primary/backup")
            with self.assertRaises(ValueError):
                self.call("route", **dict(fields, via="system"))
            self.call("audit", id=identifier, ssh_password="")
            self.assertEqual(deploy.call_args.args[0]["via"], "primary/backup")
            self.assertEqual(fleet.run(self.fields, self.root)["id"], identifier)
            self.assertEqual(self.call("list")["servers"][0]["via"], "primary/backup")
            restored = self.call("route", **dict(fields, via="system", expected=after["route_revision"]))
            self.assertNotIn("via", restored["servers"][0])
            self.assertEqual(check.call_count, 2)

    def test_validate_stored_fields(self):
        records = {}
        server_id = fleet.add(records, SPEC)
        for field in ("ip", "port", "ssh_port", "fingerprint", "password", "user", "sni", "name"):
            config.save(self.root / fleet.FILE, {server_id: dict(records[server_id], **{field: "!" * 99})})
            with self.assertRaises(ValueError):
                self.call("list")

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH client")
    def test_local_key_is_not_replaced_or_exposed(self):
        result = self.call("key")
        path = self.root / "ssh" / fleet.IDENTITY
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        before = path.read_bytes()
        self.assertRegex(result["public_key"], r"^ssh-ed25519 [a-zA-Z/0-9+]{68} udr-vless$")
        self.assertEqual(self.call("key"), result)
        self.assertEqual(path.read_bytes(), before)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.call("key")
        self.assertEqual(path.read_bytes(), before)
