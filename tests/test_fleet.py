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
