"""Client-side maintenance with mock SSH, real files and interrupted operations."""
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import backup, chain, config, fleet, maintenance as m, profiles, remote, ssh, versions, vps
from test_fleet import response
from test_vps import SPEC, REPLY, MAIN, BACKUP, ROUTE

NEXT = dict(uuid="12345678-2222-4333-8444-555555555555", public_key="K" * 43, short_id="0123456789abcdef")
ORIGINAL = vps.make_link(SPEC, REPLY)
NEW = vps.make_link(SPEC, NEXT)


class Maintenance(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.runtime = self.root / "run"
        self.runtime.mkdir()
        self.primary = dict(ROUTE, main=ORIGINAL, backup=MAIN, ips=[SPEC["ip"], "192.0.2.11"])
        config.save(self.root / "config.json", self.primary)
        self.other = dict(ROUTE, rail="wgclt2", table=173, main=MAIN, backup=BACKUP, enabled=False,
                          ips=["192.0.2.11", "192.0.2.12"], standbys=[dict(link=ORIGINAL, ip=SPEC["ip"], mtu=1380)])
        config.save(self.root / profiles.REGISTRY, {"2": self.other})
        rows = {}
        self.server = fleet.add(rows, SPEC)
        self.record = rows[self.server]
        config.save(self.root / fleet.FILE, rows)
        self.calls = []
        self.version = m.PIN
        self.current = REPLY
        self.lost = False
        self.offline = False
        self.commands = self.mock(ssh, "deploy")
        self.commands.side_effect = self.ssh
        self.verify = self.mock(vps, "verify_link")
        if os.getenv("XRAY_BIN"):
            (self.root / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve())
        else:
            self.mock(config, "check")
        self.mock(m, "_divert")
        self.wait = self.mock(m, "_wait")
        self.progress = []

    def mock(self, module, method):
        p = patch.object(module, method)
        self.addCleanup(p.stop)
        return p.start()

    def ssh(self, spec, base, script, *, action, **args):
        self.assertEqual(spec["ip"], SPEC["ip"])
        self.assertEqual(spec["fingerprint"], SPEC["fingerprint"])
        self.calls.append(action)
        if action == "audit":
            return response(self.current, version=self.version, arch="amd64")
        self.assertEqual(len(args["transaction"]), 32)
        if action in ("rotate", "update"):
            self.assertEqual(args["expected"], remote.credential_hash(self.current))
            self.candidate = NEXT if action == "rotate" else self.current
            return dict(trial=self.candidate)
        if action == "confirm":
            self.assertEqual(args["expected"], remote.credential_hash(self.candidate))
            self.current = self.candidate
            self.version = spec.get("candidate", {}).get("version", self.version if action == "rotate" else m.PIN)
            if self.lost:
                raise OSError("link interrupted")
        elif action == "cancel":
            if self.offline:
                raise OSError("offline")
        else:
            self.fail(action)
        return {"installed": {"version": self.version, "credential": remote.credential_hash(self.current)}}

    def run_op(self, action="rotate", **changes):
        args = dict(operation=action, confirm=True, id=self.server, ssh_password=SPEC["password"])
        args.update(changes)
        return fleet.run(args, self.root, progress=self.progress.append)

    def verify_bindings(self, expected):
        self.assertEqual(versions.current(self.root, "primary")["main"], expected)
        extra = versions.current(self.root, "2")["standbys"][0]
        self.assertEqual(extra, dict(link=expected, ip=SPEC["ip"], mtu=1380))
        self.assertEqual(versions.current(self.root, "2")["backup"], BACKUP)
        self.assertFalse((self.root / m.FILE).exists())

    def test_rotate_multiple_bindings_verify_commit_and_private_history(self):
        result = self.run_op()
        self.assertTrue(result["applied"])
        self.assertEqual(result["profiles"], 2)
        self.verify_bindings(NEW)
        self.assertEqual(self.calls, ["audit", "rotate", "confirm"])
        self.assertEqual([x.args[1] for x in self.verify.call_args_list], [ORIGINAL, NEW])
        self.assertEqual(config.read(self.root / versions.FILE)["primary"][0]["pair"]["main"], ORIGINAL)
        for secret in (SPEC["password"], "vless://", *REPLY.values(), *NEXT.values()):
            self.assertNotIn(secret, str(result) + str(self.progress))

    def test_pinned_server_update_keeps_links(self):
        with self.assertRaises(ValueError):
            self.run_op("update")
        self.version = "26.10.31"
        before = (self.root / "config.json").stat().st_mtime_ns
        self.assertTrue(self.run_op("update")["applied"])
        self.verify_bindings(ORIGINAL)
        self.assertEqual((self.root / "config.json").stat().st_mtime_ns, before)

    def test_versioned_update_recovers_after_lost_reply_and_rejects_downgrade(self):
        target = dict(arch="amd64", version="28.3.2", sha256="d"*64, binary="9"*64)
        self.lost = True
        with patch.object(m.vps_release, "inspect", return_value=target):
            self.assertTrue(self.run_op("update", version=target["version"], sha256=target["sha256"])["applied"])
        self.assertEqual(self.calls, ["audit", "update", "confirm", "cancel"])
        self.assertEqual(fleet.records(self.root)[self.server]["build"], target)
        self.verify_bindings(ORIGINAL)
        self.assertFalse(m.pending(self.root))
        with self.assertRaises(ValueError):
            self.run_op("update")
        self.assertEqual(self.calls[-1], "audit")

    def test_versioned_update_keeps_old_trust_on_rollback(self):
        target = dict(arch="amd64", version="28.3.2", sha256="d"*64, binary="9"*64)
        self.wait.side_effect = ValueError("PBR")
        with patch.object(m.vps_release, "inspect", return_value=target), self.assertRaisesRegex(ValueError, "отменены"):
            self.run_op("update", version=target["version"], sha256=target["sha256"])
        self.assertNotIn("build", fleet.records(self.root)[self.server])
        self.assertFalse(m.pending(self.root))
        self.verify_bindings(ORIGINAL)

    def test_failed_probe_or_route_confirmation_cancels_both_sides(self):
        self.verify.side_effect = [1, ValueError("unavailable")]
        with self.assertRaisesRegex(ValueError, "отменены"):
            self.run_op()
        self.assertEqual(self.calls[-1], "cancel")
        self.verify_bindings(ORIGINAL)
        self.verify.side_effect = None
        self.wait.side_effect = ValueError("PBR")
        with self.assertRaisesRegex(ValueError, "отменены"):
            self.run_op()
        self.verify_bindings(ORIGINAL)

    def test_lost_confirmation_is_not_mistaken_for_rollback(self):
        self.lost = True
        self.assertTrue(self.run_op()["applied"])
        self.assertEqual(self.calls, ["audit", "rotate", "confirm", "cancel"])
        self.verify_bindings(NEW)

    def test_recover_after_ssh_failure_uses_no_saved_login(self):
        self.offline = True
        self.wait.side_effect = ValueError("stale")
        with self.assertRaisesRegex(ValueError, "recover"):
            self.run_op()
        journal = self.root / m.FILE
        self.assertEqual(stat.S_IMODE(journal.stat().st_mode), 0o600)
        self.assertNotIn(SPEC["password"], journal.read_text())
        self.assertNotIn(m.FILE, backup.PORTABLE_STATE)
        self.assertNotIn("vless://", str(fleet.listing(self.root)))
        with self.assertRaises(ValueError):
            self.run_op()
        with self.assertRaises(ValueError):
            fleet.run(dict(operation="forget", id=self.server), self.root)
        self.offline = False
        self.assertFalse(self.run_op("recover")["applied"])
        self.verify_bindings(ORIGINAL)

    def test_background_recovery_after_guard_timeout_with_no_ssh(self):
        self.offline = True
        self.wait.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.run_op()
        self.assertFalse(m.reconcile(self.root))
        obj = m.pending(self.root)
        obj["created"] = 1
        config.save(self.root / m.FILE, obj)
        self.commands.reset_mock()
        self.assertTrue(m.reconcile(self.root))
        self.commands.assert_not_called()
        self.verify_bindings(ORIGINAL)

    def test_reconcile_picks_confirmed_new_server_when_old_link_fails(self):
        self.offline = self.lost = True
        with self.assertRaisesRegex(ValueError, "recover"):
            self.run_op()
        obj = m.pending(self.root)
        obj["created"] = 1
        config.save(self.root / m.FILE, obj)
        self.verify.side_effect = [ValueError("old"), 1]
        self.assertTrue(m.reconcile(self.root))
        self.verify_bindings(NEW)

    def test_cannot_modify_unmatched_or_changed_credentials(self):
        for fields in ({"confirm": False}, {"extra": True}, {"id": "missing"}):
            with self.assertRaises(ValueError):
                self.run_op(**fields)
        self.commands.assert_not_called()
        self.current = NEXT
        with self.assertRaises(ValueError):
            self.run_op()
        self.assertEqual(self.calls, ["audit"])
        self.current = REPLY
        other = self.root / profiles.REGISTRY
        config.save(other, {"2": dict(self.other, follow={"source": "vendor"})})
        with self.assertRaises(ValueError):
            self.run_op()
        self.assertEqual(self.calls, ["audit"])
        config.save(other, {"2": self.other})
        def concurrent(*args, **kwargs):
            config.save(self.root / "config.json", dict(self.primary, main=NEW.replace("12345678-", "12344321-")))
            raise ValueError("concurrent")
        self.wait.side_effect = concurrent
        with self.assertRaisesRegex(ValueError, "recover"):
            self.run_op()
        self.assertIn("12344321-", versions.current(self.root, "primary")["main"])
        self.assertEqual(versions.current(self.root, "2")["standbys"][0]["link"], ORIGINAL)


class Diversion(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "config.json"
        self.item = dict(profile="primary", role="main", old=ORIGINAL, rail=ROUTE["rail"], wan=ROUTE["wan"])
        self.entry = dict(ROUTE, main=ORIGINAL, backup=MAIN, ips=[SPEC["ip"], "192.0.2.11"])
        config.save(self.path, self.entry)
        names = chain.names("primary", self.entry)
        self.main, self.spare = names[:2]
        self.state = dict(stamp=time.monotonic(), active=self.main, pbr_ok=True,
                          generation=self.path.stat().st_mtime_ns, latency={k: 100 for k in names})
        self.save()

    def save(self):
        config.save(self.root / "state.json", self.state)

    @patch.object(m.pbr, "effective_route", return_value=True)
    def test_move_only_to_verified_standby(self, _):
        def choose(action, fields, **options):
            self.assertEqual(action, "priority")
            if fields["role"] == "backup":
                self.state["active"] = self.spare
                self.save()
                config.save(self.root / m.priority.FILENAME, {"role": "backup"})
        moved = []
        with patch.object(m.profile_control, "request", side_effect=choose) as request:
            m._divert([self.item], self.root, self.root, moved)
            self.assertEqual(request.call_args.args[1]["role"], "backup")
            m._release(moved, self.root)
            self.assertEqual(request.call_args.args[1]["role"], "auto")
            self.state["active"] = self.main
            self.state["latency"][self.spare] = None
            self.save()
            with self.assertRaisesRegex(ValueError, "резерв"):
                m._divert([self.item], self.root, self.root, [])

    @patch.object(m.pbr, "effective_route", return_value=False)
    def test_unverified_fib_blocks_before_service_change(self, _):
        with self.assertRaises(ValueError):
            m._wait([self.item], self.root, self.root, timeout=0)
