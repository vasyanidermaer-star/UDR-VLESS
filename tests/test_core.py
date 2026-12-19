"""Independent Xray selection, stable release verification and rollback."""
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from test_config import MAIN, BACKUP, CFG
from vless import core, config, core_jobs, core_release as release, profiles, storage, upgrade

PREV = "26.10.31"
NEXT = "26.12.1"


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def script(version):
    return ("#!/bin/sh\nprintf '%s\\n' 'Xray " + version + " (test)'\n").encode()


def pack(version):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        archive.writestr("xray", script(version))
        archive.writestr("../../unexpected", b"no")
    return buf.getvalue()


def setup_pair(base):
    cfg = dict(CFG, main=MAIN, backup=BACKUP, ips=["192.0.2.10", "192.0.2.20"], mtu=1400)
    config.save(base / "config.json", cfg)
    config.save(base / profiles.REGISTRY, {"1": dict(cfg, rail="wgclt1", table=178,
                mark="0x21640000/0x3ffe0000", enabled=True)})


class Release(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.name = release.FILES["arm64"]
        self.archive = pack(NEXT)
        self.sums = ("SHA2-256= " + checksum(self.archive) + "\n").encode()
        self.pkg = {"tag_name": "v" + NEXT, "draft": False, "prerelease": False, "assets": []}
        for name, data in ((self.name, self.archive), (self.name + ".dgst", self.sums)):
            self.pkg["assets"].append(dict(name=name, state="uploaded", size=len(data),
                browser_download_url=release.DOWNLOAD + "v" + NEXT + "/" + name, digest="sha256:" + checksum(data)))

    def fetch(self, url, dest, limit, devices):
        self.assertEqual(devices, [None])
        if url == release.API + "latest":
            dest.write_text(json.dumps(self.pkg))
        elif url == self.pkg["assets"][1]["browser_download_url"]:
            dest.write_bytes(self.sums)
        elif url == self.pkg["assets"][0]["browser_download_url"]:
            dest.write_bytes(self.archive)
        else:
            raise AssertionError(url)

    def stage(self):
        with patch.object(release, "architecture", return_value="arm64"), \
                patch.object(release, "_fetch", side_effect=self.fetch):
            return release.stage(self.root, None, None, "direct", self.root, self.root)

    def test_extract_only_verified_binary(self):
        self.assertEqual(self.stage(), dict(version=NEXT, sha256=checksum(script(NEXT))))
        self.assertFalse((self.root / "unexpected").exists())
        self.assertEqual((self.root / "xray").stat().st_mode & 0o777, 0o700)

    def test_reject_ambiguous_digest(self):
        self.assertEqual(release.parse_digest("SHA256(" + self.name + ")= " + "A" * 64, self.name), "a" * 64)
        for data in ("SHA256(wrong.zip)= " + "b" * 64, self.sums.decode() * 2, "SHA256= bad"):
            with self.assertRaises(ValueError):
                release.parse_digest(data, self.name)

    def test_reject_bad_version_or_metadata(self):
        for version in (True, "26.01.01", "26.9.9-alpha", "../../env", "26.11.9\n"):
            with self.assertRaises(ValueError):
                release.number(version)
        for key, value in (("prerelease", True), ("draft", True), ("tag_name", "v" + NEXT + "-beta")):
            with patch.dict(self.pkg, {key: value}), self.assertRaises(ValueError):
                self.stage()
        for key, value in (("browser_download_url", "https://example.test/xray"), ("state", "open"),
                           ("size", release.LIMIT + 1), ("digest", "sha256:" + "f" * 64)):
            with patch.dict(self.pkg["assets"][0], {key: value}), self.assertRaises(ValueError):
                self.stage()
        self.pkg["assets"].append(self.pkg["assets"][0])
        with self.assertRaises(ValueError):
            self.stage()

    def test_corruption_stops_before_execution(self):
        with patch.object(release, "read_version") as execute:
            self.archive += b"broken"
            with self.assertRaises(ValueError):
                self.stage()
            self.sums += b"broken"
            with self.assertRaises(ValueError):
                self.stage()
            execute.assert_not_called()

    def test_disagreeing_pinned_hash(self):
        with patch.dict(release.PINNED, {NEXT: {"arm64": "f" * 64}}), self.assertRaises(ValueError):
            self.stage()

    def test_local_symlink_is_rejected(self):
        path = self.root / "example"
        path.symlink_to(self.root / "missing")
        with self.assertRaises(OSError):
            release.stage(self.root, release.PIN, path, "direct", self.root, self.root)

    def test_tunnel_never_falls_through_to_direct(self):
        profile = {"active": "backup"}
        with patch.object(release.integrations, "snapshot", return_value={"profiles": {"primary": profile}}):
            self.assertEqual(release.interfaces("auto", self.root, self.root), ["vlbackup", None])
            self.assertEqual(release.interfaces("tunnel", self.root, self.root), ["vlbackup"])
            profile["active"] = None
            self.assertEqual(release.interfaces("auto", self.root, self.root), [None])
            with self.assertRaises(ValueError):
                release.interfaces("tunnel", self.root, self.root)


class Transaction(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        setup_pair(self.base)
        self.binary = self.base / "xray"
        self.binary.write_bytes(script(release.PIN))
        self.binary.chmod(0o700)
        self.archives = {}
        pins = {}
        for version in (release.PIN, NEXT, PREV):
            data = pack(version)
            pins[version] = {arch: checksum(data) for arch in release.FILES}
            path = self.base / (version + ".zip")
            path.write_bytes(data)
            self.archives[version] = path
        self.services = dict(zip(upgrade.SERVICES, ("active", "inactive")))
        self.called = []

        def fake(action, name):
            self.called.append((action, name))
            self.services[name] = "active" if action == "start" else "inactive"

        self.inspection = {"ok": True, "profiles": {"primary": dict(active="main", enabled=True, effective_route=True,
                           diagnosis=dict(channels={k: {"status": "up"} for k in config.ROLES}))}}
        for guard in (patch.dict(release.PINNED, pins), patch.object(upgrade, "service", side_effect=fake),
                      patch.object(upgrade, "service_state", side_effect=lambda n: self.services[n]),
                      patch.object(core.selftest, "report", return_value=self.inspection)):
            guard.start()
            self.addCleanup(guard.stop)

    def command(self, action="update", version=NEXT, **options):
        if action in ("update", "check", "pinned"):
            options.update(archive=self.archives[version], version=None if action == "pinned" else version)
        return core.run(action, base=self.base, runtime=self.base, **options)

    def test_check_storage_before_archive_and_xray_backup(self):
        empty = SimpleNamespace(free=0)
        enough = SimpleNamespace(free=storage.STAGE)
        old = core.current(self.base)
        with patch("vless.storage.shutil.disk_usage", return_value=empty):
            self.assertEqual(self.command("status")["current"], old)
            with self.assertRaises(storage.LocalError):
                self.command("check")
            with self.assertRaisesRegex(ValueError, "Нет прерванного"):
                self.command("recover")
        for usage in ([enough, empty], [enough, enough, empty]):
            with patch("vless.storage.shutil.disk_usage", side_effect=usage):
                with self.assertRaisesRegex(storage.LocalError, "отката"):
                    self.command()
            self.assertEqual(core.current(self.base), old)
            self.assertFalse((self.base / core.PENDING).exists())
            self.assertFalse(self.called)

    def test_job_lifecycle(self):
        old = core.current(self.base)["sha256"]
        lookup = dict(operation="latest", expected=old, version=None)
        change = dict(operation="update", expected=old, version=NEXT)
        with patch.object(core_jobs.subprocess, "run") as runner, \
                patch.object(release, "read_version", return_value=release.PIN):
            with self.assertRaises(ValueError):
                core_jobs.launch(change, self.base)
            core_jobs.launch(lookup, self.base)
            args = runner.call_args[0][0]
            job = core_jobs.status(self.base)["job"]
            self.assertTrue(job["running"])
            self.assertEqual(args[-4:], [job["id"], "latest", old, "-"])
            with self.assertRaises(ValueError):
                core_jobs.launch(lookup, self.base)
            self.assertEqual(core_jobs.worker("wrong", "latest", old, None, self.base), 1)
            with patch.object(core, "run", return_value=dict(latest=dict(version=NEXT), newer=True)) as verify:
                self.assertEqual(core_jobs.worker(job["id"], "latest", old, None, self.base), 0)
                verify.assert_called_once_with("latest", base=self.base, expected=old, via="tunnel")
            self.assertEqual(core_jobs.status(self.base)["job"]["version"], NEXT)
            core_jobs.launch(change, self.base)
            with patch.object(core, "run", side_effect=ValueError("private")):
                self.assertEqual(core_jobs.worker(*runner.call_args[0][0][-4:], base=self.base), 1)
            self.assertNotIn("private", str(core_jobs.status(self.base)))
            self.assertFalse(core_jobs.last(self.base)["ok"])

    def test_job_rejects_unexpected_operations_and_handles_launcher_failure(self):
        fields = dict(operation="latest", expected=core.current(self.base)["sha256"], version=None)
        for args in (dict(archive="private"), dict(operation="restore"), dict(expected="not a hash"),
                     dict(version="26.10.31")):
            with self.assertRaises(ValueError):
                core_jobs.validate(dict(fields, **args))
        with patch.object(core_jobs.subprocess, "run", side_effect=OSError), \
                patch.object(release, "read_version", return_value=release.PIN), self.assertRaises(ValueError):
            core_jobs.launch(fields, self.base)
        self.assertFalse(core_jobs.last(self.base)["running"])

    def test_roundtrip_and_selection(self):
        before = upgrade.signature(self.base)
        self.assertTrue(self.command("check")["validated"])
        self.assertFalse(self.called)
        self.assertTrue(self.command()["changed"])
        self.assertTrue(core.current(self.base)["managed"])
        stage = self.base / "kit"
        stage.mkdir()
        core.stage_selected(self.base, stage)
        self.assertEqual((stage / "xray").read_bytes(), self.binary.read_bytes())
        self.assertEqual(self.called, [("stop", "udr-vless"), ("start", "udr-vless")])
        self.assertFalse(self.command()["changed"])
        self.assertEqual(len(self.called), 2)
        self.assertFalse(self.command("rollback")["current"]["managed"])
        self.assertEqual(self.binary.read_bytes(), script(release.PIN))
        self.assertEqual(self.command("rollback")["current"]["version"], NEXT)
        self.assertFalse(self.command("pinned", release.PIN)["current"]["managed"])
        log = core.update_log.text(self.base)
        for entry in ("check check-config", "update replace", "update verify-state", "rollback ok", "pinned ok"):
            self.assertIn("xray " + entry, log)
        self.assertEqual(len(list((self.base / core.BACKUP).iterdir())), 1)
        self.assertEqual(upgrade.signature(self.base), before)

    def test_both_profiles_are_preflighted(self):
        with patch.object(config, "check", side_effect=[None, ValueError("config")]) as check, \
                self.assertRaises(ValueError):
            self.command()
        self.assertEqual(check.call_count, 2)
        self.assertFalse(self.called)
        self.assertEqual(self.binary.read_bytes(), script(release.PIN))

    def test_no_downgrade_and_guard_stale_ui(self):
        with self.assertRaises(ValueError):
            self.command("update", PREV)
        with self.assertRaises(ValueError):
            self.command(expected="0" * 64)
        with self.assertRaises(ValueError):
            self.command("rollback")
        self.assertFalse(self.called)

    def test_kernel_route_and_each_healthy_role_are_required(self):
        expected = core._baseline(["udr-vless"], self.base, self.base)
        view = self.inspection["profiles"]["primary"]
        self.assertTrue(core._healthy(self.base, self.base, expected))
        view["effective_route"] = False
        self.assertFalse(core._healthy(self.base, self.base, expected))
        view["effective_route"] = True
        view["diagnosis"]["channels"]["backup"]["status"] = "failed"
        self.assertFalse(core._healthy(self.base, self.base, expected))

    def test_failed_probe_then_rollback_restores_selection(self):
        self.command()
        saved = self.command("status")
        self.services["udr-vless-web"] = "active"
        with patch.object(core, "_healthy", side_effect=RuntimeError), self.assertRaisesRegex(RuntimeError, "восстановлен"):
            self.command("rollback")
        self.assertEqual(self.command("status"), saved)
        self.assertEqual(list(self.services.values()), ["active", "active"])
        self.assertEqual(self.binary.read_bytes(), script(NEXT))
        self.assertFalse((self.base / core.PENDING).exists())

    def test_interrupt_and_manual_recovery(self):
        with patch.object(core, "_healthy", side_effect=KeyboardInterrupt), \
                patch.object(core, "_restore", side_effect=OSError), self.assertRaisesRegex(RuntimeError, "recover"):
            self.command()
        self.assertTrue(self.command("status")["pending"])
        with self.assertRaisesRegex(ValueError, "recover"):
            self.command()
        self.assertEqual(self.command("recover")["recovered"]["version"], release.PIN)
        self.assertEqual(self.binary.read_bytes(), script(release.PIN))
        self.assertFalse(self.command("status")["pending"])
        self.assertFalse((self.base / core.SELECTED).exists())

    def test_config_changed_kept_when_reverting(self):
        def changed(*args):
            (self.base / "web.auth").write_bytes(b"x" * 48)
            return True
        with patch.object(core, "_healthy", side_effect=changed), self.assertRaises(RuntimeError):
            self.command()
        self.assertEqual(self.binary.read_bytes(), script(release.PIN))
        self.assertEqual((self.base / "web.auth").read_bytes(), b"x" * 48)

    def test_tampered_copy_not_run(self):
        result = self.command()
        self.called.clear()
        core._path(self.base, result["previous"]).write_bytes(b"bad")
        with self.assertRaises(ValueError):
            self.command("rollback")
        self.binary.write_bytes(b"bad")
        with patch.object(release, "read_version") as execute, self.assertRaises(ValueError):
            core.stage_selected(self.base, self.base / "stage")
        execute.assert_not_called()
        self.assertFalse(self.called)

    def test_missing_and_stopped_services_untouched(self):
        self.services.update(zip(upgrade.SERVICES, ("missing", "inactive")))
        self.assertTrue(self.command()["changed"])
        self.assertFalse(self.called)

    def test_refuse_parallel_restore_and_unsafe_records(self):
        for filename in ("install.lock", ".config.lock"):
            with core._lock(self.base / filename), self.assertRaises(ValueError):
                self.command()
        config.save(self.base / core.PREVIOUS, {"version": NEXT, "sha256": "../tmp", "managed": True})
        with self.assertRaises(ValueError):
            self.command("rollback")
        self.assertFalse(self.called)


@unittest.skipUnless(os.getenv("XRAY_ZIP") and os.getenv("XRAY_BIN"), "needs the official Xray archive")
class Official(unittest.TestCase):
    def test_real_archives_and_profiles(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            setup_pair(base)
            archive = Path(os.environ["XRAY_ZIP"])
            binary = Path(os.environ["XRAY_BIN"])
            with patch.object(upgrade, "service_state", return_value="inactive"), \
                    patch.object(upgrade, "service", side_effect=AssertionError("unexpected service change")):
                if os.getenv("XRAY_PREVIOUS_ZIP"):
                    release.stage(base, PREV, Path(os.environ["XRAY_PREVIOUS_ZIP"]), "direct", base, base)
                else:
                    core._copy(binary, base / "xray", dict(sha256=release.digest(binary), version=release.PIN))
                before = core.current(base)
                result = core.run("check", version=release.PIN, archive=archive, base=base)
                self.assertEqual(result["candidate"]["sha256"], release.digest(binary))
                value = core.run("update", version=release.PIN, archive=archive, base=base)
                self.assertEqual(value["current"]["version"], release.PIN)
                self.assertEqual(value["changed"], before["version"] != release.PIN)
                if value["changed"]:
                    self.assertEqual(core.run("rollback", base=base)["current"]["version"], PREV)
                    self.assertEqual(core.current(base)["sha256"], before["sha256"])
                    self.assertEqual(core.run("pinned", archive=archive, base=base)["current"]["version"], release.PIN)
