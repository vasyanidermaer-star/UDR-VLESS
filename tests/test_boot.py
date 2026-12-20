"""After-firmware registration is restricted to this kit's files and units."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vless import boot, core, package, upgrade, service_jobs as jobs

ROOT = Path(__file__).resolve().parents[1]


class Maintenance(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base, self.units = self.root / "install", self.root / "systemd"
        self.units.mkdir()
        (self.base / "app/systemd").mkdir(parents=True)
        for name in upgrade.SERVICES:
            fn = name + ".service"
            (self.base / "app/systemd" / fn).write_bytes((ROOT / "systemd" / fn).read_bytes())
        self.hook = self.root / "95-udr-vless.sh"
        self.link = self.root / "command"
        (self.base / "udr-vless").write_text("no execution")
        self.enabled = set()
        self.changes = []

    def test_first_install_only_accepts_vacant_service_names(self):
        with patch.object(upgrade, "service_state", return_value="missing") as state:
            boot.require_units(self.base, self.units)
            state.return_value = "inactive"
            with self.assertRaises(ValueError):
                boot.require_units(self.base, self.units)
            state.return_value = "missing"
            (self.units / "udr-vless-web.service").symlink_to(self.root / "other")
            with self.assertRaises(ValueError):
                boot.require_units(self.base, self.units)

    def test_handler_detection_is_read_only_and_never_promises_a_boot(self):
        for state, expected in ((b"LoadState=not-found", "missing"),
                                (b"LoadState=loaded\nUnitFileState=enabled\nActiveState=inactive", "enabled"),
                                (b"LoadState=loaded\nUnitFileState=enabled\nActiveState=failed", "failed"),
                                (b"LoadState=loaded\nUnitFileState=disabled", "disabled"),
                                (b"LoadState=masked", "disabled"),
                                (b"LoadState=loaded\nUnitFileState=static", "unknown"),
                                (b"unknown", "unknown")):
            with patch.object(boot.subprocess,"run", return_value=SimpleNamespace(stdout=state,returncode=0)) as run:
                self.assertEqual(boot._handler(), expected)
                self.assertEqual(run.call_args.args[0][:2], ["systemctl","show"])
                self.assertLessEqual(run.call_args.kwargs["timeout"], 3)
        with patch.object(boot.subprocess, "run", side_effect=OSError):
            self.assertEqual(boot._handler(), "unknown")
        with patch.object(boot,"_handler",side_effect=AssertionError("lab must not inspect the host")):
            view = boot.status(self.base,self.hook,self.link)
            self.assertEqual(view["udm_boot"],"unknown")
            self.assertEqual(view["recover_command"],"/data/udr-vless/udr-vless boot recover")
            self.assertTrue(view["handler_required"])

    def test_hook_opt_in_and_explicit_remove(self):
        self.assertEqual(boot.status(self.base, self.hook, self.link)["hook"], "off")
        boot.configure(True, self.base, self.hook)
        self.assertEqual(boot.status(self.base, self.hook, self.link)["hook"], "enabled")
        self.assertEqual(self.hook.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.hook.read_bytes(), boot.SCRIPT)
        stamp = self.hook.stat().st_mtime_ns
        boot.configure(True, self.base, self.hook)
        self.assertEqual(stamp, self.hook.stat().st_mtime_ns)
        boot.configure(False, self.base, self.hook)
        self.assertFalse(self.hook.exists())
        with self.assertRaises(ValueError):
            boot.configure(True, self.base, self.root / "missing/boot.sh")

    def test_no_overwrites_or_followed_symlinks(self):
        self.hook.write_text("custom")
        for on in (True, False):
            with self.assertRaises(ValueError):
                boot.configure(on, self.base, self.hook)
        self.assertEqual(self.hook.read_text(), "custom")
        self.link.symlink_to(self.hook)
        boot.cli(self.base, self.link)
        boot.cli(self.base, self.link, remove=True)
        self.assertEqual(self.link.read_text(), "custom")
        with self.assertRaises(ValueError):
            boot.configure(True, self.base, self.link)
        self.root.chmod(0o777)
        self.assertEqual(boot._hook(self.hook), "unavailable")

    def test_cli_link_and_owned_removal(self):
        boot.cli(self.base, self.link)
        self.assertEqual(boot._link(self.base, self.link), "installed")
        boot.cli(self.base, self.link, remove=True)
        self.assertFalse(self.link.is_symlink())

    def service(self, action, name=None, *args, **kw):
        if action == "show":
            return SimpleNamespace(returncode=4, stdout=b"DropInPaths=\nFragmentPath=\nLoadState=not-found\n")
        if action == "is-enabled":
            return SimpleNamespace(returncode=0, stdout=b"enabled\n" if name in self.enabled else b"disabled\n")
        if action == "enable":
            self.enabled.add(name)
        self.changes.append((action, name))

    def restore(self, mode="boot"):
        with patch.object(boot, "validate_install"), patch.object(upgrade, "validate"), \
                patch.object(upgrade, "service", side_effect=self.service), \
                patch.object(upgrade, "service_state", return_value="active"), patch.object(boot.time, "sleep"):
            return boot.restore(self.base, self.units, mode, self.link)

    def _service_env(self):
        (self.base / "web.json").write_text("{}")
        self.restore()
        self.changes.clear()
        for mocked in (patch.object(boot, "validate_install", return_value={"sha256":"d" * 64}),
                       patch.object(upgrade, "validate"), patch.object(upgrade, "service", side_effect=self.service),
                       patch.object(upgrade, "service_state", return_value="active"), patch.object(boot.time, "sleep"),
                       patch.object(boot.selftest, "report", return_value={"profiles":{}})):
            mocked.start()
            self.addCleanup(mocked.stop)
        self.args = (self.base, self.units, self.link)

    def test_service_restart_allowlist_preview_locks_and_stale_acknowledgement(self):
        self._service_env()
        view = jobs.view(self.base, self.root, self.units, self.link)
        self.assertEqual(view["allowed"], ["udr-vless", "udr-vless-web", "repair"])
        fields = dict(action="udr-vless-web", expected=view["expected"])
        with patch.object(jobs.subprocess, "run") as call:
            for bad in (dict(fields, action="ssh"), dict(fields, action="stop"), dict(fields, args="reboot"),
                        dict(fields, action=["udr-vless"]), dict(fields, expected="d"*64)):
                with self.assertRaises(ValueError):
                    jobs.launch(bad, *self.args)
            for name in ("install.lock", ".app-job.lock", ".xray-job.lock", ".config.lock"):
                with core._lock(self.base / name), self.assertRaises(ValueError):
                    jobs.launch(fields, *self.args)
            call.assert_not_called()
            result = jobs.launch(fields, *self.args)
            self.assertEqual(result["action"], "udr-vless-web")
            args = call.call_args.args[0]
            self.assertEqual(args[0], "systemd-run")
            self.assertEqual(args[-2:], ["udr-vless-web", fields["expected"]])
            self.assertNotIn("allowed", jobs.view(self.base, self.root, self.units, self.link))
            self.assertFalse(jobs.worker("0"*32, *args[-2:], *self.args))
            with self.assertRaises(ValueError):
                jobs.launch(fields, *self.args)
            self.assertTrue(jobs.worker(*args[-3:], *self.args))
            self.assertFalse(jobs.worker(*args[-3:], *self.args))
        self.assertEqual(self.changes, [("restart", "udr-vless-web")])
        live = jobs.view(self.base, self.root, self.units, self.link)
        self.assertTrue(live["job"]["ok"])
        self.assertNotIn("id", live["job"])

    def test_maintenance_workers_do_not_restart_services_for_baseline_or_dedup(self):
        from vless import baseline, config, selftest
        self._service_env()
        config.save(self.base / "config.json", {"main":"private"})
        report = {"ok":True, "profiles":{"primary":{"issues":[]}}}
        with patch.object(boot.selftest, "report", return_value=report), \
                patch.object(baseline, "capture", return_value=dict.fromkeys(baseline.SECTIONS, "a"*64)), \
                patch.object(selftest, "dedup", return_value={"ok":True}) as repair:
            for action in ("baseline","dedup"):
                view = jobs.view(self.base, self.root, self.units, self.link)
                self.assertIn(action, view["allowed"])
                with patch.object(jobs.subprocess, "run") as call:
                    jobs.launch(dict(action=action, expected=view["expected"]), *self.args)
                    self.assertTrue(jobs.worker(*call.call_args.args[0][-3:], *self.args))
            self.assertTrue((self.base / baseline.FILE).exists())
            repair.assert_called_once()
            self.assertFalse(self.changes)

    def test_service_repair_recovers_missing_files_but_not_modified_or_foreign_ones(self):
        self._service_env()
        path = self.units / "udr-vless-web.service"
        original = path.read_bytes()
        path.unlink()
        self.enabled.clear()
        self.link.unlink()
        view = jobs.view(self.base, self.root, self.units, self.link)
        self.assertNotIn("udr-vless-web", view["allowed"])
        with patch.object(jobs.subprocess, "run") as call:
            jobs.launch(dict(action="repair", expected=view["expected"]), *self.args)
            self.assertTrue(jobs.worker(*call.call_args.args[0][-3:], *self.args))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(self.enabled, set(upgrade.SERVICES))
        self.assertTrue(self.link.is_symlink())
        self.changes.clear()
        for value in (b"foreign", original+b"# user edit\n"):
            path.write_bytes(value)
            self.assertNotIn("allowed", jobs.view(self.base, self.root, self.units, self.link))
            with self.assertRaises(ValueError):
                jobs.launch(dict(action="repair", expected=view["expected"]), *self.args)
            self.assertEqual(path.read_bytes(), value)
        self.assertFalse(self.changes)

    def test_service_maintenance_checks_revision_again_in_worker(self):
        self._service_env()
        for action in ("repair", "udr-vless"):
            with patch.object(jobs.subprocess, "run") as call:
                fields = dict(action=action, expected=jobs.snapshot(*self.args)["expected"])
                jobs.launch(fields, *self.args)
                self.enabled.symmetric_difference_update({"udr-vless-web"})
                self.assertFalse(jobs.worker(*call.call_args.args[0][-3:], *self.args))
                self.assertFalse(jobs._last(self.base)["ok"])
        self.assertFalse(self.changes)
        fields = dict(action="repair", expected=jobs.snapshot(*self.args)["expected"])
        with patch.object(jobs.subprocess, "run", side_effect=OSError), self.assertRaises(ValueError):
            jobs.launch(fields, *self.args)
        self.assertFalse(jobs._last(self.base)["running"])

    def test_lost_units_are_reinstalled_once_without_enabling_unused_web(self):
        result = self.restore()
        self.assertEqual(result["files"], list(upgrade.SERVICES))
        self.assertEqual(result["services"], ["udr-vless"])
        self.assertEqual(self.enabled, {"udr-vless"})
        self.assertIn(("start", "udr-vless"), self.changes)
        self.changes.clear()
        self.assertFalse(self.restore()["services"])
        self.assertFalse(self.changes)
        self.enabled.clear()
        self.assertFalse(self.restore()["services"])
        self.assertFalse(self.changes)
        (self.base / "web.json").write_text("{}")
        self.assertEqual(self.restore("manual")["services"], list(upgrade.SERVICES))
        self.assertIn(("restart", "udr-vless-web"), self.changes)

    def test_foreign_file_blocks_restore_before_changes(self):
        (self.units / "udr-vless-web.service").write_text("unrelated")
        with self.assertRaises(ValueError):
            self.restore()
        self.assertFalse(self.changes)
        self.assertFalse((self.units / "udr-vless.service").exists())

    def test_install_checks_wrapper_before_execution(self):
        app = self.base / "app"
        script = (ROOT / "install.sh").read_bytes()
        (app / "install.sh").write_bytes(script)
        wrapper = self.base / "udr-vless"
        wrapper.chmod(0o700)
        with patch.object(package, "verify"), patch.object(boot, "validate_binary") as binary:
            with self.assertRaises(ValueError):
                boot.validate_install(self.base)
            binary.assert_not_called()
            wrapper.write_bytes(script.split(b"<<'CMD'\n", 1)[1].split(b"\nCMD\n", 1)[0] + b"\n")
            boot.validate_install(self.base)
            binary.assert_called_once()

    def test_repair_rechecks_after_unlock_and_never_resets_baseline(self):
        fixed = {"files": ["udr-vless"], "services": ["udr-vless"]}
        report = {"ok": False, "application": [], "unifi": ["primary.binding"],
                  "baseline": {"application": [], "unifi": ["bindings"]}}
        def verify_unlocked(seconds):
            self.assertEqual(seconds, 15)
            with core._lock(self.base / "install.lock"):
                pass
        with patch.object(boot, "restore", return_value=fixed) as restore, \
                patch.object(boot.time, "sleep", side_effect=verify_unlocked) as wait, \
                patch.object(boot, "drift", return_value=report) as drift:
            result = boot.repair(self.base, self.root, self.units, self.link, self.hook)
            restore.assert_called_once_with(self.base, self.units, "repair", self.link)
            wait.assert_called_once()
            drift.assert_called_once_with(self.base, self.root, self.units, self.link, self.hook)
            self.assertEqual(result, dict(report, repair=fixed))
            restore.side_effect = ValueError("foreign")
            with self.assertRaises(ValueError):
                boot.repair(self.base, self.root, self.units, self.link, self.hook)
            drift.assert_called_once()

    def test_drift_separates_project_and_unifi_changes(self):
        self.restore()
        inspection = {"profiles": {"primary": {"issues": ["blackhole", "binding"]},
                                    "1": {"issues": ["effective_route"]}}}
        with patch.object(boot, "validate_install"), patch.object(upgrade, "service_state", return_value="active"), \
                patch.object(upgrade, "service", side_effect=self.service), \
                patch.object(boot.selftest, "report", return_value=inspection):
            result = boot.drift(self.base, self.root, self.units, self.link, self.hook)
        self.assertFalse(result["ok"])
        self.assertEqual(result["application"], ["primary.blackhole"])
        self.assertEqual(result["unifi"], ["primary.binding", "1.effective_route"])

    def test_tampered_xray_never_invoked(self):
        (self.base / "xray").write_bytes(b"tampered")
        with patch.object(core, "current") as read, self.assertRaises(ValueError):
            boot.validate_binary(self.base)
        read.assert_not_called()


class Manifest(unittest.TestCase):
    def test_numeric_version_order(self):
        versions = "1.5.3 1.6.0-rc.2 1.6.0-rc.12 1.6.0 1.10.0".split()
        self.assertEqual(versions, sorted(versions[::-1], key=package.number))
        for value in ("01.10.0", "1.2.3-rc.", "1.2.3-rc.0", "main", None):
            with self.assertRaises(ValueError):
                package.number(value)

    def test_manifest_no_traversal_or_duplicate_files(self):
        raw = "".join("f" * 64 + "  " + name + "\n" for name in package.REQUIRED).encode()
        self.assertEqual(set(package.entries(raw, package.digest(raw))), package.REQUIRED)
        for name in ("ctl.py", "../x", "/tmp/file", "vless/static/a/../../x", "systemd/test.service", "vless/x.py "):
            data = raw + ("0" * 64 + "  " + name + "\n").encode()
            with self.assertRaises(ValueError):
                package.entries(data, package.digest(data))
        with self.assertRaises(ValueError):
            package.entries(raw, "0" * 64)
