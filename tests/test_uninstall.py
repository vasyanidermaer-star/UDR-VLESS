"""Disposable install tree only. No host services, mounts or rules are touched."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from vless import app_restore, archives, backup_check, backup_password, backup_schedule, boot, config, core, package, uninstall, upgrade


def kit(root):
    for folder in ("systemd", "vless/static"):
        (root / folder).mkdir(parents=True)
    for name in package.REQUIRED:
        (root / name).write_bytes(b"1.0.0\n" if name == "VERSION" else name.encode())
    files = b"".join(package.digest((root / name).read_bytes()).encode() + b"  " + name.encode() + b"\n"
                      for name in sorted(package.REQUIRED))
    (root / "SHA256SUMS").write_bytes(files)
    (root / "install.sh").write_bytes(b"VERSION=1.0.0\nMANIFEST=" + package.digest(files).encode()
                                      + b"\ncat <<'CMD'\nno execution\nCMD\n")


class Removal(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.base = self.root / "install"
        self.units = self.root / "units"
        (self.units / "multi-user.target.wants").mkdir(parents=True)
        self.hook = self.root / "hook"
        self.link = self.root / "command"
        self.secret = self.base / "config.json"
        kit(self.base / "app")
        self.secret.write_text("test secret")
        (self.base / "udr-vless").write_text("no execution\n")
        (self.base / "udr-vless").chmod(0o700)
        (self.base / "xray").write_bytes(b"placeholder")
        (self.base / "install.lock").touch()
        boot.cli(self.base, self.link)
        boot.configure(True, self.base, self.hook)
        for name in upgrade.SERVICES:
            fn = name + ".service"
            shutil.copyfile(self.base / "app/systemd" / fn, self.units / fn)
            uninstall._want(self.units, name).symlink_to("../" + fn)
        self.active = set(upgrade.SERVICES)
        self.calls = []
        self.show = {}
        self.snapshot = self.base / "backups/pre-update-20261213-121234-abcdef"
        (self.snapshot / "state/ssh").mkdir(parents=True)
        (self.snapshot / "state/config.json").write_bytes(b"secret snapshot")
        (self.snapshot / "state/ssh/id_ed25519").write_bytes(b"key")
        kit(self.snapshot / "kit")
        binary = patch.object(boot, "validate_binary")
        binary.start()
        self.binary = binary
        self.addCleanup(binary.stop)

    def service(self, action, name=None, *args, **kw):
        if action == "show":
            unit = self.units / name
            loaded = unit.is_file()
            props = dict(FragmentPath=str(unit) if loaded else "", DropInPaths="", NeedDaemonReload="no",
                         LoadState="loaded" if loaded else "not-found",
                         ActiveState="active" if unit.stem in self.active else "inactive")
            props.update(self.show.get(unit.stem, {}))
            data = "".join(k + "=" + v + "\n" for k, v in props.items())
            return subprocess.CompletedProcess(args, 0 if loaded else 4, stdout=data.encode())
        self.calls.append((action, name))
        if action == "stop":
            self.active.remove(name)
        elif action == "start":
            self.active.add(name)
        else:
            self.assertEqual(action, "daemon-reload")

    def cleanup(self, base):
        self.assertEqual(base, self.base)
        self.assertFalse(self.active)
        self.calls.append(("cleanup", None))

    def remove(self, **kw):
        return uninstall.execute(self.base, self.units, self.hook, self.link,
                                 service=self.service, clean=self.cleanup, **kw)

    def test_preview_reads_only_and_has_no_secrets(self):
        for purge in (False, True):
            result = self.remove(purge=purge)
            self.assertTrue(result["preview"])
            self.assertEqual("code" in result, purge)
            self.assertNotIn("secret", str(result))
            if purge:
                self.assertEqual(result["data"]["snapshots"], 1)
                self.assertEqual(result["data"]["other_entries"], 0)
        self.assertTrue(self.hook.exists())
        self.assertTrue(self.link.is_symlink())
        self.assertEqual(self.calls, [])

    def test_uninstall_preserves_data_and_can_be_repeated(self):
        self.remove(preview=False)
        self.assertEqual(self.calls, [("stop", "udr-vless-web"), ("stop", "udr-vless"),
                                      ("cleanup", None), ("daemon-reload", None)])
        self.assertFalse(self.link.is_symlink())
        self.assertFalse(self.hook.exists())
        for name in upgrade.SERVICES:
            self.assertFalse(uninstall._want(self.units, name).is_symlink())
            self.assertFalse((self.units / (name + ".service")).exists())
        self.assertEqual(self.secret.read_text(), "test secret")
        self.assertEqual(boot.validate_install(self.base)["version"], "1.0.0")
        self.assertEqual(self.remove()["services"]["udr-vless"]["file"], "missing")
        self.remove(preview=False)
        self.assertEqual(self.calls[-2:], [("cleanup", None), ("daemon-reload", None)])

    def test_explicit_code_removes_only_managed_data(self):
        self.link.unlink()
        self.link.symlink_to(self.hook)
        self.hook.write_text("unrelated")
        custom = self.snapshot / "state/ssh/unrelated"
        custom.write_text("other key")
        nested = self.base / "app/vless/notes.py"
        nested.write_text("extra")
        manual = self.base / "backups/manual"
        manual.mkdir()
        (manual / "config.json").write_text("custom")
        scheduled = self.base / "backups/scheduled"
        scheduled.mkdir()
        for item in ("saved.cms", ".saved.cms.sha256", ".offsite.json"):
            (scheduled / item).write_text("test")
        preview = self.remove(purge=True)
        self.assertEqual(preview["data"]["kept_archives"], 1)
        self.assertEqual(preview["data"]["other_entries"], 4)
        result = self.remove(preview=False, purge=True, code=preview["code"])
        self.assertTrue(result["directory_kept"])
        self.assertFalse(self.secret.exists())
        self.assertFalse((self.snapshot / "state/config.json").exists())
        self.assertFalse((custom.parent / "id_ed25519").exists())
        self.assertFalse((self.snapshot / "kit").exists())
        self.assertEqual(self.link.read_text(), "unrelated")
        self.assertEqual(custom.read_text(), "other key")
        self.assertEqual(nested.read_text(), "extra")
        self.assertEqual((manual / "config.json").read_text(), "custom")
        self.assertEqual(sorted(p.name for p in scheduled.iterdir()), [".saved.cms.sha256", "saved.cms"])

    def manual_copy(self):
        config.save(self.secret, dict(rail="wgclt1", table=178, mark="0x21640000/0x3ffe0000", wan="eth3"))
        row = archives._password_once(self.base, "private test pass")
        return self.base / "backups/manual" / row["name"]

    @unittest.skipUnless(backup_password.available(), "requires python3-cryptography")
    def test_purge_archives_has_distinct_explicit_consent_and_no_remote_effect(self):
        manual = self.manual_copy()
        options = dict(base=self.base, runtime=self.root)
        backup_schedule.configure_password("test passphrase", 1, 2, **options)
        auto = backup_schedule.run_now(**options)
        outside = self.root / "not-installed.udrbak"
        outside.write_bytes(auto.read_bytes())
        foreign = manual.parent / "custom.udrbak"
        foreign.write_bytes(b"keep")
        linked = manual.with_name("udr-manual-20261214T010203Z-ffeeddccbbaa.udrbak")
        linked.symlink_to(outside)
        orphan = manual.with_name("udr-manual-20261214T010203Z-112233445566.udrbak")
        orphan.write_bytes(manual.read_bytes())
        orphan.chmod(0o600)
        dry = self.remove(purge=True)
        extra = self.remove(purge=True, include_archives=True)
        self.assertNotEqual(dry["code"], extra["code"])
        self.assertEqual(dry["data"]["delete_archives"], 0)
        self.assertEqual(dry["data"]["kept_archives"], 5)
        self.assertEqual(extra["data"]["kept_archives"], 3)
        self.assertEqual(extra["data"]["delete_archives"], 2)
        self.assertEqual(extra["data"]["archive_bytes"], auto.stat().st_size + manual.stat().st_size)
        self.assertNotIn(auto.name, str(extra))
        with self.assertRaises(ValueError):
            self.remove(preview=False, include_archives=True)
        for flag, code in ((True, dry["code"]), (False, extra["code"])):
            with self.assertRaises(ValueError):
                self.remove(purge=True, preview=False, include_archives=flag, code=code)
        self.assertFalse(self.calls)
        self.remove(purge=True, preview=False, include_archives=True, code=extra["code"])
        for path in (auto, manual, backup_check.receipt(auto), backup_check.receipt(manual), archives._seen(manual)):
            self.assertFalse(path.exists())
        self.assertEqual(foreign.read_bytes(), b"keep")
        self.assertTrue(orphan.exists() and linked.is_symlink() and outside.is_file())

    @unittest.skipUnless(backup_password.available(), "requires python3-cryptography")
    def test_changed_archive_or_receipt_invalidates_purge_before_stopping_services(self):
        path = self.manual_copy()
        receipt = backup_check.receipt(path)
        preview = self.remove(purge=True, include_archives=True)
        self.assertEqual(preview["data"]["delete_archives"], 1)
        info = receipt.stat()
        receipt.write_bytes(b"e"*64 + b"\n")
        os.utime(receipt, ns=(info.st_atime_ns, info.st_mtime_ns))
        with self.assertRaises(ValueError):
            self.remove(purge=True, preview=False, include_archives=True, code=preview["code"])
        self.assertFalse(self.calls)
        retry = self.remove(purge=True, include_archives=True)
        self.assertEqual(retry["data"]["delete_archives"], 0)
        self.assertEqual(retry["data"]["kept_archives"], 1)
        self.remove(purge=True, preview=False, include_archives=True, code=retry["code"])
        self.assertTrue(path.exists() and receipt.exists())

    @unittest.skipUnless(backup_password.available(), "requires python3-cryptography")
    def test_archive_replaced_during_cleanup_aborts_and_restarts(self):
        path = self.manual_copy()
        view = self.remove(purge=True, include_archives=True)
        clean = self.cleanup
        def mutate(base):
            clean(base)
            path.write_bytes(b"unrelated")
        self.cleanup = mutate
        with self.assertRaises(ValueError):
            self.remove(purge=True, preview=False, include_archives=True, code=view["code"])
        self.assertTrue(self.secret.exists())
        self.assertEqual(self.active, set(upgrade.SERVICES))
        self.assertEqual(path.read_bytes(), b"unrelated")

    @unittest.skipUnless(os.environ.get("XRAY_BIN"), "needs the pinned Xray release")
    def test_exact_release_and_binary(self):
        source = Path(__file__).resolve().parents[1]
        info = package.verify(source)
        self.binary.stop()
        (self.base / "app").rename(self.root / "fixture")
        app_restore.copy(source, self.base / "app", info)
        wrapper = package.read(source / "install.sh").split(b"<<'CMD'\n", 1)[1].split(b"\nCMD\n", 1)[0] + b"\n"
        (self.base / "udr-vless").write_bytes(wrapper)
        shutil.copyfile(os.environ["XRAY_BIN"], self.base / "xray")
        (self.base / "xray").chmod(0o700)
        for name in upgrade.SERVICES:
            fn = name + ".service"
            shutil.copyfile(self.base / "app/systemd" / fn, self.units / fn)
        self.assertEqual(self.remove()["version"], info["version"])
        self.remove(preview=False)
        self.assertEqual(boot.validate_install(self.base), info)
        code = self.remove(purge=True)["code"]
        result = self.remove(preview=False, purge=True, code=code)
        self.assertFalse(result["directory_kept"])
        self.assertFalse(self.base.exists())

    def test_purge_after_uninstall(self):
        self.remove(preview=False)
        code = self.remove(purge=True)["code"]
        result = self.remove(preview=False, purge=True, code=code)
        self.assertFalse(result["directory_kept"])
        self.assertFalse(self.base.exists())

    def test_purge_rechecks_age_and_binding(self):
        with patch.object(uninstall.time, "monotonic", return_value=600):
            code = self.remove(purge=True)["code"]
        with patch.object(uninstall.time, "monotonic", return_value=1200), self.assertRaises(ValueError):
            self.remove(preview=False, purge=True, code=code)
        for value in ("", "a" * 20, "bad"):
            with self.assertRaises(ValueError):
                self.remove(preview=False, purge=True, code=value)
        code = self.remove(purge=True)["code"]
        self.secret.write_text("replaced data")
        with self.assertRaises(ValueError):
            self.remove(preview=False, purge=True, code=code)
        self.assertEqual(self.calls, [])
        self.assertTrue(self.secret.exists())

    def test_journal_updates_do_not_expire_the_confirmed_plan(self):
        journal = self.base / "events.jsonl"
        journal.write_text("before")
        code = self.remove(purge=True)["code"]
        journal.write_text("after event")
        result = self.remove(preview=False, purge=True, code=code)
        self.assertFalse(result["directory_kept"])

    def test_refuse_foreign_mask_dropin_changed_or_queued_unit(self):
        for key, value in (("LoadState", "masked"), ("DropInPaths", "/etc/local.conf"),
                           ("FragmentPath", "/other"), ("NeedDaemonReload", "yes"),
                           ("ActiveState", "activating")):
            self.show = {"udr-vless": {key: value}}
            with self.assertRaises(ValueError):
                self.remove(preview=False)
        self.show = {}
        unit = self.units / "udr-vless.service"
        unit.write_text("other")
        with self.assertRaises(ValueError):
            self.remove(preview=False)
        unit.unlink()
        unit.symlink_to("/dev/null")
        with self.assertRaises(ValueError):
            self.remove(preview=False)
        self.assertEqual(self.calls, [])
        self.assertTrue(unit.is_symlink())

    def test_refuse_foreign_enablement(self):
        path = uninstall._want(self.units, "udr-vless")
        path.unlink()
        path.symlink_to(self.hook)
        with self.assertRaises(ValueError):
            self.remove(preview=False)
        self.assertEqual(self.calls, [])
        self.assertTrue(path.is_symlink())

    def test_refuse_unsafe_data_and_changed_kits_before_stop(self):
        external = self.root / "other"
        external.write_text("protected")
        key = self.snapshot / "state/ssh/id_ed25519"
        key.unlink()
        key.symlink_to(external)
        with self.assertRaises(ValueError):
            self.remove(purge=True)
        key.unlink()
        os.link(external, key)
        with self.assertRaises(ValueError):
            self.remove(purge=True)
        key.unlink()
        (self.snapshot / "kit/ctl.py").write_text("different")
        with self.assertRaises(ValueError):
            self.remove(purge=True)
        self.secret.unlink()
        self.secret.symlink_to(external)
        with self.assertRaises(ValueError):
            self.remove(preview=False)
        self.assertEqual(self.calls, [])
        self.assertEqual(external.read_text(), "protected")

    def test_abort_if_mount_under_base_including_escaped_name(self):
        name = str(self.base / "foreign folder").replace(" ", "\\040")
        with patch.object(Path, "read_text", return_value="1 2 3:4 / " + name + " rw - tmpfs none rw"):
            with self.assertRaises(ValueError):
                self.remove(preview=False)
        self.assertEqual(self.calls, [])

    def test_after_inventory_change_abort_before_any_unlink(self):
        plan = uninstall.Inventory(self.base)
        new = self.base / "new"
        new.write_bytes(self.secret.read_bytes())
        new.replace(self.secret)
        with self.assertRaises(ValueError):
            plan.erase()
        self.assertTrue((self.snapshot / "state/config.json").exists())
        self.assertTrue((self.base / "udr-vless").exists())

    def test_restart_only_live_services_on_cleanup_error(self):
        self.active.remove("udr-vless-web")
        with patch.object(self, "cleanup", side_effect=RuntimeError("test")), self.assertRaises(RuntimeError):
            self.remove(preview=False)
        self.assertEqual(self.calls, [("stop", "udr-vless"), ("start", "udr-vless")])
        self.assertEqual(self.active, {"udr-vless"})
        self.assertTrue(self.hook.exists())
        self.assertTrue(self.link.is_symlink())
        self.assertTrue(self.secret.exists())

    def test_race_on_persistent_state_restores_services(self):
        code = self.remove(purge=True)["code"]
        with patch.object(self, "cleanup", side_effect=lambda base: self.secret.write_text("replaced data")):
            with self.assertRaises(ValueError):
                self.remove(preview=False, purge=True, code=code)
        self.assertEqual(self.active, set(upgrade.SERVICES))
        self.assertEqual(self.secret.read_text(), "replaced data")

    def test_refuse_running_maintenance_and_nonstandard_target(self):
        with self.assertRaises(ValueError):
            uninstall.execute(self.base, self.units, self.hook, self.link, preview=False)
        (self.base / core.PENDING).touch()
        with self.assertRaises(ValueError):
            self.remove(preview=False)
        self.assertEqual(self.calls, [])

    def test_argument_validation_does_not_ignore_dry_run(self):
        with patch.object(uninstall.os, "geteuid", return_value=0), patch.object(uninstall, "execute") as run:
            for args in (["--purge", "--dry-run", "--confirm", "t"], ["--uninstall", "--purge"], [],
                         ["--uninstall", "--include-archives"], ["--purge", "--include-archives", "--confirm"],
                         ["--purge", "--include-archives", "--dry-run", "--confirm", "t"],
                         ["--purge", "--confirm", "x", "--include-archives"],
                         ["--purge", "--confirm"], ["--uninstall", "--confirm", "x"]):
                with self.assertRaises(ValueError):
                    uninstall.main(args)
            run.assert_not_called()
            with patch("builtins.print"):
                for args in (["--purge"], ["--purge", "--dry-run"], ["--uninstall", "--dry-run"],
                             ["--purge", "--include-archives"], ["--purge", "--include-archives", "--dry-run"]):
                    run.return_value = {"purge": args[0] == "--purge", "preview": True}
                    uninstall.main(args)
                    self.assertTrue(run.call_args.kwargs["preview"])
                    self.assertEqual(run.call_args.kwargs["purge"], args[0] == "--purge")
                    self.assertEqual(run.call_args.kwargs.get("include_archives", False), "--include-archives" in args)
