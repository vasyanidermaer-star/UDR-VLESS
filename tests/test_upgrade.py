"""Verify state preservation, password compatibility and failure recovery."""
import fcntl
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from vless import config, upgrade, web
from test_config import MAIN, BACKUP, CFG

PASSWORD = "Test admin пароль 123!"


class FakeServices:
    def __init__(self, base, web_active=True):
        self.base = base
        self.active = {"udr-vless": True, "udr-vless-web": web_active}
        self.calls = []
        self.fail_new = False

    def __call__(self, *args, check=True):
        self.calls.append(args)
        action, name = args[0], args[-1]
        if action == "show":
            unit = name.removesuffix(".service")
            loaded = "loaded" if unit in self.active else "not-found"
            active = "active" if self.active.get(unit) else "inactive"
            return subprocess.CompletedProcess(args, 0,
                stdout=f"LoadState={loaded}\nActiveState={active}\n".encode())
        if action == "stop":
            self.active[name] = False
        if action == "start":
            if self.fail_new and name == "udr-vless-web" and (self.base / "app" / "VERSION").read_text().strip() == "1.5.2":
                raise RuntimeError("Simulated service failure")
            self.active[name] = True
        return True


@unittest.skipUnless(shutil.which("openssl"), "TLS test needs openssl")
class Upgrade(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base, self.stage, self.units = (self.root / n for n in ("base","stage","units"))
        for path in (self.base, self.stage, self.units):
            path.mkdir(mode=0o700)
        for directory, version in ((self.base, "1.5.1"), (self.stage, "1.5.2")):
            app = directory / "app"
            (app / "systemd").mkdir(parents=True)
            (app / "VERSION").write_text(version + "\n")
            for name in upgrade.SERVICES:
                (app / "systemd" / (name + ".service")).write_text(version + " " + name)
            for name in ("xray", "udr-vless"):
                (directory / name).write_text(version + " " + name)
                (directory / name).chmod(0o700)
        for name in upgrade.SERVICES:
            shutil.copyfile(self.base/"app"/"systemd"/(name+".service"), self.units/(name+".service"))
        # Test configuration uses the same keys as an existing deployment,
        # including a non-default DNS/routing policy and unknown future keys.
        cfg = dict(CFG, main=MAIN, backup=BACKUP, ips=["192.0.2.10","192.0.2.20"],
                   mtu=1400, mtu_main=1380, mtu_backup=1450, recover=123,
                   preferred="backup", dns={"router":True,"mode":"doh"},
                   routing={"mode":"geoip","countries":"cn","native_scope":"full",
                            "devices":"aa:bb:cc:dd:ee:ff vpn"},
                   future_extension={"keep": True})
        config.save(self.base/"config.json", cfg)
        config.save(self.base/"previous.json", dict(cfg, recover=60))
        config.save(self.base/"web.json", dict(bind="192.168.84.1", port=4444))
        web.set_password(self.base,PASSWORD)
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1",
                        "-subj","/CN=test","-keyout",str(self.base/"web.key"),
                        "-out",str(self.base/"web.crt")], check=True,capture_output=True)
        (self.base/"rail.conf").write_bytes(b"test rail\n")
        (self.base/"ssh").mkdir()
        (self.base/"ssh"/"known_hosts").write_bytes(b"test known hosts\n")
        (self.base/"ssh"/"id_ed25519").write_bytes(b"test private key\n")
        config.save(self.base/"route-lists.json", {"key":"test","nets":["1.1.1.0/24"]})
        config.refresh_lists(self.base)
        (self.base/"operator-notes.txt").write_text("never delete unknown files")
        self.before = upgrade.signature(self.base)
        self.services = FakeServices(self.base)

    def perform(self):
        with patch("vless.upgrade.service",self.services), \
             patch("vless.upgrade.time.sleep"), \
             patch("vless.upgrade.config.check") as check:
            result = upgrade.install_update(self.base,self.stage,self.units)
            check.assert_called_once()
            return result

    def assert_state(self):
        self.assertEqual(upgrade.signature(self.base),self.before)
        self.assertTrue(web.verify_password(self.base,PASSWORD))
        self.assertFalse(web.verify_password(self.base,"wrong-password"))
        self.assertEqual(web._Auth(self.base).login("10.0.0.1","admin",PASSWORD)[0],200)
        self.assertEqual((self.base/"operator-notes.txt").read_text(),"never delete unknown files")

    def test_successful_update_keeps_every_state_file_and_password(self):
        from vless import web_sessions
        auth = web._Auth(self.base)
        _, cookie = auth.login("10.0.0.1", "admin", PASSWORD)
        csrf = auth.session("10.0.0.1", cookie)
        backup=self.perform()
        self.assertTrue(csrf)
        self.assertEqual(web._Auth(self.base).session("10.0.0.1", cookie), csrf)
        self.assertFalse(web_sessions.path(backup / "state").exists())
        self.assertEqual((self.base/"app"/"VERSION").read_text(),"1.5.2\n")
        self.assert_state()
        self.assertEqual(upgrade.signature(backup/"state"),self.before)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode),0o700)
        self.assertEqual(stat.S_IMODE((backup/"state"/"web.auth").stat().st_mode),0o600)
        self.assertFalse((backup/"release").exists())
        self.assertEqual(self.services.active,{"udr-vless":True,"udr-vless-web":True})
        self.assertFalse(any(c[0] in ("enable","disable") for c in self.services.calls))

    def test_failure_rolls_back_program_and_services_but_not_state(self):
        self.services.fail_new=True
        with self.assertRaisesRegex(RuntimeError,"Simulated"):
            self.perform()
        self.assertEqual((self.base/"app"/"VERSION").read_text(),"1.5.1\n")
        self.assertEqual((self.base/"xray").read_text(),"1.5.1 xray")
        self.assertEqual((self.base/"udr-vless").read_text(),"1.5.1 udr-vless")
        self.assertEqual((self.units/"udr-vless.service").read_text(),"1.5.1 udr-vless")
        self.assertEqual(self.services.active,{"udr-vless":True,"udr-vless-web":True})
        self.assert_state()
        backup=next((self.base/"backups").iterdir())
        self.assertEqual(upgrade.signature(backup/"state"),self.before)

    def test_invalid_display_alias_is_rejected_before_stopping_any_service(self):
        path = self.base / "config.json"
        config.save(path, dict(config.read(path), display={"primary": {"alias": "main"}}))
        with self.assertRaisesRegex(ValueError, "ID"):
            self.perform()
        self.assertFalse(any(call[0] == "stop" for call in self.services.calls))

    def test_missing_auth_is_not_recreated(self):
        (self.base/"web.auth").unlink()
        with self.assertRaisesRegex(ValueError,"web.auth"):
            self.perform()
        self.assertFalse(any(call[0] == "stop" for call in self.services.calls))
        self.assertFalse((self.base / "backups").exists())
        self.assertFalse((self.base/"web.auth").exists())
        self.assertEqual((self.base/"app"/"VERSION").read_text(),"1.5.1\n")
        self.assertEqual(self.services.active,{"udr-vless":True,"udr-vless-web":True})

    def test_bad_staged_xray_cannot_interrupt_live_profiles(self):
        with patch.object(upgrade, "service", self.services), \
                patch.object(config, "check", side_effect=ValueError("Xray invalid")), \
                self.assertRaisesRegex(ValueError, "Xray invalid"):
            upgrade.install_update(self.base, self.stage, self.units)
        self.assertTrue(all(call[0] == "show" for call in self.services.calls))
        self.assertFalse((self.base / "backups").exists())
        self.assert_state()

    def test_change_during_preflight_cannot_reach_stop(self):
        original = upgrade.validate
        def change(base, stage):
            original(base, stage)
            config.save(base / "config.json", dict(config.read(base / "config.json"), recover=555))
        with patch.object(upgrade, "validate", side_effect=change), self.assertRaisesRegex(RuntimeError, "изменились"):
            self.perform()
        self.assertTrue(all(call[0] == "show" for call in self.services.calls))
        self.assertEqual(config.read(self.base / "config.json")["recover"], 555)
        self.assertFalse((self.base / "backups").exists())

    def test_change_while_stopping_restarts_old_services_without_overwriting_edit(self):
        original = self.services
        def change(*args, **kwargs):
            result = original(*args, **kwargs)
            if args == ("stop", "udr-vless"):
                path = self.base / "config.json"
                config.save(path, dict(config.read(path), recover=777))
            return result
        self.services = change
        with self.assertRaisesRegex(RuntimeError, "изменились"):
            self.perform()
        self.assertEqual((self.base / "app" / "VERSION").read_text(), "1.5.1\n")
        self.assertEqual(config.read(self.base / "config.json")["recover"], 777)
        self.assertTrue(all(original.active.values()))
        self.assertNotIn(("daemon-reload",), original.calls)

    def test_cache_refresh_while_stopping_is_included_in_snapshot(self):
        original = self.services
        def change(*args, **kwargs):
            result = original(*args, **kwargs)
            if args == ("stop", "udr-vless"):
                config.save(self.base / "route-lists.json", {"key":"refresh", "nets":[]})
            return result
        self.services = change
        backup = self.perform()
        self.assertEqual(upgrade.signature(backup / "state"), upgrade.signature(self.base))
        self.assertEqual(config.read(self.base / "route-lists.json")["key"], "refresh")
        self.assertTrue(all(original.active.values()))

    def test_inactive_panel_stays_inactive_and_credentials_survive(self):
        self.services.active["udr-vless-web"]=False
        self.perform()
        self.assertFalse(self.services.active["udr-vless-web"])
        self.assert_state()

    def test_missing_panel_is_installed_without_stopping_or_starting_it(self):
        del self.services.active["udr-vless-web"]
        (self.units/"udr-vless-web.service").unlink()
        self.perform()
        self.assertTrue((self.units/"udr-vless-web.service").is_file())
        self.assertNotIn(("stop", "udr-vless-web"), self.services.calls)
        self.assertNotIn(("start", "udr-vless-web"), self.services.calls)
        self.assertTrue(self.services.active["udr-vless"])

    def test_uncertain_state_aborts_before_any_stop(self):
        loaded = b"LoadState=loaded\nActiveState=active\n"
        for code, output in ((1, b""), (1, loaded), (3, b""), (4, b""),
                             (0, b"ActiveState=inactive\n"),
                             (0, b"LoadState=loaded\nActiveState=activating\n")):
            with self.subTest(code=code, output=output):
                responses = [subprocess.CompletedProcess([], 0, stdout=loaded),
                             subprocess.CompletedProcess([], code, stdout=output)]
                with patch("vless.upgrade.subprocess.run", side_effect=responses) as run:
                    with self.assertRaisesRegex(RuntimeError, "udr-vless-web"):
                        upgrade.install_update(self.base, self.stage, self.units)
                    self.assertEqual([c.args[0][1] for c in run.call_args_list], ["show", "show"])
                self.assertFalse((self.base / "backups").exists())

    def test_foreign_unit_is_refused_before_any_stop(self):
        target = self.units / "udr-vless-web.service"
        target.write_text("custom")
        with self.assertRaisesRegex(ValueError, "udr-vless-web"):
            self.perform()
        self.assertEqual(target.read_text(), "custom")
        self.assertFalse(any(call[0] == "stop" for call in self.services.calls))
        self.assertFalse((self.base / "backups").exists())

    def test_refuses_concurrent_config_edit(self):
        with (self.base/".config.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(ValueError,"Изменяются"):
                self.perform()
        self.assertEqual((self.base/"app"/"VERSION").read_text(),"1.5.1\n")
        self.assert_state()

    def test_state_symlink_rejected_without_following(self):
        (self.base/"web.auth").unlink()
        (self.base/"web.auth").symlink_to(self.root/"missing")
        with self.assertRaisesRegex(ValueError,"тип файла"):
            self.perform()
        self.assertTrue((self.base/"web.auth").is_symlink())
        self.assertEqual((self.base/"app"/"VERSION").read_text(),"1.5.1\n")
