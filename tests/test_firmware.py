"""Isolated firmware transitions, power loss and post-restore checks."""
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vless import boot, config, core, events, firmware, notify, selftest, upgrade

ROOT = Path(__file__).resolve().parents[1]
OS = {"os": "6.1.7", "network": "11.1.61-38169-1"}
NEW = dict(OS, os="6.1.8")
MAIN, WEB = upgrade.SERVICES


class FirmwareTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.base, self.runtime, self.units = root / "data", root / "run", root / "units"
        self.link = root / "cli"
        self.args = (self.base, self.runtime, self.units, self.link)
        self.runtime.mkdir()
        self.units.mkdir()
        (self.base / "app/systemd").mkdir(parents=True)
        for name in upgrade.SERVICES:
            fn = name + ".service"
            unit = (ROOT / "systemd" / fn).read_bytes()
            (self.base / "app/systemd" / fn).write_bytes(unit)
            (self.units / fn).write_bytes(unit)
            (self.units / fn).chmod(0o644)
        (self.base / "udr-vless").write_text("never executed")
        (self.base / "web.json").write_text("{}")
        boot.cli(self.base, self.link)
        self.enabled = set(upgrade.SERVICES)
        self.running = set(upgrade.SERVICES)
        self.calls = []
        self.failure = self.foreign = None
        self.report = {"ok": True, "panel_active": True, "profiles": {
            name: {"enabled": True, "active": "main", "diagnosis": {"causes": [], "channels": {
                "main": {"status": "up"}, "backup": {"status": "up"}}}} for name in ("primary", "1")}}
        self.install = self.stub(boot, "validate_install")
        self.stub(upgrade, "validate")
        self.stub(upgrade, "service", side_effect=self.service)
        self.stub(upgrade, "service_state", side_effect=lambda n: "active" if n in self.running else "inactive")
        self.health = self.stub(selftest, "report", return_value=self.report)
        self.sleep = self.stub(boot.time, "sleep")
        self.file = self.base / firmware.FILE

    def stub(self, obj, name, **kwargs):
        item = patch.object(obj, name, **kwargs)
        self.addCleanup(item.stop)
        return item.start()

    def service(self, action, *args, **kwargs):
        name = args[-1] if args else None
        if action == "is-enabled":
            return SimpleNamespace(returncode=0, stdout=b"enabled" if name in self.enabled else b"disabled")
        if action == "show":
            if self.foreign:
                return SimpleNamespace(returncode=0, stdout=self.foreign)
            path = self.units / name
            if not path.exists():
                return SimpleNamespace(returncode=4, stdout=b"LoadState=not-found\nFragmentPath=\nDropInPaths=\n")
            return SimpleNamespace(returncode=0, stdout=("LoadState=loaded\nFragmentPath=" + str(path)
                                                        + "\nDropInPaths=\n").encode())
        self.calls.append((action, name))
        if self.failure == action:
            raise RuntimeError("test injected fault")
        if action == "enable":
            self.enabled.add(name)
        elif action == "start":
            self.running.add(name)
        else:
            self.assertEqual(action, "daemon-reload")

    def lose(self, *names):
        for name in names:
            self.running.discard(name)
            self.enabled.discard(name)
            (self.units / (name + ".service")).unlink()

    def check(self, version=OS, **kwargs):
        result = firmware.check(*self.args, observed=version, **kwargs)
        self.assertEqual(firmware.status(self.base), result)
        return result

    def journal(self):
        return [(e["operation"], e["ok"]) for e in reversed(events.recent(directory=self.base))]

    def test_device_version_detection_ignores_removed_packages_and_malformed_text(self):
        def read(*args, **kw):
            self.assertEqual(kw["timeout"], 4)
            self.assertNotIn("shell", kw)
            value = {"firmware": b"v6.1.7\n", "unifi": b"not-installed 0.1",
                     "unifi-native": b"installed 11.1.61-38169-1\n"}[args[0][-1]]
            return SimpleNamespace(returncode=0, stdout=value)
        with patch.object(firmware.subprocess, "run", side_effect=read):
            self.assertEqual(firmware.versions(), OS)
        for problem in (OSError(), subprocess.TimeoutExpired("probe", 4)):
            with patch.object(firmware.subprocess, "run", side_effect=problem):
                self.assertEqual(firmware.versions(), {"os": None, "network": None})
        with patch.object(firmware, "_query", side_effect=["router data", "installed 1\n2", "", "installed 4.0-1"]):
            self.assertEqual(firmware.versions(), {"os": None, "network": "4.0-1"})

    def test_baseline_idle_and_network_only_change(self):
        self.assertEqual(firmware.status(self.base)["phase"], "unknown")
        state = self.check()
        self.assertEqual((state["phase"], state["confirmed"]), ("ready", OS))
        self.assertEqual(self.file.stat().st_mode & 0o777, 0o600)
        stamp = self.file.stat().st_mtime_ns
        self.assertEqual(self.check(), state)
        self.assertEqual(self.health.call_count, 1)
        self.assertFalse(self.journal())
        self.assertEqual(self.file.stat().st_mtime_ns, stamp)
        later = dict(OS, network="11.2.0-1")
        self.assertEqual(self.check(later)["confirmed"], later)
        self.assertEqual(self.check(later)["reason"], "update")
        self.assertEqual(self.journal(), [("firmware.restored", True)])
        self.assertFalse(self.calls)

    def test_known_version_unreadable_never_commits_partial_snapshot(self):
        self.check()
        for partial in (dict(NEW, network=None), dict(OS, os=None), dict(os=None, network=None)):
            state = self.check(partial)
            self.assertEqual((state["phase"], state["problem"], state["confirmed"]), ("retry", "versions", OS))
        self.assertEqual(self.check(NEW)["confirmed"], NEW)
        self.assertEqual(self.journal(), [("firmware.failed", False), ("firmware.restored", True)])

    def test_failed_secondary_or_unconfirmed_route_cannot_advance_version(self):
        self.check()
        self.report["ok"] = False
        state = self.check(NEW)
        self.assertEqual((state["confirmed"], state["phase"], state["problem"]), (OS, "retry", "selftest"))
        self.report["ok"] = True
        extra = self.report["profiles"]["1"]["diagnosis"]
        extra["causes"].append("pbr_reconcile")
        self.assertEqual(self.check(NEW)["confirmed"], OS)
        extra["causes"].clear()
        extra["channels"]["main"]["status"] = "failed"
        self.assertEqual(self.check(NEW)["confirmed"], OS)
        extra["channels"]["main"]["status"] = "up"
        self.assertEqual(self.check(NEW)["confirmed"], NEW)
        self.assertEqual(self.journal(), [("firmware.failed", False), ("firmware.restored", True)])
        self.assertFalse(self.calls)

    def test_startup_loss_of_web_and_cli_on_unchanged_firmware(self):
        self.check()
        self.lose(WEB)
        self.link.unlink()
        state = self.check()
        self.assertEqual(state["phase"], "checking")
        self.assertEqual(self.calls, [("daemon-reload", None), ("enable", WEB), ("start", WEB)])
        self.assertEqual(boot.status(self.base, link=self.link)["cli"], "installed")
        self.calls.clear()
        self.report["panel_active"] = False
        self.assertEqual(self.check()["phase"], "retry")
        self.report["panel_active"] = True
        self.assertEqual(self.check()["phase"], "ready")
        self.assertFalse(self.calls)
        self.assertEqual(self.journal(), [("firmware.failed", False), ("firmware.restored", True)])

    def test_disabled_intact_panel_stays_disabled_and_unused_panel_never_starts(self):
        self.enabled.remove(WEB)
        self.running.remove(WEB)
        self.report["panel_active"] = False
        self.assertEqual(self.check()["phase"], "ready")
        self.assertEqual(self.check(NEW)["phase"], "ready")
        self.assertFalse(self.calls)
        (self.base / "web.json").unlink()
        self.lose(WEB)
        self.check()
        self.assertNotIn(WEB, self.running)
        self.assertNotIn(WEB, self.enabled)

    def test_power_loss_after_copy_resumes_enable_and_start(self):
        self.check()
        self.lose(MAIN, WEB)
        self.link.unlink()
        with patch.object(upgrade, "_sync_dir", wraps=upgrade._sync_dir) as sync:
            def crash(path):
                if path == self.units:
                    raise SystemExit(99)
            sync.side_effect = crash
            with self.assertRaises(SystemExit):
                self.check(NEW)
        state = firmware.status(self.base)
        self.assertEqual((state["phase"], state["remaining"]), ("registering", list(upgrade.SERVICES)))
        self.assertFalse(self.calls)
        self.assertEqual(self.check(NEW)["phase"], "checking")
        self.assertEqual(self.running, set(upgrade.SERVICES))
        self.assertEqual(self.enabled, self.running)
        self.assertEqual(self.check(NEW)["confirmed"], NEW)
        self.assertEqual(self.journal(), [("firmware.restored", True)])

    def test_start_error_is_retried_with_already_copied_units_then_stops(self):
        self.check()
        self.lose(WEB)
        self.failure = "start"
        for attempt in range(1, 4):
            state = self.check(NEW)
            self.assertEqual(state["remaining"], [WEB])
            self.assertEqual(state["attempts"], attempt)
            self.assertEqual(firmware._delay(state), 60 * 2 ** (attempt - 1))
            self.assertEqual(state["confirmed"], OS)
        self.assertEqual(firmware._delay(dict(state, attempts=9999)), firmware.PERIOD)
        self.failure = None
        self.assertEqual(self.check(NEW)["phase"], "checking")
        self.assertEqual(self.check(NEW)["phase"], "ready")
        self.assertEqual(self.check(NEW)["confirmed"], NEW)
        self.assertEqual(self.calls.count(("enable", WEB)), 1)
        self.assertEqual(self.calls.count(("start", WEB)), 4)
        self.assertEqual(self.journal(), [("firmware.failed", False), ("firmware.restored", True)])

    def test_hook_defers_health_check_and_lan_recovery_is_idempotent(self):
        self.check()
        self.assertEqual(self.check(NEW, defer=True)["phase"], "checking")
        self.assertEqual(self.health.call_count, 1)
        self.assertEqual(self.check(NEW)["confirmed"], NEW)
        self.lose(MAIN, WEB)
        self.link.unlink()
        with patch.object(firmware, "versions", return_value=NEW):
            self.assertEqual(firmware.recover(*self.args)["phase"], "ready")
            self.assertEqual(self.enabled, set(upgrade.SERVICES))
            self.assertEqual(self.running, self.enabled)
            self.assertIn(("start", MAIN), self.calls)
            self.sleep.assert_any_call(firmware.SETTLE)
            self.calls.clear()
            self.assertEqual(firmware.recover(*self.args)["phase"], "ready")
            self.assertFalse(self.calls)
            with core._lock(self.base / "install.lock"), self.assertRaises(ValueError):
                firmware.recover(*self.args)

    def test_install_failure_foreign_mask_dropin_and_cli_conflicts_preserve_files(self):
        self.check()
        self.lose(WEB)
        path = self.units / (MAIN + ".service")
        old = path.read_bytes()
        path.write_bytes(old + b"# user override\n")
        self.assertEqual(self.check(NEW)["problem"], "registration")
        self.assertEqual(path.read_bytes(), old + b"# user override\n")
        path.unlink()
        path.symlink_to("/dev/null")
        self.assertEqual(self.check(NEW)["phase"], "retry")
        self.assertTrue(path.is_symlink())
        path.unlink()
        path.write_bytes(old)
        self.foreign = b"LoadState=loaded\nFragmentPath=/usr/lib/service\nDropInPaths=owner.conf\n"
        self.assertEqual(self.check(NEW)["phase"], "retry")
        self.foreign = None
        self.link.unlink()
        self.link.write_text("owner")
        self.assertEqual(self.check(NEW)["phase"], "retry")
        self.assertEqual(self.link.read_text(), "owner")
        self.link.unlink()
        self.install.side_effect = ValueError("manifest")
        self.assertEqual(self.check(NEW)["confirmed"], OS)
        self.assertFalse(self.calls)
        self.assertFalse((self.units / (WEB + ".service")).exists())

    def test_invalid_state_does_not_run_or_leak_data(self):
        self.check()
        data = json.loads(self.file.read_bytes())
        data["remaining"] = ["foreign.service"]
        config.save(self.file, data)
        self.assertEqual(firmware.status(self.base), {"phase": "invalid"})
        with self.assertRaises(ValueError):
            firmware.check(*self.args, observed=NEW)
        self.file.unlink()
        self.file.symlink_to(self.base / "web.json")
        self.assertEqual(firmware.status(self.base), {"phase": "invalid"})
        self.assertFalse(self.calls)

    def test_notification_once_on_failure_and_once_after_success(self):
        notify.configure("ntfy", dict(url="https://notify.example/hidden", token="not-real",
                                      wan=False, daily=False, weekly=False), self.base)
        self.check()
        self.report["ok"] = False
        self.check(NEW)
        self.check(NEW)
        self.report["ok"] = True
        self.check(NEW)
        self.check(NEW)
        jobs = config.read(self.base / notify.QUEUE)["jobs"]
        self.assertEqual([j["event"]["level"] for j in jobs], ["warning", "info"])
        self.assertTrue(all("UniFi OS 6.1.8" in j["event"]["text"] for j in jobs))
        self.assertNotIn("not-real", str(jobs))

    def test_monitor_and_lan_call_share_one_confirmation(self):
        self.check()
        self.lose(MAIN)
        def peer(seconds):
            if seconds == firmware.SETTLE:
                with core._lock(self.base / "install.lock"):
                    self.check(NEW)
        self.sleep.side_effect = peer
        with patch.object(firmware, "versions", return_value=NEW):
            self.assertEqual(firmware.recover(*self.args)["confirmed"], NEW)
        self.assertEqual(self.health.call_count, 2)
        self.assertEqual(self.journal(), [("firmware.restored", True)])

    def test_manual_recovery_shares_a_slow_peer_result_without_double_checking(self):
        self.check()
        for ok, phase in ((True, "ready"), (False, "retry")):
            with self.subTest(ok=ok), ExitStack() as peer, patch.object(firmware, "versions", return_value=NEW):
                self.lose(MAIN)
                self.report["ok"] = ok
                self.health.reset_mock()
                waited = []

                def slow_peer(seconds):
                    if seconds == firmware.SETTLE:
                        peer.enter_context(core._lock(self.base / "install.lock"))
                    elif seconds == 1:
                        waited.append(seconds)
                        if len(waited) == 13:
                            self.check(NEW)
                            peer.close()

                self.sleep.side_effect = slow_peer
                result = firmware.recover(*self.args)
                self.assertEqual(len(waited), 13)
                self.assertEqual(result["phase"], phase)
                self.assertEqual(result, firmware.status(self.base))
                self.health.assert_called_once_with(self.base, self.runtime)
        self.assertEqual(self.journal(), [("firmware.restored", True), ("firmware.failed", False)])

    def test_manual_recovery_cannot_wait_forever_or_confirm_an_unfinished_peer(self):
        self.check()
        self.lose(MAIN)
        with ExitStack() as peer, patch.object(firmware, "versions", return_value=NEW):
            def busy(seconds):
                if seconds == firmware.SETTLE:
                    peer.enter_context(core._lock(self.base / "install.lock"))

            self.sleep.side_effect = busy
            with self.assertRaises(core.LockBusy):
                firmware.recover(*self.args)
            self.assertEqual(sum(call.args == (1,) for call in self.sleep.call_args_list), 40)
        result = firmware.status(self.base)
        self.assertEqual((result["phase"], result["confirmed"]), ("checking", OS))
        self.assertEqual(self.health.call_count, 1)
        self.assertFalse(self.journal())

    def test_wait_for_enabled_profiles_without_holding_install_lock(self):
        self.check()
        self.lose(MAIN, WEB)
        config.save(self.base / "config.json", {})
        config.save(self.base / "profiles.json", {"1": {"enabled": True}, "2": {"enabled": False}})
        waited = []

        def late_profile(seconds):
            if seconds != 1:
                return
            with core._lock(self.base / "install.lock"):
                self.assertEqual(firmware.status(self.base)["phase"], "checking")
                self.assertEqual(self.health.call_count, 1)
                waited.append(seconds)
                if len(waited) == 1:
                    config.save(self.runtime / "state.json", {})
                elif len(waited) == 3:
                    (self.runtime / "profile-1").mkdir()
                    config.save(self.runtime / "profile-1/state.json", {})

        self.sleep.side_effect = late_profile
        with patch.object(firmware, "versions", return_value=NEW):
            self.assertEqual(firmware.recover(*self.args)["confirmed"], NEW)
        self.assertEqual(waited, [1, 1, 1])
        self.assertEqual(self.health.call_count, 2)
        self.assertEqual(self.journal(), [("firmware.restored", True)])

    def test_wait_for_queued_or_starting_profiles_only_until_an_actual_probe(self):
        self.check()
        self.lose(MAIN)
        config.save(self.base / "config.json", {})
        config.save(self.runtime / "state.json", {"active": "vlmain"})
        config.save(self.base / "profiles.json", {str(i): {"enabled": True} for i in range(1, 4)})
        for i in range(1, 4):
            path = self.runtime / ("profile-%d" % i)
            path.mkdir()
            config.save(path / "state.json", {"active": "vlr%dm" % i})
        late = path / "state.json"
        quality = {"vlr3m": {"source": "starting"}, "vlr3b": {"source": "queued"}}
        config.save(late, {"active": None, "quality": quality})
        waited = []

        def advance(seconds):
            if seconds != 1:
                return
            with core._lock(self.base / "install.lock"):
                self.assertEqual(self.health.call_count, 1)
                waited.append(seconds)
                if len(waited) == 2 * firmware.SETTLE + 1:
                    quality["vlr3m"]["source"] = "https"
                    config.save(late, {"active": None, "quality": quality})

        self.sleep.side_effect = advance
        self.report["ok"] = False
        with patch.object(firmware, "versions", return_value=NEW):
            result = firmware.recover(*self.args)
        self.assertEqual(len(waited), 2 * firmware.SETTLE + 1)
        self.assertEqual((result["phase"], result["confirmed"], result["problem"]), ("retry", OS, "selftest"))

    def test_startup_budget_counts_independent_enabled_profiles_only_and_is_bounded(self):
        self.check()
        config.save(self.base / "config.json", {})
        self.check(NEW, defer=True)
        for count, intervals in ((0, 2), (2, 2), (3, 3), (6, 4), (8, 5)):
            with self.subTest(independent=count):
                registry = {str(i): ({"enabled": True} if i <= count else
                                     {"enabled": True, "shared": ["main"]} if i % 2 else {"enabled": False})
                            for i in range(1, 9)}
                config.save(self.base / "profiles.json", registry)
                self.sleep.reset_mock()
                firmware._await_reports(self.base, self.runtime)
                self.assertEqual(self.sleep.call_count, intervals * firmware.SETTLE)
        self.assertEqual(self.health.call_count, 1)

    def test_late_reports_do_not_bypass_selftest_or_wait_forever(self):
        self.check()
        config.save(self.base / "config.json", {})
        self.report["ok"] = False
        for missing in (True, False):
            with self.subTest(missing=missing):
                if not missing:
                    config.save(self.runtime / "state.json", {"active": "vlmain"})
                self.lose(MAIN)
                self.sleep.reset_mock()
                with patch.object(firmware, "versions", return_value=NEW):
                    result = firmware.recover(*self.args)
                self.assertEqual((result["phase"], result["confirmed"], result["problem"]),
                                 ("retry", OS, "selftest"))
                self.assertEqual(sum(call.args == (1,) for call in self.sleep.call_args_list),
                                 2 * firmware.SETTLE if missing else 0)
        self.assertEqual(self.journal(), [("firmware.failed", False)])

    def test_watcher_stops_during_startup_grace_without_reporting_failure(self):
        self.check()
        config.save(self.base / "config.json", {})
        self.check(NEW, defer=True)
        delays = []

        def wait(seconds):
            delays.append(seconds)
            return seconds == 1

        stop = SimpleNamespace(wait=wait, is_set=lambda: 1 in delays)
        with patch.object(firmware, "versions") as lookup:
            firmware._watch(stop, *self.args)
            lookup.assert_not_called()
        self.assertEqual(delays, [firmware.STARTUP, 1])
        self.assertEqual(self.health.call_count, 1)
        self.assertEqual(firmware.status(self.base)["phase"], "checking")
        self.assertFalse(self.journal())

    def test_watcher_observes_peer_confirmation_during_startup_grace(self):
        self.check()
        config.save(self.base / "config.json", {})
        self.check(NEW, defer=True)
        delays = []

        def wait(seconds):
            delays.append(seconds)
            if seconds == 1:
                with core._lock(self.base / "install.lock"):
                    self.check(NEW)
            return seconds == firmware.PERIOD

        stop = SimpleNamespace(wait=wait, is_set=lambda: False)
        with patch.object(firmware, "versions", return_value=NEW):
            firmware._watch(stop, *self.args)
        self.assertEqual(delays, [firmware.STARTUP, 1, firmware.PERIOD])
        self.assertEqual(self.health.call_count, 2)
        self.assertEqual(self.journal(), [("firmware.restored", True)])

    def test_concurrent_configuration_edit_is_not_a_failed_recovery(self):
        self.check()
        with core._lock(self.base / ".config.lock"), self.assertRaises(core.LockBusy):
            firmware.check(*self.args, observed=NEW)
        self.assertFalse(self.journal())
        self.assertEqual(self.check(NEW)["confirmed"], NEW)

    def test_late_loss_at_same_version_after_healthy_poll(self):
        self.check()
        stamp = self.file.stat().st_mtime_ns
        delays = []
        def wait(seconds):
            delays.append(seconds)
            if len(delays) == 2:
                self.assertEqual(self.file.stat().st_mtime_ns, stamp)
                self.assertFalse(self.calls)
                self.lose(WEB)
                self.link.unlink()
            return len(delays) == 5
        stop = SimpleNamespace(wait=wait, is_set=lambda: False)
        with patch.object(firmware, "versions", return_value=OS):
            firmware._watch(stop, *self.args)
        self.assertEqual(delays, [20, 900, 20, 900, 900])
        self.assertEqual(self.calls, [("daemon-reload", None), ("enable", WEB), ("start", WEB)])
        self.assertEqual(boot.status(self.base, link=self.link)["cli"], "installed")
        self.assertEqual(self.journal(), [("firmware.restored", True)])
        self.assertEqual(firmware.status(self.base)["phase"], "ready")

    def test_watch_interval_lock_contention_and_grace_period(self):
        self.check()
        self.lose(WEB)
        delays = []
        def wait(seconds):
            delays.append(seconds)
            return len(delays) == 4
        stop = SimpleNamespace(wait=wait, is_set=lambda: False)
        with patch.object(firmware, "versions", side_effect=[OS, OS, NEW]):
            firmware._watch(stop, *self.args)
        self.assertEqual(delays, [20, 20, 900, 900])
        self.assertEqual(firmware.status(self.base)["confirmed"], NEW)
        with patch.object(firmware, "versions", return_value=OS), core._lock(self.base / "install.lock"):
            delays.clear()
            firmware._watch(stop, *self.args)
        self.assertEqual(delays, [20, 60, 60, 60])
        self.assertEqual(firmware.status(self.base)["confirmed"], NEW)

    def test_lab_monitor_never_inspects_host(self):
        with patch.object(firmware, "versions") as lookup:
            firmware.run(None, self.base, self.runtime)
            lookup.assert_not_called()
