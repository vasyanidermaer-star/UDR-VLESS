"""The machine API cannot impersonate the panel or replace VLESS profiles."""
import math
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import config, integrations, monitor, restart, profile_control, backup


class Credentials(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_hash_expiry_scope_and_revocation(self):
        with patch.object(time, "time", return_value=2000000000) as now:
            token = integrations.issue("coffee", "read", 1, self.root)
            path = self.root / integrations.FILE
            headers = ["Bearer " + token]
            self.assertEqual(integrations.scope(headers, self.root), "read")
            self.assertNotIn(token, path.read_text())
            self.assertNotIn(integrations.FILE, backup.PORTABLE_STATE)
            self.assertNotIn("sha256", integrations.listing(self.root)[0])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            for invalid in ([], headers * 2, ["Bearer " + token + "X"], ["Basic " + token]):
                self.assertIsNone(integrations.scope(invalid, self.root))
            with self.assertRaises(ValueError):
                integrations.issue("coffee", "control", 15, self.root)
            now.return_value += 86400
            self.assertIsNone(integrations.scope(headers, self.root))
            integrations.revoke("coffee", self.root)
            self.assertEqual(integrations.listing(self.root), [])
            key = integrations.issue("coffee", "control", 7, self.root)
            self.assertEqual(integrations.scope(["Bearer " + key], self.root), "control")
            self.assertIsNone(integrations.scope(headers, self.root))
            integrations.revoke("coffee", self.root)
            self.assertIsNone(integrations.scope(["Bearer " + key], self.root))

    def test_explicit_non_expiring_tokens_and_opt_in_legacy_scope(self):
        during = 2000000000
        with patch.object(time, "time", return_value=during) as now:
            for days, params in [(None, {}), (5, dict(permanent=True)), (5, dict(compat=1))]:
                with self.assertRaises(ValueError):
                    integrations.issue("bad", "control", days, self.root, **params)
            standard = integrations.issue("standard", "read", 30, self.root)
            legacy = integrations.issue("bridge", "read", None, self.root, permanent=True, compat=True)
            self.assertIsNone(integrations.scope(["Bearer " + standard], self.root, compat=True))
            self.assertIsNone(integrations.listing(self.root)[0]["expires"])
            now.return_value += 4000 * 86400
            self.assertEqual(integrations.scope(["Bearer " + legacy], self.root, compat=True), "read")
            rows = integrations.records(self.root)
            del rows["bridge"]["permanent"]
            config.save(self.root / integrations.FILE, rows)
            self.assertIsNone(integrations.scope(["Bearer " + legacy], self.root))

    def test_extended_compat_cannot_be_inherited_by_legacy_token(self):
        from vless import app_restore
        plain = integrations.issue("regular", "control", directory=self.root, compat=True)
        self.assertIsNone(integrations.scope(["Bearer " + plain], self.root, extended=True))
        for kwargs in (dict(extended=True), dict(extended=1, compat=True), dict(extended=True, compat=1)):
            with self.assertRaises(ValueError):
                integrations.issue("extra", "read", directory=self.root, **kwargs)
        extra = integrations.issue("extra", "read", directory=self.root, extended=True, compat=True)
        self.assertEqual(integrations.scope(["Bearer " + extra], self.root, extended=True), "read")
        with self.assertRaisesRegex(ValueError, "REST"):
            app_restore.compatible(self.root, "1.6.0-rc.73")
        integrations.revoke("extra", self.root)
        app_restore.compatible(self.root, "1.6.0-rc.73")

    def test_two_revisions_in_one_second_can_be_read_without_connection_details(self):
        from test_versions import BACKUP, CFG, MAIN, UUID
        from vless import rest_compat as api, versions
        path = self.root / "config.json"
        current = dict(CFG, main=MAIN, backup=BACKUP, mtu_main=1330)
        config.save(path, current)
        with patch.object(time, "time", return_value=1700000000):
            for value in (1350, 1390, 1420):
                new = dict(current, mtu_main=value)
                versions.remember(self.root, "primary", current, new)
                config.save(path, new)
                current = new
        rows = api.read("/api/tunnel/revisions?name=main", self.root)["revisions"]
        self.assertEqual([r["id"] for r in rows], ["20231114-221320-2.conf", "20231114-221320-1.conf",
                                                   "20231114-221320.conf"])
        self.assertEqual([r["summary"]["mtu"] for r in rows], ["1390", "1350", "1330"])
        query = "/api/tunnel/revision?name=main&id="
        for item in rows:
            answer = api.read(query + item["id"], self.root)
            self.assertEqual(item, answer["revision"])
            self.assertIn("MTU = 1420", answer["current"])
            self.assertIn("MTU = " + str(item["mtu"]), answer["text"])
            for private in (UUID, "secret", "192.0.2.", "channel-", "vless://"):
                self.assertNotIn(private, repr(answer))
        for id_ in (rows[0]["id"] + "&id=1", "../" + rows[0]["id"], "1700000000", "20231114-221320-3.conf"):
            with self.assertRaises(ValueError):
                api.read(query + id_, self.root)

    def test_controller_allowlists_hide_client_identities_and_backup_targets(self):
        from vless import rest_compat as api
        secret = "hidden-identity"
        identities = [dict(mac=secret, name=secret, profile="primary", role=r, tcp=4, udp=5) for r in ("main","backup")]
        clients = dict(time=10, clients=identities, devices=1, connections=18, limited=False)
        with patch.object(profile_control, "request") as request, patch("vless.active_clients.report", return_value=clients):
            reply = api.read("/api/clients", self.root)
            self.assertNotIn(secret, repr(reply))
            self.assertEqual([r["id"] for r in reply["clients"]], [1,1])
            counts = {k:0 for k in ("info","warn","unknown","ok","crit")}
            request.return_value = dict(score=100, counts=counts, age=0, time=10, sshd=secret,
                                        protection=dict(allow=[secret], enabled=True))
            self.assertNotIn(secret, repr(api.read("/api/security", self.root)))
            item = dict(name="udr-test.cms", bytes=1060, time=100, id=secret)
            request.side_effect = [dict(revision="off"), dict(items=[item], page=0, total=1, more=False, target=secret)]
            catalog = api.read("/api/backups?page=0", self.root)
            self.assertNotIn(secret, repr(catalog))
            self.assertEqual(catalog["backups"][0]["size"], 1060)
            request.assert_called_with("backup", dict(action="catalog", expected="off", page=0), timeout=15)
        for name in ("vps/job", "backup/file", "security/unban", "tokens", "services/apply", "update/run", "hooks"):
            self.assertFalse(api.handles("/api/" + name))

    def test_inventory_and_tun_settings_show_no_identifying_fields(self):
        from vless import rest_compat as api
        devices = [dict(mode=m, ip="hidden", mac="hidden", name="hidden") for m in ("auto", "direct", "vpn")]
        devices[1]["ip"] = ""
        with patch("vless.routecheck.devices"), patch("vless.clients.snapshot", return_value={"devices": devices}):
            rows = api.read("/api/client-routes", self.root)
            self.assertNotIn("hidden", repr(rows))
            self.assertEqual(rows["devices"], [dict(id=1, mode="direct", seen=False),
                                                dict(id=2, mode="vpn", seen=True), dict(id=3, mode="", seen=True)])
        cfg = dict(main="hidden", backup="hidden", mtu=1400, mtu_backup=1320)
        state = dict(active="vlmain", latency={"vlmain":15, "vlbackup":None}, mtu_actual={"vlmain":1400}, mtu_test="hidden")
        with patch("vless.metrics.primary_state", return_value=(cfg,state)):
            tune = api.read("/api/tune", self.root)
            self.assertTrue(tune["running"])
            self.assertEqual(tune["rows"][0], dict(name="main", mtu=1400, actual=1400))
            self.assertEqual(tune["rows"][1], dict(name="backup", mtu=1320, actual=None))
            status = api.read("/api/vless", self.root)
            self.assertNotIn("hidden", repr((tune, status)))
            self.assertEqual(status["names"], ["main", "backup"])
            self.assertEqual([x["up"] for x in status["tunnels"]], [True, False])
        self.assertEqual(api.read("/api/vless", self.root)["tunnels"], [])
        for path in ("/api/job?id=test", "/api/report/file?name=test", "/api/client-routes?raw=1",
                     "/api/tune?apply=1", "/api/vless?show=all"):
            with self.assertRaises(ValueError):
                api.read(path, self.root)

    def test_compat_jobs_are_bounded_memory_only_and_clean_up_on_launch_failure(self):
        import threading
        from vless import rest_jobs
        lock = threading.Lock()
        manager = rest_jobs.Jobs(self.root, lock)
        token = "Bearer ephemeral-token"
        with patch.object(threading.Thread, "start", side_effect=RuntimeError), self.assertRaises(RuntimeError):
            manager.start(token, {"tool":"report"})
        self.assertFalse(lock.locked())
        self.assertFalse(manager.rows)
        with patch.object(rest_jobs.time, "time", return_value=2000000000), patch.object(
                rest_jobs, "_report", return_value=b"summary"), patch.object(threading.Thread, "start", threading.Thread.run):
            keys = [manager.start(token, {"tool":"report"})["job"] for _ in range(rest_jobs.LIMIT + 2)]
        self.assertIsNone(manager.read(token, "/api/job?id="+keys[1]))
        self.assertEqual(len(manager.rows), rest_jobs.LIMIT)
        self.assertEqual(len({r["name"] for r in manager.rows.values()}), rest_jobs.LIMIT)
        self.assertFalse(list(self.root.iterdir()))
        self.assertNotIn(token, repr(manager.rows))
        with patch("vless.tool_control.request", side_effect=ValueError("private")), patch.object(
                threading.Thread, "start", threading.Thread.run):
            key = manager.start(token, {"tool":"audit"})["job"]
        row = manager.read(token, "/api/job?id="+key)
        self.assertTrue(row["done"] and row["rc"] == 1)
        self.assertNotIn("private", repr(row))
        self.assertFalse(lock.locked())

    def test_version_checks_use_only_selected_releases_and_cache_public_metadata(self):
        from vless import core, rest_compat as api, rest_details, tool_control, updates
        remote = dict(version="1.5.3", newer=False, ref="refs/heads/release-1.5.3",
                      sha256="d"*64, commit="c"*40, ci="success", notes="private")
        application = dict(current="1.6.0-rc.74", channel="stable", release=remote)
        with patch.object(updates, "run", return_value=application) as run:
            data = tool_control.execute("app-version", {}, None, self.root)
            self.assertTrue(data["older"] and not data["update"])
            self.assertNotIn("private", repr(data))
            run.assert_called_once_with("check", via="tunnel", base=self.root)
        result = dict(current={"version":"26.11.9"}, latest={"version":"27.1.1", "extra":"private"})
        with patch.object(core, "run", return_value=result) as check, patch.object(rest_details, "_latest", None), \
                patch.object(core, "current", return_value={"version":"27.1.1"}):
            def version(force=False):
                return tool_control.execute("core-version", {"force":force}, None, self.root)
            newest = version()
            check.assert_called_once_with("latest", via="tunnel", base=self.root)
            self.assertEqual(newest["items"][0]["installed"], "26.11.9")
            self.assertTrue(newest["update"])
            self.assertNotIn("private", repr(newest))
            self.assertEqual(version()["items"][0]["state"], "ok")
            self.assertEqual(check.call_count, 1)
            version(True)
            self.assertEqual(check.call_count, 2)
            with patch.object(time, "monotonic", return_value=time.monotonic()+3601):
                version()
            self.assertEqual(check.call_count, 3)
        for action, fields in (("app-version", {"channel":"beta"}), ("app-version", {"via":"direct"}),
                               ("core-version", {"force":1}), ("core-version", {"operation":"apply"})):
            with self.assertRaises(ValueError):
                tool_control.execute(action,fields,None,self.root)
        with patch.object(tool_control, "request") as call:
            for path in ("/api/bins/check", "/api/update/check", "/api/lists/update"):
                for bad in ({"source":"private"}, {"url":"private"}, {"force":1}, {"version":"1.0.1"}):
                    with self.assertRaises(ValueError):
                        api.operate(path,bad,self.root)
            call.assert_not_called()
            self.assertFalse((self.root/"routes-refresh.json").exists())
            self.assertTrue(api.operate("/api/lists/update",{},self.root)["ok"])
            self.assertEqual(set(config.read(self.root/"routes-refresh.json")),{"token"})
            api.operate("/api/bins/check",{},self.root)
            call.assert_called_once_with("core-version", {"force":False})
            api.operate("/api/bins/check",{"force":True},self.root)
            call.assert_called_with("core-version", {"force":True})
            api.operate("/api/update/check",{},self.root)
            call.assert_called_with("app-version", {})

    def test_compatible_service_restart_is_a_fixed_revision_checked_request(self):
        from vless import rest_compat as api, modules
        data = modules.view(self.root)
        with patch.object(profile_control, "request", return_value=data) as request:
            for name in ("awg-failover", "awg-self", "udr-vless", "shell", "systemd", "ssh", None):
                with self.assertRaises(ValueError):
                    api.operate("/api/service", dict(name=name, action="restart"), self.root)
            for action in ("pause", "enable", "disable", "stop", "reboot", None):
                with self.assertRaises(ValueError):
                    api.operate("/api/service", dict(name="awg-ha", action=action), self.root)
            request.assert_not_called()
            self.assertEqual(api.read("/api/services", self.root)["services"]["awg-ha"]["module"], "mqtt")
            self.assertTrue(api.operate("/api/service", dict(name="awg-ha", action="restart"), self.root)["ok"])
            request.assert_called_with("modules", dict(action="restart.mqtt", expected=data["expected"]), timeout=15)
            data["allowed"].remove("restart.mqtt")
            with self.assertRaises(ValueError):
                api.operate("/api/service", dict(name="awg-ha", action="restart"), self.root)

    def test_history_returns_observed_hour_only_and_real_rate(self):
        from vless import rest_compat
        sample = dict(traffic_minutes=2, rx=120, tx=60, ms=50, loss_pct=2, up_pct=98, active_minutes=1)
        channels = {"backup": dict(hours=[sample] + [None] * 719)}
        data = dict(start=3600, profiles={"primary": dict(channels=channels)}, step_seconds=3600)
        with patch("vless.reports.channels", return_value=data) as report:
            response = rest_compat.read("/api/history?range=30d", self.root)
        report.assert_called_once_with(self.root, days=30, primary_hours=True)
        with patch("vless.reports.channels", return_value=data):
            csv = rest_compat.read("/api/history.csv?range=30d", self.root)
            self.assertEqual(csv.decode().splitlines()[1], "1970-01-01 01:00:00,backup,1,8,4,50,2,98")
        self.assertEqual(response["hours"], [dict(t=3600, active="backup", tun={"backup":
                         dict(rx=8, tx=4, rtt=50, loss=2, up=98)})])

    def test_malformed_credential_inputs(self):
        for name, scope, days in [("admin!", "read", 90), ("bot", "admin", 3), ("bot", "read", True),
                                  ("bad", "control", 0), ("bad", "control", 3651)]:
            with self.assertRaises(ValueError):
                integrations.issue(name, scope, days, self.root)
        config.save(self.root / integrations.FILE, {"hi": "not a record"})
        self.assertIsNone(integrations.scope(["Bearer udrv1_" + "Z" * 43], self.root))

    def test_restart_keeps_inclusive_expiry_and_exact_cooldown(self):
        path = self.root / "config.json"
        config.save(path, {"main": "sensitive", "rail": "wgclt2"})
        generation = path.stat().st_mtime_ns
        start = 15.000000001
        config.save(self.root / restart.FILE, dict(time=start, role="main", generation=generation))
        deadline = start + restart.MAX_AGE
        self.assertEqual(restart.take(self.root, generation, 0, deadline), ("main", start))
        self.assertIsNone(restart.take(self.root, generation, 0, math.nextafter(deadline, math.inf))[0])
        start = 114.577883865
        config.save(self.root / restart.FILE, dict(time=start, role="main", generation=generation))
        ready = start + restart.COOLDOWN
        config.save(self.root / "state.json", dict(generation=generation, stamp=ready - 1,
                    latency={"vlmain": 70, "vlbackup": 30}))
        with patch.object(restart, "time") as clock:
            clock.monotonic.return_value = math.nextafter(ready, -math.inf)
            with self.assertRaisesRegex(ValueError, "в минуту"):
                restart.request("primary", "wgclt2", "main", self.root, self.root)
            clock.monotonic.return_value = ready
            restart.request("primary", "wgclt2", "main", self.root, self.root)

    def test_restart_expiry_route_and_binding(self):
        path = self.root / "config.json"
        config.save(path, {"main": "sensitive", "rail": "wgclt2"})
        generation = path.stat().st_mtime_ns
        state = dict(generation=generation, stamp=time.monotonic(), active="vlmain",
                     latency={"vlmain": 70, "vlbackup": None})
        config.save(self.root / "state.json", state)
        for rail in ("wgclt1", "wgclt2"):
            with self.assertRaises(ValueError):
                restart.request("primary", rail, "main", self.root, self.root)
        state["latency"]["vlbackup"] = 30
        config.save(self.root / "state.json", state)
        restart.request("primary", "wgclt2", "main", self.root, self.root)
        with self.assertRaises(ValueError):
            restart.request("primary", "wgclt2", "backup", self.root, self.root)
        now = time.monotonic()
        role, stamp = restart.take(self.root, generation, 0, now)
        self.assertEqual(role, "main")
        self.assertIsNone(restart.take(self.root, generation, stamp, now)[0])
        self.assertIsNone(restart.take(self.root, generation, 0, now + 60)[0])
        self.assertIsNone(restart.take(self.root, generation + 1, 0, now)[0])
        policy = monitor.Failover()
        policy.active = "vlmain"
        self.assertIsNone(restart.prepare(policy, role, {"vlbackup": None}))
        self.assertEqual(policy.active, "vlmain")
        self.assertEqual(restart.prepare(policy, role, state["latency"]), "vlmain")
        self.assertEqual(policy.active, "vlbackup")
        self.assertEqual(policy.reason, "restart")
        self.assertNotIn("sensitive", str(integrations.snapshot(self.root, self.root)))

    def test_no_arbitrary_actions(self):
        fields = {"id": "primary", "rail": "wgclt2", "role": "main"}
        with patch.object(profile_control, "request") as operation:
            for name in ("disable", "remove", "swap", "set", "quality", "reboot", "restart-pause"):
                with self.assertRaises(ValueError):
                    integrations.operate("api", name, fields, self.root)
            with self.assertRaises(ValueError):
                integrations.operate("api", "restart", dict(fields, link="other"), self.root)
            operation.assert_not_called()
            self.assertTrue(integrations.operate("api", "restart", fields, self.root)["accepted"])
            self.assertEqual(operation.call_count, 1)
