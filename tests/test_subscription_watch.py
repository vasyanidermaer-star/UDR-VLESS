"""No provider calls. Refresh and replacement need independent, current evidence."""
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from test_subscriptions import MAIN, BACKUP, FEED, RAW
from vless import chain, config, priority, profiles, roles, subscription_watch as watch
from vless import subscriptions as feeds, switch_trial, versions, vps


class WatchedFeed(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.path = self.base / "config.json"
        self.runtime = self.base / "run"
        self.runtime.mkdir()
        self.state = self.runtime / "state.json"
        self.feed = self.base / feeds.REGISTRY
        self.stop = threading.Event()
        nodes, skipped = feeds.parse(RAW)
        self.source = dict(url=FEED, path="tunnel", updated=int(time.time()) - 7200, refresh_on_failure=True,
                           nodes=nodes, skipped=skipped)
        config.save(self.feed, {"demo": self.source})
        follow = feeds._tracking("demo", next(iter(nodes)), self.source)
        self.entry = dict(rail="wgclt1", mark="0x21640000/0x3ffe0000", table=178, wan="eth3", mtu=1400,
                          main=MAIN+"NL West", backup=BACKUP+"DE East", ips=["1.1.1.1","8.8.8.8"],
                          recover=60, follow={"main":follow})
        config.save(self.path, self.entry)
        self.generation = self.path.stat().st_mtime_ns
        self.publish()
        self.mock(config, "check", None)
        self.mock(switch_trial, "_protected", True)
        self.mock(feeds.routelists, "resolve_public", "9.9.9.9")
        self.probe = self.mock(vps, "verify_link", 78)

    def mock(self, module, name, value):
        target = patch.object(module, name, return_value=value)
        self.addCleanup(target.stop)
        return target.start()

    def publish(self, **kw):
        base = dict(active="vlbackup", generation=self.path.stat().st_mtime_ns, stamp=time.monotonic(),
                    pbr_ok=True, kill_switch=True, confirmed_down=["vlmain"],
                    pids={"vlmain":201,"vlbackup":202}, latency={"vlmain":None,"vlbackup":50},
                    quality={"vlmain":{"source":"https"},"vlbackup":{"source":"https"}})
        config.save(self.state, dict(base, **kw))

    def changed(self):
        nodes, skipped = feeds.parse((MAIN.replace("main.", "new.") + "NL Rotterdam").encode())
        self.updated = dict(self.source, nodes=nodes, skipped=skipped, updated=int(time.time()))
        config.save(self.feed, {"demo":self.updated})
        self.change = dict(role="main", node=next(iter(nodes)), address="9.9.9.9", revision=chain.revision(self.updated))

    def test_rollback_cannot_silently_drop_source_settings(self):
        from vless import app_restore
        strict = dict(self.source, refresh_on_failure=False)
        for option in (dict(compat="v2rayn"),dict(refresh_on_failure=True),dict(path="direct-first")):
            config.save(self.feed, {"demo":dict(strict,**option)})
            with self.assertRaisesRegex(ValueError,"подписки"):
                app_restore.compatible(self.base, "1.6.0-rc.80")
            app_restore.compatible(self.base, "1.6.0-rc.81")
        config.save(self.feed, {"demo":strict})
        app_restore.compatible(self.base, "1.6.0-rc.80")

    def test_require_protected_alternative_and_a_confirmed_idle_failure(self):
        due = lambda: watch.due(self.base, self.runtime, "demo", self.source)
        self.assertEqual(due(), "failure")
        self.assertIsNone(watch.due(self.base,self.runtime,"demo",dict(self.source,refresh_on_failure=False)))
        self.assertIsNone(watch.due(self.base,self.runtime,"demo",dict(self.source,updated=int(time.time()))))
        self.assertEqual(watch.due(self.base,self.runtime,"demo",dict(self.source,updated=1)), "schedule")
        for changed in (dict(stamp=time.monotonic()-11), dict(generation=0), dict(active="vlmain"),
                        dict(active=None), dict(confirmed_down=[]), dict(pbr_ok=False), dict(kill_switch=None),
                        dict(mtu_test="trial"), dict(vision_pending=True), dict(ipv6={"active":"vlmain"}),
                        dict(latency={"vlmain":20, "vlbackup":45}), dict(latency={"vlmain":None,"vlbackup":None})):
            self.publish(**changed)
            self.assertIsNone(due(), changed)
        self.publish()
        config.save(self.base / profiles.REGISTRY, {"1":dict(rail="wgclt2", shared=["main"], enabled=True)})
        self.assertIsNone(due())
        config.save(self.base / profiles.REGISTRY, {})
        priority.set_priority("primary", "wgclt1", "backup", 300, directory=self.base, runtime=self.runtime)
        self.assertIsNone(due())
        priority.set_priority("primary", "wgclt1", "auto", 0, directory=self.base, runtime=self.runtime)
        routing = dict(assignments=[{"target":"role:primary:wgclt1:main"}])
        config.save(self.path, dict(self.entry, routing=routing))
        self.publish()
        self.assertIsNone(due())

    def test_refresh_takes_one_slot_even_if_the_scheduler_checked_during_a_manual_request(self):
        with patch.object(watch, "public") as status:
            self.assertIsNone(watch.due(self.base, self.runtime, "demo", dict(self.source, updated=int(time.time()))))
            status.assert_not_called()
        self.assertEqual(watch.due(self.base, self.runtime, "demo", self.source), "failure")
        self.assertTrue(watch.note(self.base, "demo", self.source, "manual", "checking"))
        with patch.object(feeds, "fetch") as fetch:
            for reason in ("manual", "failure", "schedule"):
                with self.assertRaises(ValueError):
                    feeds._refresh(self.base, "demo", self.source, reason)
            fetch.assert_not_called()
        self.assertTrue(watch.note(self.base, "demo", self.source, "manual", "failed"))
        self.assertFalse(watch.note(self.base, "demo", self.source, "failure", "checking"))
        self.assertTrue(watch.note(self.base, "demo", self.source, "manual", "checking"))

    def test_proposal_rejects_an_address_already_used_by_the_other_channel(self):
        self.changed()
        with self.assertRaises(ValueError):
            watch.proposal(self.entry, dict(self.change, address="8.8.8.8"), self.base)

    def test_last_failure_keeps_only_a_known_code_and_translates_a_safe_explanation(self):
        from vless import localization
        for key, text in watch.FAULTS.items():
            error = ValueError(text)
            self.assertTrue(watch.note(self.base, "demo", self.source, "manual", "failed", error=error))
            self.assertEqual(config.read(self.base/watch.STATUS)["demo"]["cause"], key)
            visible = feeds.list_nodes(directory=self.base)["demo"]["last_refresh"]
            self.assertEqual(visible["reason"], text)
            self.assertTrue(localization.response(visible)["reason"].isascii(), text)
        self.assertTrue(watch.note(self.base, "demo", self.source, "manual", "failed", error=ValueError(FEED)))
        self.assertNotIn("reason", watch.public(self.base, "demo", self.source))
        self.assertNotIn(FEED, (self.base/watch.STATUS).read_text())

    def test_failed_attempt_does_not_replace_inventory_and_throttles_even_after_restart(self):
        original = self.feed.read_bytes()
        with (patch.object(config, "status", return_value={"active":"vlbackup"}),
              patch.object(feeds, "fetch", side_effect=ValueError("test-token")) as request,
              patch.object(self.stop, "wait", side_effect=lambda _:self.stop.set())):
            feeds.run_refreshes(self.stop, self.base, self.runtime)
            request.assert_called_once_with(FEED,"vlbackup","tunnel")
        self.assertEqual(original, self.feed.read_bytes())
        self.assertIsNone(watch.due(self.base, self.runtime, "demo", self.source))
        public = feeds.list_nodes(directory=self.base)["demo"]["last_refresh"]
        self.assertEqual((public["state"],public["trigger"]), ("failed","failure"))
        self.assertNotIn("test-token", (self.base / watch.STATUS).read_text())
        self.assertNotIn("vless://", (self.base / watch.STATUS).read_text())
        with patch.object(time,"time",return_value=public["time"] + watch.COOLDOWN + 1):
            self.assertEqual(watch.due(self.base, self.runtime, "demo", self.source), "failure")
        self.assertIsNone(watch.public(self.base, "demo", dict(self.source, url=FEED+"-new")))

    def observe(self, **kw):
        job = roles.pending(self.runtime, self.generation, time.monotonic())
        if job is None:
            self.publish()
            return
        self.assertEqual(self.entry, config.read(self.path))
        self.assertEqual(job["keep"], "vlbackup")
        self.assertEqual(job["replace"], self.change)
        for word in ("vless://","new.example","test-token","12345678-"):
            self.assertNotIn(word, str(job))
        trial = roles.proposed_if_current(self.entry, job, base=self.base)
        self.assertIn("new.example",trial["main"])
        self.assertEqual(trial["backup"],self.entry["backup"])
        result = dict(generation=job["ticket"], latency={"vlmain":64,"vlbackup":50})
        self.publish(**dict(result, **kw))

    def test_monitor_must_confirm_idle_tun_before_replacing_a_followed_node(self):
        self.changed()
        with patch.object(time, "sleep", side_effect=lambda _:self.observe()):
            feeds.reconcile_followed(self.base, self.stop, {}, self.runtime)
        self.probe.assert_called_once()
        saved = config.read(self.path)
        self.assertIn("new.example",saved["main"])
        self.assertEqual(saved["follow"]["main"]["id"],self.change["node"])
        self.assertEqual(saved["ips"],["9.9.9.9","8.8.8.8"])
        self.assertEqual(saved["backup"],self.entry["backup"])
        self.assertEqual(config.read(self.base / "previous.json")["main"], self.entry["main"])
        self.assertFalse((self.runtime / roles.FILE).exists())

    def test_unverified_worker_or_concurrent_edit_discards_the_candidate(self):
        self.changed()
        def bad(_):
            if (self.runtime / roles.FILE).exists():
                self.observe(quality={"vlmain":{"source":"rx"}})
                self.stop.set()
            else:
                self.publish()
        with patch.object(time, "sleep", side_effect=bad):
            feeds.reconcile_followed(self.base, self.stop, {}, self.runtime)
        self.assertEqual(config.read(self.path), self.entry)
        self.stop.clear()
        def change_feed(_):
            if (self.runtime / roles.FILE).exists():
                self.observe()
                config.save(self.feed, {"demo":self.source})
            else:
                self.publish()
        with patch.object(time,"sleep",side_effect=change_feed):
            feeds.reconcile_followed(self.base,self.stop,{},self.runtime)
        self.assertEqual(config.read(self.path),self.entry)
        self.assertFalse((self.base / versions.FILE).exists())
        self.assertFalse((self.runtime / roles.FILE).exists())

    def test_never_prepare_an_active_shared_or_untrusted_node(self):
        self.changed()
        for state in (dict(active="vlmain",latency={"vlmain":65}), dict(confirmed_down=[],active=None)):
            self.publish(**state)
            feeds.reconcile_followed(self.base,self.stop,{},self.runtime)
        self.probe.assert_not_called()
        for change in (dict(address="127.0.0.1"),dict(revision="a"*64),dict(node="b"*24)):
            with self.assertRaises(ValueError):
                watch.proposal(self.entry,dict(self.change,**change),self.base)
        self.assertEqual(config.read(self.path),self.entry)
