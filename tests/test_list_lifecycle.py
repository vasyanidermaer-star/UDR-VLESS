"""List workers, cached data and refresh requests without root or network access."""
import tempfile
import threading
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from vless import config, pbr, routeconfig, routelists, routing


class ListLifecycle(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.cache = self.base / "route-lists.json"
        self.policy = routeconfig.normalize(dict(mode="geoip", countries="cn", list_path="tunnel"))
        self.key = routelists.key_for(self.policy)
        self.name = routelists.PREFIX + self.key
        self.sets = set()
        self.lists = routelists.Lists(self.base, self.base)
        self.download = stack.enter_context(patch.object(routelists, "download", return_value=["1.1.1.0/24"]))
        self.restore = stack.enter_context(patch.object(routelists, "restore"))
        stack.enter_context(patch.object(pbr, "_run", side_effect=self.ipset))

    def ipset(self, *args):
        if args[:2] == ("ipset", "list"):
            return "\n".join(sorted(self.sets))
        if args[:2] == ("ipset", "create"):
            self.sets.add(args[2])
        elif args[:2] == ("ipset", "destroy"):
            self.sets.discard(args[2])
        elif args[:2] != ("ipset", "swap"):
            raise AssertionError(args)
        return ""

    def tick(self, active="vlmain"):
        ready = self.lists.prepare(self.policy, active)
        if self.lists.thread:
            self.lists.thread.join(2)
            self.assertFalse(self.lists.busy())
        return ready

    def test_bad_cache_is_replaced_automatically_only_when_tunnel_returns(self):
        for bad in (["bad"], [1], ["10.0.0.0/8"], ["8.8.8.8", "8.8.8.8/32"]):
            with self.subTest(nets=bad):
                self.lists = routelists.Lists(self.base, self.base)
                self.download.reset_mock()
                self.restore.reset_mock()
                config.save(self.cache, dict(key=self.key, timestamp=int(time.time()), nets=bad))
                self.assertIsNone(self.tick(None))
                self.assertIsNone(self.tick(None))
                self.restore.assert_not_called()
                self.download.assert_not_called()
                self.tick()
                self.assertEqual(self.tick(), self.name)
                self.download.assert_called_once_with(self.policy, "vlmain")
                self.assertEqual(config.read(self.cache)["nets"], ["1.1.1.0/24"])
                self.assertIsNone(self.lists.error)

    def test_new_request_during_download_survives_restart(self):
        config.refresh_lists(self.base)

        def first_download(*_):
            config.refresh_lists(self.base)
            return ["8.8.8.0/24"]

        self.download.side_effect = first_download
        self.tick()
        self.download.side_effect = None
        for boot in range(2):
            with self.subTest(boot=boot):
                self.lists = routelists.Lists(self.base, self.base)
                self.tick(None)
                self.assertEqual(self.tick(None), self.name)
                self.tick()
                self.assertEqual(self.tick(), self.name)
                self.assertEqual(self.download.call_count, 2)
                self.assertEqual(config.read(self.cache)["nets"], ["1.1.1.0/24"])

    def test_disable_during_swap_defers_pruning_without_publishing_old_cache(self):
        manager = routing.Manager(self.base, self.base)
        cfg = dict(mark="0x200000/0x3ffe0000", routing=self.policy)
        started, release = threading.Event(), threading.Event()

        def pause_swap(*_):
            started.set()
            if not release.wait(5):
                raise RuntimeError("ipset restore timeout")

        self.restore.side_effect = pause_swap
        with patch.object(routing.shutil, "which", return_value="/sbin/ipset"), \
             patch.object(routing, "ensure_domains"), patch.object(manager.chains, "sync"), \
             patch.object(routing, "local_routes", return_value=(["br0"], [], [], [])):
            try:
                manager.reconcile(cfg, "vlmain", [])
                self.assertTrue(started.wait(2))
                manager.reconcile({}, "vlmain", [])
                self.assertIn(self.name, self.sets)
            finally:
                release.set()
                if manager.lists.thread:
                    manager.lists.thread.join(2)
            self.assertFalse(manager.lists.busy())
            manager.reconcile({}, "vlmain", [])
            self.assertNotIn(self.name, self.sets)
            self.assertFalse(self.cache.exists())
            self.assertIsNone(manager.error)
            self.assertEqual(manager.lists.status()["count"], 0)
