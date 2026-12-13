"""Локальные проверки UDR-VLESS без root, сетевых запросов и правки маршрутов.

Из корня репозитория запустите
    PYTHONPATH=.:tests python3 /путь/к/test_routing_audit.py -v
"""
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from test_pbr import CFG, Router
from vless import config, dns, pbr, routeconfig, routelists, routing


class SharedRouter(Router):
    """Допускаем согласованные позиции блоков, включая вставку после первого правила."""
    def run(self, *args):
        if args[:7] == ("iptables", "-w", "3", "-t", "mangle", "-I", "FORWARD"):
            rules = self.chains.setdefault(("iptables", "mangle", "FORWARD"), [])
            pos = int(args[7]) - 1
            if not 0 <= pos <= len(rules):
                raise AssertionError(args)
            self.changes.append(args)
            rules.insert(pos, args[8:])
            return ""
        return super().run(*args)


class FirewallAudit(unittest.TestCase):
    def test_pbr_and_dns_converge_on_shared_forward_chain(self):
        router = SharedRouter()
        resolver = dns.Manager()
        cfg = dict(CFG, dns={"intercept": True})
        chain = ("iptables", "mangle", "FORWARD")
        with patch.object(pbr, "_run", side_effect=router.run), \
             patch.object(pbr.netfilter, "commit", side_effect=router.commit), \
             patch.object(resolver, "listeners"), \
             patch.object(dns, "bridge_names", return_value=["br0"]), \
             patch.object(dns, "_destroy_set"):
            # Тот же порядок, что у контроллера. Даём двум модулям
            # установить свои правила и один раз согласовать их порядок.
            for _ in range(3):
                router.changes.clear()
                pbr.reconcile(cfg, "vlmain")
                resolver.reconcile(cfg, "vlmain", [])
                self.assertIsNone(resolver.error)
            current = router.chains[chain]
            self.assertTrue(any("TCPMSS" in row for row in current))
            self.assertTrue(any("DROP" in row and "53" in row for row in current))
            changes = [c for c in router.changes if c[0] == chain[0]
                       and c[4] == chain[1] and c[6] == chain[2]]
            self.assertEqual(len(changes), 0,
                             "При неизменных параметрах PBR и DNS заново ставят и удаляют правила FORWARD")


class ListsAudit(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.policy = routeconfig.normalize({"mode": "geoip", "countries": "cn"})
        self.key = routelists.key_for(self.policy)
        self.name = routelists.PREFIX + self.key
        self.cache = self.directory / "route-lists.json"
        self.now = 1800000000
        self.sets = set()
        # Часы подменяются только в модуле списков. Фоновый поток
        # действительно запускается, а сетевые операции заменены моделями.
        clock = stack.enter_context(patch.object(routelists, "time"))
        clock.time.side_effect = lambda: self.now
        clock.monotonic.side_effect = lambda: self.now - 1799999000
        stack.enter_context(patch.object(pbr, "_run", side_effect=self.ipset))
        stack.enter_context(patch.object(routelists, "restore", side_effect=self.restore))
        self.download = stack.enter_context(
            patch.object(routelists, "download", return_value=["1.1.1.0/24"]))

    def ipset(self, *args):
        # Имена наборов сохраняются между запусками контроллера.
        if args[:2] == ("ipset", "list"):
            return "\n".join(sorted(self.sets))
        if args[:2] == ("ipset", "create"):
            self.sets.add(args[2])
        elif args[:2] == ("ipset", "destroy"):
            self.sets.discard(args[2])
        elif args[:2] != ("ipset", "swap"):
            raise AssertionError(args)
        return ""

    def restore(self, commands, **kwargs):
        for line in commands.splitlines():
            if line.startswith("create "):
                self.sets.add(line.split()[1])

    def tick(self, lists):
        ready = lists.prepare(self.policy, "vlmain")
        if lists.thread:
            lists.thread.join(2)
            self.assertFalse(lists.thread.is_alive())
        self.now += routelists.RETRY + 1
        return ready

    def test_manual_refresh_can_repair_invalid_cached_network(self):
        config.save(self.cache, dict(key=self.key, timestamp=self.now, nets=["broken-network"]))
        config.refresh_lists(self.directory)
        lists = routelists.Lists(self.directory, self.directory)
        for _ in range(4):
            ready = self.tick(lists)
        self.assertGreater(self.download.call_count, 0,
                           "Несмотря на ручное обновление, повторно читается испорченный кэш")
        self.assertEqual(ready, self.name)
        self.assertEqual(config.read(self.cache)["nets"], ["1.1.1.0/24"])

    def test_manual_refresh_is_not_replayed_after_restart(self):
        config.save(self.cache, dict(key=self.key, timestamp=self.now, nets=["8.8.8.0/24"]))
        config.refresh_lists(self.directory)
        for boot in range(2):
            with self.subTest(boot=boot):
                lists = routelists.Lists(self.directory, self.directory)
                for _ in range(4):
                    ready = self.tick(lists)
                self.assertEqual(ready, self.name)
                self.assertEqual(self.download.call_count, 1,
                                 "Один запрос обновления должен вызвать одну загрузку, даже после перезапуска")
                self.assertEqual(config.read(self.cache)["nets"], ["1.1.1.0/24"])

    def test_disable_while_downloading_eventually_removes_list_set(self):
        manager = routing.Manager(self.directory, self.directory)
        started, release = threading.Event(), threading.Event()

        def download(*_):
            started.set()
            if not release.wait(5):
                raise RuntimeError("Время ожидания тестовой загрузки истекло")
            return ["1.1.1.0/24"]

        self.download.side_effect = download
        with patch.object(routing.shutil, "which", return_value="/sbin/ipset"), \
             patch.object(routing, "ensure_domains"), \
             patch.object(routing, "local_routes", return_value=(["br0"], [], [], [])), \
             patch.object(manager.chains, "sync"):
            try:
                manager.reconcile(dict(CFG, routing=self.policy), "vlmain", [])
                self.assertTrue(started.wait(2))
                manager.reconcile(dict(CFG), "vlmain", [])
            finally:
                release.set()
                if manager.lists.thread:
                    manager.lists.thread.join(2)
            for _ in range(3):
                manager.reconcile(dict(CFG), "vlmain", [])
            self.assertIsNone(manager.error)
            self.assertNotIn(self.name, self.sets,
                             "Отключённый модуль оставил набор GeoIP в памяти после завершения загрузки")


if __name__ == "__main__":
    unittest.main()
