import base64
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from vless import chain, config, profiles, subscriptions, subscription_tools as tools, versions, vps


MAIN = "vless://12345678-1234-1234-1234-123456789abc@main.example:443?security=tls#"
BACKUP = "vless://12345678-1234-1234-1234-123456789abc@backup.example:443?security=tls#"
FEED = "https://feed.example/sub?token=test-token"
RAW = (MAIN + "🇳🇱 Amsterdam\n" + BACKUP + "🇩🇪 Berlin\n").encode()


class CheckNodeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = dict(rail="wgclt1", mark="0x21640000/0x3ffe0000", table=178, wan="eth3")
        config.save(self.root / "config.json", self.cfg)
        config.save(self.root / profiles.REGISTRY, {"2": dict(self.cfg, wan="eth4", enabled=True)})
        self.feed()
        self.resolve = self.mock(subscriptions.routelists, "resolve_public", "1.1.1.1")
        self.actual_connect = subscriptions._connect_ms
        self.connect = self.mock(subscriptions, "_connect_ms", 40)
        self.verify = self.mock(vps, "verify_link", 720)

    def mock(self, module, name, value):
        replacement = patch.object(module, name, return_value=value)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def feed(self, link=MAIN):
        nodes, _ = subscriptions.parse(link.encode())
        self.entry = dict(nodes=nodes, updated=100, url=FEED, path="tunnel", skipped=0)
        config.save(self.root / subscriptions.REGISTRY, {"demo": self.entry})
        self.key = next(iter(nodes))
        self.selector = "demo/" + self.key

    def check(self, slot="primary"):
        return subscriptions.measure(self.selector, slot, self.root)

    def test_cli_prints_result_and_only_succeeds_after_https(self):
        import argparse
        import ctl
        from io import StringIO
        from contextlib import redirect_stdout
        import json
        args = argparse.Namespace(cmd="subscriptions", action="check", node=self.selector, profile=None)
        self.assertIsNone(ctl.events.cli_action(args))
        for status in ("ok", "tcp_failed", "https_failed", "unprotected"):
            out = StringIO()
            with patch.object(subscriptions, "measure", return_value={"status": status}) as measure, redirect_stdout(out):
                if status == "ok":
                    ctl.dispatch(args)
                else:
                    with self.assertRaises(SystemExit) as exc:
                        ctl.dispatch(args)
                    self.assertEqual(exc.exception.code, 1)
                measure.assert_called_once_with(self.selector, "primary")
                self.assertEqual(json.loads(out.getvalue()), {"status": status})

    def test_pinned_public_ip_wan_and_no_settings_writes(self):
        before = {f.name: f.read_bytes() for f in self.root.glob("*.json")}
        for profile, wan in (("primary", "eth3"), ("2", "eth4")):
            with self.subTest(profile=profile):
                result = self.check(profile)
                self.assertEqual(result.pop("status"), "ok")
                self.assertEqual(result.pop("https_ms"), 720)
                self.assertEqual(result.pop("tcp_ms"), 40)
                self.assertGreater(result.pop("time"), 0)
                self.assertEqual(result, {"profile": profile, "node": self.selector})
                self.connect.assert_called_with(wan, "1.1.1.1", 443)
                self.verify.assert_called_with(self.root, MAIN, wan, address="1.1.1.1")
        self.assertEqual(self.resolve.call_count, 2)
        self.assertEqual({f.name: f.read_bytes() for f in self.root.glob("*.json")}, before)

    def test_failed_or_unprotected_nodes_never_send_plain_credentials(self):
        self.connect.return_value = None
        self.assertEqual(self.check()["status"], "tcp_failed")
        self.connect.return_value = 52
        self.feed(MAIN.replace("security=tls", "security=none"))
        self.assertEqual(self.check()["status"], "unprotected")
        self.verify.assert_not_called()
        self.feed()
        self.verify.side_effect = vps.LinkUnreachable("private")
        result = self.check()
        self.assertEqual((result["status"], result["tcp_ms"], result["https_ms"]), ("https_failed", 52, None))
        self.assertNotIn("private", str(result))
        self.verify.side_effect = ValueError("configuration")
        with self.assertRaisesRegex(ValueError, "configuration"):
            self.check()

    def test_rejects_bad_selector_private_address_disabled_wan_and_tampered_node(self):
        for slot in (None, {}, "0", "7", "9", "wan"):
            with self.assertRaises(ValueError):
                self.check(slot)
        for node in ("", "demo", "demo/" + "f"*24, "demo/../", MAIN, None, {}):
            with self.assertRaises(ValueError):
                subscriptions.measure(node, "primary", self.root)
        for entry in (dict(self.cfg, enabled=False), dict(self.cfg, wan="vlmain")):
            config.save(self.root / profiles.REGISTRY, {"2": entry})
            with self.assertRaises(ValueError):
                self.check("2")
        self.resolve.assert_not_called()
        for address in ("127.0.0.1", "192.168.84.1", "169.254.1.1", "100.64.0.1", "224.1.1.1", "198.18.253.1", None):
            self.resolve.return_value = address
            with self.assertRaises(ValueError):
                self.check()
        self.resolve.return_value = "1.1.1.1"
        self.entry["nodes"][self.key]["url"] = BACKUP
        config.save(self.root / subscriptions.REGISTRY, {"demo": self.entry})
        with self.assertRaises(ValueError):
            self.check()
        self.connect.assert_not_called()
        self.verify.assert_not_called()

    def test_changes_during_check_and_concurrent_checks(self):
        def replace_feed(*args, **kwargs):
            with self.assertRaisesRegex(ValueError, "Дождитесь"):
                self.check()
            self.entry["url"] = FEED + "2"
            config.save(self.root / subscriptions.REGISTRY, {"demo": self.entry})
            return 500
        self.verify.side_effect = replace_feed
        with self.assertRaisesRegex(ValueError, "изменились"):
            self.check()
        self.verify.side_effect = lambda *a, **k: config.save(self.root / "config.json", dict(self.cfg, wan="eth7"))
        with self.assertRaisesRegex(ValueError, "изменились"):
            self.check()

    @patch("vless.subscriptions.socket.socket")
    def test_tcp_socket_is_bound_before_connection_and_has_a_timeout(self, sock):
        conn = sock.return_value.__enter__.return_value
        conn.connect.side_effect = TimeoutError
        # Exercise the helper directly despite the per-test network stub.
        with patch.object(subscriptions, "_connect_ms", self.actual_connect):
            self.assertIsNone(subscriptions._connect_ms("eth3", "1.1.1.1", 443))
            conn.setsockopt.assert_called_once_with(subscriptions.socket.SOL_SOCKET,
                                                   subscriptions.socket.SO_BINDTODEVICE, b"eth3\0")
            conn.settimeout.assert_called_once_with(4)
            conn.connect.assert_called_once_with(("1.1.1.1", 443))
            conn.setsockopt.side_effect = PermissionError
            with self.assertRaisesRegex(ValueError, "WAN"):
                self.check()
            self.assertEqual(conn.connect.call_count, 1)


class ReplacementTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.stop = threading.Event()
        self.rules = dict(rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan="eth3")
        self.ips = {"main.example": "1.1.1.1", "backup.example": "8.8.8.8",
                    "fast.example": "9.9.9.9", "slow.example": "8.8.4.4",
                    "same.example": "8.8.8.8", "inside.example": "192.168.1.1"}
        for patcher in (patch.object(config, "check"), patch.object(config, "resolve", side_effect=self.ips.get),
                        patch.object(subscriptions.routelists, "resolve_public", side_effect=self.ips.get)):
            patcher.start()
            self.addCleanup(patcher.stop)
        config.update(route=self.rules, directory=self.root)
        self.setup_source(RAW)
        selectors = ["demo/" + key for key in self.record["nodes"]]
        subscriptions.apply(*selectors, follow=True, directory=self.root)
        self.initial = versions.current(self.root, "primary")

    def setup_source(self, raw, feed=FEED):
        nodes, _ = subscriptions.parse(raw)
        self.record = dict(nodes=nodes, updated=100, url=feed, path="auto", skipped=0)
        config.save(self.root / subscriptions.REGISTRY, {"demo": self.record})

    def test_single_subscription_and_follow(self):
        selector = "demo/" + next(iter(self.record["nodes"]))
        with self.assertRaises(ValueError):
            subscriptions.apply(selector, "", single=True, follow=True, directory=self.root)
        config.save(self.root / "config.json", self.rules)
        subscriptions.apply(selector, "", single=True, follow=True, directory=self.root)
        self.assertEqual(set(versions.current(self.root, "primary")["follow"]), {"main"})
        self.changed()
        with patch.object(vps, "verify_link", return_value=123) as verify:
            subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertTrue(verify.called)
        entry = versions.current(self.root, "primary")
        self.assertTrue(entry["single"])
        self.assertFalse(entry["backup"])
        self.assertEqual(len(entry["ips"]), 1)
        self.assertNotIn("main.example", entry["main"])

    def changed(self, feed=FEED):
        lines = [BACKUP + "DE Berlin", MAIN.replace("main.", "slow.") + "Netherlands",
                 MAIN.replace("main.", "fast.") + "NL Rotterdam",
                 MAIN.replace("main.", "inside.") + "NL local",
                 MAIN.replace("main.", "same.") + "NL conflicts",
                 MAIN.replace("tls", "none") + "NL downgrade"]
        self.setup_source("\n".join(lines).encode(), feed)

    @patch.object(vps, "verify_link", side_effect=[850, 360])
    def test_disappearing_node_uses_best_verified_same_country(self, verify):
        self.changed()
        subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertEqual(verify.call_count, 2)
        selected = versions.current(self.root, "primary")
        self.assertIn("fast.example", selected["main"])
        self.assertEqual(selected["backup"], self.initial["backup"])
        self.assertEqual(selected["ips"], ["9.9.9.9", "8.8.8.8"])
        self.assertEqual(selected["rail"], self.initial["rail"])
        self.assertNotIn("test-token", repr(selected))
        subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertEqual(verify.call_count, 2)
        self.assertEqual(len(versions.listing(self.root)), 2)

    @patch.object(vps, "verify_link", side_effect=ValueError("TLS"))
    def test_source_change_bad_verification_and_backoff_preserve_pair(self, verify):
        self.changed(FEED + "2")
        subscriptions.reconcile_followed(self.root, self.stop, {})
        verify.assert_not_called()
        self.changed()
        attempts = {}
        subscriptions.reconcile_followed(self.root, self.stop, attempts)
        subscriptions.reconcile_followed(self.root, self.stop, attempts)
        self.assertEqual(verify.call_count, 2)
        self.assertEqual(versions.current(self.root, "primary"), self.initial)

    @patch.object(vps, "verify_link", return_value=200)
    def test_secondary_only_and_manual_edits_cancel_following(self, verify):
        config.save(self.root / profiles.REGISTRY, {"1": dict(self.initial, enabled=True, rail="wgclt4")})
        subscriptions.stop_following("primary", self.root)
        self.changed()
        subscriptions.reconcile_followed(self.root, self.stop, {})
        self.assertEqual(versions.current(self.root, "primary")["main"], self.initial["main"])
        self.assertNotEqual(versions.current(self.root, "1")["main"], self.initial["main"])
        self.assertEqual(verify.call_count, 2)
        self.assertNotIn("follow", versions.current(self.root, "primary"))

    def test_truncated_compat_feed_never_triggers_replacement(self):
        self.changed()
        config.save(self.root / subscriptions.REGISTRY, {"demo": dict(self.record, compat="v2rayn", overflow=1)})
        with patch.object(vps, "verify_link") as verify:
            subscriptions.reconcile_followed(self.root, self.stop, {})
            verify.assert_not_called()
        self.assertEqual(versions.current(self.root, "primary"), self.initial)

    def test_country_label_priority_and_boundaries(self):
        for label, expected in (("DE-1", "DE"), ("Server NLish", None), ("Нидерланды 03", "NL"),
                                ("Canada 🇳🇱", "NL"), ("United Kingdom", "GB"), ("PLATFORM", None)):
            self.assertEqual(subscriptions.country_for(label), expected)


class ComparisonTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base = dict(rail="wgclt1", mark="0x21640000/0x3ffe0000", table=178, wan="eth3")
        config.save(self.root / "config.json", self.base)
        config.save(self.root / profiles.REGISTRY, {"2": dict(self.base, enabled=True, wan="eth4")})
        self.lines = [MAIN.replace("main.", "edge%d." % i) + ("NL West" if i < 10 else "DE East")
                      for i in range(12)]
        self.source(self.lines)
        for obj, func in ((subscriptions.routelists, "resolve_public"), (subscriptions, "_connect_ms"),
                          (vps, "verify_link")):
            stub = patch.object(obj, func)
            self.addCleanup(stub.stop)
            setattr(self, func.lstrip("_"), stub.start())
        self.ips = {"edge%d.example" % i: "9.9.9.%d" % (i + 1) for i in range(12)}
        self.resolve_public.side_effect = self.ips.get
        self.connect_ms.side_effect = lambda wan, ip, port: int(ip.rsplit(".", 1)[1]) * 10
        self.verify_link.return_value = 120

    def source(self, lines):
        nodes, _ = subscriptions.parse("\n".join(lines).encode())
        self.record = dict(nodes=nodes, updated=100, url=FEED, path="tunnel", skipped=0)
        self.selectors = ["demo/" + key for key in nodes]
        config.save(self.root / subscriptions.REGISTRY, {"demo": self.record})
        self.params = dict(name="demo", profile="2", country="NL", offset=0,
                           current=tools.targets(self.root)["2"]["current"], revision=chain.revision(self.record))

    def test_paginated_tcp_then_three_https_public_only_no_changes(self):
        original = {f.name: f.read_bytes() for f in self.root.glob("*.json")}
        self.ips["edge0.example"] = "192.168.84.1"
        self.verify_link.side_effect = [vps.LinkUnreachable("secret"), 230, 160]
        result = tools.compare("demo", "2", "NL", directory=self.root)
        self.assertEqual(len(result["rows"]), 10)
        self.assertEqual(result["recommended"], self.selectors[3])
        self.assertEqual(result["rows"][0]["https_ms"], 160)
        self.assertEqual(result["rows"][-1]["status"], "dns_failed")
        self.assertEqual(self.verify_link.call_count, 3)
        self.assertEqual([call.kwargs["address"] for call in self.verify_link.call_args_list],
                         ["9.9.9.2", "9.9.9.3", "9.9.9.4"])
        self.assertTrue(all(call.args[0] == "eth4" and call.args[1].startswith("9.9.9.")
                            for call in self.connect_ms.call_args_list))
        for word in ("secret", "token", "vless://", "12345678-", "9.9.9.", "edge0", "address"):
            self.assertNotIn(word, str(result))
        self.assertEqual(original, {f.name: f.read_bytes() for f in self.root.glob("*.json")})

    def test_no_recommendation_without_https_or_encryption(self):
        self.source([self.lines[0].replace("tls", "none"), self.lines[1]])
        self.verify_link.side_effect = vps.LinkUnreachable("sensitive")
        for tcp_only in (True, False):
            with self.subTest(tcp_only=tcp_only):
                result = tools.compare("demo", tcp_only=tcp_only, directory=self.root)
                self.assertIsNone(result["recommended"])
                self.assertEqual([x["status"] for x in result["rows"]],
                                 ["unprotected", "tcp_ok" if tcp_only else "https_failed"])
        self.assertEqual(self.verify_link.call_count, 1)
        self.connect_ms.side_effect = lambda *_: None
        self.assertTrue(all(x["status"] == "tcp_failed" for x in
                            tools.compare("demo", directory=self.root)["rows"]))
        self.assertEqual(self.verify_link.call_count, 1)

    def test_rejected_xray_and_dns_change_do_not_hide_next_candidate(self):
        def resolve(host):
            if host == "edge1.example" and self.verify_link.called:
                return "127.0.0.1"
            return self.ips.get(host)
        self.resolve_public.side_effect = resolve
        self.verify_link.side_effect = [ValueError("private"), 310]
        result = tools.compare("demo", "2", "NL", directory=self.root)
        self.assertEqual(result["recommended"], self.selectors[2])
        statuses = {row["node"]: row["status"] for row in result["rows"]}
        self.assertEqual(statuses[self.selectors[0]], "xray_failed")
        self.assertEqual(statuses[self.selectors[1]], "dns_failed")
        self.assertNotIn("private", str(result))
        self.assertNotIn("127.0.0.1", repr(self.connect_ms.call_args_list))

    def test_bounded_pages_and_deduplication(self):
        self.ips = dict.fromkeys(self.ips, "8.8.8.8")
        self.resolve_public.side_effect = self.ips.get
        first = tools.page(self.root, **self.params)
        self.assertEqual((len(first["rows"]), first["total"], self.connect_ms.call_count), (8, 10, 1))
        second = tools.page(self.root, **dict(self.params, offset=8))
        self.assertEqual(len(second["rows"]), 2)
        self.assertEqual({row["node"] for row in first["rows"] + second["rows"]}, set(self.selectors[:10]))
        for changes in (dict(offset=True), dict(offset=1), dict(offset=-8), dict(offset=16), dict(offset=512),
                        dict(profile="8"), dict(country=[]), dict(country="XX"), dict(name="../demo"),
                        dict(current="0"*64), dict(revision="1"*64)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                tools.page(self.root, **dict(self.params, **changes))
        self.assertEqual(self.connect_ms.call_count, 2)
        self.verify_link.assert_not_called()

    def test_rotated_source_bad_binding_tampered_node_and_lock(self):
        with subscriptions._checking(self.root), self.assertRaisesRegex(ValueError, "Дождитесь"):
            tools.page(self.root, **self.params)
        self.connect_ms.side_effect = PermissionError("eth4")
        with self.assertRaisesRegex(ValueError, "WAN"):
            tools.page(self.root, **self.params)
        self.connect_ms.side_effect = lambda *_: config.save(self.root / subscriptions.REGISTRY, {})
        with self.assertRaises(ValueError):
            tools.page(self.root, **self.params)
        self.source(self.lines[:1])
        self.record["nodes"][self.selectors[0].split("/")[1]]["port"] = 444
        config.save(self.root / subscriptions.REGISTRY, {"demo": self.record})
        self.connect_ms.reset_mock()
        with self.assertRaisesRegex(ValueError, "Данные узла"):
            tools.page(self.root, **dict(self.params, revision=chain.revision(self.record)))
        self.connect_ms.assert_not_called()

    def test_cli_no_success_without_verified_node_unless_tcp_only(self):
        import argparse
        import ctl
        from io import StringIO
        from contextlib import redirect_stdout
        args = argparse.Namespace(cmd="subscriptions", action="compare", name="demo",
                                  profile="2", country="DE", tcp_only=False, channel="append")
        self.assertIsNone(ctl.events.cli_action(args))
        with patch.object(tools, "compare", return_value={"recommended": None, "rows": [{"tcp_ms": 10}]}) as mocked:
            with redirect_stdout(StringIO()):
                with self.assertRaises(SystemExit) as exc:
                    ctl.dispatch(args)
                self.assertEqual(exc.exception.code, 1)
                mocked.assert_called_once_with("demo", "2", "DE", tcp_only=False, channel="append")
                args.tcp_only = True
                ctl.dispatch(args)
                mocked.assert_called_with("demo", "2", "DE", tcp_only=True, channel="append")

    @patch.object(config, "check")
    def test_verified_pair_is_all_or_nothing_across_feeds(self, check):
        first, second = self.selectors[:2]
        other = dict(self.record, updated=110, url=FEED + "-2")
        config.save(self.root / subscriptions.REGISTRY, {"demo": self.record, "other": other})
        other_node = second.replace("demo/", "other/")
        self.verify_link.side_effect = [130, vps.LinkUnreachable("secret")]
        target = self.root / "config.json"
        original = target.read_bytes()
        with self.assertRaisesRegex(ValueError, "Резервный узел"):
            tools.assign_pair(first, other_node, follow=True, directory=self.root)
        self.assertEqual(target.read_bytes(), original)
        self.assertFalse((self.root / versions.FILE).exists())
        self.assertFalse((self.root / "previous.json").exists())
        self.verify_link.side_effect = [180, 90]
        result = tools.assign_pair(first, other_node, follow=True, directory=self.root)
        self.assertEqual(result["https_ms"], dict(main=180, backup=90))
        self.assertNotIn("vless://", str(result))
        entry = config.read(target)
        self.assertEqual((entry["ips"], entry["mtu"], entry["recover"]), (["9.9.9.1", "9.9.9.2"], 1400, 60))
        self.assertEqual(entry["follow"]["backup"]["source"], "other")
        self.assertEqual(entry["follow"]["main"]["source"], "demo")
        self.assertEqual(self.resolve_public.call_count, 4)
        self.assertEqual(check.call_count, 1)
        with self.assertRaisesRegex(ValueError, "отключения"):
            tools.assign_pair(first, "", single=True, directory=self.root)
        self.assertEqual(entry, config.read(target))

    @patch.object(config, "check")
    def test_pair_keeps_other_standbys_and_settings(self, check):
        self._configured()
        self._assign(1, "append")
        self._assign(2, "append", follow=True)
        old = versions.current(self.root, "2")
        result = tools.assign_pair(*self.selectors[3:5], "2", directory=self.root)
        updated = versions.current(self.root, "2")
        self.assertTrue(result["updated"])
        self.assertEqual(updated["ips"], ["9.9.9.4", "9.9.9.5"])
        for key in ("mtu", "mtu_main", "follow", "standbys", "wan", "rail"):
            self.assertEqual(updated[key], old[key], key)
        self.assertEqual(self.verify_link.call_args.args[2], "eth4")
        self.assertEqual(versions.selection(self.root, "2", versions._id(old))[1]["main"], old["main"])

    @patch.object(config, "check")
    def test_pair_rejects_replaced_first_source_duplicate_ip_or_concurrent_edit(self, check):
        a, b = self.selectors[:2]
        target = self.root / "config.json"
        tools.assign_pair(a, "", single=True, directory=self.root)
        original = config.read(target)
        self.assertTrue(original["single"])
        self.ips["edge1.example"] = "9.9.9.1"
        with self.assertRaisesRegex(ValueError, "совпадает IPv4"):
            tools.assign_pair(a, b, directory=self.root)
        self.ips["edge1.example"] = "9.9.9.2"
        self.assertEqual(config.read(target), original)
        def rotate(*args):
            config.save(self.root / subscriptions.REGISTRY, {"demo": dict(self.record, updated=101)})
        check.side_effect = rotate
        with self.assertRaisesRegex(ValueError, "изменились"):
            tools.assign_pair(a, b, directory=self.root)
        self.assertEqual(config.read(target), original)
        changed = dict(original, recover=120)
        check.side_effect = lambda *args: config.save(target, changed)
        with self.assertRaisesRegex(ValueError, "параллельно"):
            tools.assign_pair(a, b, directory=self.root)
        self.assertEqual(config.read(target), changed)
        self.assertFalse((self.root / versions.FILE).exists())

    def test_pair_incomplete_or_stale_never_connects(self):
        first, second = self.selectors[:2]
        fields = dict(main=first, backup=second, current=self.params["current"], profile="2",
                      revisions=[self.params["revision"]] * 2, directory=self.root)
        for invalid in (dict(single=True), dict(backup=""), dict(main=second), dict(main="entry"),
                        dict(current=None), dict(revisions=[]), dict(revisions=["0" * 64] * 2),
                        dict(follow="yes"), dict(backup=42), dict(revisions=None), dict(single=1)):
            with self.assertRaises(ValueError):
                tools.assign_pair(**dict(fields, **invalid))
        self.verify_link.assert_not_called()
        self.connect_ms.assert_not_called()

    def test_verified_apply_cli_calls_only_the_pair_writer(self):
        import argparse
        import ctl
        from io import StringIO
        from contextlib import redirect_stdout
        a, b = self.selectors[:2]
        args = argparse.Namespace(cmd="subscriptions", action="apply", profile=None,
                                  main=a, backup=b, single=False, follow=True, verify=True)
        with patch.object(tools, "assign_pair", return_value={"updated": True}) as writer, \
                patch.object(subscriptions, "apply") as direct, redirect_stdout(StringIO()):
            ctl.dispatch(args)
            writer.assert_called_once_with(a, b, "primary", follow=True, single=False)
            direct.assert_not_called()

    @patch.object(config, "check")
    def test_country_winner_reverified_before_assigning_one_channel(self, check):
        import ctl
        self._configured()
        args = ctl.argument_parser().parse_args(["subscriptions", "compare", "demo", "--country", "nl",
                                               "--profile", "2", "--channel", "append", "--assign-best", "--follow"])
        self.assertEqual(ctl.events.cli_action(args), "subscriptions.assign")
        self.verify_link.side_effect = [730, 190, 201, 188]
        result = tools.compare("demo", "2", args.country, channel="append", directory=self.root,
                               assign_best=True, follow=True)
        self.assertEqual(result["recommended"], self.selectors[2])
        self.assertEqual(result["assignment"]["role"], "backup")
        self.assertEqual(result["assignment"]["https_ms"], 188)
        self.assertEqual(self.verify_link.call_count, 4)
        after = versions.current(self.root, "2")
        self.assertEqual(after["main"], self.base["main"])
        self.assertEqual(after["backup"], self.lines[2])
        self.assertEqual(after["follow"]["backup"]["country"], "NL")
        self.assertNotIn("vless://", str(result))
        self.assertNotIn("test-token", str(result))

    def test_best_rejects_tcp_only_stale_or_failed_final_probe(self):
        self._configured()
        for options in (dict(tcp_only=True, channel="append"), dict(channel=None)):
            with self.assertRaises(ValueError):
                tools.compare("demo", "2", assign_best=True, directory=self.root, **options)
        self.verify_link.assert_not_called()
        self.verify_link.side_effect = [101, 100, 103, vps.LinkUnreachable("secret")]
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            tools.compare("demo", "2", channel="append", assign_best=True, directory=self.root)
        self.assertEqual(versions.current(self.root, "2"), self.base)
        self.verify_link.side_effect = vps.LinkUnreachable("secret")
        result = tools.compare("demo", "2", channel="append", assign_best=True, directory=self.root)
        self.assertIsNone(result["recommended"])
        self.assertNotIn("assignment", result)
        self.assertEqual(versions.current(self.root, "2"), self.base)
        self.verify_link.side_effect = None
        original = tools.assign
        def changed(*args, **kw):
            self.source(self.lines[:-1])
            return original(*args, **kw)
        with patch.object(tools, "assign", side_effect=changed), self.assertRaisesRegex(ValueError, "изменил"):
            tools.compare("demo", "2", channel="append", assign_best=True, directory=self.root)
        self.assertEqual(versions.current(self.root, "2"), self.base)

    def test_reserved_addresses_not_recommended_for_new_standby(self):
        self._configured()
        result = tools.compare("demo", "2", "NL", channel="append", directory=self.root)
        self.assertEqual(result["recommended"], self.selectors[1])
        used = next(item for item in result["rows"] if item["node"] == self.selectors[0])
        self.assertEqual((used["assigned"], used["status"]), ("main", "tcp_ok"))
        self.assertTrue(all(call.kwargs["address"] != "9.9.9.1" for call in self.verify_link.call_args_list))
        result = tools.compare("demo", "2", "NL", channel="main", directory=self.root)
        self.assertEqual(result["recommended"], self.selectors[0])

    def _assign(self, n, role, **kw):
        return tools.assign(self.selectors[n], role, "2", directory=self.root, **kw)

    def _configured(self):
        self.base.update(main=self.lines[0], backup="", ips=["9.9.9.1"], mtu=1380,
                         mtu_main=1330, single=True, enabled=True, wan="eth4")
        config.save(self.root / profiles.REGISTRY, {"2": self.base})

    @patch.object(config, "check")
    def test_append_first_backup_follow_reorder_replace_and_swap(self, check):
        self._configured()
        original_primary = (self.root / "config.json").read_bytes()
        for i, role in enumerate(("backup", "extra1", "extra2"), 1):
            result = self._assign(i, "append", follow=True)
            self.assertEqual((result["role"], result["following"], result["updated"]), (role, True, True))
            self.assertNotIn("9.9.9.", str(result))
        self.assertEqual(self.verify_link.call_count, 3)
        latest = lambda: versions.current(self.root, "2")
        before = latest()
        self.assertEqual(before["ips"], ["9.9.9.1", "9.9.9.2"])
        self.assertEqual(chain.mtu_for(before, "extra2"), 1330)
        self.assertEqual(set(before["follow"]), {"backup", "extra1", "extra2"})
        chain.edit(dict(action="up", profile="2", current=chain.revision(before), role="extra2"), self.root)
        self.assertEqual(latest()["follow"]["extra1"], before["follow"]["extra2"])
        self.assertEqual(latest()["follow"]["extra2"], before["follow"]["extra1"])
        swapped = config.reversed_roles(latest())
        self.assertEqual(swapped["follow"]["main"], before["follow"]["backup"])
        self.assertEqual(swapped["follow"]["extra1"], before["follow"]["extra2"])
        self._assign(4, "extra1")
        self.assertNotIn("extra1", latest()["follow"])
        self.assertEqual(chain.addresses(latest()), ["9.9.9.1", "9.9.9.2", "9.9.9.5", "9.9.9.3"])
        chain.edit(dict(action="remove", profile="2", current=chain.revision(latest()), role="extra1"), self.root)
        self.assertEqual(set(latest()["follow"]), {"backup", "extra1"})
        self.assertEqual(latest()["follow"]["extra1"], before["follow"]["extra1"])
        self.assertEqual(latest()["main"], self.lines[0])
        self.assertEqual((self.root / "config.json").read_bytes(), original_primary)
        view = tools.targets(self.root)["2"]
        self.assertEqual(view["channels"][-1]["source"], "demo")
        self.assertNotIn("vless://", str(view))
        self.assertNotIn("test-token", str(view))
        # Removing the replaced standby returns to the earlier three-channel
        # configuration. The active version must not be listed twice.
        history = versions.listing(self.root)
        self.assertEqual(len(history), 6)
        self.assertEqual(len({item["version"] for item in history}), 6)
        self.assertTrue(check.called)

    @patch.object(config, "check")
    def test_channel_guard_rejects_stale_unverified_plain_and_conflicting(self, check):
        self._configured()
        before = (self.root / profiles.REGISTRY).read_bytes()
        self.source([*self.lines, BACKUP.replace("tls", "none")])
        for n, role, params in ((-1, "main", {}), (1, "extra1", {}), (1, "append", {"follow": 1}),
                                (0, "main", dict(current="a"*64, revision="b"*64))):
            with self.assertRaises(ValueError):
                self._assign(n, role, **params)
        self.verify_link.assert_not_called()
        self.verify_link.side_effect = vps.LinkUnreachable("secret")
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            self._assign(2, "append")
        self.verify_link.side_effect = None
        with self.assertRaisesRegex(ValueError, "IPv4"):
            self._assign(0, "append")
        def changing_source(*args, **kwargs):
            config.save(self.root / subscriptions.REGISTRY, {})
            return 500
        self.verify_link.side_effect = changing_source
        with self.assertRaises(ValueError):
            self._assign(2, "append")
        self.assertEqual((self.root / profiles.REGISTRY).read_bytes(), before)
        check.assert_not_called()

    @patch.object(config, "check")
    def test_profile_race_and_failed_xray_preflight(self, check):
        self._configured()
        def change(*args, **kwargs):
            config.save(self.root / profiles.REGISTRY, {"2": dict(self.base, mtu=1410)})
        check.side_effect = change
        with self.assertRaisesRegex(ValueError, "параллельно"):
            self._assign(2, "main")
        check.side_effect = ValueError("Xray")
        with self.assertRaisesRegex(ValueError, "Xray"):
            self._assign(2, "main")
        self.assertEqual(versions.current(self.root, "2"), dict(self.base, mtu=1410))
        self.assertFalse((self.root / versions.FILE).exists())

    @patch.object(config, "check")
    def test_followed_standby_auto_replacement_for_both_profiles(self, check):
        self._configured()
        config.save(self.root / "config.json", dict(self.base, wan="eth3"))
        for slot in ("primary", "2"):
            for i in (1, 2):
                tools.assign(self.selectors[i], "append", slot, follow=i == 2, directory=self.root)
        old = versions.current(self.root, "primary")
        self.source([self.lines[0], self.lines[1], self.lines[3], self.lines[10]])
        self.verify_link.reset_mock()
        subscriptions.reconcile_followed(self.root, threading.Event(), {})
        self.assertEqual(self.verify_link.call_count, 2)
        for slot in ("primary", "2"):
            entry = versions.current(self.root, slot)
            self.assertEqual(entry["ips"], old["ips"])
            self.assertEqual(chain.link_at(entry, "extra1"), self.lines[3])
            self.assertEqual(entry["follow"]["extra1"]["id"], self.selectors[2].split("/")[1])
            self.assertEqual(chain.mtu_for(entry, "extra1"), 1330)
        with patch.object(config, "resolve", side_effect=self.ips.get):
            subscriptions.apply(self.selectors[1], self.selectors[0], directory=self.root)
            subscriptions.apply(self.selectors[1], self.selectors[0], "2", directory=self.root)
        for slot in ("primary", "2"):
            self.assertEqual(set(versions.current(self.root, slot)["follow"]), {"extra1"})
        with patch.object(config, "resolve", side_effect=self.ips.get):
            chain.edit(dict(action="replace", profile="2", current=chain.revision(versions.current(self.root, "2")),
                            role="extra1", link=self.lines[4], mtu=1350), self.root)
        self.assertNotIn("follow", versions.current(self.root, "2"))
        self.assertIn("extra1", versions.current(self.root, "primary")["follow"])


class SubscriptionTest(unittest.TestCase):
    def test_base64_and_plain_lists_have_stable_selections(self):
        extra = (MAIN + "duplicate\nss://ignored\n").encode()
        nodes, skipped = subscriptions.parse(RAW + extra)
        encoded = base64.urlsafe_b64encode(RAW).rstrip(b"=")
        decoded, ignored = subscriptions.parse(encoded)
        self.assertEqual(nodes, decoded)
        self.assertEqual(skipped, 1)
        self.assertEqual(ignored, 0)
        self.assertEqual([row["country"] for row in nodes.values()], ["NL", "DE"])
        renamed, _ = subscriptions.parse((MAIN + "other label").encode())
        self.assertEqual(next(iter(nodes)), next(iter(renamed)))

    def test_rejects_empty_or_oversized_subscriptions(self):
        for raw in (b"", b"not a feed", b"a" * (subscriptions.MAX_BYTES + 1)):
            with self.subTest(size=len(raw)), self.assertRaises(ValueError):
                subscriptions.parse(raw)

    def test_limits_counts_and_compatibility_opt_in_survive_refresh(self):
        lines = [MAIN.replace("main.", f"edge{i}.") + "NL West" for i in range(513)]
        body = lambda n: ("\n".join(lines[:n]) + "\n" + lines[0] + "\nvmess://ignored").encode()
        for n in (500, 512):
            nodes, skipped = subscriptions.parse(body(n))
            self.assertEqual((len(nodes), skipped), (n, 1))
        with self.assertRaisesRegex(ValueError, "512"):
            subscriptions.parse(body(513))
        with (tempfile.TemporaryDirectory() as work, patch.object(config, "status", return_value={}),
              patch.object(subscriptions, "fetch", return_value=body(513)) as fetch):
            directory = Path(work)
            expected = dict(name="example", nodes=500, skipped=1, duplicates=1, overflow=13, compat="v2rayn")
            self.assertEqual(subscriptions.set_source("example", FEED, "direct-first", directory, compat="v2rayn"),
                             expected)
            self.assertEqual(subscriptions.refresh("example", directory), expected)
            fetch.assert_called_with(FEED, None, "direct-first", compat="v2rayn")
            row = subscriptions.list_nodes("example", directory=directory)["example"]
            self.assertEqual(row["overflow"], 13)
            self.assertEqual(row["duplicates"], 1)
            self.assertEqual(row["nodes"][-1]["host"], "edge499.example")
            self.assertNotIn("test-token", repr(row))
            original = (directory / subscriptions.REGISTRY).read_bytes()
            with self.assertRaisesRegex(ValueError, "512"):
                subscriptions.set_source("example", FEED, "tunnel", directory)
            self.assertEqual(original, (directory / subscriptions.REGISTRY).read_bytes())

    @patch.object(subscriptions.routelists, "resolve_public", side_effect=["8.8.8.8", "9.9.9.9"])
    @patch.object(subscriptions, "_curl")
    def test_direct_first_explicit_user_agent_and_pinned_redirect(self, curl, resolve):
        source = FEED.replace("example/", "example:8443/")
        target = "https://cdn.example:9443/secret"
        curl.side_effect = [None, target, RAW]
        self.assertEqual(subscriptions.fetch(source, "vlex6", "direct-first", compat="v2rayn"), RAW)
        first, retry, last = curl.call_args_list
        self.assertNotIn("--interface", first.args[0])
        self.assertIn("feed.example:8443:8.8.8.8", retry.args[0])
        self.assertIn("cdn.example:9443:9.9.9.9", last.args[0])
        self.assertEqual(last.args[1], target)
        for call in (retry, last):
            self.assertIn("if!vlex6", call.args[0])
            self.assertIn(subscriptions.USER_AGENT, call.args[0])
            for unwanted in ("secret", "test-token", "-L", "--location", "--insecure"):
                self.assertNotIn(unwanted, repr(call.args[0]))

    @patch.object(subscriptions.routelists, "resolve_public", return_value="8.8.8.8")
    @patch.object(subscriptions, "_curl")
    def test_unsafe_redirects_never_reach_a_second_request_or_change_the_route(self, curl, resolve):
        for target in ("https://10.23.0.5/", "https://127.1/", "https://0x7f.0.0.1/",
                       "https://u:pass@example.com/", "http://cdn.example/", "https://cdn.example:0/",
                       "https://cdn.example:/", "https://cdn.example:65536/", "https://[::1]/",
                       "https://cdn.example/\n--insecure", "https://cdn.example/#key", FEED):
            curl.reset_mock()
            curl.return_value = target
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "перенаправление") as error:
                subscriptions.fetch(FEED, "vlmain", "auto", compat="v2rayn")
            self.assertNotIn(target, str(error.exception))
            curl.assert_called_once()
        curl.reset_mock()
        curl.return_value = "https://cdn.example/secret"
        with self.assertRaisesRegex(ValueError, "совместимость"):
            subscriptions.fetch(FEED, "vlmain", "tunnel")
        self.assertNotIn(subscriptions.USER_AGENT, curl.call_args.args[0])
        curl.reset_mock()
        curl.side_effect = ["https://cdn.example/" + str(i) for i in range(4)]
        with self.assertRaises(ValueError):
            subscriptions.fetch(FEED, "vlmain", "tunnel", compat="v2rayn")
        self.assertEqual(curl.call_count, 4)
        curl.reset_mock()
        with self.assertRaises(ValueError):
            subscriptions.fetch(FEED, None, "tunnel", compat="v2rayn")
        with self.assertRaises(ValueError):
            subscriptions.fetch("https://cdn.example:8443/", "vlmain", "direct")
        curl.assert_not_called()

    def test_redacted_inventory_selection_and_failed_refresh(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work)
            path = directory / subscriptions.REGISTRY
            with patch.object(subscriptions.config, "status", return_value={"active": "vlmain"}), \
                    patch.object(subscriptions, "fetch", return_value=RAW) as fetch:
                self.assertEqual(subscriptions.set_source("example", FEED, "auto", directory)["nodes"], 2)
                fetch.assert_called_once_with(FEED, "vlmain", "auto")
                original = path.read_bytes()
                visible = subscriptions.list_nodes("example", directory=directory)["example"]["nodes"]
                self.assertEqual(len(subscriptions.list_nodes("example", "NL", directory)["example"]["nodes"]), 1)
                self.assertNotIn("test-token", repr(visible))
                self.assertTrue(all("url" not in row for row in visible))
                selectors = ["example/" + row["id"] for row in visible]
                self.assertEqual(subscriptions.pair(*selectors, directory),
                                 tuple(RAW.decode().splitlines()))
                fetch.return_value = b"unexpected body"
                with self.assertRaises(ValueError):
                    subscriptions.refresh("example", directory)
                self.assertEqual(path.read_bytes(), original)
                subscriptions.remove("example", directory)
                self.assertEqual(subscriptions.list_nodes(directory=directory), {})

    @patch.object(subscriptions.routelists, "resolve_public", return_value="8.8.8.8")
    @patch.object(subscriptions, "_curl", side_effect=[None, RAW])
    def test_tunnel_then_direct_without_url_in_arguments(self, curl, resolve):
        self.assertEqual(subscriptions.fetch(FEED, "vlmain", "auto"), RAW)
        resolve.assert_called_once_with("feed.example")
        for command, url in [call.args for call in curl.call_args_list]:
            self.assertEqual(url, FEED)
            self.assertNotIn(FEED, command)
            self.assertIn("feed.example:443:8.8.8.8", command)
            self.assertNotIn("-L", command)
        self.assertIn("if!vlmain", curl.call_args_list[0].args[0])
        self.assertNotIn("--interface", curl.call_args_list[1].args[0])

    @patch.object(subscriptions.routelists, "resolve_public", return_value="8.8.8.8")
    @patch.object(subscriptions, "_curl", return_value=None)
    def test_tunnel_only_does_not_fall_back_to_wan(self, curl, resolve):
        with self.assertRaises(ValueError):
            subscriptions.fetch(FEED, "vlmain", "tunnel")
        curl.assert_called_once()

    @patch.object(subscriptions.routelists, "resolve_public")
    def test_nonpublic_or_unsafe_urls_rejected_before_fetch(self, resolve):
        for url in ("http://feed.example", "https://192.168.0.1/feed", "https://feed.example/\"unsafe"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                subscriptions.fetch(url, None, "direct")
        resolve.assert_not_called()
