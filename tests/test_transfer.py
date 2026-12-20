"""Profile or policy import never replaces router identity or other profiles."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_config import with_ipset
from test_versions import MAIN, BACKUP, UUID, CFG
from vless import chain, config, profiles, transfer, versions


class TransferXrayTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("XRAY_BIN"), "XRAY_BIN required")
    def test_preflight_rendered_configs_for_primary_and_additional_profile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve())
            cfg = config.update(MAIN, BACKUP, route=CFG, directory=root)
            config.save(root / profiles.REGISTRY, {"8": dict(cfg, rail="wgclt4", table=180,
                                                              mark="0x21120000", enabled=True)})
            server = transfer.Reviews()
            bundle = transfer.export(root, "primary")
            for i in range(6):
                bundle["channels"].append(dict(link=MAIN.replace(".10:", ".%d:" % (100+i)), mtu=1340+i))
            for slot in ("primary", "8"):
                view = server.preview(root, "session", slot, bundle)
                self.assertTrue(server.apply(root, "session", slot, bundle, view["ticket"], True))
                self.assertEqual(transfer.export(root, slot), bundle)
                self.assertFalse(any(p.name.startswith("tmp") for p in root.iterdir()))
            bundle["same_ip"] = True
            bundle["channels"][1]["link"] = MAIN.replace(":443?",":8443?")
            for slot in ("primary", "8"):
                view = server.preview(root, "session", slot, bundle)
                self.assertTrue(view["same_ip"])
                self.assertTrue(server.apply(root, "session", slot, bundle, view["ticket"], True))
                self.assertEqual(transfer.export(root, slot), bundle)


class TransferTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        mock = patch.object(config, "check")
        self.addCleanup(mock.stop)
        self.check = mock.start()
        self.server = transfer.Reviews()
        self.start = config.update(MAIN, BACKUP, route=CFG, directory=self.root)
        self.other = dict(self.start, wan="eth5", rail="wgclt4", table=180, mark="0x21120000", enabled=False)
        config.save(self.root / profiles.REGISTRY, {"8": self.other})
        self.data = transfer.export(self.root, "primary")
        self.data["quality"].update(min_dwell=60, check_rx_min=16384, check_max_age=15, latency_limit_ms=800)
        self.session = "first-session"
        self.path = self.root / "config.json"

    def review(self, target="primary", data=None):
        return self.server.preview(self.root, self.session, target, self.data if data is None else data)

    def commit(self, view, data=None, **options):
        return self.server.apply(self.root, options.get("session", self.session), options.get("target", view["target"]),
                                 self.data if data is None else data, options.get("ticket", view["ticket"]),
                                 options.get("confirm", True))

    def test_only_portable_settings_and_all_eight_channels(self):
        for i in range(6):
            link = MAIN.replace(".10:", ".%d:" % (100+i))
            self.data["channels"].append(dict(link=link, mtu=1340+i))
        view = self.review("8")
        self.assertEqual(len(view["channels"]), 8)
        self.assertNotIn(UUID, json.dumps(view))
        self.assertNotIn("secret", json.dumps(view))
        self.assertNotIn(self.session, str(self.server.items))
        self.assertTrue(self.commit(view))
        self.assertEqual(self.data, transfer.export(self.root, "8"))
        self.assertEqual(versions.current(self.root, "primary"), self.start)
        other = versions.current(self.root, "8")
        for field in ("rail", "wan", "mark", "table", "enabled"):
            self.assertEqual(other[field], self.other[field])
            self.assertNotIn(field, self.data)
        self.assertEqual(len(chain.addresses(other)), 8)
        self.assertNotIn("ip", self.data["channels"][4])
        self.assertFalse(self.commit(self.review("8")))

    def test_unconfigured_primary_single_and_resolution_pinned_to_preview(self):
        config.save(self.path, dict(CFG, main="", backup="", ips=[]))
        self.data["channels"] = [{"link": MAIN.replace("192.0.2.10", "server.example"), "mtu": 1350}]
        with patch.object(config, "resolve", side_effect=["192.0.2.50"]) as lookup:
            view = self.review()
            self.assertEqual(view["previous"], 0)
            self.assertTrue(self.commit(view))
            lookup.assert_called_once_with("server.example")
        entry = versions.current(self.root, "primary")
        self.assertEqual(entry["ips"], ["192.0.2.50"])
        self.assertTrue(entry["single"])
        self.assertFalse((self.root / "previous.json").exists())
        self.assertEqual(config.checks(entry)["min_dwell"], 60)

    def test_transfer_cannot_prefer_a_reserved_backup_after_preview(self):
        borrower = dict(rail="wgclt5", table=181, mark="0x21130000", enabled=True,
                        shared=["backup", "main"], only=True)
        registry = self.root / profiles.REGISTRY
        for target in ("settings", "primary"):
            config.save(registry, {"8": self.other})
            data = transfer.export(self.root, target)
            data["quality"]["preferred"] = "backup"
            view = self.review(target, data)
            config.save(registry, {"8": self.other, "1": borrower})
            with self.assertRaisesRegex(ValueError, "выделен"):
                self.commit(view, data)
            with self.assertRaisesRegex(ValueError, "выделен"):
                self.review(target, data)
            self.assertEqual(config.read(self.path), self.start)
            self.assertFalse((self.root / versions.FILE).exists())
        # A separate owner with independent Xray clients still has its own backup.
        self.assertTrue(self.commit(self.review("8", data), data))
        self.assertEqual(versions.current(self.root, "8")["preferred"], "backup")

    def test_service_choices_do_not_move_consent_networks_or_counters(self):
        from vless import accounting, exporter, wan
        accounting.configure(True, self.root)
        key = accounting.settings(self.root)["key"]
        exporter.configure(dict(bind="192.168.10.77", port=9105, allow=["192.168.10.22"], compat=True),
                           self.root, confirm="HTTP")
        config.save(self.root / wan.FILE, {"primary": wan.signature(self.start)})
        sample = transfer.export(self.root, "settings")
        choices = dict(traffic=True, metrics_port=9105, metrics_compat=True, emergency_wan=True)
        self.assertEqual(sample["services"], choices)
        for secret in (key, "192.168.10.77", "192.168.10.22", wan.signature(self.start)):
            self.assertNotIn(secret, json.dumps(sample))
        accounting.configure(False, self.root)
        exporter.configure(exporter.DEFAULT, self.root)
        config.save(self.root / wan.FILE, {})
        view = self.review("settings", sample)
        self.assertEqual(view["services"], choices)
        self.assertTrue(self.commit(view, sample))
        self.assertEqual(exporter.panel(self.root)["draft"], choices)
        self.assertEqual(exporter.settings(self.root), exporter.DEFAULT)
        self.assertFalse(accounting.settings(self.root)["enabled"])
        self.assertEqual(wan.records(self.root), {})
        for other in (None, {}, dict(choices, traffic=1), dict(choices, metrics_port=True),
                      dict(choices, metrics_port=65536), dict(choices, metrics_port=80),
                      dict(choices, allow=["192.168.1.1"]), dict(choices, emergency_wan="yes")):
            with self.assertRaises(ValueError):
                self.review("settings", dict(sample, services=other))
        del sample["services"]
        self.assertTrue(self.commit(self.review("settings", sample), sample))
        self.assertNotIn("draft", exporter.panel(self.root))

    def test_settings_transfer_never_overwrites_links_wan_approval_or_list_credentials(self):
        from vless import wan_policy
        url = "https://list.example/secret?key=hidden"
        config.save(self.path,dict(self.start,routing={"list_urls":url},display={"primary":{"label":"Home"}}))
        managed = dict(owner="1"*12,policy=dict(wan_policy.BASE,rate=4))
        config.save(self.root / wan_policy.FILE,managed)
        sample = transfer.export(self.root,"settings")
        for secret in (UUID,"secret","hidden","wgclt2",managed["owner"]):
            self.assertNotIn(secret,json.dumps(sample))
        sample["wan_draft"]["rate"]=7
        sample["display"]["primary"]["channels"]["main"]="Frankfurt"
        sample["quality"]["recover"]=302
        view = self.review("settings",sample)
        self.assertTrue(view["wan_draft"])
        self.assertTrue(self.commit(view,sample))
        restored = config.read(self.path)
        self.assertEqual(restored["main"],MAIN)
        self.assertEqual(restored["recover"],302)
        self.assertEqual(restored["routing"]["list_urls"],url)
        self.assertEqual(restored["display"]["primary"]["channels"]["main"],"Frankfurt")
        self.assertEqual(restored["wan_draft"]["rate"],7)
        self.assertEqual(config.read(self.root / wan_policy.FILE),managed)
        for change in (dict(wan=True),dict(display={"1":{"alias":"primary"}}),dict(quality={"recover":2})):
            with self.assertRaises(ValueError):
                self.review("settings",dict(sample,**change))

    @with_ipset
    def test_public_json_maps_45_settings_and_labels_without_starting_services(self):
        from vless import accounting, exporter, settings_json, wan, wan_policy
        url = "https://local.example/secret"
        config.save(self.path, dict(self.start, routing={"list_urls": url}, display={"primary": {"alias": "MyUDR"}}))
        fields = dict(FAILOVER_WAN="yes", RECOVER_SEC="630", QUALITY="yes", QUALITY_LOSS="40", QUALITY_RTT="880",
                      MIN_DWELL="130", CHECK_RX_MIN="65536", CHECK_MAX_AGE="60", RECHECK_AFTER="120",
                      RECHECK_SLOW="30", RECHECK_MAX="60", EXTRA_SUBNETS="10.7.0.0/24", EXTRA_SUBNETS_MODE="policy",
                      TUN_DOMAINS="vpn.example", TUN_CLIENTS="192.168.11.9", CLIENT_ROUTES="02:10:22:23:44:55,vpn",
                      DIRECT_DOMAINS="example.org", DIRECT_SUBNETS="203.0.113.0/24", LEAK_GUARD="no", LEAK_V6="off",
                      LISTS_MODE="geoip", GEO_COUNTRIES="NL DE", LIST_URLS="https://feed.example/token",
                      DNS_INTERCEPT="yes", DNS_CLIENTS="192.168.11.2", DNS_BLOCK_DOT="yes", TRAFFIC_ACCT="yes",
                      AUTO_TUNE="no", AUTO_TUNE_RECOVERY="no", UI_FIX="yes", UI_DOMAINS="ui.com",
                      UI_DNS="1.1.1.1", DNS_ALL_TUNNEL="yes", METRICS_PORT="9123", SEC_PROTECT="yes",
                      SEC_GEO_ALLOW="de", SEC_GEO_PORTS="8443", SEC_GEO_TUNNELS="yes", SEC_TRAP="yes",
                      SEC_TRAP_PORTS="23 135", SEC_RATE="10", SEC_RATE_SKIP="25 80", SEC_BAN_HOURS="24",
                      SEC_RATE_BAN_HOURS="1", SEC_ALLOW_IPS="192.0.2.1")
        self.assertEqual(len(fields), 45)
        self.assertEqual(set(fields), settings_json.SUPPORTED)
        data = dict(format="udr-amnezia-settings", version="1.14.1", time=120, settings=fields,
                    labels=dict(awgmain="Berlin", awgbackup="Paris", custom="Extra"), note="public")
        before = self.path.read_bytes()
        view = self.review("settings", data)
        self.assertEqual(before, self.path.read_bytes())
        self.assertEqual(view["imported"]["labels"], {"awgmain": "main", "awgbackup": "backup"})
        self.assertEqual(view["imported"]["other_labels"], 1)
        self.assertEqual(set(view["imported"]["skipped"]), settings_json.LOCAL)
        self.assertEqual(len(view["imported"]["keys"]), 42)
        self.assertEqual(view["forwarding"], {"mode": "both", "ipv6": "block"})
        self.assertTrue(view["imported"]["inbound_enabled"])
        self.assertTrue(view["wan_draft"])
        self.assertEqual(view["services"], dict(traffic=True, metrics_port=9123, metrics_compat=True, emergency_wan=True))
        self.assertNotIn("feed.example", str(view))
        self.assertNotIn(url, str(view))
        self.assertTrue(self.commit(view, data))
        saved = config.read(self.path)
        self.assertEqual((saved["main"], saved["backup"]), (MAIN, BACKUP))
        self.assertEqual((saved["network_interval"], saved["network_samples"], saved["check_target"]), (30, 3, 4))
        self.assertEqual((saved["recover"], saved["min_dwell"], saved["network_ms"]), (630, 130, 880))
        self.assertEqual(saved["routing"]["list_urls"], url)
        self.assertEqual(saved["routing"]["countries"], "de nl")
        self.assertEqual(saved["routing"]["devices"], "02:10:22:23:44:55 vpn")
        self.assertEqual(saved["dns"]["cloud_host"], "cloudflare-dns.com")
        self.assertEqual(saved["dns"]["clients"], "192.168.11.2/32")
        self.assertEqual(saved["display"]["primary"], dict(alias="MyUDR", label="", channels=dict(main="Berlin", backup="Paris")))
        self.assertEqual(saved["wan_draft"]["closed"], [23, 135])
        self.assertEqual(saved["service_draft"], view["services"])
        self.assertEqual(saved["forwarding_draft"], view["forwarding"])
        self.assertEqual(wan.listing(self.root, self.root)["primary"]["guard"]["draft"], view["forwarding"])
        self.assertEqual(wan.listing(self.root, self.root)["primary"]["guard"]["mode"], "strict")
        for path in (wan.FILE, wan.GUARDS, wan_policy.FILE, accounting.SETTINGS, exporter.FILE):
            self.assertFalse((self.root / path).exists())
        self.assertNotIn("feed.example", str(saved))
        self.assertFalse(self.commit(self.review("settings", data), data))
        full = self.server.preview(self.root, self.session, "settings", data, include_sources=True)
        self.assertEqual(len(full["imported"]["keys"]), 43)
        self.assertEqual(set(full["imported"]["skipped"]), {"AUTO_TUNE", "AUTO_TUNE_RECOVERY"})
        self.assertEqual(full["imported"]["source_count"], 1)
        self.assertNotIn("feed.example", str(full))
        self.assertTrue(self.server.apply(self.root, self.session, "settings", data, full["ticket"], True,
                                          include_sources=True))
        self.assertEqual(config.read(self.path)["routing"]["list_urls"], fields["LIST_URLS"])
        self.assertNotIn("feed.example", str(transfer.export(self.root, "settings")))

    def test_explicit_import_of_source_urls_is_bound_to_the_authorized_preview(self):
        data = dict(format="udr-amnezia-settings", settings={"LIST_URLS": "https://feed.example/list?key=private"})
        server = self.server
        args = (self.root, self.session, "settings", data)
        with self.assertRaises(ValueError):
            server.preview(*args)
        for value in ("", " ", "https://127.0.0.1/list", "http://feed.example", "https://user:key@feed.example",
                      "https://feed.example/a,b", "https://feed.example:8080/path", "https://feed.example/list#token"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                server.preview(*args[:3], dict(data, settings={"LIST_URLS": value}), include_sources=True)
        for change in (dict(include_sources=True), dict(settings={"LIST_URLS": data["settings"]["LIST_URLS"],
                                                                  "include_sources": "yes"})):
            with self.assertRaises(ValueError):
                server.preview(*args[:3], dict(data, **change))
        view = server.preview(*args, include_sources=True)
        self.assertNotIn("private", str(view))
        with self.assertRaisesRegex(ValueError, transfer.STALE):
            server.apply(*args, view["ticket"], True)
        self.assertEqual(config.read(self.path), self.start)

    def test_forwarding_import_is_always_a_draft_and_never_touches_current_consent(self):
        from vless import wan
        active = {"primary": dict(mode="ipv4", binding=wan.signature(self.start))}
        config.save(self.root / wan.GUARDS, active)
        export = transfer.export(self.root, "settings")
        self.assertEqual(export["forwarding"], dict(mode="ipv4", ipv6="block"))
        self.assertNotIn(active["primary"]["binding"], str(export))
        for guard, v6, mode in (("yes", "off", "ipv6"), ("yes", "route", "strict"), ("no", "route", "ipv4"),
                                ("no", "off", "both"), ("yes", "block", "strict")):
            data = dict(format="udr-amnezia-settings", settings=dict(LEAK_GUARD=guard, LEAK_V6=v6))
            view = self.review("settings", data)
            self.assertTrue(self.commit(view, data))
            saved = config.read(self.path)
            self.assertEqual(saved["forwarding_draft"], dict(mode=mode, ipv6="route" if v6 == "route" else "block"))
            self.assertEqual(saved.get("ipv6", "block"), "block")
            self.assertEqual(config.read(self.root / wan.GUARDS), active)
        for draft in (None, {}, dict(mode="all", ipv6="block"), dict(mode="both", ipv6="route"),
                      dict(mode="ipv6", ipv6="block", binding="b"*64)):
            with self.assertRaises(ValueError):
                self.review("settings", dict(export, forwarding=draft))

    def test_settings_json_rejects_mixed_inputs_stale_review_and_ambiguous_names(self):
        data = dict(format="udr-amnezia-settings", settings={"QUALITY": "yes"}, labels={"awgmain": "Test"})
        for fields in ({"SECRET": "bad"}, {"LEAK_GUARD": "no", "AUTO_TUNE": "yes"},
                       {"RECHECK_SLOW": "301"}, {"QUALITY_RTT": "bad"}, {"QUALITY_RTT": "5000"},
                       {"QUALITY": True}, {"CLIENT_ROUTES": "aa:bb:cc:dd:ee:ff,vpn aa:bb:cc:dd:ee:ff,direct"},
                       {"CLIENT_ROUTES": "ff:ff:ff:ff:ff:ff,vpn"}, {"RECOVER_SEC": "1; touch /tmp/x"}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.review("settings", dict(data, settings=fields, labels={}))
        for change in (dict(main=MAIN), dict(labels={"main": "one", "awgmain": "two"}),
                       dict(labels={"awgmain": "vless://key"}), dict(format="unknown")):
            with self.assertRaises(ValueError):
                self.review("settings", dict(data, **change))
        for target in ("primary", "policy", "8"):
            with self.assertRaises(ValueError):
                self.review(target, data)
        view = self.review("settings", data)
        data["settings"]["DIRECT_DOMAINS"] = "domain.invalid"
        with self.assertRaisesRegex(ValueError, transfer.STALE):
            self.commit(view, data)
        self.assertEqual(config.read(self.path), self.start)

    @with_ipset
    def test_partial_json_and_compat_export_preserve_local_settings_and_drafts(self):
        from vless import rest_details, wan_policy
        draft = dict(traffic=False, metrics_port=0, metrics_compat=False, emergency_wan=False)
        config.save(self.path, dict(self.start, service_draft=draft, wan_draft=dict(wan_policy.BASE, rate=8),
                                    dns={"cloud_ip": "9.9.9.9"}, network_interval=55, network_samples=9,
                                    routing={"mode": "geoip", "countries": "de", "devices": "02:10:22:23:44:55 vpn"}))
        public = rest_details.read("/api/settings/export", "", self.root)
        self.assertNotIn("02:10", str(public))
        self.assertNotIn(UUID, str(public))
        self.commit(self.review("settings", public), public)
        data = dict(format="udr-amnezia-settings", settings=dict(RECOVER_SEC="100", SEC_PROTECT="no",
                    UI_DNS="8.8.4.4", FAILOVER_WAN="yes"))
        view = self.review("settings", data)
        self.assertEqual(view["imported"]["keys"], ["RECOVER_SEC"])
        self.assertTrue(self.commit(view, data))
        saved = config.read(self.path)
        self.assertEqual(saved["dns"]["cloud_ip"], "9.9.9.9")
        self.assertEqual(saved["routing"]["devices"], "02:10:22:23:44:55 vpn")
        self.assertEqual(saved["wan_draft"]["rate"], 8)
        self.assertEqual(saved["service_draft"], draft)
        self.assertEqual((saved["network_interval"], saved["network_samples"]), (55, 9))

    def test_optional_dns_backoff_is_reviewed_and_roundtrips_in_old_and_new_bundles(self):
        bundle = transfer.export(self.root, "policy")
        self.assertNotIn("doh_backoff", bundle["dns"])
        for include_mac in (True, False):
            if include_mac:
                bundle["dns"]["mac_exempt"] = False
            else:
                bundle["dns"].pop("mac_exempt")
            self.assertFalse(self.review("policy", bundle)["doh_backoff"])
        bundle["dns"].update(doh_backoff=True, router=True)
        view = self.review("policy", bundle)
        self.assertTrue(view["doh_backoff"])
        self.assertTrue(self.commit(view, bundle))
        for target in ("settings", "policy"):
            self.assertTrue(transfer.export(self.root, target)["dns"]["doh_backoff"])
        for key in ("router", "primary"):
            invalid = dict(bundle, dns={k:v for k,v in bundle["dns"].items() if k != key})
            with self.assertRaises(ValueError):
                self.review("policy", invalid)
        bundle["dns"]["unexpected"] = True
        with self.assertRaises(ValueError):
            self.review("policy", bundle)

    def test_policy_commit_is_atomic_and_does_not_change_credentials(self):
        bundle = transfer.export(self.root, "policy")
        self.assertNotIn(UUID, str(bundle))
        bundle["dns"].update(intercept=True, mode="doh")
        bundle["routing"].update(direct_domains="example.com", tunnel_subnets="8.8.8.8/32",
                                 list_urls="https://feed.example/list?private=secret")
        with patch("vless.transfer.shutil.which", return_value="/usr/sbin/ipset"):
            view = self.review("policy", bundle)
            self.assertFalse(view["mac_exempt"])
            self.assertNotIn("private", str(view))
            self.assertEqual(view["counts"]["direct_domains"], 1)
            self.assertEqual(config.read(self.path), self.start)
            with patch.object(config, "save", wraps=config.save) as save:
                self.assertTrue(self.commit(view, bundle))
                save.assert_called_once()
            self.assertFalse(self.commit(self.review("policy", bundle), bundle))
        after = config.read(self.path)
        self.assertNotIn("mac_exempt", after["dns"])
        self.assertEqual(after.pop("dns")["mode"], "doh")
        self.assertEqual(after.pop("routing")["direct_domains"], "example.com")
        self.assertEqual(after, self.start)
        with patch("vless.transfer.shutil.which", return_value=None), self.assertRaises(ValueError):
            self.review("policy", bundle)

    def test_no_unknown_keys_paths_or_mixed_sections(self):
        channels = self.data["channels"]
        for bundle in (dict(self.data, web="private"), dict(self.data, ips=["1.1.1.1"]),
                       dict(self.data, channels=[dict(channels[0], ip="1.1.1.1")]),
                       dict(self.data, channels=[dict(channels[0], mtu=True)]),
                       dict(self.data, quality=dict(self.data["quality"], wan="eth4")),
                       dict(self.data, quality=dict(self.data["quality"], min_dwell=-1)),
                       dict(self.data, channels=[]), dict(self.data, channels=channels*5),
                       dict(self.data, channels=channels+channels), transfer.export(self.root, "policy")):
            with self.assertRaises(ValueError):
                self.review(data=bundle)
        for target in ("../../web.auth", "1", "policy", 1, None):
            with self.assertRaises(ValueError):
                self.review(target)
        self.assertEqual(config.read(self.path), self.start)
        self.assertFalse(self.server.items)

    def test_review_bound_to_file_target_session_state_and_time(self):
        for options in ({"ticket": "x"*48}, {"target": "8"}, {"session": "other"}, {"confirm": 1},
                        {"data": dict(self.data, format="new")}):
            view = self.review()
            with self.assertRaisesRegex(ValueError, "сеанс"):
                self.commit(view, **options)
        with patch("vless.transfer.time.monotonic", return_value=0):
            view = self.review()
        with patch("vless.transfer.time.monotonic", return_value=301), self.assertRaises(ValueError):
            self.commit(view)
        view = self.review()
        self.assertEqual(config.read(self.path), self.start)
        config.save(self.path, dict(self.start, recover=81))
        with self.assertRaises(ValueError):
            self.commit(view)
        config.save(self.path, self.start)
        with self.assertRaises(ValueError):
            self.commit(view)
        view = self.review()
        with patch.object(transfer.maintenance, "pending", return_value={"id": "test"}), self.assertRaises(ValueError):
            self.commit(view)
        self.assertEqual(config.read(self.path), self.start)

    def test_failed_xray_and_race_during_final_check(self):
        self.check.side_effect = ValueError("config check")
        with self.assertRaises(ValueError):
            self.review()
        self.check.side_effect = None
        view = self.review()
        self.check.side_effect = lambda *a: config.save(self.path, dict(self.start, recover=77))
        with self.assertRaises(ValueError):
            self.commit(view)
        self.assertEqual(config.read(self.path), dict(self.start, recover=77))

    def test_adaptive_checks_in_history_including_defaults_and_legacy(self):
        self.commit(self.review())
        current, previous = [r for r in versions.listing(self.root) if r["profile"] == "primary"]
        versions.restore("primary", previous["version"], current["version"], self.root)
        self.assertEqual(config.read(self.path), self.start)
        self.commit(self.review())
        history = config.read(self.root / versions.FILE)
        del history["primary"][0]["adaptive"]
        config.save(self.root / versions.FILE, history)
        current, previous = [r for r in versions.listing(self.root) if r["profile"] == "primary"]
        versions.restore("primary", previous["version"], current["version"], self.root)
        self.assertEqual(config.read(self.path)["check_rx_min"], 16384)
