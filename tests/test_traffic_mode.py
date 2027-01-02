"""Manual WAN is ephemeral and explicitly approved for one set of managed profiles."""
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from vless import config, core, direct_rules, events, pbr, profiles, traffic_mode


PRIMARY = dict(rail="wgclt1", table=179, mark="0x200000/0x3ffe0000", wan="wan0",
               main="private-main", backup="private-backup")
SECOND = dict(rail="wgclt2", table=180, mark="0x220000/0x3ffe0000", wan="wan0",
              enabled=True, shared=["backup","main"])
DISABLED = dict(rail="wgclt3", table=181, mark="0x240000/0x3ffe0000", wan="wan0",
                main="private-extra", enabled=False, single=True)


class Controller(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.run = self.base / "run"
        self.run.mkdir()
        config.save(self.base / "config.json", PRIMARY)
        config.save(self.base / profiles.REGISTRY, {"1": SECOND, "2": DISABLED})
        self.switch = self.controller()
        rails = {(r["mark"], str(r["table"]), r["rail"]) for r in (PRIMARY, SECOND, DISABLED)}
        self.rails = self.mock("vless.pbr.discover", (rails, "default via 10.77.0.1 dev wan0"))
        self.local = self.mock("vless.routing.local_routes", (["br7"], [("tlprt1", "10.8.0.0/24")], [], []))
        self.in_use = self.mock("vless.pbr.rail_in_use", True)
        self.mock("vless.pbr.require_dedicated", None)
        self.mock("vless.ipv6.policy", "unifi")
        self.gateway = self.mock("vless.wan.gateway", "10.77.0.1")
        self.which = self.mock("vless.traffic_mode.shutil.which", "/usr/bin/ipset")
        self.firewall = self.mock("vless.pbr.reconcile", None)
        self.guarded = self.mock("vless.pbr.verified_forwarding", True)

    def mock(self, name, result):
        context = patch(name, return_value=result)
        self.addCleanup(context.stop)
        return context.start()

    def controller(self):
        return traffic_mode.Switch(self.base, self.run, threading.Event(), threading.Event())

    def request(self):
        return dict(mode="direct", confirm_direct=True, expected=self.switch.request({})["expected"])

    def test_unassigned_tunnels_need_a_valid_guarded_rail_and_explicit_consent(self):
        config.save(self.base / profiles.REGISTRY, {})
        for cfg in ({}, dict(PRIMARY, backup=""), dict(PRIMARY, main="", backup="", standbys=["bad"])):
            config.save(self.base / "config.json", cfg)
            with self.assertRaises(ValueError):
                self.switch.request({})
        config.save(self.base / "config.json", dict(PRIMARY, main="", backup=""))
        self.guarded.return_value = False
        with self.assertRaises(ValueError):
            self.switch.request({})
        self.guarded.return_value = True
        data = self.request()
        self.assertFalse(self.switch.stop.is_set())
        with self.assertRaises(ValueError):
            self.switch.request(dict(data, confirm_direct=False))
        self.assertEqual(self.switch.request(data), {"mode":"pausing"})

    def test_preview_has_no_secrets_includes_shared_and_bound_disabled_rails(self):
        view = self.switch.request({})
        self.assertEqual(set(view), {"mode", "rails", "expected", "disabled", "wan"})
        self.assertEqual(view["rails"], ["wgclt1", "wgclt2", "wgclt3"])
        self.assertEqual(view["disabled"], ["wgclt3"])
        self.assertNotIn("private", json.dumps(view))
        self.assertFalse(self.switch.stop.is_set())
        self.assertIsNone(traffic_mode.status(self.run))
        self.in_use.return_value = False
        self.assertEqual(self.switch.request({})["rails"], ["wgclt1", "wgclt2"])
        self.firewall.assert_not_called()

    def test_missing_lan_or_ambiguous_vpn_subnet_prevents_global_bypass(self):
        for routes in (([], [], [], []), (["br7"], [], [], ["10.8.0.0/24"]),
                       (["br7"], [("wan0", "10.8.0.0/24")], [], [])):
            self.local.return_value = routes
            with self.assertRaisesRegex(ValueError, "Проверьте"):
                self.switch.request({})
        self.assertFalse(self.switch.stop.is_set())

    def test_typed_confirmation_mandatory_at_the_privileged_boundary(self):
        data = self.request()
        for bad in (None, [], dict(data, confirm_direct=1), dict(data, password="dangling"),
                    dict(data, confirm_direct=False), dict(data, expected=""), dict(data, mark=PRIMARY["mark"]),
                    dict(data, mode="vpn"), dict(data, mode="auto"), {"mode":"direct"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.switch.request(bad)
        self.assertFalse(self.switch.stop.is_set())
        self.assertIsNone(self.switch.plan)

    def test_recheck_gateway_binding_lan_and_revision_then_reject_stale_requests(self):
        data = self.request()
        with self.assertRaisesRegex(ValueError, "Состав"):
            self.controller().request(data)
        self.gateway.return_value = "10.77.0.2"
        with self.assertRaisesRegex(ValueError, "Состав"):
            self.switch.request(data)
        self.gateway.return_value = "10.77.0.1"
        self.local.return_value[0].append("br8")
        with self.assertRaisesRegex(ValueError, "Состав"):
            self.switch.request(data)
        self.local.return_value[0].pop()
        config.save(self.base / "config.json", dict(PRIMARY, recover=100))
        with self.assertRaisesRegex(ValueError, "Состав"):
            self.switch.request(data)
        self.rails.return_value[0].add(("0x200000/0x3ffe0000", "191", "wgclt9"))
        with self.assertRaisesRegex(ValueError, "Проверьте"):
            self.switch.request({})
        self.assertFalse(self.switch.stop.is_set())

    def test_installation_drill_missing_dependency_and_failed_audit_do_not_pause(self):
        data = self.request()
        with core._lock(self.base / "install.lock"), self.assertRaises(ValueError):
            self.switch.request(data)
        with patch("vless.switch_trial.pending", return_value={"ticket":"busy"}), self.assertRaises(ValueError):
            self.switch.request(data)
        with patch("vless.events.record", return_value=False), self.assertRaises(ValueError):
            self.switch.request(data)
        self.which.return_value = None
        with self.assertRaisesRegex(ValueError, "ipset"):
            self.switch.request(data)
        self.assertFalse(self.switch.stop.is_set())
        self.assertIsNone(traffic_mode.status(self.run))

    def test_approval_is_single_use_and_revoke_works_while_stopping(self):
        data = self.request()
        self.assertEqual(self.switch.request(data), {"mode":"pausing"})
        self.assertTrue(self.switch.stop.is_set())
        with self.assertRaises(ValueError):
            self.switch.request(data)
        with self.assertRaises(ValueError):
            self.switch.request(dict(mode="vpn", expected=data["expected"]))
        undo = self.switch.request({})
        self.assertEqual(undo["mode"], "pausing")
        self.switch.request(dict(mode="vpn", expected=undo["expected"]))
        with patch("vless.direct_rules.Lease") as lease:
            self.switch.hold()
            lease.return_value.prepare.assert_not_called()
            lease.return_value.renew.assert_not_called()
        self.assertEqual(traffic_mode.status(self.run)["phase"], "resuming")

    def test_renew_only_after_workers_stop_and_all_rails_are_closed(self):
        self.switch.request(self.request())
        with patch("vless.direct_rules.Lease") as lease:
            worker = lease.return_value
            worker.prepare.return_value = True
            worker.until = time.monotonic() + 19

            def revoke(_):
                self.assertEqual(traffic_mode.status(self.run), dict(phase="direct", count=3, cloud_pending=True))
                undo = self.switch.request({})
                self.switch.request(dict(mode="vpn", expected=undo["expected"]))

            with patch.object(self.switch.resume, "wait", side_effect=revoke), patch("vless.cloud_dns.sync", return_value=True):
                self.switch.hold()
            self.assertEqual(self.firewall.call_count, 3)
            worker.prepare.assert_called_once_with([r["mark"] for r in (PRIMARY, SECOND, DISABLED)],
                                                   ["br7", "tlprt1"], "wan0")
            worker.renew.assert_called_once_with()
            worker.close.assert_called_once_with()
        self.assertEqual(traffic_mode.status(self.run)["phase"], "resuming")
        self.assertNotIn("private", (self.base / events.JOURNAL).read_text())

    def test_guard_drift_and_partial_prepare_always_revoke(self):
        for failure in ("guard", "plan", "prepare", "renew"):
            with self.subTest(failure=failure), patch("vless.direct_rules.Lease") as lease:
                self.switch = self.controller()
                self.guarded.return_value = True
                self.switch.request(self.request())
                worker = lease.return_value
                worker.prepare.return_value = False
                if failure == "guard":
                    self.guarded.return_value = None
                elif failure == "plan":
                    self.gateway.return_value = "10.77.0.3"
                else:
                    getattr(worker, failure).side_effect = RuntimeError("fail")
                self.switch.hold()
                worker.close.assert_called_once_with()
                if failure != "renew":
                    worker.renew.assert_not_called()
                self.assertEqual(traffic_mode.status(self.run)["phase"], "failed")

    def test_expired_or_invalid_status_is_not_an_authorization(self):
        for seconds, phase in ((-1, "expired"), (3600, "expired"), (10, "direct")):
            now = time.monotonic()
            config.save(self.run / traffic_mode.STATUS, dict(phase="direct", count=1, stamp=now, until=now+seconds))
            self.assertEqual(traffic_mode.status(self.run)["phase"], phase)
            self.assertEqual(self.controller().request({})["mode"], "vpn")
        (self.run / traffic_mode.STATUS).write_text("null")
        self.assertEqual(traffic_mode.status(self.run)["phase"], "expired")


class LeaseRules(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "direct.json"
        self.lease = direct_rules.Lease(self.path)
        self.token = self.lease.token
        self.rows = list(direct_rules._selectors(self.token, 4, [PRIMARY["mark"], SECOND["mark"]], ["br7"]))

    def test_selectors_clear_only_owned_packet_mark_and_do_not_open_the_firewall(self):
        for rule, profile in zip(self.rows, (PRIMARY, SECOND)):
            self.assertEqual(rule[:6], ["-i", "br7", "-m", "conntrack", "--ctdir", "ORIGINAL"])
            self.assertIn(profile["mark"], rule)
            self.assertIn("UVP4_" + self.token, rule)
            self.assertEqual(rule[-4:], ["-j", "MARK", "--set-xmark", "0x0/0x3fff0000"])
            self.assertNotIn("CONNMARK", rule)
        for mark, interface in (("0x0","br7"), (PRIMARY["mark"],"br+"), ("0xff/0x10","br1")):
            with self.assertRaises((ValueError, RuntimeError)):
                list(direct_rules._selectors(self.token, 4, [mark], [interface]))

    def test_wan_reply_needs_matching_packet_and_connection_and_an_active_lease(self):
        for family, tool in ((4, "iptables"), (6, "ip6tables")):
            owner = PRIMARY["mark"]
            rule, = direct_rules._selectors(self.token, family, [owner], ["wan0"], reply=True)
            self.assertEqual(rule[:6], ["-i", "wan0", "-m", "conntrack", "--ctdir", "REPLY"])
            self.assertEqual(rule[6:14], ["-m", "mark", "--mark", owner, "-m", "connmark", "--mark", owner])
            self.assertEqual(rule[14:19], ["-m", "set", "--match-set", f"UVP{family}_" + self.token, "dst"])
            self.assertEqual(rule[-4:], ["-j", "MARK", "--set-xmark", "0x0/0x3fff0000"])
            text = "-A PREROUTING " + " ".join(rule)
            self.assertFalse(direct_rules._plan(text, tool, "mangle", self.token, [rule]))
            self.assertEqual(direct_rules._plan(text, tool, "mangle", self.token, [], restore=True),
                             ["-D" + text[2:]])
            for bad in (text.replace("REPLY", "ORIGINAL"), text.replace(owner, SECOND["mark"], 1),
                        text.replace("-m connmark --mark " + owner + " ", ""),
                        text.replace("-j MARK", "-j CONNMARK"), text.replace("0x3fff0000", "0xffffffff")):
                with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                    direct_rules._plan(bad, tool, "mangle", self.token, [], restore=True)

    def test_renewal_refuses_omitted_or_displaced_wan_reply_selector(self):
        replies = list(direct_rules._selectors(self.token, 4, [PRIMARY["mark"], SECOND["mark"]],
                                               ["wan0"], reply=True))
        rules = self.rows + replies
        text = "\n".join("-A PREROUTING " + " ".join(r) for r in rules)
        for wrong in ("\n".join(text.splitlines()[:2]), text.replace("wan0", "wan1")):
            with self.assertRaises(RuntimeError):
                direct_rules._plan(wrong, "iptables", "mangle", self.token, rules)
        for wan in ("br7", "eth+", "", None):
            with self.assertRaises(ValueError):
                self.lease.prepare([PRIMARY["mark"]], ["br7"], wan)
            self.assertFalse(self.path.exists())

    def test_only_exact_hooks_are_gated_and_restored_at_their_previous_position(self):
        tag = "-m comment --comment udr-vless-routing.0123456789abcdef"
        hook = "-A FORWARD " + tag + " -j UVR4G"
        foreign = "-A FORWARD " + tag + " -j OTHER"
        extra = "-A FORWARD -m comment --comment unrelated -j ACCEPT"
        before = "\n".join([foreign, hook, extra])
        steps = direct_rules._plan(before, "iptables", "filter", self.token, [])
        self.assertEqual(steps[0], "-D" + hook[2:])
        self.assertEqual(steps[1], "-I FORWARD 2 " + tag + " -m set ! --match-set UVP4_" + self.token + " dst -j UVR4G")
        gated = steps[1].replace("-I FORWARD 2 ", "-A FORWARD ")
        after = "\n".join([foreign, gated, extra])
        self.assertFalse(direct_rules._plan(after, "iptables", "filter", self.token, []))
        undo = direct_rules._plan(after, "iptables", "filter", self.token, [], restore=True)
        self.assertEqual(undo, ["-D" + gated[2:], "-I FORWARD 2 " + tag + " -j UVR4G"])
        self.assertFalse(direct_rules._plan(after, "iptables", "filter", "b"*24, [], restore=True))
        with patch("vless.pbr.rule_snapshot", side_effect=[before, after, foreign]):
            self.lease._plan("iptables", "filter")
            self.assertFalse(self.lease._plan("iptables", "filter"))
            with self.assertRaises(RuntimeError):
                self.lease._plan("iptables", "filter")

    def test_forged_comments_and_reordered_or_displaced_selectors_stop_renewal(self):
        text = "\n".join("-A PREROUTING " + " ".join(row) for row in self.rows)
        def verify(snapshot, restore=False):
            return direct_rules._plan(snapshot, "iptables", "mangle", self.token, self.rows, restore=restore)
        self.assertFalse(verify(text))
        self.assertEqual(len(verify(text, True)), 2)
        for altered in (text.replace("ORIGINAL","REPLY"), text + "\n-A PREROUTING -j RETURN",
                        "\n".join(reversed(text.splitlines())), text.splitlines()[0]):
            with self.assertRaises(RuntimeError):
                verify(altered)
        with self.assertRaises(RuntimeError):
            verify("-A PREROUTING -m comment --comment udr-vless-direct." + self.token + " -j ACCEPT", True)

    def test_recovery_refuses_foreign_invalid_or_linked_receipts_before_kernel_io(self):
        with patch.object(pbr, "_run") as kernel:
            for item in (None, {}, {"token": 10**23}, {"token":"b"*25}, {"token":self.token,"future":True}):
                self.path.write_text(json.dumps(item))
                with self.assertRaises(ValueError):
                    direct_rules.recover(self.path)
            link = self.path.with_name("link")
            link.symlink_to(self.path)
            with self.assertRaises(ValueError):
                direct_rules.recover(link)
            kernel.assert_not_called()
        self.assertTrue(link.is_symlink())

    def test_expired_deadline_and_receipt_loss_never_regrant_access(self):
        lease = self.lease
        lease.rules = {4:self.rows}
        lease.started = True
        lease.until = time.monotonic() - 2
        config.save(self.path, {"token":self.token})
        with patch.object(lease, "_plan", return_value=[]), patch("vless.direct_rules._owned", return_value=True), \
                patch.object(pbr, "_run") as kernel:
            with self.assertRaises(RuntimeError):
                lease.renew()
            self.path.unlink()
            lease.until = time.monotonic() + 10
            with self.assertRaises(RuntimeError):
                lease.renew()
            kernel.assert_not_called()
            lease.close()
            self.assertEqual([call.args[1] for call in kernel.call_args_list], ["flush","flush","destroy","destroy"])
            lease.close()
            self.assertEqual(kernel.call_count, 4)

    def test_incomplete_kernel_edit_keeps_receipt_until_cleanup_succeeds(self):
        config.save(self.path, {"token":self.token})
        with patch("vless.direct_rules._owned", return_value=True), patch.object(pbr, "_run") as kernel, \
                patch("vless.pbr.rule_snapshot", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                direct_rules.recover(self.path)
            self.assertEqual([call.args[1] for call in kernel.call_args_list[:2]], ["flush","flush"])
        self.assertTrue(self.path.exists())
        with patch("vless.direct_rules._owned", return_value=False), patch("vless.pbr.rule_snapshot", return_value=""):
            direct_rules.recover(self.path)
        self.assertFalse(self.path.exists())
