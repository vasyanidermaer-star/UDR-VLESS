"""Verify the router connection refresh never broadens the authenticated preview."""
import ipaddress
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import config, profile_control, router_reconnect as module


SRC = "192.0.2.1"
DST = "8.8.8.8"


def record(dst=DST, status="ESTABLISHED", proto="tcp", dport=443, mark=0, back=SRC):
    return (f"ipv4 2 {proto} 6 120 {status} src={SRC} dst={dst} sport=54321 dport={dport} "
            f"src={dst} dst={back} sport={dport} dport=54321 [ASSURED] mark={mark} use=1")


class RouterConnections(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tcp = module.Flow("tcp", SRC, DST, 54321, 443)
        self.udp = module.Flow("udp", SRC, DST, 54321, 443)
        self.context = (123, "abcd", [("-d 8.8.8.0/24", "0x200000", "vlmain")], {"primary": {}},
                        {"0x200000": "primary"}, {"primary": "vlmain"}, {SRC}, [])
        self.batch = ("primary", self.context, [(self.tcp, (123, "aa"), "primary", "vlmain")], False)

    def test_skip_special_ports_internal_addresses_nat_reply_marked_and_other_zones(self):
        lines = [record(mark=1), record(status="SYN_SENT"), record(dst="10.0.0.8"), record(dst="1.1.1.1"),
                 record(back="198.18.253.1"), record().replace("src=" + SRC, "src=192.0.2.2"),
                 record().replace("sport=54321", "sport=8090"), record().replace("mark=0", "zone=5 mark=0"),
                 record(status="[UNREPLIED]", proto="udp"), record().replace("mark=0", ""),
                 record(dport=22), record(dport=853), record(dport=53), record(dport=0),
                 record().replace("src=" + DST, "src=11.11.11.11")]
        skip = [ipaddress.IPv4Network("1.1.1.0/24")]
        self.assertEqual(module._conntrack("\n".join(lines), {SRC}, skip), [])
        text = "\n".join([record(), record(), record(proto="udp", status="")])
        self.assertEqual(module._conntrack(text, {SRC}, skip), [self.tcp, self.udp])

    def test_socket_read_excludes_bound_marked_and_owned_connections(self):
        line = "0 0 192.0.2.1:54321 8.8.8.8:443 ino:100123 sk:f8a7 cgroup:/system.slice/example.service"
        with patch.object(module.pbr, "_run", return_value=line):
            self.assertEqual(module._sockets("tcp"), {self.tcp: ("100123", "f8a7")})
        with patch.object(module.pbr, "_run", return_value="\n".join((
                line.replace("example", "udr-vless"), line.replace("1:54321", "1%wan0:54321"),
                line.replace(" sk:", " foo:"), line + " fwmark:0x1"))):
            self.assertFalse(module._sockets("tcp"))
        with patch.object(module.pbr, "_run", return_value=line + "\n" + line):
            self.assertIsNone(module._sockets("tcp")[self.tcp])

    def test_disabled_has_no_host_io_and_cannot_apply(self):
        config.save(self.root / "config.json", {})
        with patch.object(module.pbr, "_run") as call, patch.object(module, "_release") as release:
            view = module.run(self.root, self.root)
            self.assertEqual((view["mode"], view["count"]), ("off", 0))
            self.assertNotIn("code", view)
            with self.assertRaises(ValueError):
                module.run(self.root, self.root, fields=dict(confirm=True, code="a" * 24))
            call.assert_not_called()
            release.assert_not_called()

    def test_selection_batch_and_first_policy_wins_even_if_unavailable(self):
        records = [module.Flow("tcp", SRC, DST, sport, 443) for sport in range(10300, 10320)]
        with patch.object(module, "_path", return_value=("primary", self.context)), \
                patch.object(module, "_records", return_value=records), \
                patch.object(module, "_sockets", return_value={r: ("1", "f") for r in records}), \
                patch.object(module, "_kernel", return_value=True) as kernel:
            view = module.run(self.root, self.root)
            self.assertEqual(view["count"], module.MAX_BATCH)
            self.assertTrue(view["more"])
            self.assertNotIn(SRC, str(view))
            self.assertNotIn(DST, str(view))
            kernel.return_value = False
            self.assertFalse(module.run(self.root, self.root)["count"])
            self.context[2].insert(0, ("-d 8.0.0.0/8", "0x200000", None))
            kernel.return_value = True
            self.assertFalse(module.run(self.root, self.root)["count"])

    def test_read_only_snapshot_code_cannot_be_replayed_on_changed_records(self):
        with patch.object(module, "_batch", return_value=self.batch) as batch, \
                patch.object(module, "_release", return_value=True) as release, \
                patch.object(module.time, "monotonic", return_value=60) as clock:
            choice = module.run(self.root, self.root)
            args = dict(code=choice["code"], confirm=True)
            clock.return_value = 180
            with self.assertRaises(ValueError):
                module.run(self.root, self.root, fields=args)
            clock.return_value = 90
            batch.return_value = ("primary", self.context, [(self.tcp, (123, "ab"), "primary", "vlmain")], False)
            with self.assertRaises(ValueError):
                module.run(self.root, self.root, fields=args)
            batch.side_effect = [self.batch, ("primary", self.context, [], False)]
            view = module.run(self.root, self.root, fields=args)
            self.assertEqual((view["released"], view["skipped"]), (0, 1))
            release.assert_not_called()
            batch.side_effect = [self.batch, self.batch]
            self.assertEqual(module.run(self.root, self.root, fields=args)["released"], 1)
            release.assert_called_once_with(self.tcp, (123, "aa"))

    def test_controller_cannot_be_passed_addresses_unvalidated_values_or_commands(self):
        for args in ({"ip": DST}, {"code": "123", "confirm": True}, {"code": "f" * 24, "confirm": 1},
                     {"code": "f" * 24, "confirm": True, "port": 22}, {}, {"mode": "all"}):
            with self.assertRaises(ValueError):
                profile_control.validate("router-reconnect", args)
        with self.assertRaises(ValueError):
            profile_control.validate("router-connections", {"src": SRC})
        profile_control.validate("router-connections", {})
        profile_control.validate("router-reconnect", {"code": "f" * 24, "confirm": True})

    def test_specific_socket_cookie_and_both_udp_directions_required(self):
        with patch.object(module, "_sockets", return_value={self.tcp: ("same", "other")}), \
                patch.object(module.pbr, "_run") as call:
            self.assertFalse(module._release(self.tcp, ("same", "same")))
            call.assert_not_called()
        udp = self.udp.remove_udp()
        for option in ("--orig-src", "--reply-dst", "--orig-dst", "--reply-src",
                       "--orig-port-src", "--orig-port-dst", "--reply-port-src", "--reply-port-dst", "--mark"):
            self.assertIn(option, udp)
        with self.assertRaises(ValueError):
            self.tcp.remove_udp()

    def test_nested_set_and_network_must_both_match(self):
        value = "-d 8.8.8.0/24 -m set --match-set demo dst -m set --match-set demo2 dst"
        with patch.object(module, "_in_set", side_effect=[True, False]) as check:
            self.assertFalse(module._matches(value, "1.1.1.1", {}))
            check.assert_not_called()
            self.assertFalse(module._matches(value, DST, {}))
            self.assertEqual(check.call_count, 2)
