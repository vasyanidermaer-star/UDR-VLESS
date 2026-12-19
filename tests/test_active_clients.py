"""LAN activity snapshots never require enabling or persisting accounting."""
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from vless import active_clients as active, chain, clients, config, profile_control, profiles, routecheck

IP = "192.0.2.10"
MAC = "aa:bb:cc:dd:ee:11"
REMOTE = "203.0.113.15"
TUN = config.TUN_IP["vlmain"]
PEER = {"ip":IP, "mac":MAC, "interface":"br0", "name":"Test laptop"}


def session(proto="tcp", state="ESTABLISHED", ip=IP, back=TUN, remote=REMOTE):
    return (f"ipv4 2 {proto} 6 300 {state} src={ip} dst={remote} sport=31234 dport=443 packets=4 bytes=2500 "
            f"src={remote} dst={back} sport=443 dport=54000 [ASSURED] mark=123 use=1")


class ActiveClients(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "config.json"
        config.save(self.path, {"main":"private", "backup":"secondary"})
        self.state = dict(generation=self.path.stat().st_mtime_ns, stamp=time.monotonic(),
                          pbr_ok=True, active="vlmain", latency={"vlmain":145})
        config.save(self.root / "state.json", self.state)

    def test_only_confirmed_lan_sessions_and_named_results(self):
        lines = [session(), session("udp", ""), session(state="SYN_SENT"), session("udp", "[UNREPLIED]"),
                 session(ip="192.0.2.11"), session(back=IP), session(back="198.18.253.78"),
                 session().replace("src=" + REMOTE, "src=198.51.100.10"),
                 session().replace("sport=443", "sport=99"), session() + " zone=2",
                 session().replace("ipv4", "ipv6"), "partial record"]
        with patch.object(active.router_reconnect, "table_snapshot", return_value="\n".join(lines)), \
                patch.object(routecheck, "devices", return_value=[PEER]):
            view = active.snapshot(self.root, self.root)
            result = active.report(view, self.root)
            self.assertEqual(result["clients"], [{"mac":MAC, "name":"Test laptop", "profile":"primary",
                                                   "role":"main", "tcp":1, "udp":1}])
            self.assertEqual(result["connections"], 2)
            self.assertFalse(result["limited"])
            self.assertEqual(result["devices"], 1)
            for hidden in (REMOTE, "54000", "31234", "private", TUN):
                self.assertNotIn(hidden, json.dumps([result, view]))
            self.assertNotIn(IP, json.dumps(result))
            self.assertEqual(set(p.name for p in self.root.iterdir()), {"config.json", "state.json"})
            with patch.object(clients, "labels", return_value={MAC:"label"}):
                self.assertEqual(active.report(view, self.root)["clients"][0]["name"], "label")

    def test_reassignment_and_changes_do_not_attach_to_wrong_device(self):
        with patch.object(active.router_reconnect, "table_snapshot", return_value=session()) as read, \
                patch.object(routecheck, "devices", return_value=[PEER]) as devices:
            view = active.snapshot(self.root, self.root)
            devices.return_value = [dict(PEER, mac="aa:bb:cc:dd:ee:12")]
            removed = active.report(view, self.root)
            self.assertEqual(removed["clients"], [])
            self.assertTrue(removed["limited"])
            devices.return_value.append(PEER)
            self.assertTrue(active.snapshot(self.root, self.root)["limited"])
            self.assertEqual(read.call_count, 1)
            devices.return_value = [PEER]
            config.save(self.root / "state.json", dict(self.state, stamp=time.monotonic()-500))
            self.assertTrue(active.snapshot(self.root, self.root)["limited"])
            self.assertEqual(read.call_count, 1)
            with patch.object(active, "_paths", side_effect=[({TUN:("primary","main",1)},False), ({},False)]):
                with self.assertRaisesRegex(ValueError, "Маршруты"):
                    active.snapshot(self.root, self.root)

    def test_secondary_profiles_and_extra_channels(self):
        role, slot = "extra1", "1"
        entry = dict(main="a", backup="b", enabled=True, standbys=[dict(link="private", mtu=1400, ip=REMOTE)])
        config.save(self.root / profiles.REGISTRY, {slot:entry})
        worker = self.root / "profile-1"
        worker.mkdir()
        name = chain.device(slot, role)
        back = chain.layout(slot, entry)[1][name]
        config.save(worker / "state.json", dict(self.state, active=name,
                    generation=(self.root/profiles.REGISTRY).stat().st_mtime_ns, latency={name:100}))
        with patch.object(active.router_reconnect, "table_snapshot", return_value=session() + "\n" + session(back=back)), \
                patch.object(routecheck, "devices", return_value=[PEER]):
            result = active.report(active.snapshot(self.root, self.root), self.root)
        self.assertEqual((result["devices"], result["connections"]), (1, 2))
        self.assertIn((slot, role), [(r["profile"],r["role"]) for r in result["clients"]])

    def test_shared_tun_needs_distinct_confirmed_marks(self):
        from vless import delivery
        config.save(self.path,dict(main="a",backup="b",mark="0x100/0xf00"))
        config.save(self.root/"state.json",dict(self.state,generation=self.path.stat().st_mtime_ns))
        shared=dict(enabled=True,shared=["backup","main"],mark="0x200/0xf00")
        config.save(self.root/profiles.REGISTRY,{"1":shared})
        worker=self.root/"profile-1"
        worker.mkdir()
        config.save(worker/"state.json",dict(self.state,generation=(self.root/profiles.REGISTRY).stat().st_mtime_ns))
        text="\n".join(session().replace("mark=123","mark="+value) for value in ("257","514","0","bad"))
        with patch.object(active.router_reconnect,"table_snapshot",return_value=text), \
                patch.object(routecheck,"devices",return_value=[PEER]):
            view=active.snapshot(self.root,self.root)
            result=active.report(view,self.root,include_ip=True)
        self.assertTrue(result["limited"])
        self.assertEqual({(r["profile"],r["role"],r["ip"]) for r in result["clients"]},
                         {("primary","main",IP),("1","backup",IP)})
        self.assertEqual(delivery.paths(False,self.root,self.root),["vlmain"])

    def test_fixed_target_and_size_budget(self):
        profile_control.validate("active-clients", {})
        with self.assertRaises(ValueError):
            profile_control.validate("active-clients", {"address":IP})
        peers = {"192.0.%d.%d" % (i//250, i%250+1):"aa:bb:cc:dd:%02x:%02x" % (i//250, i%250)
                 for i in range(active.MAX_GROUPS+1)}
        groups, limited = active._counts("\n".join(session(ip=ip) for ip in peers), peers, {TUN:("primary","backup",1)})
        self.assertTrue(limited)
        self.assertEqual(len(groups), active.MAX_GROUPS)
        self.assertLess(len(profile_control._line({"ok":True, "result":{"groups":groups}})), profile_control.LIMIT)
