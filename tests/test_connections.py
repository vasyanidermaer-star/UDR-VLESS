"""Synthetic fixtures only. No router, public contacts or real subscription files."""

import base64
import collections
import io
import json
import secrets
import stat
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from vless import adapters, config
from vless import connection_agent as agent
from vless import connection_api as api
from vless import connection_engine as engine
from vless import connection_import as reader
from vless import connections as db

SERVER = "vpn.test.invalid"
USER = "8ad5a98d-aba2-4c93-9240-97aeaa9f0001"
PIN = "8a" * 32
AUTH = "fixture:demo@only"
PUB = base64.b64encode(b"x" * 32).decode()
PRIV = base64.b64encode(b"p" * 32).decode()
PSK = base64.b64encode(b"z" * 32).decode()
NET = {
    "wan": "eth2",
    "wans": ["eth2"],
    "lans": [dict(host="192.168.10.1", device="br0", network="192.168.10.0/24")],
}
VLESS = f"vless://{USER}@{SERVER}:20000?security=tls&type=tcp&encryption=none"
URI = f"hy2://fixture%3Ademo%40only@{SERVER}:443?insecure=1&pinSHA256={PIN}"
CONF = f"""[Interface]
PrivateKey = {PRIV}
Address=10.2.0.2/32, fdfe::2/128
MTU=1400
DNS = 9.9.9.9
ListenPort=0
[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
Endpoint = {SERVER}:12100
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""
EXT = "Jc=3\nJmin=4\nJmax=48\nS1=9\nS2=13\nH1=1001\nH2=2002\nH3=3003\nH4=4004\n"
AWG = CONF.replace("[Peer]", EXT + "[Peer]")


def fixtures():
    links = []
    result = []
    for i, stub in enumerate(["ETH0", "DE1-wg1", "US-wg2", "SE-wg3", "DE2-wg4"]):
        label = f"{stub}-42"
        base = f"Lab-42/{label}"
        key = base64.b64encode(bytes([i + 1]) * 32).decode()
        result.append((base + ".conf", AWG.replace("12100", str(12100 + i)).replace(PRIV, key).encode()))
        js = dict(
            server=SERVER + ":" + str(443 + i),
            auth=AUTH,
            tls={"insecure": True, "pinSHA256": PIN.upper()},
            socks5={"listen": "127.0.0.1:1080"},
        )
        result.append((base + ".json", json.dumps(js).encode()))
        result.append((base + "-HY2.txt", (URI.replace(":443?", ":" + str(443 + i) + "?") + "#" + label).encode()))
        if i != 4:
            link = VLESS.replace("20000", str(20000 + i)) + "#" + label
            if i == 0:
                result.append((base + "-Xray.txt", link.encode()))
            else:
                links.append(link)
    return result + [("Lab-42/Xray-42.txt", "\n".join(links).encode())]


def packed(fixtures):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name, value in fixtures:
            z.writestr(name, value)
    return [("export.zip", buf.getvalue())]


def secure(test, data):
    dumped = json.dumps(data, ensure_ascii=False)
    for private in (AUTH, USER, PIN, PRIV, PSK, PUB, "fixture%3A", "vless://", "hy2://", "temporary-password"):
        test.assertNotIn(private, dumped)


class Import(unittest.TestCase):
    def test_folder_archive_links_and_repeat(self):
        for files in (fixtures(), packed(fixtures())):
            records, info = reader.read(files)
            self.assertEqual(
                info,
                dict(
                    files=17,
                    skipped=0,
                    records=19,
                    unique=14,
                    joined=5,
                    groups=5,
                    types=dict(hysteria2=5, amneziawg=5, vless=4),
                ),
            )
            self.assertEqual(sum(len(x["local"]) for x in records), 5)
            self.assertEqual([x["type"] for x in records if x["direction"] == "WG4"], ["amneziawg", "hysteria2"])
            self.assertEqual(reader.merge(records, reader.read(files)[0]), (records, 0))
            out, changed = db.merged(db.new(), records)
            self.assertEqual(changed, 14)
            self.assertEqual(db.merged(out, records), (out, 0))
            self.assertTrue(all(not g["enabled"] and not g["ports"] for g in out["groups"].values()))
            self.assertEqual({row["port"] for row in db.template(out["groups"], NET)}, set(range(1077, 1082)))
            self.assertEqual(
                next(row["id"] for row in db.template(out["groups"], NET) if row["port"] == 1080), "direct-wan"
            )
            secure(self, [adapters.summary(x) for x in records])
        links = base64.urlsafe_b64encode((URI + "\n" + VLESS).encode()).rstrip(b"=")
        self.assertEqual(reader.read([("clipboard.txt", links)])[1]["unique"], 2)

    def test_hy_pinning_userpass_and_conflict(self):
        profile = adapters.uri(URI)
        self.assertEqual(profile["config"]["auth"], AUTH)
        self.assertTrue(profile["config"]["tls"]["insecure"])
        self.assertEqual(profile["config"]["tls"]["pin"], PIN)
        self.assertEqual(
            adapters.identity(profile),
            adapters.identity(adapters.document(json.loads(adapters.export(profile)), {})[0]),
        )
        for target in [
            URI.replace(PIN, ""),
            URI.replace(PIN, "aa"),
            URI + "&insecure=0",
            URI.replace("demo", "%XY"),
        ]:
            with self.assertRaises(ValueError) as e:
                reader.read([("s.txt", target.encode())])
            secure(self, {"error": str(e.exception)})
        for other in (URI.replace(PIN, "a5" * 32), URI.replace("demo", "different"), URI + "&sni=host.invalid"):
            rows, _ = reader.read([("s.txt", (URI + "\n" + other).encode())])
            self.assertEqual(len(rows), 2)
            self.assertTrue(all("conflict" in r["warnings"] for r in rows))

    def test_hy_locals_are_opt_in_and_quic_is_typed(self):
        body = json.loads(adapters.export(adapters.uri(URI)))
        body["socks5"] = {"listen": "127.0.0.1:1298"}
        body["quic"] = {"initStreamReceiveWindow": "65536", "disablePathMTUDiscovery": "false"}
        profile = adapters.hysteria(body)
        out = json.loads(adapters.export(profile))
        self.assertNotIn("socks5", out)
        self.assertEqual(out["quic"], {"initStreamReceiveWindow": 65536, "disablePathMTUDiscovery": False})
        self.assertEqual(json.loads(adapters.export(profile, 1))["socks5"], body["socks5"])
        for index in (0, -1, 2):
            with self.assertRaises(ValueError):
                adapters.export(profile, index)

    def test_archive_refuses_relative_absolute_bomb_links_and_nested(self):
        link = zipfile.ZipInfo("link.conf")
        link.external_attr = (stat.S_IFLNK | 0o700) << 16
        attacks = [
            ("../x.conf", b""),
            ("/root/x.txt", b""),
            ("x\\a.conf", b""),
            ("f:x", b""),
            ("a.txt", b"z" * (reader.MAX_FILE + 1)),
            (link, b"file.conf"),
            ("other.txt", packed(fixtures())[0][1]),
            ("a.rar", b"payload"),
        ]
        for pair in attacks:
            with self.assertRaises(ValueError):
                reader.read(packed([("valid.txt", URI.encode()), pair]))
        with self.assertRaises(ValueError):
            reader.read(packed([(str(i) + ".txt", URI.encode()) for i in range(129)]))

    def test_wg_versions_hooks_multiple_peers_and_extensions(self):
        second = base64.b64encode(b"y" * 32).decode()
        plain = (
            CONF.replace("0.0.0.0/0", "10.0.0.0/8")
            + f"[Peer]\nPublicKey={second}\nEndpoint=[2001:db8::1]:51820\nAllowedIPs=172.16.0.0/12\n"
        )
        row = adapters.wireguard(plain)
        self.assertEqual(row["type"], "wireguard")
        self.assertEqual(len(row["config"]["peers"]), 2)
        more = AWG.replace("H1=1001", "H1=1001-1100\nS3=12\nS4=8\nI1=<b 0xaaff>")
        for val, variant in ((AWG, "awg-1"), (more, "awg-2")):
            item = adapters.wireguard(val)
            self.assertEqual(item["config"]["variant"], variant)
            self.assertEqual(adapters.wireguard(adapters.export(item)), item)
            uapi = engine.uapi(item, lambda _: "203.0.113.11")
            self.assertIn("allowed_ip=::/0", uapi)
            self.assertIn("endpoint=203.0.113.11:12100", uapi)
            self.assertIn("persistent_keepalive_interval=25", uapi)
        for hook in ("PreUp", "POSTUP", "predown", "PostDown"):
            with self.assertRaisesRegex(ValueError, "запрещены"):
                reader.read([("unit.conf", (AWG + hook + " = echo test\n").encode())])
        bad = adapters.wireguard(AWG + "SomeFutureOption=keep-me\n")
        self.assertTrue(bad["blocked"])
        self.assertIn("keep-me", adapters.export(bad))
        with self.assertRaises(ValueError):
            engine.uapi(bad, lambda _: "203.0.113.11")

    def test_old_new_xray_sing_box_and_mux_guard(self):
        flat = adapters.xray_out(adapters.uri(VLESS), "203.0.113.8", "eth0")
        flat["settings"]["address"] = SERVER
        old = dict(
            flat,
            settings={"vnext": [{"address": SERVER, "port": 20000, "users": [dict(id=USER, encryption="none")]}]},
        )
        sing = {
            "type": "vless",
            "server": SERVER,
            "server_port": 20000,
            "uuid": USER,
            "tls": {"enabled": True, "server_name": SERVER, "utls": {"enabled": True, "fingerprint": "chrome"}},
        }
        for data in (flat, old, sing):
            row = adapters.vless_json(data)
            self.assertFalse(row["blocked"])
            out = adapters.xray_out(row, "203.0.113.8", "eth0")
            self.assertEqual(out["settings"]["id"], USER)
            self.assertEqual(out["settings"]["address"], "203.0.113.8")
            self.assertNotIn("vnext", out["settings"])
        self.assertIn("mux_incompatible", adapters.uri(VLESS + "&flow=xtls-rprx-vision&mux=1")["blocked"])
        with self.assertRaises(ValueError):
            adapters.vless_json(dict(sing, tls={"enabled": True, "insecure": True}))
        for data in (
            dict(flat, proxySettings=dict(tag="other")),
            dict(sing, detour="other"),
            dict(flat, settings=dict(flat["settings"], unknown=1)),
            dict(old, settings=dict(old["settings"], packetEncoding="packet")),
        ):
            unsupported = adapters.vless_json(data)
            self.assertTrue(unsupported["blocked"])
            self.assertEqual(json.loads(adapters.export(unsupported)), data)
        self.assertEqual(
            adapters.vless_json(dict(old, settings=dict(old["settings"], packetEncoding="xudp")))["config"][
                "packet"
            ],
            "xudp",
        )
        blocked = VLESS + "&flow=xtls-rprx-vision&mux=1"
        self.assertEqual(adapters.export(adapters.uri(blocked)), blocked)

    def test_unknown_nexus_inert(self):
        value = {"protocol": "nexus", "version": 800, "field": "future"}
        row = adapters.nexus_json(value)
        self.assertEqual(row["blocked"], ["nexus_version"])
        self.assertEqual(json.loads(adapters.export(row)), value)
        with tempfile.TemporaryDirectory() as path:
            self.assertFalse(engine.capabilities(Path(path))["nexus"]["available"])


class Catalog(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.run = self.base / "run"
        self.run.mkdir(mode=0o700)
        config.save(self.base / "config.json", dict(wan="eth2", rail="wgclt4", single=True, main=VLESS))
        self.legacy = (self.base / "config.json").read_bytes()
        self.data = packed(fixtures())
        self.net = patch.object(db, "inventory", return_value=NET)
        self.net.start()
        self.addCleanup(self.net.stop)

    def call(self, op, body, owner="session"):
        return api.request(op, body, self.base, owner, lambda password: password == "synth-admin", self.run)

    def draft(self):
        raw = base64.b64encode(self.data[0][1]).decode()
        status, review = self.call("preview", {"files": [dict(name="check.zip", data=raw)]})
        self.assertEqual(status, 200)
        secure(self, review)
        return review

    def imported(self):
        info = self.draft()
        self.assertEqual(self.call("apply", {"token": info["token"]})[0], 200)
        return db.get(self.base)

    def test_admin_preview_cancel_no_dupes_no_activation(self):
        draft = self.draft()
        self.assertFalse((self.base / db.FILE).exists())
        self.assertEqual(self.call("apply", {"token": draft["token"]}, "other")[0], 409)
        self.assertEqual(self.call("cancel", {"token": draft["token"]})[0], 200)
        self.assertFalse((self.base / db.DRAFT).exists())
        first = self.imported()
        self.assertEqual(first, self.imported())
        self.assertEqual(len(first["items"]), 14)
        self.assertFalse(any(g["enabled"] for g in first["groups"].values()))
        self.assertEqual(stat.S_IMODE((self.base / db.FILE).stat().st_mode), 0o600)
        secure(self, db.view(self.base, self.run))
        self.assertEqual(self.legacy, (self.base / "config.json").read_bytes())

    @patch.object(engine, "ready", return_value=True)
    @patch.object(db, "_available")
    def test_plan_proof_confirmation_and_rollback(self, *_):
        state = self.imported()
        key = "42-wg1"
        port = dict(
            host="192.168.10.1",
            allow=["192.168.10.0/24"],
            port=1078,
            mode="mixed",
            udp=True,
            user="tester",
            password="temporary-password",
        )
        op = dict(group=key, updates=dict(enabled=True, ports=[port]), rev=state["rev"], undo=False)
        status, plan = self.call("plan", op)
        self.assertEqual(status, 200)
        secure(self, plan)
        apply = dict(op, review=plan["review"], stamp=plan["stamp"], password="synth-admin", ack=True)
        self.assertEqual(self.call("change", dict(apply, password="bad"))[0], 403)
        self.assertEqual(self.call("change", dict(apply, updates={"enabled": True}))[0], 409)
        code, trial = self.call("change", apply)
        self.assertEqual(code, 200)
        secure(self, trial)
        self.assertTrue(db.get(self.base)["groups"][key]["enabled"])
        nonce = trial["trial"]["id"]
        self.assertEqual(self.call("confirm", {"id": nonce})[0], 400)
        store = db.get(self.base)
        store["trial"]["created"] = time.monotonic() - 121
        config.save(self.base / db.FILE, store)
        self.assertTrue(db.watchdog(self.base))
        self.assertEqual(db.get(self.base)["groups"], state["groups"])
        self.assertEqual(self.legacy, (self.base / "config.json").read_bytes())
        state = db.get(self.base)
        trial = db.trial(self.base, key, op["updates"], state["rev"], execute=True, ack=True)
        config.save(
            self.run / db.LIVE,
            dict(stamp=time.monotonic(), rev=trial["rev"], groups={key: dict(running=True, wan="eth2")}),
        )
        self.assertEqual(self.call("check", dict(group=key, rev=trial["rev"], full=True))[0], 200)
        self.assertEqual(self.call("check", dict(group=key, rev=trial["rev"], full=True))[0], 400)
        self.assertTrue(config.read(db.command_path(self.run))["full"])
        self.assertNotEqual(db.command_path(config.RUN).parent, config.RUN)
        self.assertTrue(db.confirm(self.base, self.run, trial["trial"]["id"], True)["confirmed"])
        self.assertIsNone(db.get(self.base)["trial"])
        secure(self, db.view(self.base, self.run))

    def test_port_guard(self):
        for host, allow, port in (
            ("0.0.0.0", "192.168.10.0/24", 1080),
            ("192.168.10.1", "0.0.0.0/0", 1080),
            ("192.168.10.1", "192.168.10.0/24", 4443),
            ("192.168.10.1", "192.168.11.0/24", 1080),
        ):
            with self.assertRaises(ValueError):
                db._port(dict(host=host, port=port, allow=[allow]), [], NET)

    def test_wan_requires_live_default_and_never_uses_wan_as_lan(self):
        self.net.stop()  # Exercise the real interface classifier with recorded-format ip output.
        routes = [
            dict(dst="default", dev="eth2", gateway="192.168.11.1"),
            dict(dst="default", dev="ppp3"),
            dict(dst="default", type="blackhole"),
        ]

        def link(nic, addr):
            return dict(
                ifname=nic,
                flags=["UP", "LOWER_UP"],
                operstate="UP",
                addr_info=[dict(family="inet", scope="global", local=addr, prefixlen=24)],
            )

        devices = [link("br0", "192.168.10.1"), link("eth2", "192.168.11.2"), link("ppp3", "10.0.1.1")]

        def net():
            with patch.object(db, "_ip", side_effect=[routes, devices]):
                return db.inventory(self.base)

        self.assertEqual(net(), dict(NET, wans=["eth2", "ppp3"]))
        devices[1]["flags"].append("NO-CARRIER")
        self.assertEqual(net(), dict(NET, wan="ppp3", wans=["ppp3"]))
        routes[1]["flags"] = ["linkdown"]
        self.assertEqual(net(), dict(NET, wan="", wans=[]))
        devices[1]["flags"].pop()
        routes.pop(0)
        self.assertEqual(net(), dict(NET, wan="", wans=[]))

    def test_tun_confirmation_checks_active_policy_and_generation(self):
        state = dict(
            stamp=time.monotonic(),
            connection_group="example",
            active="vlmain",
            pbr_ok=True,
            generation=(self.base / "config.json").stat().st_mtime_ns,
            kill_switch=True,
        )
        for update in (
            dict(connection_group="other"),
            dict(active=None),
            dict(kill_switch=False),
            dict(pbr_ok=False),
            dict(generation=0),
            dict(wan_until=1),
            dict(stamp=time.monotonic() - 40),
            {},
        ):
            config.save(self.run / "state.json", dict(state, **update))
            self.assertEqual(bool(db._tun_healthy(self.base, self.run, "primary", "example")), not update)

    def test_scoped_group_selectors_validate_both_families_and_priorities(self):
        from vless import connection_policy as rules

        selector = dict(
            device="br0", source="192.168.10.0/24", source6="", mac="", priority=100, protocol="udp", port=53
        )
        client = dict(selector, source="192.168.10.3/32", mac="02:aa:bb:00:11:12", priority=25)
        ordered = rules.normalize([selector, client], NET)
        self.assertEqual(ordered, [client, selector])
        self.assertIn("--mac-source", rules.selector(client, True))
        for edits in [
            dict(device="eth2"),
            dict(device="br0 -j ACCEPT"),
            dict(source="192.168.9.0/24"),
            dict(mac="ff:ff:ff:ff:ff:ff"),
            dict(port=65536),
            dict(priority=True),
            dict(source="192.168.10.7/32"),
            dict(protocol="any"),
            dict(protocol="all"),
        ]:
            with self.assertRaises(ValueError):
                rules.normalize([dict(selector, **edits)], NET)
        with self.assertRaises(ValueError):
            rules.normalize([selector, selector], NET)

    def test_failover_three_and_dwell(self):
        group = dict(order=["hy", "awg", "v"], selected="hy", strategy="priority", interval=30)
        sel = agent.Selection(group)
        for clock in (0, 30, 60):
            sel.record("hy", False, None, clock)
            sel.record("awg", True, 55, clock)
            self.assertEqual(sel.choose(clock)[0], "awg" if clock == 60 else "hy")
        for clock in range(90, 211, 30):
            sel.record("hy", True, 30, clock)
            sel.record("awg", True, 55, clock)
            self.assertEqual(sel.choose(clock)[0], "hy" if clock == 210 else "awg")
        for clock in (240, 270, 300):
            for name in group["order"]:
                sel.record(name, False, None, clock)
        self.assertEqual(sel.choose(300), ("hy", "blocked"))
        locked = agent.Selection(dict(group, strategy="manual"))
        for n in range(8):
            locked.record("hy", False, None, n * 30)
            locked.record("awg", True, 20, n * 30)
        self.assertEqual(locked.choose(210), ("hy", "manual"))

    @patch.object(engine, "ready", return_value=True)
    @patch.object(db, "_available")
    def test_nexus_requires_manual_success_and_opt_in(self, *_):
        opts = dict(
            protocol="nexus",
            host="h3.example.net",
            port=7443,
            sni="h3.example.net",
            token=secrets.token_urlsafe(32),
        )
        draft = db.preview(
            self.base, [("one/WG1-42.json", json.dumps(opts).encode()), ("one/WG1-42.txt", VLESS.encode())]
        )
        db.finish(self.base, "cli", draft["token"], True)
        state = db.get(self.base)
        uid = {p["type"]: p["id"] for p in state["items"]}
        key = "42-wg1"

        def update(**kw):
            return db.trial(self.base, key, kw, db.get(self.base)["rev"], execute=True, ack=True)

        both = [uid["vless"], uid["nexus"]]
        automatic = dict(strategy="priority", selected=uid["vless"], enabled=True, order=both, interval=30)
        with self.assertRaises(ValueError):
            update(**automatic, nexus_auto=True)
        normal = update(selected=uid["nexus"], enabled=True, interval=30, order=both)
        live = dict(active=uid["nexus"], wan="eth2", running=True, probe=dict(ok=False))

        def save():
            config.save(self.run / db.LIVE, dict(stamp=time.monotonic(), rev=normal["rev"], groups={key: live}))

        save()
        with self.assertRaises(ValueError):
            db.confirm(self.base, self.run, normal["trial"]["id"], True)
        live["probe"]["ok"] = True
        save()
        db.confirm(self.base, self.run, normal["trial"]["id"], True)
        with self.assertRaises(ValueError):
            update(**automatic)
        self.assertIn("nexus_auto", update(**automatic, nexus_auto=True)["warnings"])

    def test_selection_closes_every_listener_before_recovery(self):
        import threading

        launched = []

        class Fake:
            def __init__(self, base, runtime, item, group, wan, standby=False):
                self.id = item["id"]
                self.started = time.monotonic()
                self.standby = standby
                self.alive = True
                self.ready = threading.Event()
                self.status = dict(time=int(time.time()), rx=0, tx=0)
                launched.append(self)

            def close(self):
                self.alive = False

        state = self.imported()
        g = state["groups"]["42-wg1"]
        g.update(interval=15, strategy="priority", enabled=True)
        log = collections.deque()
        manager = agent.Active(self.base, self.run, g, db.records(state), "eth2", log, worker=Fake)
        t = time.monotonic()
        manager.tick(t)
        primary = manager.current
        for i in range(3):
            primary.status["probe"] = {"time": i + 1, "ok": False}
            status = manager.tick(t + i + 1)
            self.assertEqual(status["running"], i < 2)
        self.assertEqual(status["error"], "unavailable")
        self.assertFalse(any(c.alive and not c.standby for c in launched))
        secondary = manager.extra
        secondary.status = dict(time=4, ok=True, ms=120)
        secondary.ready.set()
        status = manager.tick(t + 4)
        self.assertTrue(status["running"])
        self.assertEqual(status["active"], secondary.id)
        self.assertFalse(secondary.alive)
        self.assertEqual([x["reason"] for x in log], ["started", "unavailable", "three_failures", "started"])
        manager.close()
        self.assertFalse(any(c.alive for c in launched))

    def test_slot_detects_changed_marks_tables_and_duplicate_rails(self):
        rail = dict(rail="wgclt4", table=180, mark="0x2800/0xff00", wan="eth2")
        config.save(self.base / "config.json", dict(rail, single=True, main=VLESS))
        for changed in (dict(table=181), dict(mark="0x2900/0xff00")):
            with patch.object(db.pbr, "detect", return_value=dict(rail, **changed)), self.assertRaises(ValueError):
                db._validate_slot(self.base, "primary")
        with patch.object(db.pbr, "detect", return_value=rail):
            db._validate_slot(self.base, "primary")
            config.save(self.base / db.profiles.REGISTRY, {db.profiles.IDS[0]: dict(rail, rail="wgclt5")})
            with self.assertRaises(ValueError):
                db._validate_slot(self.base, "primary")

    def test_inactive_import_avoids_inventory_and_repeated_state_writes(self):
        self.imported()
        manager = agent.Controller(self.base, self.run)
        with (
            patch.object(db, "inventory", side_effect=AssertionError),
            patch.object(config, "save", wraps=config.save) as save,
        ):
            for now in range(19):
                manager.step(now)
            self.assertEqual(save.call_count, 2)
            self.assertEqual(db.runtime_state(self.run)["groups"], {})
            (self.base / db.FILE).unlink()
            manager.step(20)
            self.assertFalse((self.run / db.LIVE).exists())

    def test_slow_standby_does_not_starve_next_candidate(self):
        state = self.imported()
        group = state["groups"]["42-wg1"]
        group.update(interval=15, strategy="priority", enabled=True)
        attempts = []

        def fail(base, runtime, item, group, wan, standby=False):
            attempts.append(item["id"])
            raise RuntimeError

        active = agent.Active(
            self.base, self.run, group, db.records(state), "eth2", collections.deque(), worker=fail
        )
        for now in (1, 22, 43, 64):
            active._alternatives(now)
        self.assertEqual(attempts, group["order"][1:] * 2)

    def test_bridge_never_exposes_prior_server(self):
        state = self.imported()
        group = state["groups"]["42-wg1"]
        group.update(enabled=True, tun="primary", bridge=engine.ephemeral())
        config.save(self.base / db.FILE, state)
        cfg = config.read(self.base / "config.json")
        rendered = config.render(cfg, ["203.0.113.8"])
        self.assertEqual(db.override(self.base, "primary", rendered, cfg), "42-wg1")
        self.assertEqual(rendered["vlmain"]["outbounds"][0]["protocol"], "socks")
        self.assertNotIn(USER, json.dumps(rendered))
        self.assertEqual((self.base / "config.json").read_bytes(), self.legacy)
        state["groups"]["42-wg1"]["bridge"] = None
        config.save(self.base / db.FILE, state)
        self.assertEqual(db.override(self.base, "primary", rendered, cfg), "blocked")
        self.assertEqual(rendered["vlmain"]["outbounds"][0]["protocol"], "blackhole")
