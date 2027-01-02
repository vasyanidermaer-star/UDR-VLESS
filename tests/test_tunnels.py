"""Flat tunnel workflow. Only temporary state and synthetic endpoints, no external traffic."""

import base64
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from test_connections import (
    AUTH,
    AWG,
    CONF,
    NET,
    SERVER,
    URI,
    VLESS,
    fixtures,
    packed,
    secure,
)

from vless import chain, config, links, nexus, pbr
from vless import connection_engine as engine
from vless import connections as db
from vless import tunnel_api as api
from vless import tunnel_library as library
from vless import tunnel_link as link
from vless import tunnel_switch as switch

IP = "11.13.14.15"
VIA = dict(rail="wgclt4", table=180, mark="0x2800/0xff00", wan="eth2")
INITIAL = dict(
    VIA,
    single=True,
    main=VLESS.replace(SERVER, IP) + "#Original",
    backup="",
    ips=[IP],
    preferred="auto",
    mtu=1400,
    recover=120,
)
HY2 = URI.replace(SERVER, IP)
PASSWORD = "temporary-password"


def uploads(rows):
    return [dict(name=name, data=base64.b64encode(data).decode()) for name, data in rows]


class Tunnels(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.path = self.base / "config.json"
        config.save(self.path, INITIAL)
        self.rt = self.base / "run"
        self.rt.mkdir()
        self.secret = secrets.token_urlsafe(32)
        self.verify = Mock()
        self.network = Mock(return_value=dict(ok=True, stage="tun", ms=10))
        for obj, func, result in [
            (db, "inventory", NET),
            (pbr, "detect", VIA),
            (pbr, "require_dedicated", None),
            (config, "check", None),
            (engine, "capabilities", {k: dict(available=True) for k in link.KINDS}),
        ]:
            mock = patch.object(obj, func, return_value=result)
            mock.start()
            self.addCleanup(mock.stop)

    def call(self, operation="status", expected=200, owner="admin", **body):
        status, response = api.request(
            operation,
            body,
            self.base,
            owner,
            lambda password: password == PASSWORD,
            runtime=self.rt,
            network=self.network,
            verify=self.verify,
        )
        self.assertEqual(status, expected, (operation, response.get("error")))
        secure(self, response)
        self.assertNotIn(self.secret, json.dumps(response))
        return response

    def add(self, data=HY2, kind="hysteria2", label="Fast", name="add.txt"):
        draft = self.call("preview", files=uploads([(name, data.encode())]), kind=kind, label=label)
        result = self.call("save", token=draft["token"])
        self.assertEqual(result["added"], draft["added"])
        return draft["items"][0]["id"]

    def review(self, **choices):
        params = dict(rev=self.call()["rev"], choices=choices)
        info = self.call("plan", **params)
        return info, dict(params, stamp=info["stamp"], review=info["review"], ack=True, password=PASSWORD)

    def assign(self, **choices):
        info, args = self.review(**choices)
        trial = self.call("apply", **args)["trial"]
        self.assertIn(trial["remaining"], (119, 120))
        self.assertFalse(trial["ready"])
        self.assertEqual(trial["roles"], info["required"])
        return trial["id"]

    def proof(self, **changes):
        cfg = config.read(self.path, {})
        names = chain.names("primary", cfg)
        state = dict(
            stamp=time.monotonic(),
            generation=self.path.stat().st_mtime_ns,
            active=names[0],
            pbr_ok=True,
            kill_switch=True,
            pids={n: 123 for n in names},
            latency={n: 15 for n in names},
        )
        config.save(self.rt / "state.json", dict(state, **changes))

    def test_existing_native_extension_roundtrips_with_its_original_renderer(self):
        tagged = INITIAL["main"].replace("#Original", "&provider-extension=1#Original")
        original = dict(INITIAL, main=tagged)
        config.save(self.path, original)
        uid = self.add()
        state = self.call()
        self.assertIn("native_vless", state["items"][0]["warnings"])
        self.assertTrue(state["items"][0]["available"])
        native = state["roles"]["main"]
        self.proof()
        with patch("vless.monitor.probe_result", return_value=(10, [])):
            self.assertTrue(library.probe(self.base, self.rt, dict(id=native, rev=state["rev"]))["ok"])
        trial = self.assign(main=uid)
        self.proof()
        self.assertTrue(self.call("confirm", id=trial)["confirmed"])
        self.assign(main=native)
        self.assertEqual(config.read(self.path, {})["main"], tagged)
        self.assertEqual(self.call()["roles"]["main"], native)

    def test_existing_groups_plus_native_and_hidden_direct(self):
        draft = db.preview(self.base, packed(fixtures()))
        db.finish(self.base, "cli", draft["token"], True)
        before = (self.base / db.FILE).read_bytes()
        inventory = self.call()
        self.assertEqual(len(inventory["items"]), 15)
        self.assertEqual(len(inventory["roles"]), 1)
        self.assertFalse(inventory["attached"])
        self.assertEqual(inventory["items"][0]["role"], "main")
        self.assertEqual(inventory["items"][0]["name"], "Original")
        self.assertEqual(sum(r["pinned"] for r in inventory["items"]), 5)
        self.assertFalse(any(i["type"] == "direct" or i["removable"] for i in inventory["items"]))
        self.assertEqual(before, (self.base / db.FILE).read_bytes())
        self.assertEqual(config.read(self.path, {}), INITIAL)
        with patch.object(config, "resolve", return_value="12.13.14.15"):
            uid = inventory["items"][1]["id"]
            self.assign(backup=uid)
            self.assertEqual(self.call()["roles"]["backup"], uid)
            self.assertFalse(any(g["enabled"] for g in db.get(self.base)["groups"].values()))
            self.assertEqual(before, (self.base / db.FILE).read_bytes())

    def test_inactive_transport_referenced_by_history_cannot_be_deleted(self):
        uid = self.add()
        original = self.call()["roles"]["main"]
        for chosen in (uid, original):
            trial = self.assign(main=chosen)
            self.proof()
            self.call("confirm", id=trial)
        state = self.call()
        item = next(i for i in state["items"] if i["id"] == uid)
        self.assertTrue(item["retained"])
        self.assertFalse(item["removable"])
        self.call("remove", 409, id=uid, rev=state["rev"], password=PASSWORD)

    def test_data_entry_no_groups_no_bindings_cancel_replay(self):
        files = uploads(packed(fixtures()))
        info = self.call("preview", files=files, kind="", label="")
        self.assertEqual(info["added"], 14)
        self.call("save", 409, owner="someone", token=info["token"])
        self.call("cancel", token=info["token"])
        self.assertFalse((self.base / db.FILE).exists())
        self.call("save", 409, token=info["token"])
        self.call("preview", 400, files=files, kind="wireguard", label="")
        self.call("preview", 400, files=files, kind="", label="ambiguous")
        for count in (14, 0):
            info = self.call("preview", files=files, kind="", label="")
            self.assertEqual(info["added"], count)
            self.call("save", token=info["token"])
            self.assertEqual(len(self.call()["items"]), 15)
            self.assertEqual(db.get(self.base)["groups"], {})
            self.assertEqual(db.view(self.base, self.rt)["items"], [])
        info = db.preview(self.base, packed(fixtures()))
        db.finish(self.base, "cli", info["token"], True)
        self.assertEqual(len(db.view(self.base, self.rt)["items"]), 14)
        self.assertEqual(len(self.call()["items"]), 15)

    def test_rename_delete_and_stale_tabs(self):
        uid = self.add()
        old = dict(id=uid, rev=self.call()["rev"])
        self.call("rename", 400, **old, label=VLESS)
        self.call("rename", **old, label="Wired 2")
        self.call("rename", 409, **old, label="Old")
        new = dict(id=uid, rev=self.call()["rev"])
        self.assertEqual(self.call()["items"][1]["name"], "Wired 2")
        self.call("remove", 403, **new, password="")
        self.call("remove", **new, password=PASSWORD)
        self.assertEqual(len(self.call()["items"]), 1)
        role = self.call()["roles"]["main"]
        self.call("rename", id=role, rev=self.call()["rev"], label="Old VLESS")
        self.assertEqual(self.call()["items"][0]["name"], "Old VLESS")
        self.call("remove", 409, id=role, rev=self.call()["rev"], password=PASSWORD)
        self.assertEqual(config.read(self.path, {}), INITIAL)

    def test_review_bound_to_credentials_owner_revision_and_plan(self):
        first = self.add()
        other = self.add(AWG.replace(SERVER, IP), "amneziawg", "Mobile", "lab.conf")
        _, payload = self.review(main=first)
        self.call("apply", 403, **dict(payload, password="wrong"))
        self.call("apply", 409, owner="other", **payload)
        self.call("apply", 409, **dict(payload, choices=dict(main=other)))
        self.call("apply", 409, **dict(payload, ack=False))
        self.network.return_value = {"ok": False}
        self.call("apply", 503, **payload)
        self.assertIsNone(self.call()["trial"])
        self.network.return_value = {"ok": True}
        self.call("apply", 409, **dict(payload, stamp=payload["stamp"] - 500))
        with patch.object(pbr, "detect", return_value=dict(VIA, table=382)):
            self.call("apply", 400, **payload)
        self.call("rename", id=first, rev=payload["rev"], label="Changed")
        self.call("apply", 409, **payload)
        self.assertEqual(config.read(self.path, {}), INITIAL)
        self.assertIsNone(self.call()["trial"])

    def test_replace_undo_and_automatic_timeout_after_restart(self):
        uid = self.add()
        for how in ("revert", "boot", "clock"):
            trial = self.assign(main=uid)
            self.assertEqual(self.call()["roles"], {"main": uid})
            self.assertEqual(len(self.call()["items"]), 2)
            self.assertEqual(self.call()["items"][1]["name"], "Original")
            path = self.base / switch.FILE
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.call("confirm", 400, id=trial)
            self.call("revert", 409, id="0" * 32)
            self.call("plan", 409, choices=dict(main=uid), rev=self.call()["rev"])
            with self.assertRaises(ValueError):
                config.save(self.path, dict(INITIAL, mtu=1210))
            self.assertFalse(switch.watchdog(self.base))
            if how == "revert":
                self.assertFalse(self.call("revert", id=trial)["confirmed"])
            else:
                pending = switch.pending(self.base)
                if how == "clock":
                    pending["created"] -= 125
                else:
                    pending["boot"] = "another"
                config.save(path, pending)
                self.assertTrue(switch.watchdog(self.base))
            self.assertFalse(path.exists())
            self.assertEqual(config.read(self.path, {}), INITIAL)
            self.assertFalse(switch.watchdog(self.base))

    def test_make_backup_proof_and_swap_retains_devices(self):
        uid = self.add()
        main = self.call()["roles"]["main"]
        self.call("plan", 400, rev=self.call()["rev"], choices=dict(backup=main))
        info, _ = self.review(backup=uid)
        self.assertIn("same_ip", info["warnings"])
        trial = self.assign(backup=uid)
        cfg = config.read(self.path, {})
        self.assertTrue(cfg["same_ip"])
        self.assertEqual(cfg["main"], INITIAL["main"])
        self.assertTrue(link.is_link(cfg["backup"]))
        self.assertNotIn(AUTH, json.dumps(cfg))
        names = chain.names("primary", cfg)
        rendered = chain.render(cfg, cfg["ips"], names)
        self.assertIn("transport", rendered[names[1]])
        catalog = chain.catalog(self.base)["primary"]["channels"]
        self.assertEqual(catalog["backup"]["type"], "Hysteria 2")
        self.assertEqual(set(catalog["backup"]), {"host", "port", "type", "reserved", "id"})
        self.assertNotIn(AUTH, json.dumps(catalog))
        self.assertNotIn("udr-tunnel:", json.dumps(catalog))
        for expected, fail in (
            ("route", dict(pbr_ok=False)),
            ("guard", dict(kill_switch=False)),
            ("probe_main", dict(latency={names[1]: 3})),
            ("probe_backup", dict(latency={names[0]: 3})),
            ("start_backup", dict(pids={names[0]: 100})),
            ("start_main", dict(pids={names[1]: 101})),
            ("refresh", dict(generation=0)),
            ("inactive", dict(active=None)),
            ("busy", dict(wan_until=20)),
        ):
            self.proof(**fail)
            check = self.call()["trial"]
            self.assertFalse(check["ready"])
            self.assertEqual(check["waiting"], expected)
            self.call("confirm", 400, id=trial)
        for fail in (
            dict(generation=0),
            dict(pbr_ok=False),
            dict(kill_switch=False),
            dict(active=""),
            dict(active="unknown"),
            dict(latency={names[1]: 5}),
            dict(latency={names[0]: 5}),
            dict(stamp=time.monotonic() - 60),
            dict(wan_until=100),
        ):
            self.proof(**fail)
            self.assertFalse(self.call()["trial"]["ready"])
            self.call("confirm", 400, id=trial)
        self.proof()
        self.assertTrue(self.call()["trial"]["ready"])
        self.assertIsNone(self.call()["trial"]["waiting"])
        self.assertTrue(self.call("confirm", id=trial)["confirmed"])
        self.assertIsNone(self.call()["trial"])
        self.call("plan", 400, rev=self.call()["rev"], choices=dict(main=main))
        for role, target in (("backup", main), ("backup", uid), ("main", uid)):
            self.assertIn("swap", self.review(**{role: target})[0]["warnings"])
            trial = self.assign(**{role: target})
            cfg = config.read(self.path, {})
            self.assertEqual(self.call()["roles"][role], target)
            self.assertIn(INITIAL["main"], [cfg["main"], cfg["backup"]])
            self.assertEqual(chain.render(cfg, cfg["ips"], chain.names("primary", cfg)), rendered)
            self.proof()
            self.assertTrue(self.call("confirm", id=trial)["confirmed"])

    def test_mixed_pair_new_native_and_saved_without_prior_config(self):
        config.save(self.path, VIA)
        uid = self.add()
        self.assertEqual(len(self.call()["items"]), 1)
        self.assertEqual(self.call()["roles"], {})
        self.call("plan", 400, choices=dict(backup=uid), rev=self.call()["rev"])
        trial = self.assign(backup=uid, main=dict(native=INITIAL["main"]))
        self.assertEqual(self.call()["roles"]["backup"], uid)
        self.call("revert", id=trial)
        self.assertEqual(config.read(self.path, {}), VIA)
        trial = self.assign(main=uid)
        self.assertEqual(self.call()["roles"], dict(main=uid))
        self.assertTrue(config.read(self.path, {})["single"])
        self.call("revert", id=trial)

    def test_routing_pair_accepts_roles_and_specific_non_vless_exits(self):
        from vless import routeconfig
        backup = self.add()
        main = self.add(AWG.replace(SERVER, IP), "amneziawg", "Router", "lab.conf")
        trial = self.assign(main=main, backup=backup)
        self.proof()
        self.assertTrue(self.call("confirm", id=trial)["confirmed"])
        before = config.read(self.path)
        nodes = chain.catalog(self.base)["primary"]["channels"]
        self.assertEqual([nodes[k]["type"] for k in ("main", "backup")], ["AmneziaWG", "Hysteria 2"])
        routes = routeconfig.normalize(dict(assignments=[
            dict(kind="domain", value="wan.example.net", target="wan"),
            dict(kind="country", value="de", target="role:primary:wgclt4:backup"),
            dict(kind="vpn", value="10.9.0.0/24@vti64", target="channel:primary:wgclt4"),
            *[dict(kind="domain", value=k+".example.org", target="vless:primary:wgclt4:"+nodes[k]["id"])
              for k in ("main", "backup")]]))
        with patch("shutil.which", return_value="/sbin/ipset"):
            self.assertEqual(config.update_routing(routes, self.base, expected=config.policy_etag(before)), routes)
        self.assertEqual(config.read(self.path), dict(before, routing=routes))
        self.assertEqual(chain.catalog(self.base)["primary"]["channels"], nodes)

    def test_all_types_have_both_roles_and_credential_free_replies(self):
        spec = dict(protocol="nexus", host=IP, port=8843, sni="edge.example", token=self.secret, ca="")
        for kind, name, raw in [
            ("hysteria2", "sample.txt", HY2),
            ("wireguard", "sample.conf", CONF.replace(SERVER, IP)),
            ("amneziawg", "another.conf", AWG.replace(SERVER, IP).replace("12100", "12101")),
            ("vless", "sample.txt", INITIAL["main"].replace("20000", "20001")),
            ("nexus", "sample.json", json.dumps(spec)),
            *[(k, "sample.txt", f"{k}://temporary-password:demo@{IP}:12800") for k in ("socks5", "http", "https")],
        ]:
            with self.subTest(kind=kind):
                uid = self.add(raw, kind, kind, name)
                for role in config.ROLES:
                    trial = self.assign(**{role: uid})
                    self.assertEqual(self.call()["roles"][role], uid)
                    self.call("revert", id=trial)
        self.assertEqual(self.verify.call_count, 2)

    def test_duplicate_keys_and_invalid_or_tampered_local_reference(self):
        one = self.add(CONF.replace(SERVER, IP), "wireguard", "VPN", "vpn.conf")
        two = self.add(AWG.replace(SERVER, IP).replace("12100", "12101"), "amneziawg", "VPN2", "vpn2.conf")
        error = self.call("plan", 400, rev=self.call()["rev"], choices=dict(main=one, backup=two))
        self.assertEqual(error["error"], link.DUP_KEY)
        records = db.records(db.get(self.base))
        ref = link.to_link(records[one])
        self.assertEqual(links.parse_channel(ref)["host"], IP)
        with self.assertRaises(ValueError):
            nexus.input_link(ref)
        with self.assertRaises(ValueError):
            link.parse(ref + "=")
        with self.assertRaises(ValueError):
            link.address("127.0.0.1")
        records[one]["port"] += 1
        with self.assertRaises(ValueError):
            link.fetch(ref, records)
        self.call("plan", 400, choices=dict(main=one, backup=dict(native=ref)), rev=self.call()["rev"])
        self.assign(main=one)
        with self.assertRaisesRegex(ValueError, "WireGuard"):
            link.validate_usage(self.base, db.get(self.base), candidate=records[two])

    def test_probe_only_by_local_id_stops_worker_and_limits_repetition(self):
        uid = self.add()
        body = dict(id=uid, rev=self.call()["rev"])
        self.call("probe", 400, **body, uri=HY2)
        self.call("probe", 400, **dict(body, id=AUTH))
        self.assertFalse(self.network.called)
        self.call("probe", **body)
        self.network.assert_called_once_with("verify-tunnel", body)
        original = self.path.read_bytes()
        with patch.object(engine, "Worker") as worker:
            worker.return_value.status = dict(ok=True, ms=19, exit=IP, stages=dict(ip="ok"), secret=AUTH)
            result = library.probe(self.base, self.rt, body)
            self.assertTrue(worker.call_args.kwargs["standby"])
            worker.return_value.close.assert_called_once()
            self.assertEqual(result["ms"], 19)
            secure(self, result)
            self.assertEqual(self.call()["items"][1]["check"], result)
            with self.assertRaisesRegex(ValueError, "Подождите"):
                library.probe(self.base, self.rt, body)
        self.proof()
        with patch("vless.monitor.probe_result", return_value=(27, "ok")) as running:
            self.assertEqual(
                library.probe(self.base, self.rt, dict(body, id=self.call()["roles"]["main"]))["ms"], 27
            )
            running.assert_called_once_with("vlmain")
        self.assertEqual(original, self.path.read_bytes())
        self.assertEqual(db.get(self.base)["groups"], {})
