"""Local multi-transport catalog, distinct from legacy routes and system interfaces."""

import base64
import copy
import functools
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import socket
import subprocess
import time
from pathlib import Path

from . import (
    adapters,
    config,
    connection_policy,
    core,
    guard_policy,
    pbr,
    profiles,
    wan,
    web_sessions,
)
from . import connection_engine as engine
from . import connection_import as reader

FILE = "connections.json"
DRAFT = "connections-preview.json"
LIVE = "connections-state.json"
COMMAND = "connections-check.json"
LOCK = ".connections.lock"
BAD = "Проверьте параметры группы и портов."
STALE = "Настройки изменились. Обновите список подключений."
CONFLICT = "Порт занят, зарезервирован или назначен дважды."
NO_LAN = "Выберите частный адрес интерфейса LAN."
DUP_KEY = "Этот закрытый ключ уже используется. Остановите другое подключение."
TRIAL = "Подтвердите или отмените текущее изменение."
TIMEOUT = 120
METHODS = ("manual", "priority", "latency", "stable")
RANK = ("hysteria2", "amneziawg", "wireguard", "vless", "socks5", "https", "http", "direct", "nexus")
LAN_NETS = tuple(ipaddress.ip_network(v) for v in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
DEFAULT_DNS = {
    "mode": "cloudflare",
    "family": "auto",
    "address": "1.1.1.1",
    "fallback": "",
    "cache": 60,
    "split": [],
}
DIRECT = dict(
    adapters.record("direct", "", 0, {}),
    id="direct",
    sources=[],
    device="",
    direction="WAN",
    name="Direct WAN",
    group="direct-wan",
)
DIRECT.pop("remark")
MAX_DB = 6 * 1024 * 1024
IFACE = re.compile(r"(?:eth|bond|en|ppp|wwan|usb|wan)[a-zA-Z0-9._-]{1,11}")
BRIDGE = re.compile(r"(?:br|vlan|lan|switch)[a-zA-Z0-9._-]{0,10}")
SENSITIVE = {"password", "bridge", "config", "local", "user_secret", "uapi"}


def require(ok, message=BAD):
    if not ok:
        raise ValueError(message)


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip()


def new():
    return dict(schema=1, rev="empty", items=[], groups={}, previous=None, trial=None)


def group_rows(rows):
    grouped = {}
    for item in rows:
        grouped.setdefault(item["group"], []).append(item)
    return grouped


def records(db):
    return {i["id"]: i for i in [*db["items"], DIRECT]}


def get(base):
    state = config.read_settings(base / FILE, limit=MAX_DB, default=None, error=BAD)
    if state is None:
        return new()
    require(
        state.get("schema") == 1
        and isinstance(state.get("items"), list)
        and len(state["items"]) <= reader.MAX_RECORDS
        and isinstance(state.get("groups"), dict)
    )
    require(len(records(state)) == len(state["items"]) + 1)
    return state


def _write(base, db):
    db["rev"] = secrets.token_hex(16)
    require(len(json.dumps(db, ensure_ascii=False, indent=2).encode()) <= MAX_DB)
    config.save(base / FILE, db)


def _group(gid, items):
    first = items[0]
    preferred = sorted(
        items, key=lambda row: (bool(row["blocked"]), "conflict" in row["warnings"], RANK.index(row["type"]))
    )
    return dict(
        id=gid,
        title=first["direction"],
        device=first["device"],
        direction=first["direction"],
        country="",
        expected="",
        enabled=False,
        order=[row["id"] for row in preferred],
        selected=preferred[0]["id"],
        strategy="manual",
        interval=0,
        wan="auto",
        ports=[],
        dns=copy.deepcopy(DEFAULT_DNS),
        tun="",
        bridge=None,
        rules=[],
        nexus_auto=False,
        nexus_verified=None,
    )


def merged(db, items, *, flat=False):
    out = copy.deepcopy(db)
    out["items"], added = reader.merge(out["items"], items)
    if not flat:
        # A later explicit group import may adopt a previously standalone entry.
        promoted = {adapters.identity(row): row for row in items}
        for row in out["items"]:
            if row.get("tunnel_only"):
                new_row = promoted.get(adapters.identity(row))
                if new_row:
                    row.pop("tunnel_only")
                    for field in ("group", "direction", "device"):
                        row[field] = new_row[field]
    require("direct-wan" not in group_rows(out["items"]), BAD)
    if flat:
        return out, added
    grouped = group_rows([*(i for i in out["items"] if not i.get("tunnel_only")), DIRECT])
    for key, rows in grouped.items():
        group = out["groups"].setdefault(key, _group(key, rows))
        # Never change an existing selection or expand an enabled failover chain.
        if not group["enabled"]:
            for row in rows:
                if row["id"] not in group["order"]:
                    group["order"].append(row["id"])
    return out, added


def _owner(key):
    return hashlib.sha256(key.encode()).hexdigest()


def preview(base, files, key="cli", *, persist=True, flat=False, kind="", label=""):
    path = engine.binary(base) if engine.ready(base) else None
    rows, summary = reader.read(files, path)
    if flat:
        from . import tunnel_link

        require(isinstance(kind, str) and (not kind or kind in tunnel_link.KINDS))
        require(
            all(r["type"] in tunnel_link.KINDS and (not kind or r["type"] == kind) for r in rows),
            "Формат данных не соответствует выбранному типу туннеля.",
        )
        require(isinstance(label, str))
        label = label.strip()
        if label:
            require(
                len(rows) == 1 and reader._safe(label, ""),
                "Для одного туннеля укажите короткое название без ссылок и ключей.",
            )
            rows[0]["name"] = label
        for row in rows:
            row["tunnel_only"] = True
            row["group"] = ""
            if row["direction"] == row["name"] or row["direction"] == "tunnel":
                row["direction"] = ""
            if not label and row["name"] == "tunnel" and row["sources"] == ["tunnel.txt"]:
                row["name"] = row["server"] or row["type"]
    with core._lock(base / LOCK):
        current = get(base)
        require(not current["trial"], TRIAL)
        db, added = merged(current, rows, flat=flat)
        updated = {adapters.identity(row) for row in rows}
        visible = [adapters.summary(r) for r in db["items"] if adapters.identity(r) in updated]
        info = dict(summary=summary, items=visible, added=added, token=secrets.token_hex(20), rev=current["rev"])
        if persist:
            draft = dict(owner=_owner(key), boot=boot(), created=time.monotonic(), info=info, rows=rows)
            if flat:
                draft["flat"] = True
            require(len(json.dumps(draft, indent=2, ensure_ascii=False).encode()) <= MAX_DB)
            config.save(base / DRAFT, draft)
        return info


def finish(base, key, token, apply):
    with core._lock(base / "install.lock", False), core._lock(base / LOCK):
        draft = config.read_settings(base / DRAFT, limit=MAX_DB, default=None, error=STALE)
        require(
            draft
            and isinstance(token, str)
            and hmac.compare_digest(token, draft["info"]["token"])
            and hmac.compare_digest(draft["owner"], _owner(key)),
            STALE,
        )
        if not apply:
            (base / DRAFT).unlink(missing_ok=True)
            return {"cancelled": True}
        require(draft["boot"] == boot() and config.request_current(draft["created"], time.monotonic(), 900), STALE)
        current = get(base)
        require(not current["trial"] and current["rev"] == draft["info"]["rev"], STALE)
        db, added = merged(current, draft["rows"], flat=draft.get("flat", False))
        if db != current:
            _write(base, db)
        (base / DRAFT).unlink(missing_ok=True)
        return dict(added=added, summary=draft["info"]["summary"])


def inputs(entries):
    require(isinstance(entries, list) and 0 < len(entries) <= reader.MAX_FILES)
    files = []
    for row in entries:
        require(isinstance(row, dict) and set(row) == {"name", "data"} and isinstance(row["data"], str))
        try:
            files.append((row["name"], base64.b64decode(row["data"], validate=True)))
        except ValueError:
            raise ValueError(reader.BAD_FORMAT) from None
    return files


def _ip(*args):
    return json.loads(subprocess.check_output(["ip", "-j", "-4", *args], stderr=subprocess.DEVNULL, timeout=4))


def inventory(base):
    primary = config.read(base / "config.json", {}).get("wan", "")
    bind = config.read(base / "web.json", {}).get("bind", "")
    lans = []
    wans = []
    try:
        routes = _ip("route", "show", "table", "all", "default")
        routed = {
            r.get("dev")
            for r in routes
            if r.get("dst") in ("default", "0.0.0.0/0")
            and r.get("type", "unicast") == "unicast"
            and "linkdown" not in r.get("flags", [])
        }
        for row in _ip("addr", "show"):
            nic = row["ifname"]
            if (
                not engine.IFACE.fullmatch(nic)
                or "UP" not in row["flags"]
                or "NO-CARRIER" in row["flags"]
                or row.get("operstate") in ("DOWN", "LOWERLAYERDOWN")
            ):
                continue
            if nic in routed and (nic == primary or IFACE.fullmatch(nic)):
                wans.append(nic)
                continue
            if nic in routed or nic == primary or IFACE.fullmatch(nic):
                continue
            for ent in row.get("addr_info", []):
                if ent.get("family") != "inet" or ent.get("scope") != "global":
                    continue
                addr = ipaddress.ip_interface(ent["local"] + "/" + str(ent["prefixlen"]))
                if not any(addr.network.subnet_of(lan) for lan in LAN_NETS):
                    continue
                if BRIDGE.fullmatch(nic) or str(addr.ip) == bind:
                    lans.append(dict(device=nic, host=str(addr.ip), network=str(addr.network)))
    except (ValueError, KeyError, OSError, subprocess.SubprocessError):
        return dict(wan="", wans=[], lans=[])
    wans.sort(key=lambda name: name != primary)
    return dict(
        wan=primary if primary in wans else (wans[0] if wans else ""),
        wans=wans,
        lans=sorted(lans, key=lambda row: row["host"] != bind),
    )


def _clean_dns(dns):
    require(isinstance(dns, dict) and not set(dns) - set(DEFAULT_DNS))
    d = dict(DEFAULT_DNS, **dns)
    modes = ("udp", "tcp", "cloudflare", "google", "dot", "quad9", "system", "remote")
    require(
        d["mode"] in modes
        and d["fallback"] in ("", "cloudflare", "google", "quad9", "dot", "tcp", "udp")
        and d["family"] in ("auto", "v4", "v6", "prefer4", "prefer6")
        and type(d["cache"]) is int
        and 0 <= d["cache"] <= 600
        and isinstance(d["split"], list)
        and len(d["split"]) <= 24
    )
    for row in [d, *d["split"]]:
        if row is not d:
            require(
                isinstance(row, dict)
                and set(row) == {"mode", "address", "zone"}
                and row["mode"] in modes[:-1]
                and adapters.host(row["zone"]) == row["zone"]
            )
        require(
            isinstance(row["address"], str)
            and len(row["address"]) <= 45
            and (not row["address"] or ipaddress.ip_address(row["address"]).is_global)
        )
    return d


def _port(raw, previous, net):
    require(
        isinstance(raw, dict)
        and not set(raw)
        - {"host", "device", "allow", "port", "mode", "udp", "user", "password", "protected", "keep"}
    )
    bind = next((x for x in net["lans"] if x["host"] == raw.get("host")), None)
    require(bind and bind["device"] not in net["wans"], NO_LAN)
    port = adapters.number(raw["port"], 1024)
    require(port not in (4443, 8443, 8080, 8843, 8880), CONFLICT)
    mode = raw.get("mode", "socks5")
    udp = raw.get("udp", mode != "http")
    require(mode in ("socks5", "http", "mixed") and type(udp) is bool and not (udp and mode == "http"))
    allow = raw.get("allow", [])
    require(type(allow) is list and 1 <= len(allow) <= 32)
    nets = []
    for n in allow:
        subnet = ipaddress.IPv4Network(n)
        require(subnet.subnet_of(ipaddress.IPv4Network(bind["network"])), NO_LAN)
        nets.append(str(subnet))
    user = raw.get("user", "")
    password = raw.get("password", "")
    if raw.get("keep") is True:
        old = next(
            (
                row
                for row in previous
                if row["host"] == bind["host"] and row["port"] == port and row["user"] == user
            ),
            None,
        )
        require(old is not None, STALE)
        password = old["password"]
    require(isinstance(user, str) and isinstance(password, str) and bool(user) == bool(password))
    if user:
        require(
            len(user.encode()) <= 128
            and ":" not in user
            and user.isprintable()
            and 12 <= len(password.encode()) <= 255
            and password.isprintable()
        )
    return dict(
        host=bind["host"],
        device=bind["device"],
        allow=sorted(set(nets)),
        port=port,
        mode=mode,
        udp=udp,
        user=user,
        password=password,
    )


def _public_group(group):
    clean = {k: v for k, v in group.items() if k not in SENSITIVE and k != "ports"}
    clean["ports"] = [
        {**{k: v for k, v in p.items() if k != "password"}, "protected": bool(p["password"])}
        for p in group["ports"]
    ]
    return clean


def _available(host, port):
    try:
        with socket.socket() as sock:
            sock.bind((host, port))
    except OSError:
        raise ValueError(CONFLICT) from None


def _slot(base, slot):
    if slot == "primary":
        rail = config.read(base / "config.json", {})
    else:
        require(slot in profiles.IDS)
        rail = profiles.read_registry(base).get(slot, {})
        require(rail.get("enabled"))
    require(
        rail.get("single")
        and rail.get("main")
        and not rail.get("backup")
        and not rail.get("standbys")
        and not rail.get("shared")
        and slot not in wan.records(base)
        and slot not in guard_policy.records(base),
        "Для TUN нужен один действующий канал PBR без аварийного WAN и общих каналов.",
    )
    return rail


def _validate_slot(base, slot):
    """Recheck the live UniFi binding before switching or confirming an existing rail."""
    rail = _slot(base, slot)
    try:
        expected = pbr._validate(rail)
        detected = pbr.detect(expected["rail"])
        require(all(detected[k] == expected[k] for k in ("table", "rail", "mark")))
        pbr.require_dedicated(expected)
        registry = dict(profiles.read_registry(base))
        if slot != "primary":
            registry["primary"] = config.read(base / "config.json", {})
        profiles.require_available(expected, registry, except_id=slot)
    except (RuntimeError, ValueError, OSError, TypeError, KeyError, subprocess.SubprocessError):
        raise ValueError("Проверьте таблицу и метку выбранного профиля UniFi PBR.") from None


def _check_activation(base, db, net, *, binds=None):
    from . import tunnel_link

    tunnel_link.validate_usage(base, db)
    seen = set()
    ports = set()
    slots = set()
    priorities = set()
    items = records(db)
    nonempty = 0
    for group in db["groups"].values():
        if not group["enabled"]:
            continue
        nonempty += 1
        require(nonempty <= 10, "Одновременно разрешено до 10 групп.")
        require(group["wan"] == "auto" and net["wan"] or group["wan"] in net["wans"], "Проверьте интерфейс WAN.")
        require(group["bridge"] and group["bridge"]["port"] >= 1024)
        for port in group["ports"] + [engine.bridge_port(group["bridge"])]:
            pair = port["host"], port["port"]
            require(pair not in ports, CONFLICT)
            ports.add(pair)
            if binds is not None and pair not in binds:
                _available(*pair)
        slot = group["tun"]
        rows = connection_policy.normalize(group.get("rules", []), net)
        require(not rows or slot, connection_policy.BAD)
        for rule in rows:
            require(rule["priority"] not in priorities, connection_policy.CLASH)
            priorities.add(rule["priority"])
        require(len(priorities) <= 64, connection_policy.BAD)
        if slot:
            require(slot not in slots, CONFLICT)
            _validate_slot(base, slot)
            slots.add(slot)
        automatic = group["strategy"] != "manual"
        if automatic:
            require(group["interval"] > 0 and len(group["order"]) > 1 and group["selected"] == group["order"][0])
        for uid in group["order"] if automatic else [group["selected"]]:
            row = items[uid]
            require(row["group"] == group["id"] and not row["blocked"])
            if row["type"] == "nexus":
                require(engine.ready(base, "nexus"), engine.MISSING)
            if automatic:
                require(
                    row["type"] != "direct" and "conflict" not in row["warnings"],
                    "Автовыбор не включает Direct и конфликтующие учётные записи.",
                )
                if row["type"] == "nexus":
                    require(
                        group.get("nexus_auto") is True and group.get("nexus_verified") == uid,
                        "Для резерва Nexus нужны успешная ручная проверка и отдельное разрешение.",
                    )
            if row["type"] in ("amneziawg", "wireguard"):
                key = row["config"]["interface"]["privatekey"]
                require(key not in seen, DUP_KEY)
                seen.add(key)
            if row["type"] in ("http", "https") or row["config"].get("disableUDP"):
                require(not slot and not any(p["udp"] for p in group["ports"]), "Выход не поддерживает UDP.")
            if slot:
                require(row["type"] not in ("nexus", "direct"))
            if row["type"] in ("wireguard", "amneziawg", "nexus", "direct"):
                require(group["dns"]["mode"] != "remote")
            if group["dns"]["mode"] == "system":
                require(row["type"] == "direct")
    require(len(ports) <= 64)


def _assigned(groups):
    return {
        (p["host"], p["port"])
        for g in groups.values()
        if g["enabled"]
        for p in [*g["ports"], engine.bridge_port(g["bridge"])]
    }


def _change(base, db, net, key, updates):
    items = records(db)
    require(isinstance(key, str) and key in db["groups"])
    prev = db["groups"][key]
    keys = {
        "title",
        "country",
        "expected",
        "wan",
        "interval",
        "ports",
        "strategy",
        "selected",
        "order",
        "enabled",
        "dns",
        "tun",
        "nexus_auto",
        "rules",
    }
    require(isinstance(updates, dict) and set(updates) <= keys)
    g = dict(prev, **updates)
    require(
        all(isinstance(g[k], str) for k in ("title", "country", "expected", "wan", "strategy", "selected", "tun"))
    )
    require(adapters.text(g["title"], 70) and (not g["country"] or adapters.text(g["country"], 50)))
    if g["expected"]:
        g["expected"] = str(ipaddress.ip_address(g["expected"]))
    require(g["strategy"] in METHODS and type(g["interval"]) is int and g["interval"] in (0, 15, 30, 60, 300))
    require(type(g.get("nexus_auto", False)) is bool)
    if g["strategy"] == "manual":
        g["nexus_auto"] = False
    elif g.get("nexus_auto"):
        require(
            g.get("nexus_verified") and g["nexus_verified"] in g["order"],
            "Для резерва Nexus нужны успешная ручная проверка и отдельное разрешение.",
        )
    require(type(g["enabled"]) is bool and type(g["ports"]) is list and len(g["ports"]) <= 16)
    require(g["wan"] == "auto" or g["wan"] in net["wans"])
    require(
        isinstance(g["order"], list)
        and 1 <= len(g["order"]) <= 16
        and all(isinstance(uid, str) and uid in items and items[uid]["group"] == key for uid in g["order"])
        and len(set(g["order"])) == len(g["order"])
        and g["selected"] in g["order"]
    )
    require(g["tun"] in ("", "primary", *profiles.IDS))
    if "rules" in updates:
        g["rules"] = connection_policy.normalize(updates["rules"], net)
    if "ports" in updates:
        g["ports"] = [_port(raw, prev["ports"], net) for raw in updates["ports"]]
    require(len({(p["host"], p["port"]) for p in g["ports"]}) == len(g["ports"]), CONFLICT)
    if g["enabled"]:
        require(engine.ready(base), engine.MISSING)
        for port in g["ports"]:
            _port(port, prev["ports"], net)
        if not g["bridge"]:
            g["bridge"] = engine.ephemeral([p for _, p in _assigned(db["groups"])])
        require(g["ports"] or g["tun"] or g["interval"], "Назначьте порт, TUN или интервал проверки.")
    if not g["enabled"]:
        g["tun"] = ""
    g["dns"] = _clean_dns(g["dns"])
    groups = dict(db["groups"])
    groups[key] = g
    return groups


def _warnings(db, groups):
    items = records(db)
    notes = set()
    for key, g in groups.items():
        prev = db["groups"].get(key)
        if prev == g:
            continue
        if prev and prev["enabled"]:
            notes.add("disconnect")
        if g["enabled"]:
            if g["tun"]:
                notes.add("pbr")
                if g.get("rules"):
                    notes.add("ingress")
            if g.get("nexus_auto"):
                notes.add("nexus_auto")
            for uid in g["order"] if g["strategy"] != "manual" else [g["selected"]]:
                item = items[uid]
                notes.update(item["warnings"])
                if item["type"] == "direct":
                    notes.add("direct")
            if any(not p["password"] for p in g["ports"]):
                notes.add("unauthenticated")
    return sorted(notes)


def trial(base, key, updates, revision, *, execute=False, ack=False, undo=False, network=None):
    """The monitor owns the timeout. A Web UI disconnection cannot extend it."""
    net = network if network is not None else inventory(base)
    with core._lock(base / "install.lock", False), core._lock(base / LOCK):
        require(not (base / "tunnel-trial.json").exists(), TRIAL)
        require(not (base / ".config.lock").is_symlink())
        db = get(base)
        require(not db["trial"], TRIAL)
        require(db["rev"] == revision, STALE)
        if undo:
            require(db["previous"] is not None, "Нет сохранённого состояния для возврата.")
            groups = dict(db["groups"], **db["previous"])
        else:
            groups = _change(base, db, net, key, updates)
        changed = [gid for gid in groups if groups[gid] != db["groups"].get(gid)]
        require(changed, "Изменений нет.")
        _check_activation(base, dict(db, groups=groups), net, binds=_assigned(db["groups"]))
        notes = _warnings(db, groups)
        live = any(groups[k]["enabled"] or db["groups"][k]["enabled"] for k in changed)
        info = dict(
            before=[_public_group(db["groups"][k]) for k in changed],
            after=[_public_group(groups[k]) for k in changed],
            warnings=notes,
            timeout=TIMEOUT if live else 0,
        )
        if not execute:
            return info
        require(ack is True, "Подтвердите проверенный план.")
        prior = {k: db["groups"][k] for k in changed}
        now = time.monotonic()
        if live:
            db["trial"] = dict(boot=boot(), created=now, id=secrets.token_hex(16), restore=prior)
        else:
            db["previous"] = prior
        db["groups"] = groups
        _write(base, db)
        return dict(info, rev=db["rev"], trial=_trial_info(db))


def expired(plan, now=None):
    return bool(plan) and (
        plan.get("boot") != boot()
        or not config.request_current(plan.get("created"), time.monotonic() if now is None else now, TIMEOUT)
    )


def _trial_info(db):
    plan = db["trial"]
    if not plan:
        return None
    return dict(
        id=plan["id"],
        groups=list(plan["restore"]),
        seconds=max(0, int(plan["created"] + TIMEOUT - time.monotonic())) if not expired(plan) else 0,
    )


def _rollback(base, db):
    db["groups"].update(db["trial"]["restore"])
    db["trial"] = None
    _write(base, db)


def watchdog(base):
    with core._lock(base / LOCK):
        db = get(base)
        if expired(db["trial"]):
            _rollback(base, db)
            return True
    return False


def _tun_healthy(base, runtime, slot, group_id):
    directory = runtime if slot == "primary" else runtime / ("profile-" + slot)
    path = base / ("config.json" if slot == "primary" else profiles.REGISTRY)
    try:
        state = config.read(directory / "state.json", {})
        return (
            state.get("connection_group") == group_id
            and state.get("active")
            and state.get("generation") == path.stat().st_mtime_ns
            and config.request_current(state.get("stamp"), time.monotonic(), 25)
            and not state.get("wan_until")
            and state.get("pbr_ok") is True
            and state.get("kill_switch") is True
        )
    except (OSError, ValueError, TypeError):
        return False


def confirm(base, runtime, nonce, accept):
    with core._lock(base / LOCK):
        db = get(base)
        plan = db["trial"]
        require(plan and type(nonce) is str and hmac.compare_digest(nonce, plan["id"]), STALE)
        if not accept or expired(plan):
            _rollback(base, db)
            return {"confirmed": False}
        live = runtime_state(runtime)
        require(live.get("rev") == db["rev"], "Дождитесь проверки контроллером.")
        network = inventory(base)
        _check_activation(base, db, network)
        for key in plan["restore"]:
            group = db["groups"][key]
            if not group["enabled"]:
                continue
            row = live["groups"].get(key, {})
            require(row.get("running") and not row.get("error"), "Проверьте запуск выбранного транспорта.")
            actual_wan = network["wan"] if group["wan"] == "auto" else group["wan"]
            require(row.get("wan") == actual_wan and actual_wan in network["wans"], "Проверьте интерфейс WAN.")
            if group["strategy"] == "manual" and records(db)[group["selected"]]["type"] == "nexus":
                require(
                    row.get("probe", {}).get("ok") is True and row.get("active") == group["selected"],
                    "Проверьте запуск выбранного транспорта.",
                )
                group["nexus_verified"] = group["selected"]
            if group["tun"]:
                require(
                    row.get("probe", {}).get("ok") is True and _tun_healthy(base, runtime, group["tun"], key),
                    "Проверка TUN пока не пройдена.",
                )
                if group.get("rules"):
                    owner = config.read(runtime / "state.json", {})
                    rules = (owner.get("routing") or {}).get("connection_rules", {})
                    require(
                        config.request_current(owner.get("stamp"), time.monotonic(), 25)
                        and rules.get(key) == connection_policy.proof(group),
                        "Проверка TUN пока не пройдена.",
                    )
        db["previous"] = plan["restore"]
        db["trial"] = None
        _write(base, db)
        return {"confirmed": True}


def command_path(runtime):
    # ProtectSystem=strict only lets the panel write in its own runtime directory.
    return (web_sessions.RUNTIME if runtime == config.RUN else runtime) / COMMAND


def check_request(base, runtime, group, revision, full):
    with core._lock(base / LOCK):
        db = get(base)
        require(db["rev"] == revision, STALE)
        require(type(group) is str and group in db["groups"] and type(full) is bool)
        require(db["groups"][group]["enabled"], "Сначала включите группу.")
        path = command_path(runtime)
        prev = config.read_settings(path, default={}, error=BAD, limit=2048)
        now = time.monotonic()
        require(not config.request_current(prev.get("created"), now, 10), "Повторите проверку через 10 секунд.")
        config.save(path, dict(group=group, full=full, created=now, rev=revision))
    return {"queued": True}


def runtime_state(runtime):
    state = config.read_settings(runtime / LIVE, default={}, limit=512 * 1024, error=BAD)
    if not config.request_current(state.get("stamp"), time.monotonic(), 25):
        return {}
    return state


def template(groups, net):
    first = net["lans"][0] if net["lans"] else None
    auto = {}
    for gid, g in groups.items():
        auto.setdefault(g["direction"].upper(), []).append(gid)
    out = []
    for port, direction in ((1077, "WG3"), (1078, "WG2"), (1079, "WG1"), (1080, "WAN"), (1081, "ETH0")):
        ids = ["direct-wan"] if direction == "WAN" else auto.get(direction, [])
        if len(ids) == 1 and first:
            out.append(
                dict(id=ids[0], host=first["host"], allow=[first["network"]], mode="socks5", port=port, udp=True)
            )
    return out


def view(base, runtime):
    db = get(base)
    net = inventory(base)
    live = runtime_state(runtime)
    allgroups = db["groups"]
    slots = []
    for slot in ("primary", *profiles.IDS):
        try:
            rail = _slot(base, slot)
            slots.append(dict(slot=slot, rail=rail["rail"]))
        except (KeyError, ValueError, OSError, TypeError):
            pass
    return dict(
        schema=1,
        rev=db["rev"],
        items=[adapters.summary(item) for item in db["items"] if not item.get("tunnel_only")],
        direct=adapters.summary(DIRECT),
        groups=[_public_group(g) for g in allgroups.values()],
        network=net,
        engines=engine.capabilities(base),
        trial=_trial_info(db),
        undo=bool(db["previous"]),
        controller=live.get("rev") == db["rev"],
        status=live.get("groups", {}),
        slots=slots,
        template=template(allgroups, net),
        events=live.get("events", []),
    )


@functools.lru_cache(maxsize=3)
def _bound(base, stamp):
    state = get(base)
    if expired(state["trial"]):
        state["groups"].update(state["trial"]["restore"])
    return {g["tun"]: g for g in state["groups"].values() if g["enabled"] and g["tun"]}


def override(base, slot, configs, rail):
    """Keep the original rail and policy. Bind only the chosen TUN to a local SOCKS bridge."""
    try:
        info = (base / FILE).stat()
    except FileNotFoundError:
        return None
    try:
        group = _bound(base, (info.st_ino, info.st_mtime_ns)).get(slot)
        if not group:
            return None
        require(len(configs) == 1 and rail.get("single") and not rail.get("shared"))
        name = next(iter(configs))
        configs[name] = engine.tun_render(configs[name], group["bridge"])
        return group["id"]
    except (OSError, ValueError, TypeError, KeyError, IndexError):
        # A damaged overlay must not silently change a selected exit.
        for name, old in list(configs.items()):
            configs[name] = dict(
                log={"loglevel": "none"},
                inbounds=old["inbounds"],
                outbounds=[{"protocol": "blackhole", "settings": {}}],
            )
        return "blocked"
