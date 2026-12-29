"""Flat tunnel inventory and explicit probes without switching any routes."""

import hashlib
import ipaddress
import json
import re
import time

from . import adapters, chain, config, core, links, nexus, pbr
from . import connection_engine as engine
from . import connection_import as reader
from . import connections as db
from . import tunnel_link as link

STALE = "Список туннелей изменился. Обновите страницу."
BUSY = "Туннель уже используется. Сначала освободите его роль."
PROBE = "Не удалось проверить туннель. Проверьте параметры, WAN и модуль транспорта."
LABEL = "Для одного туннеля укажите короткое название без ссылок и ключей."
KIND = "Формат данных не соответствует выбранному типу туннеля."
COOLDOWN = "Подождите несколько секунд перед повторной проверкой."
CHECK_LOCK = ".tunnel-check.lock"
CHECKS = "tunnel-checks.json"


def revision(cfg, store):
    return hashlib.sha256(json.dumps([cfg, store["rev"]], sort_keys=True).encode()).hexdigest()[:32]


def _existing(value):
    """Recognize the previous native pair without changing it or copying its secrets to the page."""
    if nexus.is_link(value):
        item = adapters.nexus_json(nexus.parse(value)["nexus"])
    else:
        # A previously configured native URI can have extra provider parameters.
        # Keep its original renderer. Never reinterpret these settings as a new
        # mux/packet policy or grant a blocked group entry permission to start.
        spec = links.parse_vless(value)
        try:
            item = adapters.vless_uri(value)
        except ValueError:
            item = None
        if not item or item["blocked"] or item["config"].get("mux", {}).get("enabled"):
            item = adapters.record(
                "vless",
                spec["host"],
                spec["port"],
                dict(uri=value.partition("#")[0], native=True),
                warnings=["native_vless"],
                remark=spec["remark"],
            )
        if "#" in value:
            item["native_fragment"] = value.partition("#")[2]
    uid = adapters.identity(item).hex()[:20]
    remark = item.pop("remark", "")
    item.update(
        id=uid,
        name=reader._safe(remark, "") or item["server"],
        direction="",
        device="",
        group="",
        sources=[],
        tunnel_only=True,
    )
    return item


def snapshot(base, expected=None):
    store = db.get(base)
    cfg = config.read(base / "config.json", {})
    rev = revision(cfg, store)
    if expected is not None:
        link.require(isinstance(expected, str) and expected == rev, STALE)
    rows = {i["id"]: i for i in store["items"] if i["type"] in link.KINDS}
    by_content = {adapters.identity(i): i["id"] for i in rows.values()}
    roles = {}
    if config.configured(cfg):
        for role in (*config.base_roles(cfg), *chain.EXTRAS[: len(chain.items(cfg))]):
            value = chain.link_at(cfg, role)
            if link.is_link(value):
                try:
                    row = link.fetch(value, rows)
                except (KeyError, ValueError):
                    # An unavailable local record must not hide the rest of the library.
                    meta = link.parse(value)
                    uid = link.identifier(value)
                    roles[role] = uid
                    if uid not in rows:
                        rows[uid] = dict(
                            id=uid,
                            name=meta["host"],
                            type="unavailable",
                            server=meta["host"],
                            port=meta["port"],
                            direction="",
                            device="",
                            group="",
                            blocked=["missing"],
                            warnings=[],
                        )
                    continue
            else:
                row = _existing(value)
            uid = by_content.get(adapters.identity(row), row["id"])
            if uid not in rows:
                rows[uid] = row
            roles[role] = uid
    return cfg, store, rev, rows, roles


def status(base, runtime, cfg):
    try:
        s = config.read(runtime / "state.json", {})
        if s.get("generation") == (base / "config.json").stat().st_mtime_ns and config.request_current(
            s.get("stamp"), time.monotonic(), 25
        ):
            return s
    except (ValueError, OSError, TypeError):
        pass
    return {}


def _recent(runtime):
    state = config.read_settings(runtime / CHECKS, limit=96 * 1024, default={}, error=PROBE)
    return {
        key: v
        for key, v in state.items()
        if isinstance(v, dict) and config.request_current(v.get("stamp"), time.monotonic(), 900)
    }


def describe(row):
    return {k: row[k] for k in ("id", "name", "type", "server", "port")}


def _retained(base):
    from . import profiles, versions

    pattern = re.compile(r'"(' + re.escape(link.PREFIX) + r'[A-Za-z0-9_-]+)"')
    return {
        ref
        for path in (base / "previous.json", base / versions.FILE, base / profiles.REGISTRY)
        if path.is_file()
        for ref in pattern.findall(path.read_text("utf-8"))
    }


def view(base, runtime):
    from . import tunnel_switch

    cfg, store, rev, rows, roles = snapshot(base)
    engines = engine.capabilities(base)
    live = status(base, runtime, cfg)
    if live.get("connection_group"):
        live = {}
    recent = _recent(runtime)
    retained = _retained(base)
    saved = {i["id"] for i in store["items"]}
    devices = dict(zip(chain.ROLES, chain.names("primary", cfg))) if cfg.get("main") else {}
    output = []
    for uid, row in rows.items():
        role = next((k for k, v in roles.items() if v == uid), None)
        tun = devices.get(role)
        typ = row["type"]
        checked = recent.get(uid, {})
        if checked.get("wan") != cfg.get("wan"):
            checked = {}
        proof = {k: checked[k] for k in ("time", "ok", "ms", "exit", "stage") if k in checked}
        engine_ok = engines.get(typ, {}).get("available", False)
        group = store["groups"].get(row["group"], {})
        available = not row["blocked"] and engine_ok
        removable = bool(row.get("tunnel_only") and uid in saved and not role)
        held = bool(removable and retained and not row["blocked"] and link.to_link(row) in retained)
        detail = dict(
            describe(row),
            country=group.get("country", ""),
            direction=row["direction"],
            warnings=row["warnings"],
            blocked=row["blocked"],
            available=available,
            role=role,
            active=bool(tun and live.get("active") == tun),
            check=proof,
            assigned=bool(tun),
            saved=uid in saved,
            device=tun,
            ms=live.get("latency", {}).get(tun) if tun and live else None,
            udp=typ not in ("http", "https") and not row.get("config", {}).get("disableUDP"),
            experimental=typ == "nexus",
            pinned=bool(row.get("config", {}).get("tls", {}).get("pin")),
            removable=removable and not held,
            retained=held,
        )
        output.append(detail)
    output.sort(key=lambda i: chain.ROLES.index(i["role"]) if i["role"] else len(chain.ROLES))
    return dict(
        items=output,
        roles=roles,
        rev=rev,
        wan=cfg.get("wan"),
        rail=cfg.get("rail"),
        engines={k: engines[k]["available"] for k in link.KINDS},
        trial=tunnel_switch.public(base, runtime),
        attached=any(g.get("enabled") and g.get("tun") == "primary" for g in store["groups"].values()),
        same_ip=bool(cfg.get("same_ip")),
    )


def edit(base, uid, rev, *, label=None, remove=False):
    from . import tunnel_switch

    with core._lock(base / "install.lock", False), core._lock(base / db.LOCK), core._lock(base / ".config.lock"):
        cfg, store, _, rows, roles = snapshot(base, rev)
        link.require(not store.get("trial") and not tunnel_switch.pending(base), db.TRIAL)
        link.require(isinstance(uid, str) and uid in rows)
        row = rows[uid]
        if remove:
            link.require(row.get("tunnel_only") and uid not in roles.values() and row in store["items"], BUSY)
            ref = link.to_link(row) if not row["blocked"] else ""
            link.require(not ref or ref not in _retained(base), BUSY)
            store["items"].remove(row)
        else:
            link.require(isinstance(label, str) and reader._safe(label.strip(), ""), LABEL)
            if row not in store["items"]:
                store, _ = db.merged(store, [row], flat=True)
            match = next(i for i in store["items"] if i["id"] == uid)
            match["name"] = label.strip()
        db._write(base, store)
        return {"ok": True}


def validate_probe(fields):
    link.require(
        isinstance(fields, dict)
        and set(fields) == {"id", "rev"}
        and isinstance(fields["id"], str)
        and link.ID.fullmatch(fields["id"])
        and isinstance(fields["rev"], str)
        and re.fullmatch("[a-f0-9]{32}", fields["rev"]),
        PROBE,
    )


def _probe(base, runtime, row, cfg, role, store):
    link.require(not row["blocked"])
    wan = pbr._validate(cfg)["wan"]
    link.require(wan in db.inventory(base)["wans"], "Проверьте интерфейс WAN.")
    if role:
        from . import monitor

        device = chain.device("primary", role, cfg)
        state = status(base, runtime, cfg)
        link.require(state and not state.get("connection_group"), PROBE)
        ms, _ = monitor.probe_result(device)
        return dict(ok=ms is not None, ms=ms, stage="tun")
    link.validate_usage(base, store, candidate=row)
    if row["type"] == "nexus":
        address = link.address(engine.public_ip(row["server"]))
        result = nexus.probe(base, link.to_link(row), wan, address)
        return dict(ok=True, ms=result["rtt_ms"], stage="nexus")
    group = dict(ports=[], bridge=engine.ephemeral(), interval=0, dns=dict(db.DEFAULT_DNS))
    worker = engine.Worker(base, runtime, row, group, wan, standby=True)
    try:
        link.require(worker.ready.wait(22), PROBE)
        sample = worker.status
        ok = sample.get("ok") is True
        stage = sample.get("stages", {}).get("ip", "failed")
        result = dict(
            ok=ok,
            stage=stage
            if stage
            in (
                "ok",
                "connect_failed",
                "tls_failed",
                "challenge",
                "http_failed",
                "redirect_failed",
                "redirect_timeout",
                "unexpected",
            )
            else "failed",
        )
        if ok and type(sample.get("ms")) is int:
            result["ms"] = sample["ms"]
        if ok and sample.get("exit"):
            result["exit"] = str(ipaddress.ip_address(sample["exit"]))
        return result
    finally:
        worker.close()


def probe(base, runtime, fields):
    """Only the agent runs network clients. The request names a local tunnel, never a URL."""
    validate_probe(fields)
    with core._lock(runtime / CHECK_LOCK), core._lock(base / "install.lock", False):
        cfg, store, rev, rows, roles = snapshot(base, fields["rev"])
        uid = fields["id"]
        link.require(uid in rows)
        role = next((k for k, v in roles.items() if v == uid), None)
        history = _recent(runtime)
        link.require(not config.request_current(history.get(uid, {}).get("stamp"), time.monotonic(), 10), COOLDOWN)
        row = rows[uid]
        try:
            result = _probe(base, runtime, row, cfg, role, store)
        except (ValueError, TypeError, KeyError, RuntimeError, OSError) as exc:
            if isinstance(exc, ValueError) and str(exc) in (
                link.DUP_KEY,
                link.GROUP,
                engine.MISSING,
                "Проверьте интерфейс WAN.",
            ):
                raise
            result = dict(ok=False, stage="transport")
        result["time"] = int(time.time())
        if rev == revision(config.read(base / "config.json", {}), db.get(base)):
            history[uid] = dict(result, stamp=time.monotonic(), wan=cfg["wan"])
            config.save(runtime / CHECKS, {k: v for k, v in history.items() if k in rows})
        return result
