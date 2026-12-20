"""Opt-in aliases for selected monitoring and switching calls. Never dispatch a UI handler."""
import re
import time

from . import chain, config, display, events, integrations, profiles, reports, rest_details

READ = ("/api/overview", "/api/live", "/api/health", "/api/history", "/api/events", "/api/routes", "/api/report")
CONTROL = ("/api/tunnel/switch", "/api/tunnel/auto", "/api/tunnel/restart", "/api/route/switch")
INVALID = rest_details.INVALID


def extended(path):
    return path.partition("?")[0] in (*rest_details.READ, *rest_details.CONTROL)


def handles(path):
    return path.partition("?")[0] in (*READ, *CONTROL) or extended(path)


def _scaled(value, scale):
    return None if value is None else round(value * scale, 2)


def _history(base, period):
    days = {"24h": 1, "7d": 7, "30d": 30}[period]
    report = reports.channels(base, days=days, primary_hours=True)
    channels = report["profiles"].get("primary", {}).get("channels", {})
    rows = []
    for index in range(days * 24):
        tun, active = {}, {}
        for role, channel in channels.items():
            bucket = channel["hours"][index]
            if not bucket:
                continue
            elapsed = bucket["traffic_minutes"] * 60
            entry = {key: round(bucket[key] * 8 / elapsed) if elapsed else None for key in ("rx", "tx")}
            tun[role] = dict(entry, rtt=bucket["ms"], loss=bucket["loss_pct"], up=bucket["up_pct"])
            if bucket["active_minutes"]:
                active[role] = bucket["active_minutes"]
        if tun:
            rows.append(dict(t=report["start"] + index * 3600, active=max(active, key=active.get, default=""), tun=tun))
    return {"range": period, "step_seconds": report["step_seconds"], "points" if days == 1 else "hours": rows}


def _routes(snapshot, names):
    routes, rails = [], []
    for slot, profile in snapshot["profiles"].items():
        labels = names.get(slot, {})
        key = "main" if slot == "primary" else labels.get("alias") or slot
        if profile["rail"]:
            rails.append(dict(rail=profile["rail"], used=key))
        routes.append(dict(id=key, slot=slot, label=labels.get("label", ""), rail=profile["rail"],
                           active=profile["active"] or "", service="active" if profile["ready"] else "inactive",
                           forced=(profile["temporary_priority"] or {}).get("role", ""),
                           tunnels=list(profile["channels"]), labels=labels.get("channels", {})))
    return dict(rails=rails, routes=routes, tunnels=list(snapshot["profiles"]["primary"]["channels"]),
                labels=names.get("primary", {}).get("channels", {}))


def read(path, base):
    route, sep, query = path.partition("?")
    if route in rest_details.READ and not (sep and not query):
        return rest_details.read(route, query, base)
    if route not in READ or sep and not query:
        raise ValueError(INVALID)
    if route == "/api/history" and query in ("", "range=24h", "range=7d", "range=30d"):
        return _history(base, query.removeprefix("range=") or "24h")
    if route == "/api/report" and query in ("", "days=1", "days=7", "days=30"):
        return reports.report(int(query.removeprefix("days=") or "7"), base)
    if route == "/api/events" and (not query or re.fullmatch(r"n=[1-9][0-9]{0,3}", query)):
        return {"events": events.recent(min(200, int(query[2:] or "100")), base)}
    if query or route not in ("/api/overview", "/api/live", "/api/health", "/api/routes"):
        raise ValueError(INVALID)
    data = integrations.snapshot(base)
    if route == "/api/health":
        return {**data["health"], "host": data["host"]}
    if route == "/api/routes":
        return _routes(data, display.public(base))
    primary = data["profiles"]["primary"]
    live = {role: dict(rx=row["rx_bps"], tx=row["tx_bps"], rtt=_scaled(row["latency_seconds"], 1000),
                       loss=_scaled(row["probe_loss_ratio"], 100), up=row["up"])
            for role, row in primary["channels"].items()}
    if route == "/api/live":
        return dict(time=int(time.time()), live=live)
    labels = display.public(base).get("primary", {}).get("channels", {})
    return dict(time=int(time.time()), health=data["health"], active=primary["active"] or "",
                pbr=dict(rail=primary["rail"], killswitch=primary["kill_switch"]),
                tunnels=[dict(name=role, label=labels.get(role, ""), **row) for role, row in live.items()],
                emergency_wan=primary["emergency_wan"])


def operate(path, data, base):
    if not isinstance(data, dict):
        raise ValueError(INVALID)
    if path in rest_details.CONTROL:
        return rest_details.operate(path, data, base)
    slot, role = "primary", "auto"
    if path == "/api/route/switch" and set(data) == {"id", "tunnel"}:
        slot = "primary" if data["id"] == "main" else display.resolve(data["id"], base)
        role = data["tunnel"]
    elif path in ("/api/tunnel/switch", "/api/tunnel/restart") and set(data) == {"name"}:
        role = data["name"]
        if role == "auto":
            raise ValueError(INVALID)
    elif path != "/api/tunnel/auto" or data:
        raise ValueError(INVALID)
    if slot not in chain.SLOTS or not isinstance(role, str):
        raise ValueError(INVALID)
    entry = (config.read(base / "config.json", {}) if slot == "primary"
             else profiles.read_registry(base).get(slot, {}))
    if (not entry or "shared" not in entry and not config.configured(entry)
            or slot != "primary" and entry.get("enabled") is not True
            or role not in ("auto", *chain.roles(chain.names(slot, entry)))):
        raise ValueError(INVALID)
    fields = dict(id=slot, role=role, rail=entry.get("rail"))
    action = "restart" if path == "/api/tunnel/restart" else "priority"
    if action == "priority":
        fields["seconds"] = 0
        if role != "auto":
            fields["until_failure"] = True
    result = integrations.operate("api", action, fields, base)
    return dict(ok=True, msg="accepted", **result)
