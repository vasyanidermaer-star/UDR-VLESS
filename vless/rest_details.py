"""Additional, explicitly granted compatibility calls. Never return raw controller replies."""
import csv
import io
import re
import time
from urllib.parse import parse_qsl, urlsplit

from . import chain, config, display, events, metrics, pbr, reports, settings_json

READ = ("/api/system", "/api/services", "/api/security", "/api/clients", "/api/backups",
        "/api/speed", "/api/lists", "/api/update/log", "/api/logs", "/api/logs/file",
        "/api/history.csv", "/api/settings", "/api/settings/export", "/api/tunnel/fields",
        "/api/tunnel/revisions", "/api/tunnel/revision", "/api/client-routes", "/api/tune", "/api/vless",
        "/api/job", "/api/report/file")
CONTROL = ("/api/tunnel/label", "/api/tunnel/test", "/api/service", "/api/tool",
           "/api/update/check", "/api/bins/check", "/api/lists/update")
INVALID = "Проверьте параметры запроса совместимого API."
MODULES = {"awg-notify": "notify", "awg-ha": "mqtt", "awg-bot": "bot", "awg-metrics": "exporter",
           "reports": "reports", "accounting": "accounting"}


def _request(action, fields=None):
    from . import profile_control
    return profile_control.request(action, fields or {}, timeout=15)


def _query(query, allowed):
    try:
        pairs = parse_qsl(query, strict_parsing=True, errors="strict", max_num_fields=3, keep_blank_values=True)
    except ValueError:
        raise ValueError(INVALID) from None
    data = dict(pairs)
    if len(pairs) != len(data) or set(data) - set(allowed) or any(not v for v in data.values()):
        raise ValueError(INVALID)
    return data


def _csv(history):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(("time", "tunnel", "active", "rx_bps", "tx_bps", "rtt_ms", "loss_pct", "handshake_ok_pct"))
    for sample in history.get("points", history.get("hours", [])):
        for name, row in sample["tun"].items():
            if name in chain.ROLES:
                writer.writerow((time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(sample["t"])),
                                 name, int(name == sample["active"]),
                                 *(row[key] if reports._number(row[key]) else None
                                   for key in ("rx", "tx", "rtt", "loss", "up"))))
    return output.getvalue().encode()


def _logs(base, query):
    opts = _query(query, ("kind", "n"))
    kind, count = opts.get("kind", "failover"), opts.get("n", "200")
    if kind not in ("audit", "failover", "event") or not re.fullmatch(r"[1-9][0-9]{0,3}", count):
        raise ValueError(INVALID)
    rows = [r for r in events.recent(200, base) if kind != "failover" or r["origin"] == "monitor"]
    return "\n".join(f"{r['time']} {r['origin']} {r['operation']} {r['profile'] or '-'} {int(r['ok'])}"
                     for r in reversed(rows[:int(count)]))


def _settings(base, export):
    from . import dnswire, routeconfig, system_info
    cfg = config.read(base / "config.json", {})
    checks = config.checks(cfg)
    policy = routeconfig.normalize(cfg.get("routing"))
    dns = dnswire.normalize(cfg.get("dns"))
    values = {k: str(checks[v]) for k, v in settings_json.CHECK_KEYS.items()}
    for key, field in settings_json.DNS_FLAGS.items():
        values[key] = "yes" if dns[field] else "no"
    values["QUALITY"] = "yes" if checks["network_interval"] else "no"
    values.update(LISTS_MODE="off" if policy["mode"] == "all" else policy["mode"],
                  EXTRA_SUBNETS_MODE=policy["extra_mode"], GEO_COUNTRIES=policy["countries"])
    names = display.public(base).get("primary", {}).get("channels", {})
    if export:
        return dict(format=settings_json.PUBLIC, version=system_info.RUNNING, time=int(time.time()),
                    settings=values, labels=names)
    rail = cfg.get("rail")
    return dict(values=values, labels=names, pbr=dict(RAIL_IF=rail if isinstance(rail, str) and pbr.RAIL.fullmatch(rail) else None),
                quality=checks)


def _revisions(base, route, query):
    from . import versions
    last = route.endswith("/revision")
    params = _query(query, ("name", "id") if last else ("name",))
    name = params.get("name")
    if name not in chain.ROLES:
        raise ValueError(INVALID)
    # Omit hosts, ports, fingerprints, identities and the hashes of key material.
    rows = [dict(time=r["time"], transport=r["type"], security=r["security"], mtu=r["mtu"])
            for r in versions.catalog(base)["channels"] if r["profile"] == "primary" and r["role"] == name]
    current = next((r for r in rows if r["time"] is None), None)
    if current is None:
        raise ValueError(INVALID)
    if route.endswith("/fields"):
        return dict(name=name, proto="vless", fields={k: v for k, v in current.items() if k != "time"})
    # Match the donor's YYYYMMDD-HHMMSS[-N].conf identifiers. Allocate from
    # oldest to newest so a later save in the same second gets the next suffix.
    # These are API labels only. They are never joined to a filesystem path.
    previous, seen = [], {}
    for row in reversed(rows):
        stamp = row["time"]
        if stamp is None:
            continue
        if type(stamp) is not int or not 0 <= stamp <= 253402300799:
            raise ValueError(INVALID)
        prefix = time.strftime("%Y%m%d-%H%M%S", time.gmtime(stamp))
        index = seen.get(prefix, 0)
        seen[prefix] = index + 1
        ident = prefix + (f"-{index}" if index else "") + ".conf"
        # Channel history has already removed duplicates of the current selection.
        summary = dict(proto="vless", mtu=str(row["mtu"]), address="", endpoint="")
        previous.append(dict(row, id=ident, summary=summary, why="", current=False, same=False))
    previous.reverse()
    if last:
        found = [r for r in previous if r["id"] == params.get("id")]
        if len(found) != 1:
            raise ValueError(INVALID)
        def masked(item):
            return "[VLESS]\nTransport = {transport}\nSecurity = {security}\nMTU = {mtu}".format(**item)
        return dict(name=name, id=found[0]["id"], text=masked(found[0]), current=masked(current),
                    revision=found[0], current_fields=current)
    return dict(name=name, revisions=previous)


def _services(base):
    data = _request("modules")["items"]
    result = {}
    for alias, name in MODULES.items():
        row = data.get(name, {})
        result[alias] = dict(installed=bool(row), enabled=row.get("enabled") is True,
                             active=row.get("state") == "running", available=bool(row), module=name)
    entry, state = metrics.primary_state(base, config.RUN)
    result["awg-failover"] = dict(installed=True, enabled=bool(entry.get("main")),
                                  active=bool(state), available=False, module="udr-vless")
    return {"services": result}


def _backups(query):
    page = _query(query, ("page",)).get("page", "0")
    if not re.fullmatch(r"0|[1-9][0-9]{0,4}", page):
        raise ValueError(INVALID)
    revision = _request("backup", {"action": "status"})["revision"]
    data = _request("backup", dict(action="catalog", expected=revision, page=int(page)))
    return dict(page=data["page"], more=data["more"], total=data["total"],
                backups=[dict(name=row["name"], size=row["bytes"], time=row["time"], enc=True,
                              password=row.get("password_format") is True) for row in data["items"]])


def _client_routes(base):
    """As with /api/clients, a device number is meaningful only in this response."""
    from . import clients, routecheck
    records = clients.snapshot(routecheck.devices(), directory=base)["devices"]
    devices = [dict(mode=row["mode"] if row["mode"] in ("vpn", "direct") else "", seen=bool(row.get("ip")))
               for row in records]
    devices.sort(key=lambda row: (not row["mode"], row["mode"], not row["seen"]))
    return dict(devices=[dict(row, id=i) for i, row in enumerate(devices, 1)])


def _channels(base, tune):
    from . import system_info
    entry, state = metrics.primary_state(base, config.RUN)
    names = chain.names("primary", entry) if config.configured(entry) else ()
    tunnels, rows = [], []
    for role, name in zip(chain.ROLES, names):
        healthy = type(state.get("latency", {}).get(name)) in (int, float)
        active = state.get("active") == name
        tunnels.append(dict(name=role, active=active, up=healthy, in_env=True))
        if tune:
            mtu = state.get("mtu_actual", {}).get(name)
            rows.append(dict(name=role, mtu=chain.mtu_for(entry, role),
                             actual=mtu if type(mtu) is int and 576 <= mtu <= 9000 else None))
    if tune:
        # AWG-specific tuning is inapplicable. Show the real Xray TUN MTU only.
        return dict(running=bool(state.get("mtu_test")), tunnels=tunnels, rows=rows,
                    head="MTU", auto=False, recovery=False)
    core = system_info.summary(base)
    return dict(xray=dict(version=core["xray"], installed=(base / "xray").is_file()),
                names=[row["name"] for row in tunnels], tunnels=tunnels)


def read(route, query, base):
    if route not in READ:
        raise ValueError(INVALID)
    if route == "/api/history.csv":
        from .rest_compat import _history
        period = _query(query, ("range",)).get("range", "24h")
        if period not in ("24h", "7d", "30d"):
            raise ValueError(INVALID)
        return _csv(_history(base, period))
    if route in ("/api/logs", "/api/logs/file"):
        text = _logs(base, query)
        return text.encode() if route.endswith("/file") else dict(text=text)
    if route.startswith("/api/tunnel/"):
        return _revisions(base, route, query)
    if route == "/api/backups":
        return _backups(query)
    if query:
        raise ValueError(INVALID)
    if route == "/api/client-routes":
        return _client_routes(base)
    if route in ("/api/tune", "/api/vless"):
        return _channels(base, route == "/api/tune")
    if route in ("/api/settings", "/api/settings/export"):
        return _settings(base, route.endswith("/export"))
    if route == "/api/services":
        return _services(base)
    if route == "/api/system":
        from . import system_info, updates
        view = system_info.summary(base)
        version = view["app"] or view["panel"]
        return dict(version=version, panel=view["panel"], installer=view["installer"],
                    python=view["python"], xray=view["xray"], arch=view["arch"], verified=view["verified"],
                    tls=True, **updates._selection(base, version or ""))
    if route == "/api/update/log":
        from . import system_info, update_log
        return dict(text=update_log.text(base)[-60000:], version=system_info.RUNNING)
    if route == "/api/speed":
        rows = reports.speed_history(base, 0, int(time.time()) + 1)
        return {"history": [dict(t=r["time"], iface=r["role"], profile=r["profile"], streams=r["streams"],
                                 down_bps=round(r["download_mbps"] * 1e6),
                                 up_bps=None if r["upload_mbps"] is None else round(r["upload_mbps"] * 1e6))
                            for r in reversed(rows)]}
    if route == "/api/lists":
        _, state = metrics.primary_state(base, config.RUN)
        lists = (state.get("routing") or {}).get("lists") or {}
        return dict(running=lists.get("downloading") is True,
                    status={k: lists.get(k) for k in ("count", "updated") if type(lists.get(k)) in (int, float)},
                    error=bool(lists.get("error")) if lists else None)
    if route == "/api/security":
        data = _request("security")
        protection = data["protection"]
        return dict(time=data["time"], age=data["age"], score=data["score"],
                    counts={k:data["counts"][k] for k in ("crit", "warn", "unknown", "info", "ok")},
                    protection={k:protection.get(k) for k in ("enabled", "current", "total")})
    if route == "/api/clients":
        from . import active_clients
        view = active_clients.report(_request("active-clients"), base)
        # One pseudonym per response, no MAC, client name, IP or destinations.
        order = {}
        rows = [dict(id=order.setdefault(r["mac"], len(order) + 1), profile=r["profile"], tunnel=r["role"],
                     tcp=r["tcp"], udp=r["udp"]) for r in view["clients"]]
        return dict(clients=rows, total=view["devices"], connections=view["connections"],
                    time=view["time"], limited=view["limited"])
    raise ValueError(INVALID)


_latest = None


def check_versions(action, fields, base):
    """Local worker. Look up only the configured channel and the official Xray release."""
    global _latest
    from . import app_release, core, core_release, package, updates
    if action == "app-version" and not fields:
        data = updates.run("check", via="tunnel", base=base)
        info, current = data["release"], data["current"]
        newest = info["version"]
        return dict(current=current, latest=newest, repo=app_release.REPO, channel=data["channel"],
                    branch=data.get("branch", ""), ref=info["ref"], commit=info["commit"], ci=info["ci"],
                    update=info["newer"] is True, older=package.number(newest) < package.number(current),
                    sha256=info["sha256"])
    if action != "core-version" or set(fields) != {"force"} or type(fields["force"]) is not bool:
        raise ValueError(INVALID)
    # Cache only public metadata, never a choice to install or a pending operation.
    cached = _latest
    if not fields["force"] and cached and cached[0] == base and 0 <= time.monotonic() - cached[1] < 3600:
        current = core.current(base)["version"]
        newest, checked = cached[2:]
    else:
        data = core.run("latest", via="tunnel", base=base)
        current, newest, checked = data["current"]["version"], data["latest"]["version"], int(time.time())
        _latest = base, time.monotonic(), newest, checked
    update = core_release.number(newest) > core_release.number(current)
    item = dict(name="xray", repo="XTLS/Xray-core", installed=current, latest=newest, state="update" if update else "ok")
    return dict(items=[item], update=update, checked=checked)


def operate(path, data, base):
    if path == "/api/lists/update" and not data:
        config.refresh_lists(directory=base)
        events.record("api", "lists.update", True, directory=base)
        return dict(ok=True, msg="accepted")
    if path in ("/api/update/check", "/api/bins/check"):
        from . import tool_control
        if path == "/api/update/check" and not data:
            return tool_control.request("app-version", {})
        if path == "/api/bins/check" and set(data) <= {"force"} and type(data.get("force", False)) is bool:
            return tool_control.request("core-version", dict(force=data.get("force", False)))
        raise ValueError(INVALID)
    if path == "/api/service" and set(data) == {"name", "action"}:
        if data["action"] != "restart" or not isinstance(data["name"], str) or data["name"] not in MODULES:
            raise ValueError(INVALID)
        action = "restart." + MODULES[data["name"]]
        current = _request("modules")
        if action not in current["allowed"]:
            raise ValueError(INVALID)
        _request("modules", dict(action=action, expected=current["expected"]))
        events.record("api", "module." + action, True, directory=base)
        return dict(ok=True, msg="accepted")
    if (path not in ("/api/tunnel/label", "/api/tunnel/test") or data.get("name") not in chain.ROLES
            or set(data) != ({"name", "label"} if path.endswith("/label") else {"name"})):
        raise ValueError(INVALID)
    role = data["name"]
    if path.endswith("/label"):
        display.update(base, "primary", {"channels": {role: display.label(data["label"])}})
        events.record("api", "tunnel.label", True, "primary", base)
        return {"ok": True}
    from . import diagnostics, quality, routeconfig, tool_control
    file = base / "config.json"
    version = file.stat().st_mtime_ns
    cfg = config.read(file)
    if not config.configured(cfg) or role not in chain.roles(chain.names("primary", cfg)):
        raise ValueError(INVALID)
    result = tool_control.request("diagnose", {"profile": "primary", "role": role})
    if file.stat().st_mtime_ns != version:
        raise ValueError(INVALID)
    timings = diagnostics.probe_fields(result)
    probes = []
    selection = quality.selection(cfg, config.checks(cfg)["check_target"])
    for i, url in enumerate(quality.targets(selection)):
        stage = timings["failed_stages"]
        ok = i == len(stage) and timings["https_ms"] is not None
        if not ok and i >= len(stage):
            break
        label = "custom-" + str(i + 1) if isinstance(selection, tuple) else urlsplit(url).hostname
        probes.append(dict(target=label, ok=ok, ms=timings["https_ms"] if ok else None))
    ip, mtu = result.get("external_ip"), result.get("mtu")
    ok = any(row["ok"] for row in probes)
    events.record("api", "tunnel.test", ok, "primary", base)
    return dict(name=role, ok=ok, https=probes, dns=result.get("doh") is True,
                ip=ip if isinstance(ip, str) and routeconfig.public4(ip) else "",
                mtu_value=mtu if type(mtu) is int and 576 <= mtu <= 9000 else None)
