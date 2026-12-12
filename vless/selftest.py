"""Read-only, shareable checks for the running UDR-VLESS installation."""

import json
import platform
import re
import shlex
import subprocess
import time

from . import config, pbr, profiles


def command(*args):
    try:
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True, timeout=8).strip()
    except (OSError, subprocess.SubprocessError):
        return None


CHAINS = {
    ("iptables", "filter", "FORWARD"): "forward_ipv4",
    ("ip6tables", "filter", "FORWARD"): "guard_ipv6",
    ("iptables", "mangle", "FORWARD"): "tcp_mss",
    ("iptables", "nat", "POSTROUTING"): "masquerade",
}
CHECKS = ("binding", "selected_route", "blackhole", "guard_ipv4", *CHAINS.values())
STAGES = {
    "tunnel_setup": "запуск Xray или настройка TUN",
    "tun_socket": "открытие сокета на TUN",
    "tcp_connect": "установка TCP-соединения",
    "tls_handshake": "рукопожатие TLS",
    "tls_certificate": "проверка сертификата TLS",
    "http_exchange": "обмен данными HTTP",
    "http_status": "получение корректного HTTP-статуса",
    "probe_unknown": "этап проверки не определён",
}
CAUSES = {
    "service": "служба UDR-VLESS не запущена",
    "manifest": "не прошла проверка файлов установки",
    "xray": "не удалось определить версию Xray",
    "missing_primary": "отсутствуют настройки основного профиля",
    "stale_monitor": "нет свежего снимка монитора для текущих настроек",
    "no_active_channel": "монитор не выбрал активный канал",
    "both_channels_failed": "проверки обоих каналов завершились сбоем",
    "active_probe_failed": "последняя проверка выбранного канала завершилась сбоем",
    "standby_failed": "проверка второго канала завершилась сбоем",
    "pbr_reconcile": "последняя сверка правил в мониторе завершилась сбоем",
    "binding": "привязка PBR не подтверждена",
    "selected_route": "маршрут в таблице не совпадает с выбранным каналом",
    "effective_route": "ядро не подтвердило ожидаемый маршрут для метки профиля",
    "blackhole": "нет ожидаемого блокирующего маршрута",
    "guard_ipv4": "не подтверждена блокировка IPv4",
    "guard_ipv6": "правила блокировки IPv6 отличаются от ожидаемых",
    "forward_ipv4": "правила IPv4 FORWARD отличаются от ожидаемых",
    "tcp_mss": "правила TCP MSS отличаются от ожидаемых",
    "masquerade": "правила NAT отличаются от ожидаемых",
}


def _lookup(cfg, active):
    # fibmatch returns the actual route selected by the kernel without sending traffic.
    raw = pbr._run("ip", "-j", "-4", "-N", "route", "get", "192.0.2.1",
                   "mark", cfg["mark"].split("/", 1)[0], "fibmatch")
    routes = json.loads(raw)
    if not isinstance(routes, list) or len(routes) != 1 or not isinstance(routes[0], dict):
        return False
    entry = routes[0]
    return (entry.get("dev") == active and entry.get("dst") == "default"
            and str(entry.get("table")) == str(cfg["table"])
            and str(entry.get("protocol")) == pbr.PROTO and entry.get("metric") == pbr.METRIC)


def _firewall_snapshot():
    snapshot = {}
    for tool, table, chain in CHAINS:
        key = (tool, table, chain)
        try:
            output = pbr._run(tool, "-w", "3", "-t", table, "-S", chain)
            snapshot[key] = [shlex.split(line)[2:] for line in output.splitlines() if line.startswith("-A ")]
        except (RuntimeError, ValueError):
            snapshot[key] = []
    return snapshot


def _comment(args):
    for at in range(len(args) - 3):
        if args[at:at + 3] == ["-m", "comment", "--comment"]:
            return args[at + 3], args[:at] + args[at + 4:]
    return "", args


def _normalize(args):
    args = list(args)
    try:
        if "--mark" in args:
            index = args.index("--mark") + 1
            args[index] = pbr._mark(args[index])
        for option in ("--ctstate", "--tcp-flags"):
            if option in args:
                index = args.index(option) + 1
                args[index] = ",".join(sorted(args[index].split(",")))
    except (IndexError, RuntimeError):
        return None
    return args


def _firewall_checks(cfg, active, names, snapshot):
    result = {"guard_ipv4": False}
    tag = pbr.firewall_tag(cfg)
    for tool, table, chain, specs in pbr.firewall_rules(cfg, active, names):
        key = (tool, table, chain)
        expected = [(label, _normalize(spec.split())) for label, spec in specs]
        found, head = [], True
        at_dns = table == "mangle"
        for args in snapshot[key]:
            label, rule = _comment(args)
            if at_dns and pbr.DNS_GUARD_LABEL.fullmatch(label) and rule[-2:] == ["-j", "DROP"]:
                continue
            at_dns = False
            if not pbr.FIREWALL_LABEL.fullmatch(label):
                head = False
            if label.startswith(tag):
                name = label.removeprefix(tag).partition(".")[2]
                found.append((head, name, _normalize(rule)))
        result[CHAINS[key]] = found == [(True, name, args) for name, args in expected]
        if CHAINS[key] == "forward_ipv4":
            result["guard_ipv4"] = (True, *expected[-1]) in found
    return result


def _route(cfg, names, state, enabled, generation, snapshot):
    if not isinstance(state, dict):
        state = {}
    stamp = state.get("stamp")
    fresh = (state.get("generation") == generation and type(stamp) in (int, float)
             and 0 <= time.monotonic() - stamp <= 25)
    active = state.get("active") if fresh else None
    result = dict.fromkeys(CHECKS, False)
    result.update(enabled=enabled, monitor=fresh, active=None, effective_route=None, issues=[])
    if active in names:
        result["active"] = config.ROLES[names.index(active)]
    try:
        route = pbr._validate(cfg)
        if not enabled and not pbr.rail_in_use(route):
            result.update(detached=True, ok=True)
            return result
    except (RuntimeError, ValueError):
        result.update(issues=["binding"], ok=False)
        return result
    # Check independently so that a broken binding doesn't hide the firewall state.
    try:
        result["binding"] = pbr.detect(route["rail"]) == route
    except (RuntimeError, ValueError):
        pass
    try:
        block, defaults = pbr.inspect_defaults(route, names)
        result["blackhole"] = block
        result["selected_route"] = defaults == ([active] if active in names else [])
    except (RuntimeError, ValueError):
        pass
    if active in names:
        try:
            result["effective_route"] = _lookup(route, active)
        except (RuntimeError, ValueError):
            result["effective_route"] = False
    result.update(_firewall_checks(route, active if active in names else None, names, snapshot))
    if enabled and not result["active"]:
        result["issues"].append("no_active_channel" if fresh else "stale_monitor")
    result["issues"].extend(key for key in CHECKS if not result[key])
    if result["effective_route"] is False:
        result["issues"].append("effective_route")
    result["ok"] = not result["issues"]
    return result


def _channel(name, enabled, latency, failures):
    observed = latency.get(name)
    ms = observed if type(observed) is int and 0 < observed <= 2**64 - 1 else None
    stages = failures.get(name)
    if not isinstance(stages, list):
        stages = []
    stages = [stage for stage in stages[:2] if isinstance(stage, str) and stage in STAGES]
    if not enabled:
        status = "disabled"
    elif ms is not None:
        status = "up"
    elif stages or (name in latency and observed is None):
        status = "failed"
    else:
        status = "unknown"
    return {"status": status, "latency_ms": ms, "failed_stages": stages}


def _profile(cfg, names, state, enabled, generation, snapshot):
    view = _route(cfg, names, state, enabled, generation, snapshot)
    if not (enabled and view["monitor"]):
        state = {}
    latency = state.get("latency")
    failures = state.get("probe_failures")
    latency = latency if isinstance(latency, dict) else {}
    failures = failures if isinstance(failures, dict) else {}
    channels = {role: _channel(name, enabled, latency, failures) for role, name in zip(config.ROLES, names)}
    causes = view["issues"].copy()
    if state.get("pbr_ok") is False:
        causes.append("pbr_reconcile")
    failed = [role for role, channel in channels.items() if channel["status"] == "failed"]
    if len(failed) == len(channels):
        causes.append("both_channels_failed")
    elif view["active"] in failed:
        causes.append("active_probe_failed")
    elif view["active"] and failed:
        causes.append("standby_failed")
    if not view["ok"]:
        status = "unavailable"
    elif not enabled:
        status = "disabled"
    else:
        status = "degraded" if causes else "healthy"
    view["diagnosis"] = {"status": status, "causes": causes, "channels": channels}
    return view


def explain(result):
    status_text = {"healthy": "проверки пройдены", "degraded": "есть замечания",
                   "unavailable": "не пройдена самопроверка", "disabled": "отключён",
                   "up": "доступен", "failed": "проверка не прошла", "unknown": "нет свежих данных"}
    roles = {"main": "Основной канал", "backup": "Резервный канал"}
    lines = ["UDR-VLESS" + ((" " + result["version"]) if result["version"] else "")]
    lines.extend("  • " + CAUSES[cause] for cause in result["system_issues"])
    for profile, view in result["profiles"].items():
        label = "Основной профиль" if profile == "primary" else "Профиль " + profile
        diagnosis = view["diagnosis"]
        lines.append(label + " · " + status_text[diagnosis["status"]])
        lines.extend("  • " + CAUSES[cause] for cause in diagnosis["causes"])
        for role, channel in diagnosis["channels"].items():
            parts = [roles[role], status_text[channel["status"]]]
            if view["active"] == role:
                parts.append("выбран")
            if channel["latency_ms"] is not None:
                parts.append(f"{channel['latency_ms']} мс")
            lines.append("  " + " · ".join(parts))
            for attempt, stage in enumerate(channel["failed_stages"], 1):
                lines.append(f"    Сбой пробы {attempt} · {STAGES[stage]}")
    return "\n".join(lines)


def report(directory=config.BASE, runtime=config.RUN):
    app = directory / "app"
    result = {"kernel": platform.release(), "version": None, "xray": None,
              "service_active": command("systemctl", "is-active", "udr-vless") == "active",
              "panel_active": command("systemctl", "is-active", "udr-vless-web") == "active",
              "manifest_ok": command("bash", str(app / "install.sh"), "--verify") is not None,
              "profiles": {}}
    try:
        release = (app / "VERSION").read_text().strip()
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?", release):
            result["version"] = release
    except (OSError, UnicodeError):
        pass
    core = re.match(r"Xray ([0-9]+\.[0-9]+\.[0-9]+)\b", command(str(directory / "xray"), "version") or "")
    if core:
        result["xray"] = core[1]

    snapshot = _firewall_snapshot()
    primary = directory / "config.json"
    if primary.is_file():
        result["profiles"]["primary"] = _profile(config.read(primary), config.NAMES,
                                                 config.read(runtime / "state.json", {}), True,
                                                 primary.stat().st_mtime_ns, snapshot)
    registry = directory / profiles.REGISTRY
    for profile, entry in sorted(profiles.read_registry(directory).items()):
        state = runtime / ("profile-" + profile) / "state.json"
        result["profiles"][profile] = _profile(entry, profiles.layout(profile)[0], config.read(state, {}),
                                               entry["enabled"], registry.stat().st_mtime_ns, snapshot)
    result["system_issues"] = [cause for cause, passed in (
        ("service", result["service_active"]), ("manifest", result["manifest_ok"]),
        ("xray", result["xray"]), ("missing_primary", "primary" in result["profiles"])) if not passed]
    result["ok"] = not result["system_issues"] and all(view["ok"] for view in result["profiles"].values())
    return result
