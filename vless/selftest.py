"""Read-only, shareable checks for the running UDR-VLESS installation."""

import platform
import re
import secrets
import subprocess
import time

from . import chain, config, guard_policy, pbr, profiles, wan, ipv6, netfilter


def blocked_direct(view):
    """A rule may match the approved policy while still allowing native WAN."""
    mode = view.get("native_mode") or "strict"
    families = guard_policy.MODES.get(mode, (4, 6))
    return dict(guard_ipv4=view.get("guard_ipv4") is True and not view.get("emergency_wan") and 4 not in families,
                guard_ipv6=view.get("guard_ipv6") is True and 6 not in families)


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
    "emergency_wan": "разрешён прямой выход IPv4 через аварийный WAN",
    "all_channels_failed": "Все настроенные каналы недоступны",
    "both_channels_failed": "проверки обоих каналов завершились сбоем",
    "active_probe_failed": "последняя проверка выбранного канала завершилась сбоем",
    "standby_failed": "проверка второго канала завершилась сбоем",
    "pbr_reconcile": "последняя сверка правил в мониторе завершилась сбоем",
    "binding": "привязка PBR не подтверждена",
    "selected_route": "маршрут в таблице не совпадает с выбранным каналом",
    "effective_route": "ядро не подтвердило ожидаемый маршрут для метки профиля",
    "blackhole": "нет ожидаемого блокирующего маршрута",
    "guard_ipv4": "не подтверждена блокировка IPv4",
    "guard_ipv6": "правила защиты IPv6 отличаются от ожидаемых",
    "ipv6_route": "ядро не подтвердило маршрут IPv6 через активный TUN",
    "ipv6_probe": "для IPv6 ещё нет успешной проверки HTTPS",
    "forward_ipv4": "правила IPv4 FORWARD отличаются от ожидаемых",
    "tcp_mss": "правила TCP MSS отличаются от ожидаемых",
    "masquerade": "правила NAT отличаются от ожидаемых",
}


def _lookup(cfg, active):
    return pbr.effective_route(cfg, active)


def _firewall_snapshot():
    snapshot = {}
    for tool, table, chain_name in CHAINS:
        key = (tool, table, chain_name)
        try:
            output = pbr._run(tool, "-w", "3", "-t", table, "-S", chain_name)
            snapshot[key] = [netfilter.split_rule(line)[2:] for line in output.splitlines() if line.startswith("-A ")]
        except (RuntimeError, ValueError):
            snapshot[key] = []
    return snapshot


def _firewall_checks(cfg, active, names, snapshot, *, active6=None):
    result = {"guard_ipv4": False}
    tag = pbr.firewall_tag(cfg)
    for tool, table, chain_name, specs in pbr.firewall_rules(cfg, active, names, active6=active6):
        key = (tool, table, chain_name)
        expected = [(label, pbr.normalize_rule(spec.split())) for label, spec in specs]
        found, head = [], True
        at_dns = table == "mangle"
        for index, args in enumerate(snapshot[key]):
            if index == 0 and key == ("iptables", "filter", "FORWARD") and pbr.inbound_hook(args):
                continue
            label, rule = pbr.split_comment(args)
            if at_dns and pbr.DNS_GUARD_LABEL.fullmatch(label) and rule[-2:] == ["-j", "DROP"]:
                continue
            at_dns = False
            if not pbr.FIREWALL_LABEL.fullmatch(label):
                head = False
            if label.startswith(tag):
                name = label.removeprefix(tag).partition(".")[2]
                found.append((head, name, pbr.normalize_rule(rule)))
        result[CHAINS[key]] = found == [(True, name, args) for name, args in expected]
        if CHAINS[key] == "forward_ipv4":
            result["guard_ipv4"] = (True, *expected[-1]) in found
    return result


def duplicate_rules(cfg, snapshot):
    """Count repeated managed actions, ignoring the generation of replaced rules."""
    tag = pbr.firewall_tag(cfg)
    counts = {}
    for key, entries in snapshot.items():
        labels = []
        for args in entries:
            label, _ = pbr.split_comment(args)
            if label.startswith(tag) and pbr.FIREWALL_LABEL.fullmatch(label):
                labels.append(label[len(tag):].partition(".")[2])
        counts[CHAINS[key]] = len(labels) - len(set(labels))
    return counts


def dedup(directory=config.BASE, runtime=config.RUN, timeout=25):
    """Run repairs through the worker that owns each mark. Never write a stale route from CLI."""
    before = report(directory, runtime)
    if not before["service_active"] or "primary" not in before["profiles"]:
        raise ValueError("Для исправления запустите службу UDR-VLESS.")
    pending = {}
    token = secrets.token_hex(16)
    for slot, profile in before["profiles"].items():
        if profile.get("detached"):
            continue
        base = runtime if slot == "primary" else runtime / ("profile-" + slot)
        if not base.is_dir():
            raise ValueError("Нет рабочего каталога монитора для профиля " + slot)
        config.save(base / "repair.json", {"token": token})
        pending[slot] = base
    deadline = time.monotonic() + timeout
    while pending and time.monotonic() < deadline:
        for slot, base in list(pending.items()):
            if config.read(base / "state.json", {}).get("repaired") == token:
                del pending[slot]
        if pending:
            time.sleep(.25)
    after = report(directory, runtime)
    unchanged = before["profiles"].keys() == after["profiles"].keys()
    def summary(result):
        return {key: view.get("duplicates", {}) for key, view in result["profiles"].items()}
    return {"ok": unchanged and not pending and after["ok"], "unconfirmed": sorted(pending),
            "before": summary(before), "after": summary(after),
            "issues": {slot: view["issues"] for slot, view in after["profiles"].items() if view["issues"]}}


def _route(cfg, names, state, enabled, generation, snapshot):
    if not isinstance(state, dict):
        state = {}
    stamp = state.get("stamp")
    fresh = (state.get("generation") == generation and type(stamp) in (int, float)
             and 0 <= time.monotonic() - stamp <= 25)
    active = state.get("active") if fresh else None
    emergency = bool(fresh and enabled and wan.leased(state))
    path = pbr.WAN if emergency else active if active in names else None
    result = dict.fromkeys(CHECKS, False)
    result.update(enabled=enabled, monitor=fresh, active=None, emergency_wan=emergency, effective_route=None, issues=[])
    if active in names:
        result["active"] = chain.role_for(names, active)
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
        result["selected_route"] = defaults == ([path] if path else [])
    except (RuntimeError, ValueError):
        pass
    if path:
        try:
            result["effective_route"] = wan.verify(route) if emergency else _lookup(route, active)
        except (RuntimeError, ValueError):
            result["effective_route"] = False
    result["duplicates"] = duplicate_rules(route, snapshot)
    status6 = state.get("ipv6") or {}
    active6 = active if fresh and active in names and cfg.get("ipv6") == "route" and status6.get("active") == active else None
    pending = fresh and state.get("vision_pending") is True
    if "shared" in cfg and fresh:
        cfg = dict(cfg, _shared_vision=state.get("shared_vision", []))
    policy = pbr.firewall_policy(pbr.startup_policy(cfg, pending), path, names)
    result.update(_firewall_checks(policy, path, names, snapshot, active6=active6))
    if pending:
        result["vision_pending"] = True
    if policy.get("_vision"):
        result["vision_reject_ipv4"] = bool(result["forward_ipv4"] and pbr.vision_rules(policy, path, "iptables"))
        if active6:
            result["vision_reject_ipv6"] = bool(result["guard_ipv6"] and pbr.vision_rules(policy, path, "ip6tables"))
    result["ipv6"] = {"mode": cfg.get("ipv6", "block"), "active": False}
    if cfg.get("ipv6") == "route" and enabled and active in names:
        if active6:
            result["ipv6"]["active"] = ipv6.effective(route, active6)
            if not result["ipv6"]["active"]:
                result["issues"].append("ipv6_route")
        else:
            result["issues"].append("ipv6_probe")
    if emergency:
        result["issues"].append("emergency_wan")
    elif enabled and not result["active"]:
        result["issues"].append("no_active_channel" if fresh else "stale_monitor")
    result["issues"].extend(key for key in CHECKS if not result[key])
    if families := pbr.native(policy):
        result["native_mode"] = next(key for key, value in guard_policy.MODES.items() if value == families)
        for family in families:
            result[f"guard_ipv{family}"] = False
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
    stages = [stage for stage in stages[:3] if isinstance(stage, str) and stage in STAGES]
    if not enabled:
        status = "disabled"
    elif ms is not None:
        status = "up"
    elif stages or (name in latency and observed is None):
        status = "failed"
    else:
        status = "unknown"
    return {"status": status, "latency_ms": ms, "failed_stages": stages}


def _profile(cfg, names, state, enabled, generation, snapshot, directory=config.BASE, slot="primary"):
    if enabled and (families := guard_policy.observed(cfg, slot, directory, state, generation)):
        cfg = dict(cfg, _native=families)
    view = _route(cfg, names, state, enabled, generation, snapshot)
    if not (enabled and view["monitor"]):
        state = {}
    latency = state.get("latency")
    failures = state.get("probe_failures")
    latency = latency if isinstance(latency, dict) else {}
    failures = failures if isinstance(failures, dict) else {}
    channels = {role: _channel(name, enabled, latency, failures) for role, name in zip(chain.ROLES, names)}
    for role, name in zip(chain.ROLES, names):
        stats = state.get("quality")
        observed = stats.get(name) if isinstance(stats, dict) else None
        if (enabled and role != view["active"] and isinstance(observed, dict)
                and observed.get("source") in ("queued", "starting")
                and channels[role]["latency_ms"] is None and not channels[role]["failed_stages"]):
            channels[role].update(status="unknown", startup=observed["source"])
        if isinstance(observed, dict) and observed.get("source") == "rx":
            age = observed.get("age_seconds")
            if type(age) is int and 0 <= age <= 120:
                channels[role]["probe_age_seconds"] = age
    causes = view["issues"].copy()
    if state.get("pbr_ok") is False:
        causes.append("pbr_reconcile")
    failed = [role for role, channel in channels.items() if channel["status"] == "failed"]
    if len(failed) == len(channels):
        causes.append("both_channels_failed" if len(channels) == 2 else "all_channels_failed")
    elif view["active"] in failed:
        causes.append("active_probe_failed")
    elif view["active"] and failed:
        causes.append("standby_failed")
    if view.get("emergency_wan") and view["issues"] == ["emergency_wan"]:
        status = "emergency"
    elif not view["ok"]:
        status = "unavailable"
    elif not enabled:
        status = "disabled"
    else:
        status = "degraded" if causes else "healthy"
    view["diagnosis"] = {"status": status, "causes": causes, "channels": channels}
    return view


def explain(result):
    status_text = {"emergency": "аварийный WAN без VLESS", "healthy": "проверки пройдены", "degraded": "есть замечания",
                   "unavailable": "не пройдена самопроверка", "disabled": "отключён",
                   "queued": "в очереди запуска", "starting": "Xray запускается",
                   "up": "доступен", "failed": "проверка не прошла", "unknown": "нет свежих данных"}
    roles = {"main": "Основной канал", "backup": "Резервный канал"}
    lines = ["UDR-VLESS" + ((" " + result["version"]) if result["version"] else "")]
    lines.extend("  • " + CAUSES[cause] for cause in result["system_issues"])
    backup = result.get("backups")
    if backup:
        if backup.get("invalid"):
            lines.append("Резервные копии · проверьте настройки по SSH")
        else:
            local = "выключено"
            if backup["enabled"]:
                local = "копий " + str(backup["copies"]) + (" · проверено при создании" if backup["verified_at_creation"]
                                                         else " · нет отметки о проверке")
            if backup["local_error"]:
                local += " · проверьте расписание"
            lines.append("Резервные копии · " + local + " · очередь SFTP " + str(backup["pending"])
                         + (" · ошибка SFTP" if backup["remote_error"] else ""))
            if backup.get("telegram_error") or backup.get("telegram_pending"):
                lines.append("  Telegram · очередь " + str(backup["telegram_pending"]) +
                             (" · проверьте отправку" if backup["telegram_error"] else ""))
    for profile, view in result["profiles"].items():
        label = "Основной профиль" if profile == "primary" else "Профиль " + profile
        diagnosis = view["diagnosis"]
        lines.append(label + " · " + status_text[diagnosis["status"]])
        for family in guard_policy.MODES.get(view.get("native_mode"), ()):
            lines.append(f"  • Прямой выход IPv{family} через WAN зависит от правил UniFi")
        lines.extend("  • " + CAUSES[cause] for cause in diagnosis["causes"])
        for family in ("ipv4", "ipv6"):
            reject = view.get("vision_reject_" + family)
            if reject is not None:
                status = "быстрый отказ включён" if reject else "быстрый отказ не подтверждён"
                lines.append(f"  Vision · UDP/443 из LAN · IP{family[2:]} · {status}")
        for role, channel in diagnosis["channels"].items():
            label = status_text[channel.get("startup", channel["status"])]
            parts = [roles.get(role, "Дополнительный резерв " + role[5:]), label]
            if view["active"] == role:
                parts.append("выбран")
            if channel["latency_ms"] is not None:
                parts.append(f"{channel['latency_ms']} мс")
            if "probe_age_seconds" in channel:
                parts.append(f"идёт трафик, HTTPS {channel['probe_age_seconds']} с назад")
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
        cfg = config.read(primary)
        result["profiles"]["primary"] = _profile(cfg, chain.names("primary", cfg),
                                                 config.read(runtime / "state.json", {}), True,
                                                 primary.stat().st_mtime_ns, snapshot, directory)
    registry = directory / profiles.REGISTRY
    for profile, entry in sorted(profiles.read_registry(directory).items()):
        state = runtime / ("profile-" + profile) / "state.json"
        result["profiles"][profile] = _profile(entry, chain.names(profile, entry), config.read(state, {}),
                                               entry["enabled"], registry.stat().st_mtime_ns, snapshot, directory, profile)
    # Backup faults are actionable but must not trigger a transport rollback.
    from . import backup_panel
    backups = backup_panel.health(directory, runtime)
    if backups:
        result["backups"] = backups
    result["system_issues"] = [cause for cause, passed in (
        ("service", result["service_active"]), ("manifest", result["manifest_ok"]),
        ("xray", result["xray"]), ("missing_primary", "primary" in result["profiles"])) if not passed]
    result["ok"] = not result["system_issues"] and all(view["ok"] for view in result["profiles"].values())
    return result
