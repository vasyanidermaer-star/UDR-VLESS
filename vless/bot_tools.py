"""Narrow Telegram projections of the existing local diagnostics and service jobs."""
from collections import Counter
import ipaddress

from . import chain, diagnostics, display, integrations, reports, routecheck, versions


def _address(ip, full):
    if not ip:
        return "—"
    value = str(ipaddress.IPv4Address(ip))
    return value if full else value.rsplit(".", 1)[0] + ".x"


def clients(base, runtime, *, full):
    from . import active_clients
    state = active_clients.report(active_clients.snapshot(base,runtime), base, include_ip=True)
    lines = [f"Активных устройств · {state['devices']} · соединений {state['connections']}"]
    for i, row in enumerate(state["clients"][:32], 1):
        ip = _address(row["ip"],full)
        lines.append(f"{i}. {ip} · {row['profile']} / {row['role']} · TCP {row['tcp']} · UDP {row['udp']}")
    if state["limited"] or len(state["clients"]) > 32:
        lines.append("Неполная выборка. Подробности в панели UDR.")
    return "\n".join(lines)


def stats(base, runtime):
    lines = ["Доступность · переключения · RX / TX, МиБ"]
    for days in (1,7,30):
        report = reports.report(days,base,runtime)
        lines.append(f"{days} дн. · отсчётов {report['samples']}")
        for slot,row in report["profiles"].items():
            up = "—" if row["up_pct"] is None else str(row["up_pct"])+"%"
            lines.append(f"{slot} · {up} · {row['switches']} · {row['rx']/2**20:.1f} / {row['tx']/2**20:.1f}")
    return "\n".join(lines)


def domain(name, base, runtime):
    # A local routing estimate only. No direct comparison via the WAN.
    name = routecheck.validate(name)["domain"]
    if "." not in name:
        raise ValueError("Укажите домен сайта.")
    view = routecheck.check(name,directory=base,runtime=runtime)
    totals = Counter((row["effective"], row["reason"]) for row in view["rows"])
    labels = {"vpn":"VLESS", "direct":"напрямую", "blocked":"блокировка", "unknown":"нет данных"}
    return "\n".join([name + " · оценка IPv4 для основного PBR",
                      *[f"{labels[k]} · {reason} · {n}" for (k,reason),n in totals.items()]]) if totals else "Нет ответа DNS."


def channel(args, base, runtime):
    """Resolve a profile to a physical VLESS device, including shared routes."""
    if len(args) > 2:
        raise ValueError("Проверьте профиль и канал.")
    if len(args)==1 and args[0] in chain.ROLES:
        args = ["primary", args[0]]
    slot = display.resolve(args[0],base) if args else "primary"
    if slot not in chain.SLOTS:
        raise ValueError("Выберите профиль.")
    profile = integrations.snapshot(base,runtime)["profiles"][slot]
    role = args[1] if len(args)==2 else profile.get("active")
    if not profile["enabled"] or not profile["ready"] or role not in profile["channels"]:
        raise ValueError("Дождитесь готовности канала.")
    entry = versions.current(base,slot)
    if "shared" in entry:
        return "primary", entry["shared"][chain.ROLES.index(role)]
    return slot, role


def diagnostic(command, args, base, runtime, *, full=False):
    from . import tool_control
    slot,role = channel(args,base,runtime)
    if command == "/ip":
        value = diagnostics.safe(diagnostics.external_ip, chain.live_device(slot,role,base))
        return f"{slot} / {role} · внешний IPv4 · {_address(value,full)}"
    result = tool_control.request("diagnose",dict(profile=slot,role=role),runtime=runtime)
    lines = [f"{slot} / {role} · HTTPS {result.get('https_ms') if result.get('https_ms') is not None else '—'} мс"]
    for name,key in (("DNS UDP","udp_dns"),("DoH","doh"),("MTU","mtu_ok")):
        lines.append(name + (" ✓" if result.get(key) else " ×"))
    return "\n".join(lines)


def speed(fields, base, runtime):
    from . import tool_control
    result = tool_control.request("speed",dict(fields, streams=2, mib=4),runtime=runtime)
    reports.record_speed(fields["profile"],fields["role"],result,base)
    down = result["samples"][-1]["mbps"]
    up = result.get("upload_mbps")
    return f"{fields['profile']} / {fields['role']} · {down} ↓ / {up if up is not None else '—'} ↑ Мбит/с"


def service_fields(action, base):
    from . import modules, service_jobs, boot, upgrade
    if action in upgrade.SERVICES:
        current = service_jobs.snapshot(base,boot.UNITS,boot.LINK)
    elif action in modules.ACTIONS and action != "pause.bot":
        current = modules.view(base)
    else:
        raise ValueError("Проверьте имя модуля.")
    if action not in current["allowed"]:
        raise ValueError("Обновите список служб.")
    return dict(action=action,expected=current["expected"])


def service(fields,base):
    from . import modules, service_jobs, upgrade
    if fields["action"] in upgrade.SERVICES:
        service_jobs.launch(fields,base,origin="bot")
    elif fields["action"] in modules.ACTIONS and fields["action"] != "pause.bot":
        modules.change(fields,base,"bot")
    else:
        raise ValueError("Проверьте имя модуля.")
