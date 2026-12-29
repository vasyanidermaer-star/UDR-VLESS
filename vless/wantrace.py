"""On-demand IPv4 TCP traceroute to a configured VLESS endpoint."""

import ipaddress
import json
import os
import re
import subprocess

from . import chain, config, pbr, profiles

HOP = re.compile(
    r"\s*(\d{1,2})\s+(?:\*|([\d.]+)\s+(\d{1,5}(?:\.\d{1,6})?)\s+ms"
    r"(?:\s+(![A-Z]|!\d{1,3}|!F-\d{1,5}))?)\s*"
)


def _route_uses_wan(address, wan):
    try:
        routes = json.loads(pbr._run("ip", "-j", "-4", "route", "get", address, "oif", wan))
    except (RuntimeError, ValueError):
        return False
    return (isinstance(routes, list) and len(routes) == 1 and isinstance(routes[0], dict)
            and routes[0].get("dev") == wan)


def _hops(output, address, limit, show_addresses):
    rows = []
    reached = False
    for line in output.splitlines():
        match = HOP.fullmatch(line)
        if not match:
            continue
        number, raw, delay, annotation = match.groups()
        number = int(number)
        if number != len(rows) + 1 or number > limit:
            break
        hop = {"hop": number, "rtt_ms": None}
        if raw:
            try:
                ip = str(ipaddress.IPv4Address(raw))
            except ValueError:
                break
            hop["rtt_ms"] = float(delay)
            if annotation:
                hop["annotation"] = annotation
            if show_addresses:
                hop["address"] = ip
            reached = ip == address and not annotation
        rows.append(hop)
        if reached:
            break
    return rows, reached


def trace(role, profile="primary", max_hops=16, show_addresses=False, directory=config.BASE):
    if role not in chain.ROLES or profile not in ("primary", *profiles.IDS):
        raise ValueError("Проверьте канал и ID профиля.")
    config.integer(max_hops, 1, 30, "Число переходов")
    if profile == "primary":
        entry = config.read(directory / "config.json", {})
    else:
        entry = profiles.read_registry(directory).get(profile, {})
        if not entry.get("enabled"):
            raise ValueError("Выбранный профиль VLESS не включён.")
        if "shared" in entry:
            from . import shared
            ref = shared.probe_ref(profile, role, directory)
            if not ref:
                raise ValueError(shared.STALE)
            result = trace(ref.owner_role, "primary", max_hops, show_addresses, directory)
            ref.check(directory)
            return dict(result, profile=profile, role=role)
    if not isinstance(entry, dict) or not config.configured(entry):
        raise ValueError("Сначала настройте VLESS.")
    index = chain.ROLES.index(role)
    servers = chain.servers(entry)
    if index >= len(servers):
        raise ValueError("В профиле нет такого канала.")
    server = servers[index]
    if "nexus" in server:
        raise ValueError("Для Nexus используйте проверку HTTP/3 в разделе «Туннели».")
    saved = entry.get("ips")
    if not isinstance(saved, list) or len(saved) != len(config.base_roles(entry)):
        raise ValueError("Нет сохранённого IPv4 выбранного сервера VLESS.")
    address = config._validate_ip(chain.addresses(entry)[index])
    host = server["host"]
    if host.replace(".", "").isdigit() and host != address:
        raise ValueError("Сохранённый IPv4 не совпадает с адресом в ссылке VLESS.")
    wan = pbr._validate(entry)["wan"]
    result = {"profile": profile, "role": role, "protocol": "tcp", "target_source": "saved_ipv4",
              "max_hops": max_hops, "reached": False, "hops": []}
    if show_addresses:
        result.update(target=address, port=server["port"], interface=wan)
    return bound(result, wan, address, server["port"], max_hops, show_addresses)


def bound(result, wan, address, port, max_hops, show_addresses):
    if not _route_uses_wan(address, wan):
        return dict(result, error="wan_route_unavailable")
    cmd = ["traceroute", "-4", "-n", "-T", "-i", wan, "-p", str(port),
           "-q", "1", "-N", "1", "-w", "1", "-m", str(max_hops), address]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                              timeout=max_hops + 5, env={**os.environ, "LC_ALL": "C"})
    except FileNotFoundError:
        return dict(result, error="traceroute_missing")
    except subprocess.TimeoutExpired:
        return dict(result, error="traceroute_timeout")
    except OSError:
        return dict(result, error="traceroute_failed")
    result["hops"], reached = _hops(proc.stdout, address, max_hops, show_addresses)
    if proc.returncode:
        return dict(result, error="traceroute_failed")
    if not result["hops"]:
        return dict(result, error="invalid_result")
    result["reached"] = reached
    return result
