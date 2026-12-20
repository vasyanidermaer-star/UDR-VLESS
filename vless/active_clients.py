"""On-demand IPv4 NAT statistics for LAN peers with a confirmed Xray path."""
from collections import Counter
import time

from . import chain, clients, config, metrics, netfilter, pbr, routecheck, router_reconnect

MAX_GROUPS = 256


def _paths(base, runtime):
    sources = {}
    view = metrics.snapshot(base, runtime, sources=sources)
    routes, missing = {}, False
    shared = {name for slot,(entry,_) in sources.items() if entry.get("enabled") and "shared" in entry
              for name in chain.names(slot,entry)}
    primary = sources["primary"][0]
    for slot, profile in view["profiles"].items():
        if not profile["enabled"]:
            continue
        entry, state = sources[slot]
        if not profile["ready"] or state.get("pbr_ok") is not True:
            missing = True
            continue
        role = profile["active"]
        if profile["emergency_wan"] or not role:
            continue
        name = chain.names(slot,entry)[chain.ROLES.index(role)]
        if name in shared:
            address = chain.layout("primary", primary)[1].get(name)
            if not address:
                missing = True
                continue
            number, _, mask = pbr._mark(entry.get("mark")).partition("/")
            routes.setdefault(address, []).append((slot,role,state["generation"],int(number,16),int(mask or "ffffffff",16)))
        else:
            address = chain.layout(slot, entry)[1][name]
            routes[address] = (slot, role, state["generation"])
    return routes, missing


def _peers(devices):
    owners = {}
    for item in devices:
        ip, mac = item["ip"], item["mac"]
        if ip and owners.setdefault(ip, mac) != mac:
            owners[ip] = None
    return {ip: mac for ip, mac in owners.items() if mac}


def _counts(text, peers, routes):
    """Match original source to a known LAN peer and reply destination to the translated TUN."""
    groups = {}
    ambiguous = False
    for line in text.splitlines():
        terms = line.split()
        if terms[:1] == ["ipv4"]:
            terms = terms[2:]
        if not terms or terms[0] not in ("tcp", "udp") or "[UNREPLIED]" in terms:
            continue
        proto = terms[0]
        if proto == "tcp" and "ESTABLISHED" not in terms:
            continue
        if any(t.startswith("zone=") and t != "zone=0" for t in terms):
            continue
        pairs = netfilter.IPV4_TUPLE.findall(line)
        if len(pairs) != 2:
            continue
        (src, dst, _, dport), (server, address, sport, _) = pairs
        route = routes.get(address)
        if src not in peers or not route or server != dst or sport != dport:
            continue
        if isinstance(route,list):
            marks = [t[5:] for t in terms if t.startswith("mark=")]
            try:
                mark = int(marks[0],0) if len(marks)==1 else None
            except ValueError:
                mark = None
            options = [r[:3] for r in route if mark is not None and 0 <= mark < 2**32 and mark & r[4] == r[3]]
            if len(options) != 1:
                ambiguous = True
                continue
            route = options[0]
        slot, role, _ = route
        key = (peers[src], src, slot, role)
        groups.setdefault(key, Counter())[proto] += 1
    ordered = sorted(groups, key=lambda group: (-sum(groups[group].values()), group))
    return [[*key, groups[key]["tcp"], groups[key]["udp"]] for key in ordered[:MAX_GROUPS]], ambiguous or len(ordered) > MAX_GROUPS


def snapshot(base=config.BASE, runtime=config.RUN):
    routes, missing = _paths(base, runtime)
    devices = routecheck.devices()
    peers = _peers(devices)
    limited = missing or len(devices) >= 256 or len(peers) != len(devices)
    groups = []
    if routes and peers:
        groups, truncated = _counts(router_reconnect.table_snapshot(), peers, routes)
        after, stale = _paths(base, runtime)
        if routes != after:
            raise ValueError("Маршруты изменились. Обновите список устройств.")
        limited |= truncated or stale
    # Compact internal reply stays within the 32 KiB controller socket limit.
    return dict(time=int(time.time()), groups=groups, limited=limited)


def report(view, base=config.BASE, *, include_ip=False):
    """Recheck neighbor ownership before attaching current labels. Return no remote addresses."""
    limited, result = view["limited"], []
    if view["groups"]:
        devices = routecheck.devices()
        peers = _peers(devices)
        names = {row["mac"]:row.get("name", "") for row in clients.inventory(devices, directory=base)}
        for mac, ip, slot, role, tcp, udp in view["groups"]:
            if peers.get(ip) != mac:
                limited = True
                continue
            result.append(dict(mac=mac, name=names.get(mac, ""), profile=slot, role=role, tcp=tcp, udp=udp))
            if include_ip:
                result[-1]["ip"] = ip
    return dict(time=view["time"], limited=limited, clients=result, devices=len({r["mac"] for r in result}),
                connections=sum(r["tcp"] + r["udp"] for r in result))
