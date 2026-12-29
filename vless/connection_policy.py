"""Optional ordered LAN selectors for a single verified PBR rail.

No untrusted fragments, interface names, marks or table numbers enter an
iptables command. Both the marking and independent forwarding guard use the
same normalized selectors, after local destinations and before broad rules.
"""

import hashlib
import ipaddress
import json
import re

from . import route_exits

BAD = "Проверьте приоритет, VLAN, подсеть, MAC, протокол и порт правила."
V6 = "Для части VLAN укажите MAC клиента или соответствующую подсеть IPv6."
CLASH = "Приоритет правила уже используется."
BRIDGE = re.compile("br[0-9]{1,10}")
MAC = re.compile("(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
FIELDS = {"priority", "device", "source", "source6", "mac", "protocol", "port"}


def require(ok, message=BAD):
    if not ok:
        raise ValueError(message)


def normalize(rows, net=None):
    require(type(rows) is list and len(rows) <= 16)
    result = []
    priorities = set()
    for row in rows:
        require(isinstance(row, dict) and set(row) == FIELDS)
        require(all(type(row[k]) is str and len(row[k]) <= 64 for k in FIELDS - {"priority", "port"}))
        n = row["priority"]
        require(type(n) is int and 1 <= n <= 65535)
        require(n not in priorities, CLASH)
        priorities.add(n)
        dev = row["device"]
        require(BRIDGE.fullmatch(dev))
        src = ipaddress.IPv4Network(row["source"])
        require(src.is_private and not src.is_loopback and not src.is_link_local)
        src6 = row["source6"]
        if src6:
            require("%" not in src6)
            v6 = ipaddress.IPv6Network(src6)
            require(not v6.is_multicast and not v6.is_link_local and not v6.network_address.ipv4_mapped)
            src6 = str(v6)
        mac = row["mac"].lower()
        if mac:
            require(MAC.fullmatch(mac) and not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00")
        if net is not None:
            match = next(
                (
                    lan
                    for lan in net["lans"]
                    if lan["device"] == dev and src.subnet_of(ipaddress.IPv4Network(lan["network"]))
                ),
                None,
            )
            require(match and dev not in net["wans"])
            require(mac or src6 or str(src) == match["network"], V6)
        proto = row["protocol"]
        port = row["port"]
        require(proto in ("all", "tcp", "udp") and type(port) is int and 0 <= port <= 65535)
        require(not port or proto != "all")
        result.append(
            dict(priority=n, device=dev, source=str(src), source6=src6, mac=mac, protocol=proto, port=port)
        )
    return sorted(result, key=lambda r: r["priority"])


def proof(group):
    fields = [group["id"], group["tun"], group.get("rules", [])]
    return hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()[:20]


def selector(row, v6=False):
    terms = ["-i", row["device"]]
    source = row["source6"] if v6 else row["source"]
    if source:
        terms += ["-s", source]
    if row["mac"]:
        terms += ["-m", "mac", "--mac-source", row["mac"]]
    if row["protocol"] != "all":
        terms += ["-p", row["protocol"]]
        if row["port"]:
            terms += ["--dport", str(row["port"])]
    return " ".join(terms)


def planned(base):
    from . import connections as db

    try:
        info = (base / db.FILE).stat()
    except FileNotFoundError:
        return {}
    return {
        slot: group
        for slot, group in db._bound(base, (info.st_ino, info.st_mtime_ns)).items()
        if group.get("rules")
    }


def resolve(groups, base, cfg, entries, bridges, active, pbr_ok):
    owners = {"primary": dict(cfg, _exit_active=active), **entries}
    applied = {}
    rules = []
    for slot, g in groups.items():
        owner = owners.get(slot)
        dest = None
        if pbr_ok and owner and owner.get("_connection_group") == g["id"]:
            dest = route_exits.resolve("channel:" + slot + ":" + owner["rail"], owners, base)
        rows = normalize(g["rules"])
        if dest and all(row["device"] in bridges for row in rows):
            applied[g["id"]] = proof(g)
        for row in rows:
            if row["device"] in bridges and row["device"] != cfg["wan"]:
                rules.append((row["priority"], selector(row), selector(row, True), dest))
    return sorted(rules, key=lambda r: r[0]), applied


def actions(selectors, direct, clear, *, guard=False, v6=False):
    result = []
    for _, v4, dual, dest in selectors:
        result.extend(route_exits.action(dual if v6 else v4, dest, direct, clear, guard=guard, v6=v6))
    return result
