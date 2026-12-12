"""Local UniFi LAN labels and transactional MAC policy edits."""
from pathlib import Path
import time

from . import config, routeconfig as policy

LEASES = (Path("/run/dnsmasq.lease"), Path("/data/udapi-config/dnsmasq.lease"),
          Path("/var/lib/misc/dnsmasq.leases"))
HOSTS = Path("/run/dnsmasq.dns.conf.d/hosts.d")


def _lines(path):
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            return
        with path.open(encoding="utf-8", errors="replace") as stream:
            for i, line in enumerate(stream):
                if i > 8192:
                    break
                if len(line) <= 1024 and not line.lstrip().startswith("#"):
                    yield line.split()
    except OSError:
        return


def _label(text):
    if text in ("", "*", "-", "localhost") or len(text) > 128 or not text.isprintable():
        return None
    return text.removesuffix(".")


def attach_names(devices, leases=LEASES, hosts=HOSTS):
    """Match only observed LAN peers. Never issue PTR queries or return whole files."""
    names, aliases, owners = {}, {}, {}
    for path in leases:
        for fields in _lines(path):
            if len(fields) < 4:
                continue
            expiry, mac, ip, name = fields[:4]
            if not expiry.isdecimal() or (int(expiry) and int(expiry) < time.time()):
                continue
            if policy.MAC.fullmatch(mac):
                owners.setdefault(ip, mac.lower())
            if policy.MAC.fullmatch(mac) and _label(name):
                names.setdefault((mac.lower(), ip), _label(name))
    try:
        paths = sorted(hosts.iterdir())[:64]
    except OSError:
        paths = []
    for path in paths:
        for fields in _lines(path):
            if len(fields) >= 2 and _label(fields[1]):
                aliases.setdefault(fields[0], _label(fields[1]))
    for row in devices:
        label = names.get((row["mac"], row["ip"]))
        if not label and owners.get(row["ip"], row["mac"]) == row["mac"]:
            label = aliases.get(row["ip"])
        if label:
            row["name"] = label
    return devices


def inventory(devices, query="", directory=config.BASE):
    cfg = config.read(directory / "config.json", {})
    routes = policy.device_map(policy.normalize(cfg.get("routing"))["devices"])
    result = []
    seen = set()
    for row in devices:
        seen.add(row["mac"])
        result.append(dict(row, mode=routes.get(row["mac"], "auto")))
    for mac in routes.keys() - seen:
        result.append({"mac": mac, "mode": routes[mac], "ip": "", "interface": ""})
    query = query.strip().casefold()
    return sorted((row for row in result if query in " ".join(row.values()).casefold()),
                  key=lambda r: (r.get("name", "").casefold(), r["mac"]))


def edit(macs, mode, directory=config.BASE):
    if mode not in ("vpn", "direct", "auto") or not macs or any(
            not isinstance(mac, str) or not policy.MAC.fullmatch(mac) for mac in macs):
        raise ValueError("Нужны MAC-адреса и режим vpn, direct или auto.")
    cfg = config.read(directory / "config.json")
    routing = policy.normalize(cfg.get("routing"))
    rules = policy.device_map(routing["devices"])
    for mac in set(item.lower() for item in macs):
        if mode == "auto":
            rules.pop(mac, None)
        else:
            rules[mac] = mode
    routing["devices"] = "\n".join(mac + " " + action for mac, action in sorted(rules.items()))
    return config.update_routing(routing, directory=directory, expected=config.policy_etag(cfg))
