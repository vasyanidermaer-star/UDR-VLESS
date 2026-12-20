"""Local UniFi LAN labels and transactional MAC policy edits."""
import fcntl
from pathlib import Path
import time

from . import config, controller, routeconfig as policy

LABELS = "client-names.json"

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


def _check_label(mac, label):
    if (not isinstance(mac, str) or not policy.MAC.fullmatch(mac)
            or not isinstance(label, str) or not label.isprintable()
            or len(label) > 80 or label.strip() in ("-", "*")):
        raise ValueError("Укажите MAC и подпись длиной до 80 символов.")


def labels(directory=config.BASE):
    rows = config.read(directory / LABELS, {})
    if not isinstance(rows, dict) or len(rows) > 1024:
        raise ValueError("Проверьте список подписей устройств.")
    for mac, label in rows.items():
        _check_label(mac, label)
        if mac != mac.lower() or not label or label.strip() != label:
            raise ValueError("Проверьте подписи устройств.")
    return rows


def rename(mac, label, directory=config.BASE):
    _check_label(mac, label)
    mac = mac.lower()
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = labels(directory)
        if label.strip():
            rows[mac] = label.strip()
        else:
            rows.pop(mac, None)
        if len(rows) > 1024:
            raise ValueError("Сохранено максимальное число подписей.")
        config.save(directory / LABELS, rows)


def snapshot(devices, query="", directory=config.BASE):
    cfg = config.read(directory / "config.json", {})
    routes = policy.device_map(policy.normalize(cfg.get("routing"))["devices"])
    saved = labels(directory)
    names, status = controller.view(directory)
    result = []
    seen = set()
    for row in devices:
        mac = row["mac"]
        seen.add(mac)
        address, name = names.get(mac, (None, ""))
        if address and address != row["ip"]:
            name = ""
        device = dict(row, mode=routes.get(mac, "auto"))
        if name or mac in saved:
            device["local"] = row.get("name", "")
            device["unifi"] = name
            device["name"] = saved.get(mac, name)
            device["source"] = "manual" if mac in saved else "unifi"
        result.append(device)
    for mac in (routes.keys() | saved.keys()) - seen:
        device = {"mac": mac, "mode": routes.get(mac, "auto"), "ip": "", "interface": ""}
        if mac in saved:
            device.update(name=saved[mac], source="manual")
        result.append(device)
    query = query.strip().casefold()
    rows = sorted((row for row in result if query in " ".join(row.values()).casefold()),
                  key=lambda r: (r.get("name", "").casefold(), r["mac"]))
    return {"devices": rows, "controller": status}


def inventory(devices, query="", directory=config.BASE):
    return snapshot(devices, query, directory)["devices"]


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
