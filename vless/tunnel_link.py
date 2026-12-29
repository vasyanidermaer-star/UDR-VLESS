"""Bind an existing, validated local transport to one ordinary failover TUN.

The encoded reference is private application state. It contains no executable path,
command or key material. The full record stays in the root-only local catalog.
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import re

from . import adapters, chain, config, nexus
from . import connection_engine as engine
from . import connections as catalog

PREFIX = "udr-tunnel:1:"
TYPES = {
    "hysteria2": ("Hysteria 2", "QUIC / TLS"),
    "wireguard": ("WireGuard", "WireGuard"),
    "amneziawg": ("AmneziaWG", "AmneziaWG"),
    "socks5": ("SOCKS5", "SOCKS5"),
    "http": ("HTTP CONNECT", "TCP"),
    "https": ("HTTPS CONNECT", "TLS"),
    "vless": ("VLESS", "Xray"),
}
KINDS = (*TYPES, "nexus")
INVALID = "Туннель отсутствует, изменён или несовместим. Откройте список туннелей."
V4 = "Для серверного адреса туннеля нужен публичный IPv4."
DUP_KEY = "Ключ WireGuard или AmneziaWG уже используется другим туннелем или группой."
GROUP = "Для этого канала уже выбран выход группы. Сначала отключите привязку TUN в «Подключениях»."
ID = re.compile(r"[0-9a-f]{20}")
WG = ("wireguard", "amneziawg")


def require(ok, message=INVALID):
    if not ok:
        raise ValueError(message)


def is_link(value):
    return isinstance(value, str) and value.startswith(PREFIX)


def _encode(values):
    raw = json.dumps(values, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def to_link(item):
    require(not item["blocked"] and item["type"] in KINDS)
    spec = item["config"]
    # Preserve the existing native paths, including the dedicated Nexus H3 client.
    if item["type"] == "nexus":
        return nexus.encode({k: v for k, v in spec.items() if k != "version"})
    if item["type"] == "vless" and not spec.get("mux", {}).get("enabled"):
        return spec["uri"] + ("#" + item["native_fragment"] if "native_fragment" in item else "")
    require(ID.fullmatch(item["id"]))
    return _encode([item["id"], item["type"], item["server"], item["port"], adapters.identity(item).hex()])


def parse(link):
    try:
        require(is_link(link) and len(link) < 1024)
        values = json.loads(base64.urlsafe_b64decode(link[len(PREFIX) :] + "===").decode("ascii"))
        require(isinstance(values, list) and len(values) == 5 and _encode(values) == link)
        uid, kind, host, port, digest = values
        require(ID.fullmatch(uid) and kind in TYPES and re.fullmatch(r"[a-f0-9]{64}", digest))
        require(adapters.host(host) == host and type(port) is int and adapters.number(port))
        return dict(
            host=host,
            port=port,
            type=TYPES[kind][0],
            security=TYPES[kind][1],
            flow="",
            encryption="",
            sni="",
            remark="",
            tunnel=link,
        )
    except (TypeError, KeyError, ValueError, RecursionError, OverflowError):
        raise ValueError(INVALID) from None


def identifier(link):
    parse(link)
    return json.loads(base64.urlsafe_b64decode(link[len(PREFIX) :] + "==="))[0]


def fetch(link, records):
    item = records.get(identifier(link))
    require(item and hmac.compare_digest(link, to_link(item)))
    return item


def references(cfg):
    return [
        link
        for link in (cfg.get("main"), cfg.get("backup"), *(r["link"] for r in chain.items(cfg)))
        if is_link(link)
    ]


def key_id(item):
    if item["type"] not in WG:
        return None
    private = item["config"]["interface"]["privatekey"]
    return hashlib.sha256(base64.b64decode(private, validate=True)).hexdigest()


def validate_usage(base, db, replacement=None, slot="primary", candidate=None):
    """Check all independent slots and enabled groups. Shared channels reuse a running owner."""
    from . import profiles

    owners = {"primary": config.read(base / "config.json", {}), **profiles.read_registry(base)}
    if replacement is not None:
        owners[slot] = replacement
    records = catalog.records(db)
    busy = set()
    used = set()

    def register(item):
        key = key_id(item)
        if key:
            require(key not in busy, DUP_KEY)
            busy.add(key)

    for name, cfg in owners.items():
        if not cfg.get("enabled", True) or cfg.get("shared"):
            continue
        for link in references(cfg):
            row = fetch(link, records)
            register(row)
            used.add(name)
    for group in db["groups"].values():
        if not group["enabled"]:
            continue
        require(not group.get("tun") or group["tun"] not in used, GROUP)
        for uid in [group["selected"]] if group["strategy"] == "manual" else group["order"]:
            register(records[uid])
    if candidate is not None:
        register(candidate)


def render(name, server, ip, mtu, wan):
    require(chain.allowed(name))
    return {
        "inbounds": [{"protocol": "tun", "settings": {"name": name, "mtu": mtu}}],
        "transport": dict(link=server["tunnel"], ip=ip, wan=wan),
    }


def address(ip):
    # The monitor supplies a numeric IP pinned during review or refreshed by DNS.
    require(isinstance(ip, str) and str(ipaddress.IPv4Address(ip)) == ip, V4)
    require(engine.public_ip(ip) == ip, V4)
    return ip


def _prepare(base, spec, store=None):
    meta = spec["transport"]
    item = fetch(meta["link"], catalog.records(catalog.get(base) if store is None else store))
    pinned = address(meta["ip"])
    require(engine.IFACE.fullmatch(meta["wan"]))
    if item["server"].replace(".", "").isdigit():
        require(item["server"] == pinned)

    def resolve(host):
        if host == item["server"]:
            return pinned
        return engine.public_ip(host)

    group = dict(ports=[], bridge=engine.ephemeral(), interval=0, dns=dict(catalog.DEFAULT_DNS))
    return item, group, meta["wan"], resolve


def validate(base, spec, *, store=None):
    """Check the selected worker and Xray locally. Do not start a client or bind a LAN port."""
    item, group, wan, resolve = _prepare(base, spec, store)
    if item["type"] == "vless":
        return vless_config(spec, item, wan)
    opts, companion = engine.render(item, group, wan, resolve=resolve)
    require(companion is None)
    engine.check_worker(base, opts)
    return engine.tun_render(spec, group["bridge"])


def vless_config(spec, item, wan):
    out = adapters.xray_out(item, spec["transport"]["ip"], wan)
    return dict(log=dict(loglevel="none", access="none", error="none"), inbounds=spec["inbounds"], outbounds=[out])


def launch(base, runtime, spec):
    item, group, wan, resolve = _prepare(base, spec)
    if item["type"] == "vless":
        return vless_config(spec, item, wan), None
    rendered = engine.tun_render(spec, group["bridge"])
    worker = engine.Worker(base, runtime, item, group, wan, resolve=resolve)
    return rendered, worker
