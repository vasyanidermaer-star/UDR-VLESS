"""Routing policy settings. All inputs are data, never shell fragments."""
import ipaddress
import re
from urllib.parse import urlsplit

from . import dnswire

COUNTRIES = frozenset("""ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg eh er es et fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um us uy uz va vc ve vg vi vn vu wf ws xk ye yt za zm zw""".split())
GEO_URL = "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/%s/ipv4-aggregated.txt"
BLOCKED_URL = "https://antifilter.download/list/allyouneed.lst"
LOCAL4 = tuple(ipaddress.IPv4Network(x) for x in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"))
LOCAL6 = ("::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.I)
DEFAULT = dict(geoip_cn=True, geourl_cn=False, mode="all", countries="", list_urls=BLOCKED_URL, direct_domains="",
               tunnel_domains="", direct_subnets="", tunnel_subnets="", tunnel_clients="",
               devices="", extra_subnets="", extra_mode="all", list_path="auto", native_scope="auto", router_pbr="off")


def words(value, limit=128, size=8192):
    if not isinstance(value, str) or len(value) > size:
        raise ValueError("Маршрутизация: недопустимый размер списка.")
    parts = list(dict.fromkeys(value.replace(",", " ").split()))
    if len(parts) > limit:
        raise ValueError("Маршрутизация: слишком много элементов.")
    return parts


def cidrs(value, limit=128):
    out = []
    for item in words(value, limit):
        try:
            net = ipaddress.IPv4Network(item, strict=False)
        except ValueError:
            raise ValueError("Маршрутизация: нужен IPv4 или IPv4/CIDR.") from None
        if net.prefixlen == 0:
            raise ValueError("Маршрутизация: 0.0.0.0/0 недопустим; используйте общий режим.")
        out.append(str(net))
    return list(dict.fromkeys(out))


# Only these server interfaces may receive a synthetic on-link return
# route. Routed tunnels (including VPNs with a gateway) use their native
# routes. Never turn a WAN, an outgoing UniFi client or a VLESS TUN into
# a selectable source just because it has an address.
VPN_SERVER = re.compile(r"(?:wgsrv|wgserver|tlprt)[0-9]+")
VPN_PREFIXES = {
    "wireguard": ("wgsrv", "wgserver"),
    "teleport": ("tlprt",),
    "site": ("wgsts", "wgs2s", "wgsite", "wgsm", "wgmesh", "s2s"),
    "ipsec": ("vti", "ipsec", "xfrm"),
    "openvpn": ("vtun", "ovpnsrv", "ovpns", "ovpns2s", "openvpn"),
    "tunnel": ("wg", "tun", "ppp", "tailscale"),
}


def vpn_kind(iface):
    if not isinstance(iface, str) or not 1 <= len(iface) <= 15:
        return None
    match = re.fullmatch(r"([a-z][a-z0-9]*?)[0-9]+", iface)
    if match:
        return next((kind for kind, names in VPN_PREFIXES.items() if match[1] in names), None)
    return None


def vpn_sources(value):
    """Preserve old CIDRs. Discovered UniFi server networks can also pin their ingress."""
    result = {}
    for entry in words(value, 32):
        raw, separator, iface = entry.partition("@")
        if not raw or (separator and not vpn_kind(iface)):
            raise ValueError("Укажите IPv4/CIDR или IPv4/CIDR с входящим VPN-интерфейсом после @.")
        cidr = ipaddress.IPv4Network(cidrs(raw, 1)[0])
        if cidr in result and result[cidr] != iface:
            raise ValueError("Для каждой VPN-подсети укажите только один интерфейс.")
        if any(iface != peer and cidr.overlaps(other) for other, peer in result.items()):
            raise ValueError("Пересекающиеся VPN-подсети должны иметь одинаковую привязку к интерфейсу.")
        result[cidr] = iface
    return {str(net): dev for net, dev in result.items()}


def vpn_targets(d):
    """Network to explicit assignment. Each source is independent of the destination lists."""
    return {row["value"].split("@")[0]: row for row in d.get("assignments", ()) if row["kind"] == "vpn"}


def configured_vpns(d):
    """Combine legacy policy sources with per-network exits, preserving known ingress pins."""
    known = vpn_sources(d.get("extra_subnets", ""))
    for net, row in vpn_targets(d).items():
        pin = row["value"].partition("@")[2]
        if pin and known.get(net) and pin != known[net]:
            raise ValueError("Для каждой VPN-подсети укажите только один интерфейс.")
        known[net] = pin or known.get(net, "")
    if len(known) > 32:
        raise ValueError("Можно добавить до 32 подсетей.")
    # Recheck overlaps across both types of settings. A more specific exit
    # (for example one client /32) is allowed on the same incoming link.
    return vpn_sources(" ".join(n + ("@" + dev if dev else "") for n, dev in known.items()))


def public4(ip):
    ip = ipaddress.IPv4Address(ip)
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def source_url(value):
    if (not isinstance(value, str) or len(value) > 1024
            or any(ord(c) < 33 or ord(c) > 126 for c in value) or "\\" in value):
        raise ValueError("Список: нужен HTTPS URL.")
    try:
        u = urlsplit(value)
        if (u.scheme != "https" or not u.hostname or u.username is not None
                or u.password is not None or u.port not in (None, 443) or u.fragment):
            raise ValueError
        try:
            ip = ipaddress.ip_address(u.hostname)
        except ValueError:
            dnswire.hostname(u.hostname)
        else:
            if ip.version != 4 or not public4(ip):
                raise ValueError
    except ValueError:
        raise ValueError("Список: только публичный HTTPS URL без учётных данных, на порту 443.") from None
    return value


def device_map(value):
    if not isinstance(value, str) or len(value) > 8192:
        raise ValueError("Устройства: слишком длинный список.")
    result = {}
    for line in value.splitlines():
        p = line.replace(",", " ").split()
        if not p:
            continue
        if len(p) != 2 or not MAC.fullmatch(p[0]) or p[1] not in ("vpn", "direct"):
            raise ValueError("Устройства: одна строка MAC vpn или MAC direct.")
        result[p[0].lower()] = p[1]
    if len(result) > 64:
        raise ValueError("Устройства: не более 64 правил.")
    return result


EXIT = re.compile(r"(channel|role|vless):(primary|[1-8]):(wgclt[0-9]{1,10})(?::([a-f0-9]{32}|main|backup|extra[1-6]))?")
KINDS = ("domain", "list", "country", "vpn")


def assignments(rows):
    """Explicit destination and incoming VPN rules independent of the GeoIP mode."""
    if not isinstance(rows, list) or len(rows) > 360:
        raise ValueError("Проверьте размер списка назначений.")
    found, result = set(), []
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"kind", "value", "target"}:
            raise ValueError("Проверьте назначение маршрута.")
        kind, src, dest = row["kind"], row["value"], row["target"]
        if kind not in KINDS or not isinstance(src, str) or not isinstance(dest, str):
            raise ValueError("Проверьте вид назначения и выход.")
        if dest != "wan":
            match = EXIT.fullmatch(dest)
            if (not match or (match[1] == "channel") != (match[4] is None)
                    or (match[1] == "vless") != (len(match[4] or "") == 32)):
                raise ValueError("Выберите канал, сервер VLESS или WAN.")
        src = src.strip()
        if kind == "domain":
            src = dnswire.hostname(src.lstrip(".").rstrip("."))
            if src.replace(".", "").isdigit():
                raise ValueError("Введите домены без протокола и пути.")
        elif kind == "country":
            src = src.lower()
            if src not in COUNTRIES:
                raise ValueError("Выберите страну из списка.")
        elif kind == "vpn":
            if not src or len(src) > 35 or re.search(r"[\s,]", src):
                raise ValueError("Укажите одну VPN-подсеть для каждого назначения.")
            [(network, iface)] = vpn_sources(src).items()
            src = network + ("@" + iface if iface else "")
        else:
            src = source_url(src)
        identity = (kind, src.split("@")[0] if kind == "vpn" else src)
        if identity in found:
            raise ValueError("Для каждого назначения выберите один выход.")
        found.add(identity)
        result.append(dict(kind=kind, value=src, target=dest))
    for k, limit in (("domain", 256), ("country", 64), ("list", 8)):
        if sum(r["kind"] == k for r in result) > limit:
            raise ValueError("Доступно до 256 доменов, 64 стран и 8 списков.")
    if sum(r["kind"] == "vpn" for r in result) > 32:
        raise ValueError("Можно добавить до 32 подсетей.")
    if sum(len(r["value"]) for r in result) > 32768:
        raise ValueError("Сократите список назначений.")
    return sorted(result, key=lambda r: (KINDS.index(r["kind"]), r["target"] == "wan", r["value"]))


def validate_exits(d, previous, base):
    """Recheck new bindings under the configuration lock. Old broken pins stay closed."""
    from . import chain
    rows = d.get("assignments", [])
    old = (previous or {}).get("assignments", [])
    updates = [row for row in rows if row["target"] != "wan" and row not in old]
    if not updates:
        return
    available = chain.catalog(base)
    for row in updates:
        kind, slot, rail, node = EXIT.fullmatch(row["target"]).groups()
        entry = available.get(slot)
        channels = {role: row["id"] for role, row in (entry or {}).get("channels", {}).items()
                    if not row.get("reserved")}
        if (not entry or entry["rail"] != rail or kind != "channel" and entry["shared"]
                or kind == "vless" and node not in channels.values() or kind == "role" and node not in channels):
            raise ValueError("Выбранный канал или VLESS изменился. Обновите список выходов.")


def domain_exit(name, d):
    matches = (r for r in d.get("assignments", []) if r["kind"] == "domain"
               and (name == r["value"] or name.endswith("." + r["value"])))
    return max(matches, default=None, key=lambda r: len(r["value"]))


def normalize(value=None):
    if value is None:
        value = {}
    if not isinstance(value, dict) or set(value) - set(DEFAULT) - {"assignments"}:
        raise ValueError("Маршрутизация: неизвестные параметры.")
    d = dict(DEFAULT, **value)
    rows = assignments(d.pop("assignments", []))
    if rows:
        d["assignments"] = rows
    if d["mode"] not in ("all", "blocked", "geoip", "only_countries"):
        raise ValueError("Маршрутизация: неверный режим.")
    if d["extra_mode"] not in ("all", "policy") or d["list_path"] not in ("auto", "tunnel", "direct"):
        raise ValueError("Маршрутизация: неверный режим подсетей или загрузки.")
    if d["router_pbr"] not in ("off", "primary", "all"):
        raise ValueError("Выберите профили PBR для трафика самого роутера.")
    if d["native_scope"] not in ("auto", "full"):
        raise ValueError("Маршрутизация: неверный режим PBR.")
    cc = sorted(set(x.lower() for x in words(d["countries"], 64)))
    if any(x not in COUNTRIES for x in cc):
        raise ValueError("GeoIP: используйте двухбуквенные коды стран.")
    d["countries"] = " ".join(cc)
    if any(type(d[k]) is not bool for k in ("geoip_cn", "geourl_cn")):
        raise ValueError("Для баз CN нужны логические значения.")
    if cn_selected(d) and not (d["geoip_cn"] or d["geourl_cn"]):
        raise ValueError("Выберите хотя бы одну базу CN или снимите выбор Китая.")
    d["list_urls"] = "\n".join(source_url(x) for x in words(d["list_urls"], 8)) or BLOCKED_URL
    if d["mode"] in ("geoip", "only_countries") and not cc:
        raise ValueError("GeoIP: выберите хотя бы одну страну.")
    for key in ("direct_domains", "tunnel_domains"):
        d[key] = "\n".join(sorted(set(dnswire.hostname(x.lstrip(".").rstrip(".")) for x in words(d[key], 256))))
    for key in ("direct_subnets", "tunnel_subnets", "tunnel_clients"):
        d[key] = "\n".join(cidrs(d[key]))
    d["extra_subnets"] = "\n".join(cidr + ("@" + iface if iface else "")
                                     for cidr, iface in vpn_sources(d["extra_subnets"]).items())
    if rows:
        configured_vpns(d)
    d["devices"] = "\n".join("%s %s" % pair for pair in sorted(device_map(d["devices"]).items()))
    return d


def enabled(d):
    return d["router_pbr"] != "off" or lan_enabled(d)


def lan_enabled(d):
    return bool(d.get("assignments")) or d["mode"] != "all" or any(d[x] for x in ("direct_domains", "tunnel_domains",
        "direct_subnets", "tunnel_subnets", "devices", "extra_subnets"))


def cn_selected(d):
    return d["mode"] in ("geoip", "only_countries") and "cn" in d["countries"].split()


def use_domains(d):
    return cn_selected(d) and d.get("geourl_cn", False)


def list_sources(d):
    if d["mode"] in ("geoip", "only_countries"):
        return [GEO_URL % x for x in d["countries"].split() if x != "cn" or d.get("geoip_cn", True)]
    if d["mode"] == "blocked":
        return d["list_urls"].splitlines()
    return []


def domain_matches(name, values):
    return any(name == d or name.endswith("." + d) for d in values.splitlines())


def domain_kind(name, d):
    if domain_matches(name, d["direct_domains"]):
        return "direct"
    if domain_matches(name, d["tunnel_domains"]):
        return "vpn"
    return None
