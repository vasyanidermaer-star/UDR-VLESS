"""Validation and local evidence for the optional IPv4 ingress policy."""
import hashlib
import ipaddress
from pathlib import Path
import re
import time

from . import chain, config, pbr, profiles, routeconfig, routelists, wan_rules

FILE = "wan-security.json"
AGE = 7 * 86400
PEER_MAX_AGE = 180
MAX_PORTS = 15
BASE = {"closed": [], "ports": [], "countries": [], "allow": [], "skip": [25, 80], "rate": 0, "hours": 1}
DEFAULTS = {**{k: v for k, v in BASE.items() if k != "hours"},
            "closed_hours": 24, "rate_hours": 1, "geo_tunnels": False}


def modern(data):
    if "hours" not in data:
        return dict(data)
    result = dict(data)
    hours = result.pop("hours")
    return dict(result, closed_hours=hours, rate_hours=hours, geo_tunnels=False)


def validate(policy, *, effective=False):
    if not isinstance(policy, dict) or set(policy) not in (set(BASE), set(DEFAULTS)):
        raise ValueError("Неверные поля защиты WAN.")
    result = {}
    for key in ("closed", "ports", "skip"):
        values = policy[key]
        if (type(values) is not list or len(values) > MAX_PORTS or
                any(type(x) is not int or not 1 <= x <= 65535 for x in values)):
            raise ValueError("Укажите до 15 портов от 1 до 65535.")
        result[key] = sorted(set(values))
    if set(result["closed"]) & set(result["ports"]):
        raise ValueError("Порт не может быть закрытым и доступным по стране одновременно.")
    countries = policy["countries"]
    limit = 16 if effective and policy.get("geo_tunnels") is True else 8
    if (type(countries) is not list or len(countries) > limit or
            any(not isinstance(x, str) or x not in routeconfig.COUNTRIES for x in countries)):
        raise ValueError("Укажите до восьми двухбуквенных кодов стран.")
    result["countries"] = sorted(set(countries))
    if bool(result["ports"]) != bool(result["countries"]):
        raise ValueError("Укажите одновременно страны и порты географического ограничения.")
    if type(policy["allow"]) is not list or len(policy["allow"]) > 64:
        raise ValueError("Допустимо до 64 доверенных адресов и сетей.")
    networks = []
    for value in policy["allow"]:
        if not isinstance(value, str):
            raise ValueError("Проверьте доверенные адреса IPv4.")
        try:
            network = ipaddress.IPv4Network(value, strict=True)
            if network.prefixlen < 8:
                raise ValueError
        except ValueError:
            raise ValueError("Укажите доверенный IPv4 или сеть с маской от /8 до /32.") from None
        networks.append(str(network))
    result["allow"] = sorted(set(networks))
    rate = policy["rate"]
    if type(rate) is not int or rate != 0 and not 2 <= rate <= 20:
        raise ValueError("Порог новых подключений за минуту должен быть от 2 до 20 или 0.")
    if "hours" in policy:
        if type(policy["hours"]) is not int or not 1 <= policy["hours"] <= 24:
            raise ValueError("Срок блокировки должен быть от 1 до 24 часов.")
        result["hours"] = policy["hours"]
    else:
        for field, limit in (("closed_hours", 720), ("rate_hours", 168)):
            if type(policy[field]) is not int or not 1 <= policy[field] <= limit:
                raise ValueError("Срок для закрытых портов от 1 до 720 ч, для частых подключений от 1 до 168 ч.")
            result[field] = policy[field]
        if type(policy["geo_tunnels"]) is not bool or policy["geo_tunnels"] and not result["countries"]:
            raise ValueError("Сначала укажите разрешённые страны и порты GeoIP.")
        result["geo_tunnels"] = policy["geo_tunnels"]
    if not (result["closed"] or result["ports"] or rate):
        raise ValueError("Укажите закрытые порты, ограничение по странам или частоте.")
    return dict(result, rate=rate)


def parse(args):
    def parts(value):
        return value.replace(",", " ").split()

    def ports(value):
        if not all(re.fullmatch(r"[0-9]{1,5}", x) for x in parts(value)):
            raise ValueError("Перечислите номера портов через запятую.")
        return list(map(int, parts(value)))

    data = dict(allow=parts(args.allow), skip=ports(args.skip_ports), countries=parts(args.countries.lower()),
                closed=ports(args.closed_ports), ports=ports(args.geo_ports), rate=args.rate)
    if args.hours is not None:
        if args.closed_hours is not None or args.rate_hours is not None or args.geo_tunnels:
            raise ValueError("Используйте либо --hours, либо отдельные сроки.")
        return validate(dict(data, hours=args.hours))
    return validate(dict(data, closed_hours=24 if args.closed_hours is None else args.closed_hours,
                         rate_hours=1 if args.rate_hours is None else args.rate_hours, geo_tunnels=args.geo_tunnels))


def settings(base):
    item = config.read(base / FILE, {})
    if not item and not (base / FILE).exists():
        return None
    if (not isinstance(item, dict) or set(item) not in ({"owner", "policy"}, {"owner", "policy", "derived"})
            or not isinstance(item["owner"], str)
            or not re.fullmatch(r"[a-f0-9]{12}", item["owner"])):
        raise ValueError("Проверьте файл настроек защиты WAN.")
    policy = validate(item["policy"]) if item["policy"] is not None else None
    if (policy or {}).get("geo_tunnels"):
        from . import wan_geo
        derived = wan_geo.validate(item.get("derived"))
        wan_geo.merge(policy, derived)
        return dict(owner=item["owner"], policy=policy, derived=derived)
    if "derived" in item:
        raise ValueError("Проверьте файл настроек защиты WAN.")
    return dict(owner=item["owner"], policy=policy)


def interface(base):
    cfg = config.read(base / "config.json", {})
    name = cfg.get("wan")
    if (not isinstance(name, str) or not pbr.IFNAME.fullmatch(name) or name == "lo" or
            name.startswith(("br", "switch", "wg", "tlprt")) or chain.allowed(name)):
        raise ValueError("Не удалось определить отдельный интерфейс WAN.")
    return name


def exemptions(base, policy):
    records = [config.read(base / "config.json"), *profiles.read_registry(base).values()]
    networks = set(policy["allow"]) | {str(net) for net in routeconfig.LOCAL4}
    for record in records:
        networks.update(str(ipaddress.IPv4Network(ip + "/32")) for ip in chain.addresses(record))
    return sorted(networks)


def peers(now):
    """Match identifiers locally. Never request private keys or return peer identities."""
    active = set()
    links = tuple(x for x in Path("/sys/class/net").iterdir()
                  if re.fullmatch(r"(?:wgsrv|tlprt)[0-9]+", x.name))
    for link in links:
        try:
            recent = pbr._run("wg", "show", link.name, "latest-handshakes")
            endpoints = pbr._run("wg", "show", link.name, "endpoints")
        except RuntimeError:
            if link.name.startswith("tlprt"):
                continue
            raise ValueError("Нельзя проверить активных клиентов VPN-сервера UniFi.") from None
        ids = set()
        for row in recent.splitlines():
            fields = row.split()
            if len(fields) == 2 and fields[1].isdigit() and 0 <= now - int(fields[1]) <= PEER_MAX_AGE:
                ids.add(fields[0])
        for row in endpoints.splitlines():
            fields = row.split()
            if len(fields) != 2 or fields[0] not in ids:
                continue
            try:
                ip = ipaddress.IPv4Address(fields[1].rsplit(":", 1)[0])
            except ValueError:
                continue
            if routeconfig.public4(ip):
                active.add(str(ip))
    return sorted(active)


def _without(candidates, values):
    possible = set(candidates)
    for value in values:
        for part in value.split(","):
            try:
                lo, _, hi = part.replace("-", ":").partition(":")
                left, right = int(lo), int(hi or lo)
                if not 0 <= left <= right <= 65535:
                    raise ValueError
            except ValueError:
                return set()
            possible.difference_update(x for x in candidates if left <= x <= right)
    return possible


def _portset(name):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,31}", name) or name.startswith("-"):
        return None
    meta = pbr._run("ipset", "list", name, "-terse")
    if "Type: bitmap:port" not in meta:
        return None
    rows = pbr._run("ipset", "save", name).splitlines()
    return [line.split()[2] for line in rows if line.startswith("add ") and len(line.split()) >= 3]


def _reserved(candidates, rules, table, wan):
    """Ignore known LAN-only rules. If a WAN service is ambiguous, decline to trap."""
    meta = wan_rules._base(rules, table)
    if not meta:
        return set()
    if table == "filter" and not re.search(r"^:UBIOS_WAN_LOCAL_USER\s", rules, re.M):
        return set()
    ports = set(candidates)
    for name, args, _ in wan_rules._records(rules, meta):
        inbound = wan_rules._arg(args, "-i", "--in-interface")
        if inbound and inbound != wan or name in ("OUTPUT", "POSTROUTING"):
            continue
        target = wan_rules._arg(args, "-j")
        if table == "filter":
            if target != "ACCEPT" or name not in ("INPUT", "UBIOS_WAN_LOCAL_USER", "UBIOS_WAN_LOCAL"):
                continue
        elif target not in ("DNAT", "REDIRECT"):
            continue
        if wan_rules._arg(args, "-p") not in ("", "tcp", "all"):
            continue
        states = set(wan_rules._arg(args, "--ctstate", "--state").split(","))
        if states <= {"ESTABLISHED", "RELATED"}:
            continue
        value = wan_rules._arg(args, "--dport", "--dports", "--destination-port", "--destination-ports")
        if value:
            ports = _without(ports, (value,))
            continue
        if wan_rules._set(args, "dst"):
            groups = [args[i + 1] for i, t in enumerate(args[:-2])
                      if t == "--match-set" and args[i + 2] == "dst" and (not i or args[i - 1] != "!")]
            port_lists = [v for v in map(_portset, groups) if v is not None]
            if port_lists:
                for values in port_lists:
                    ports = _without(ports, values)
                continue
        return set()
    return ports if meta["unparsed"] == 0 else set()


def closed(policy, wan, root=Path("/proc/net")):
    ports = set(policy["closed"])
    if not ports:
        return []
    for file in ("tcp", "tcp6"):
        try:
            data = (root / file).read_text().splitlines()
        except FileNotFoundError:
            if file == "tcp6":
                continue
            raise
        for line in data[1:]:
            fields = line.split()
            if len(fields) < 4:
                return []
            if fields[3] == "0A":
                ports.discard(int(fields[1].split(":")[1], 16))
    for table in ("filter", "nat"):
        ports = _reserved(ports, pbr._run("iptables-save", "-t", table), table, wan)
    return sorted(ports)


def _geo_key(countries):
    return hashlib.sha256(",".join(countries).encode("ascii")).hexdigest()[:16]


def _geo_path(base, countries):
    return base / ("wan-geo-" + _geo_key(countries) + ".json")


def _checked(countries, networks, stamp):
    if (type(stamp) is not int or stamp <= 0 or type(networks) is not list
            or not 50 <= len(networks) <= routelists.MAX_NETS):
        raise ValueError("Для ограничения WAN нужно не меньше 50 проверенных сетей IPv4.")
    seen = set()
    for raw in networks:
        if not isinstance(raw, str):
            raise ValueError("Неверный формат GeoIP.")
        net = ipaddress.IPv4Network(raw)
        if net.prefixlen < 8 or not routelists._public_network(net) or str(net) != raw or raw in seen:
            raise ValueError("Проверьте сети GeoIP для входящих правил.")
        seen.add(raw)
    digest = hashlib.sha256(("\n".join(networks)).encode()).hexdigest()
    return dict(countries=countries, networks=networks, digest=digest, time=stamp)


def load_geo(base, countries):
    if not countries:
        return None
    data = config.read(_geo_path(base, countries), {})
    if not isinstance(data, dict) or data.get("countries") != countries:
        return None
    result = _checked(countries, data.get("networks"), data.get("time"))
    if result["digest"] != data.get("digest"):
        raise ValueError("Контрольная сумма GeoIP для входящих правил не совпала.")
    return result


def fetch_geo(runtime, countries):
    if not countries:
        return None
    state = config.read(runtime / "state.json", {})
    active = state.get("active")
    if not state.get("pbr_ok") or not chain.primary(active):
        raise ValueError("Для загрузки списка стран нужен работающий основной профиль VLESS.")
    data = dict(mode="geoip", countries=" ".join(countries), list_path="tunnel", geoip_cn=True)
    nets = routelists.download(data, active)
    return _checked(countries, nets, int(time.time()))


def store_geo(base, result):
    if result:
        config.save(_geo_path(base, result["countries"]), result)


def expired(geo):
    return not geo or not 0 <= time.time() - geo["time"] < AGE


def preview(base, policy):
    policy = validate(policy)
    wan = interface(base)
    safe = closed(policy, wan)
    settings = modern(policy)
    return {"wan": wan, "closed": safe, "skipped": sorted(set(policy["closed"]) - set(safe)),
            "countries": policy["countries"], "geo_ports": policy["ports"],
            "closed_hours": settings["closed_hours"], "rate_hours": settings["rate_hours"],
            **({"hours":policy["hours"]} if "hours" in policy else {}),
            "rate": policy["rate"], "skip_ports": policy["skip"], "allow_count": len(policy["allow"]),
            "recent_peers": len(peers(int(time.time()))), "read_only": True}
