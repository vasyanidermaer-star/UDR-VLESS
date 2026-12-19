"""Notification endpoints. Private delivery is bound to one adjacent LAN peer."""
import base64
import ipaddress
import json
import re
from urllib.parse import urlsplit

from . import dnswire, pbr, routeconfig

PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
BAD_URL = "Укажите полный HTTPS-адрес без логина и пароля. Для локального получателя закрепите IPv4."
BAD_LAN = "Для доставки по LAN нужен другой адрес в подключённой локальной подсети UDR."
BAD_HTTP = "Для HTTP нужны отдельное согласие, адрес LAN и URL без параметров. Токены и заголовки доступа запрещены."
BAD_PIN = "Для своего HTTPS-сервера в LAN укажите SHA-256 открытого ключа в Base64."


def private(value):
    try:
        if isinstance(value, str):
            address = ipaddress.IPv4Address(value)
            if str(address) == value and any(address in net for net in PRIVATE):
                return address
    except ValueError:
        pass
    raise ValueError(BAD_LAN)


def endpoint(url, lan_ip=None, *, lan_http=False, lan_spki=None):
    if (not isinstance(url, str) or len(url) > 1024 or any(ord(c) < 33 or ord(c) > 126 for c in url)
            or "\\" in url or "#" in url):
        raise ValueError(BAD_URL)
    peer = private(lan_ip) if lan_ip is not None else None
    if type(lan_http) is not bool or lan_http and (not peer or "?" in url or lan_spki is not None):
        raise ValueError(BAD_HTTP)
    if lan_spki is not None:
        if (not peer or not isinstance(lan_spki, str) or not re.fullmatch(r"[a-zA-Z0-9+/]{43}=", lan_spki)
                or base64.b64encode(base64.b64decode(lan_spki)).decode("ascii") != lan_spki):
            raise ValueError(BAD_PIN)
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        port = parsed.port
        if (parsed.scheme != ("http" if lan_http else "https") or not host or port == 0
                or parsed.netloc.lower() != host + (f":{port}" if port is not None else "")):
            raise ValueError
        try:
            address = ipaddress.IPv4Address(host)
        except ValueError:
            dnswire.hostname(host)
            # Do not let a client interpret an alternative numeric IP spelling as a host.
            if all(re.fullmatch("0x[0-9a-f]+|[0-9]+", piece) for piece in host.split(".")):
                raise ValueError
        else:
            if str(address) != host or (address != peer if peer else not routeconfig.public4(host)):
                raise ValueError
        return host, port or (80 if lan_http else 443)
    except ValueError:
        raise ValueError(BAD_URL) from None


def adjacent(value, wan):
    peer = private(value)
    try:
        route, = json.loads(pbr._run("ip", "-j", "-4", "route", "get", value))
        device = route["dev"]
        if (not isinstance(wan, str) or not pbr.IFNAME.fullmatch(wan) or device == wan
                or not re.fullmatch(r"br(?:[0-9]{1,4}|-lan)(?:\.[0-9]{1,4})?", device)
                or route.get("type", "unicast") != "unicast" or route.get("dst") != value
                or any(k in route for k in ("gateway", "via", "encap", "nhid"))):
            raise ValueError
        interface, = json.loads(pbr._run("ip", "-j", "-4", "addr", "show", "dev", device))
        if interface["ifname"] != device or "UP" not in interface["flags"]:
            raise ValueError
        for item in interface["addr_info"]:
            if item.get("family") == "inet" and item["local"] == route.get("prefsrc"):
                network = ipaddress.IPv4Interface(f'{item["local"]}/{item["prefixlen"]}').network
                if (peer in network and peer not in (network.network_address, network.broadcast_address)
                        and value != item["local"]):
                    return device
    except (ValueError, KeyError, TypeError, AttributeError, RuntimeError, OSError):
        pass
    raise ValueError(BAD_LAN)
