"""Direct VLESS links for two independent Xray TUNs.

Adapted from stebasha/UDR-Amnezia, awg/web/awgweb/vless.py. No subscriptions,
network requests or logging here. Values returned by the parser contain secrets.
"""

import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit
from uuid import UUID

from . import nexus


_TRANSPORTS = {"tcp": "tcp", "raw": "tcp", "ws": "ws", "websocket": "ws",
               "grpc": "grpc", "httpupgrade": "httpupgrade",
               "xhttp": "xhttp", "splithttp": "xhttp"}
_CTL = re.compile(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]")
_BAD_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_VLESS_ENCRYPTION = re.compile(
    r"mlkem768x25519plus\.(?:native|xorpub|random)\.[01]rtt"
    r"(?:\.[0-9-]{1,19})*(?:\.(?:[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{1579}))+"
)


def _host(value):
    """Accept canonical IPv4 or a DNS name, never getaddrinfo's short/octal IPv4."""
    value = value.lower().removesuffix(".")
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        labels = value.split(".")
        if (len(value) > 253 or not all(_LABEL.fullmatch(x) for x in labels)
                or all(re.fullmatch(r"0x[0-9a-f]+|[0-9]+", x) for x in labels)):
            raise ValueError("Нужен IPv4-адрес или доменное имя") from None
        return value
    if str(address) != value:
        raise ValueError("Проверьте формат IPv4-адреса")
    return str(address)


def _authority(value):
    if value:
        name, separator, port = value.partition(":")
        _host(name)
        if separator and not (re.fullmatch(r"[0-9]{1,5}", port) and 1 <= int(port) <= 65535):
            raise ValueError("Проверьте порт в host или authority")
    return value


def _parts(link):
    # urlsplit, UUID, UTF-8 and port errors can include portions of the URL.
    try:
        url = urlsplit(link)
        if (url.scheme != "vless" or url.netloc.count("@") != 1 or url.password is not None
                or not url.hostname or not url.port or url.path not in ("", "/")):
            raise ValueError
        uid = unquote(url.username or "", errors="strict")
        if len(uid) not in (32, 36) or uid.lower() not in (str(UUID(uid)), UUID(uid).hex):
            raise ValueError
        if _BAD_ESCAPE.search(url.query):
            raise ValueError
        # parse_qsl already decodes escapes. A path with %252F must retain %2F.
        fields = parse_qsl(url.query, keep_blank_values=True, errors="strict", max_num_fields=64)
        q = dict(fields)
        if len(q) != len(fields) or any(_CTL.search(k + v) for k, v in fields):
            raise ValueError
        remark = unquote(url.fragment, errors="strict")
    except ValueError:
        raise ValueError("Проверьте UUID, адрес, порт и кодировку ссылки vless://") from None
    return uid.lower(), _host(url.hostname), url.port, q, _CTL.sub("", remark).strip()[:80]


def parse_vless(link):
    """Decode one direct share link. Exceptions never echo untrusted input."""
    if not isinstance(link, str) or len(link) > 8192:
        raise ValueError("Нужна одна ссылка vless:// длиной до 8192 символов")
    link = link.strip()
    if not link.lower().startswith("vless://") or _CTL.search(link) or "://" in link[8:]:
        raise ValueError("Вставьте одну прямую ссылку vless://")
    uid, host, port, q, remark = _parts(link)
    net = _TRANSPORTS.get(q.get("type", "tcp").lower())
    if not net:
        raise ValueError("Поддерживаются TCP, WebSocket, gRPC, XHTTP и HTTPUpgrade")
    sec = q.get("security", "none").lower()
    if sec not in ("none", "tls", "reality"):
        raise ValueError("Проверьте параметр security")
    enc = q.get("encryption", "none")
    if enc != "none" and not _VLESS_ENCRYPTION.fullmatch(enc):
        raise ValueError("Неподдерживаемый параметр encryption")
    flow = q.get("flow", "").lower()
    if flow not in ("", "xtls-rprx-vision", "xtls-rprx-vision-udp443"):
        raise ValueError("Неподдерживаемый flow")
    if flow and enc == "none" and (net != "tcp" or sec == "none"):
        raise ValueError("Для Vision нужен TCP с TLS или REALITY либо VLESS Encryption")
    if any(q.get(k, "").lower() not in ("", "false", "0") for k in ("allowInsecure", "insecure")):
        raise ValueError("Отключение проверки TLS не поддерживается")
    if q.get("headerType", "") not in ("", "none") or q.get("fm") or q.get("ech"):
        raise ValueError("Ссылки с headerType, FinalMask или ECH не поддерживаются")
    if q.get("extra", "").strip() not in ("", "{}"):
        raise ValueError("Для XHTTP поддерживаются только path, host и mode без extra")
    mode = q.get("mode", "").lower()
    if net == "grpc" and mode not in ("", "gun", "multi"):
        raise ValueError("Для gRPC допустимы gun и multi")
    if net == "xhttp" and mode not in ("", "auto", "packet-up", "stream-up", "stream-one"):
        raise ValueError("Проверьте режим XHTTP")
    sni = _host(q.get("sni") or q.get("serverName") or q.get("peer") or host)
    fp = q.get("fp") or "chrome"
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", fp) or fp.lower() == "unsafe":
        raise ValueError("Проверьте отпечаток TLS (fp)")
    pbk, sid, pqv, spx = (q.get(key, "") for key in ("pbk", "sid", "pqv", "spx"))
    if sec == "reality":
        if net not in ("tcp", "grpc", "xhttp"):
            raise ValueError("REALITY работает с TCP, gRPC и XHTTP")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}=?", pbk):
            raise ValueError("Проверьте открытый ключ REALITY (pbk)")
        if not re.fullmatch(r"(?:[0-9a-fA-F]{2}){0,8}", sid):
            raise ValueError("Проверьте shortId REALITY (sid)")
        if pqv and not re.fullmatch(r"[A-Za-z0-9_-]{2603}=?", pqv):
            raise ValueError("Проверьте ключ ML-DSA-65 (pqv)")
        if spx and (not spx.startswith("/") or _BAD_ESCAPE.search(spx)):
            raise ValueError("Проверьте путь REALITY (spx)")
    elif pbk or sid or pqv:
        raise ValueError("Для параметров REALITY требуется security=reality")
    pcs, vcn = q.get("pcs", ""), q.get("vcn", "")
    if pcs or vcn:
        if sec != "tls":
            raise ValueError("Для pcs и vcn требуется security=tls")
        if pcs and not all(re.fullmatch(r"[a-fA-F0-9]{64}", x.replace(":", "")) for x in pcs.split(",")):
            raise ValueError("Проверьте SHA-256 сертификата (pcs)")
        if vcn:
            for name in vcn.split(","):
                _host(name)
    return {
        "uuid": uid, "host": host, "port": port, "type": net, "security": sec,
        "encryption": enc, "flow": flow, "sni": sni, "fp": fp, "remark": remark,
        "pbk": pbk.rstrip("="), "sid": sid, "spx": spx, "pqv": pqv.rstrip("="),
        "pcs": pcs, "vcn": vcn, "alpn": q.get("alpn", ""),
        "hosthdr": _authority(q.get("host", "")), "path": q.get("path", ""),
        "service": q.get("serviceName", ""), "mode": mode,
        "authority": _authority(q.get("authority", "")),
    }


def parse_channel(link):
    """Local tunnel references are accepted only in validated application state."""
    if isinstance(link, str) and link.startswith("udr-tunnel:"):
        from . import tunnel_link
        return tunnel_link.parse(link)
    return nexus.parse(link) if nexus.is_link(link) else parse_vless(link)


def parse_pair(main, backup, *, same_ip=False):
    """The caller must also check the two resolved IPv4 addresses."""
    servers = []
    for role, link in (("Основной", main), ("Резервный", backup)):
        try:
            servers.append(parse_channel(link))
        except ValueError as exc:
            raise ValueError(f"{role} сервер. {exc}") from None
    if same_ip is True:
        if (servers[0]["host"] != servers[1]["host"] or not servers[0]["host"].replace(".", "").isdigit()
                or servers[0]["port"] == servers[1]["port"]):
            raise ValueError("Для одного сервера укажите одинаковый числовой IPv4 и два разных порта VLESS.")
    elif servers[0]["host"] == servers[1]["host"]:
        raise ValueError("Укажите разные адреса основного и резервного серверов")
    return tuple(servers)


def worker_conf(name, server, ip, mtu, wan):
    if "tunnel" in server:
        from . import tunnel_link
        return tunnel_link.render(name, server, ip, mtu, wan)
    if "nexus" in server:
        return nexus.render(name, server, ip, wan)
    return xray_conf(name, server, ip, mtu, wan)


def xray_conf(name, s, ip, mtu, wan):
    """Xray 26.11.9. Linux routes are managed externally by the UniFi PBR service."""
    try:
        address = str(ipaddress.IPv4Address(ip))
    except ValueError:
        raise ValueError("Нужен IPv4-адрес сервера") from None
    if not wan or name == wan:
        raise ValueError("Проверьте имя интерфейса WAN")
    net = s["type"]
    stream = {"network": net, "security": s["security"], "sockopt": {"interface": wan}}
    if s["security"] == "reality":
        reality = {"serverName": s["sni"], "fingerprint": s["fp"], "password": s["pbk"],
                   "shortId": s["sid"], "spiderX": s["spx"] or "/"}
        if s["pqv"]:
            reality["mldsa65Verify"] = s["pqv"]
        stream["realitySettings"] = reality
    elif s["security"] == "tls":
        tls = {"serverName": s["sni"], "fingerprint": s["fp"]}
        if s["alpn"]:
            tls["alpn"] = [p.strip() for p in s["alpn"].split(",") if p.strip()]
        if s["pcs"]:
            tls["pinnedPeerCertSha256"] = s["pcs"]
        if s["vcn"]:
            tls["verifyPeerCertByName"] = s["vcn"]
        stream["tlsSettings"] = tls
    if net == "grpc":
        stream["grpcSettings"] = {"serviceName": s["service"], "multiMode": s["mode"] == "multi",
                                  "authority": s["authority"]}
    elif net in ("ws", "httpupgrade", "xhttp"):
        settings = {"path": s["path"] or "/", "host": s["hosthdr"] or s["sni"]}
        if net == "xhttp":
            settings["mode"] = s["mode"] or "auto"
        stream[net + "Settings"] = settings
    # Flat settings work on 26.11.9 and on versions that removed settings.vnext.
    client = {"address": address, "port": s["port"], "id": s["uuid"], "encryption": s["encryption"]}
    if s["flow"]:
        client["flow"] = s["flow"]
    return {
        "log": {"loglevel": "none", "access": "none", "error": "none"},
        "inbounds": [{"tag": "tun", "protocol": "tun",
                      "settings": {"name": name, "mtu": mtu, "userLevel": 0}}],
        # Each TUN belongs to a dedicated process. Its only outbound is the
        # default, so per-connection rule matching would always pick the same one.
        "outbounds": [{"tag": "vless", "protocol": "vless", "settings": client, "streamSettings": stream}],
    }
