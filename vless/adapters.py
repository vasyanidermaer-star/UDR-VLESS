"""Versioned connection records. Only summary() can cross the admin API.

The application owns the representation. Engine input, UI labels and the
original client's local listeners all live in different fields.
"""

import base64
import hashlib
import ipaddress
import json
import re
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

from . import links, nexus

SCHEMA = 1
ENGINES = {
    "hysteria2": "Hysteria 2",
    "wireguard": "wireguard-go",
    "amneziawg": "amneziawg-go",
    "vless": "Xray",
    "nexus": "Nexus v1",
    "direct": "Direct WAN",
    "socks5": "SOCKS5",
    "http": "HTTP CONNECT",
    "https": "HTTPS CONNECT",
}
PLANNED = ("tuic-v5", "anytls", "trojan", "shadowsocks-2022", "vmess", "openvpn")
INVALID = "Некорректный профиль подключения."
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
KEY_RE = re.compile(r"^[A-Za-z0-9+/]{43}=$")
DANGER = {"preup", "postup", "predown", "postdown"}
AWG_EXT = (
    {"jc", "jmin", "jmax"} | {c + str(i) for c in "sh" for i in range(1, 5)} | {"i" + str(i) for i in range(1, 6)}
)
WG_IF = {"privatekey", "address", "dns", "mtu", "listenport"}
WG_PEER = {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"}
QUIC = {
    "initStreamReceiveWindow",
    "maxStreamReceiveWindow",
    "initConnReceiveWindow",
    "maxConnReceiveWindow",
    "maxIdleTimeout",
    "keepAlivePeriod",
    "disablePathMTUDiscovery",
}
FLAGS = {"true": True, "false": False, "1": True, "0": False}


def require(test, error=INVALID):
    if not test:
        raise ValueError(error)


def text(value, limit=1024, empty=False):
    require(
        isinstance(value, str)
        and len(value) <= limit
        and (bool(value) or empty)
        and not CONTROL.search(value)
        and (not value or value.isprintable())
    )
    return value


def number(value, lower=1, upper=65535):
    require(type(value) is int or (isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}", value)))
    value = int(value)
    require(lower <= value <= upper)
    return value


def flag(value):
    if type(value) is bool:
        return value
    require(type(value) is str and value.lower() in FLAGS)
    return FLAGS[value.lower()]


def host(value):
    value = text(value, 253).lower().rstrip(".")
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        require(not re.fullmatch(r"[0-9.]+", value))
        require(all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in value.split(".")))
        return value
    require("%" not in value and not addr.is_unspecified and not addr.is_multicast)
    return str(addr)


def endpoint(value):
    val = urlsplit("//" + text(value, 320))
    require(val.hostname and val.port and not (val.path or val.query or val.fragment or val.username is not None))
    return host(val.hostname), number(val.port)


def authority(name, port):
    return ("[" + name + "]" if ":" in name else name) + ":" + str(port)


def record(kind, server, port, options, *, blocked=(), warnings=(), local=None, remark=""):
    require(kind in ENGINES)
    return dict(
        schema=SCHEMA,
        type=kind,
        server=server,
        port=port,
        config=options,
        blocked=sorted(set(blocked)),
        warnings=sorted(set(warnings)),
        local=[local] if local else [],
        remark=remark,
    )


def identity(item):
    fields = ("schema", "type", "server", "port", "config")
    key = {k: item[k] for k in fields}
    return hashlib.sha256(json.dumps(key, sort_keys=True, separators=(",", ":")).encode()).digest()


def summary(item):
    out = {
        k: item[k]
        for k in (
            "id",
            "type",
            "server",
            "port",
            "device",
            "direction",
            "name",
            "sources",
            "warnings",
            "blocked",
            "group",
        )
    }
    out.update(engine=ENGINES[item["type"]], local_count=len(item["local"]))
    if item["type"] == "hysteria2":
        out["pinned"] = bool(item["config"]["tls"]["pin"])
    if item["type"] in ("amneziawg", "wireguard"):
        out["peers"] = len(item["config"]["peers"])
        out["variant"] = item["config"]["variant"]
    return out


def _query(value):
    require(not re.search(r"%(?![0-9a-fA-F]{2})", value))
    pairs = parse_qsl(value, keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=50)
    require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def _hy_tls(data, ca_files):
    require(isinstance(data, dict))
    insecure = flag(data.get("insecure", False))
    pin = data.get("pinSHA256", "")
    require(isinstance(pin, str))
    pin = pin.replace(":", "").replace("-", "").lower()
    require(not pin or re.fullmatch(r"[0-9a-f]{64}", pin), "Неверный отпечаток сертификата Hysteria 2.")
    require(not insecure or pin, "Для самоподписанного сертификата Hysteria 2 нужен pinSHA256.")
    ca = data.get("ca", "")
    require(isinstance(ca, str))
    if ca and not ca.startswith("-----BEGIN CERTIFICATE-----"):
        # Never read a path supplied by a profile, including a router path.
        require(re.fullmatch(r"[\w.-]{1,128}", ca) and ca in ca_files, "Добавьте сертификат CA к импорту.")
        ca = ca_files[ca]
    if ca:
        require(
            len(ca) <= 32768
            and re.fullmatch(
                r"(?:-----BEGIN CERTIFICATE-----\s+[a-zA-Z0-9+/=\s]+-----END CERTIFICATE-----\s*)+", ca
            )
        )
    alpn = data.get("alpn", ["h3"])
    if isinstance(alpn, str):
        alpn = alpn.split(",")
    require(isinstance(alpn, list) and all(text(x, 32) for x in alpn))
    return dict(
        sni=host(data["sni"]) if data.get("sni") else "", insecure=insecure, pin=pin, ca=ca.strip(), alpn=alpn
    )


def hysteria(data, ca_files=None, remark=""):
    require(isinstance(data, dict))
    name, port = endpoint(data["server"])
    auth = text(data["auth"], 2048)
    raw_tls = data.get("tls", {})
    tls = _hy_tls(raw_tls, ca_files or {})
    blocked = []
    if tls["alpn"] != ["h3"]:
        blocked.append("alpn")
    if set(raw_tls) - {"sni", "insecure", "pinSHA256", "ca", "alpn"}:
        blocked.append("tls_option")
    local = {
        k: data[k]
        for k in (
            "socks5",
            "http",
            "tcpForwarding",
            "udpForwarding",
            "tun",
            "tcpTProxy",
            "udpTProxy",
            "tcpRedirect",
        )
        if k in data
    }
    bandwidth = data.get("bandwidth", {})
    require(isinstance(bandwidth, dict))
    for value in bandwidth.values():
        require(re.fullmatch(r"(?i)\d{1,8}\s*[kmg]?bps", text(value, 24)))
    require(isinstance(data.get("quic", {}), dict))
    quic = dict(data.get("quic", {}))
    if (
        set(data)
        - set(local)
        - {
            "server",
            "auth",
            "tls",
            "quic",
            "bandwidth",
            "fastOpen",
            "transport",
            "lazy",
            "disableUDP",
            "udpIdleTimeout",
            "timeout",
        }
        or set(quic) - QUIC
        or set(bandwidth) - {"up", "down"}
        or data.get("transport", {}) not in ({}, {"type": "udp"})
    ):
        blocked.append("hy_option")
    for key, val in quic.items():
        if key.endswith("Window"):
            quic[key] = number(val, 16384, 128 * 1024 * 1024)
        elif key in ("maxIdleTimeout", "keepAlivePeriod"):
            require(re.fullmatch(r"[1-9]\d{0,2}s", text(val)))
        elif key == "disablePathMTUDiscovery":
            quic[key] = flag(val)
    timeout = data.get("timeout", "10s")
    idle = data.get("udpIdleTimeout", "60s")
    for val in (timeout, idle):
        require(re.fullmatch(r"[1-9]\d{0,2}s", text(val)) and int(val[:-1]) <= 300)
    config = dict(
        auth=auth,
        tls=tls,
        bandwidth=bandwidth,
        quic=quic,
        fastOpen=flag(data.get("fastOpen", False)),
        disableUDP=flag(data.get("disableUDP", False)),
        timeout=timeout,
        udpIdleTimeout=idle,
    )
    if blocked:
        config["raw"] = {k: v for k, v in data.items() if k not in local}
    return record(
        "hysteria2",
        name,
        port,
        config,
        blocked=blocked,
        local=local,
        warnings=["leaf_pin"] if tls["insecure"] else [],
        remark=remark,
    )


def _key(value):
    require(isinstance(value, str) and KEY_RE.fullmatch(value))
    decoded = base64.b64decode(value, validate=True)
    require(len(decoded) == 32 and any(decoded))
    return value


def _csv(value):
    parts = [x.strip() for x in value.split(",")]
    require(1 <= len(parts) <= 96 and all(parts))
    return parts


def wireguard(value):
    interface, peers, current = {}, [], None
    blocked, seen, subnets = set(), set(), set()
    for line in value.splitlines():
        line = line.partition("#")[0].strip()
        if not line or line.startswith(";"):
            continue
        if line.lower() == "[interface]":
            require(current is None)
            current = interface
            continue
        if line.lower() == "[peer]":
            require(interface and len(peers) < 16)
            current = {}
            peers.append(current)
            continue
        key, sep, item = line.partition("=")
        key = key.strip().lower()
        require(current is not None and sep and re.fullmatch(r"[a-z][a-z0-9_.-]{0,40}", key))
        require(key not in DANGER, "Команды PreUp/PostUp/PreDown/PostDown в профиле запрещены.")
        item = text(item.strip(), 4096)
        if key in current:
            require(key in ("allowedips", "address", "dns"))
            item = current[key] + ", " + item
        current[key] = item
    require(peers)
    _key(interface["privatekey"])
    if set(interface) - WG_IF - AWG_EXT:
        blocked.add("unknown_field")
    for name in ("address", "dns"):
        if name == "dns" and name not in interface:
            continue
        addresses = _csv(interface[name])
        if name == "address":
            interface[name] = [str(ipaddress.ip_interface(x)) for x in addresses]
        else:
            interface[name] = [host(x) for x in addresses]
    for key in ("mtu", "listenport"):
        if key in interface:
            interface[key] = number(interface[key], 576 if key == "mtu" else 0, 9000 if key == "mtu" else 65535)
    extra = set(interface) & AWG_EXT
    variant = "wireguard"
    if extra:
        variant = "awg-1"
        for key in extra:
            value = interface[key]
            if key.startswith("i"):
                require(len(value) <= 2048 and re.fullmatch(r"[\x20-\x7e]+", value))
            elif key.startswith("h"):
                ends = value.split("-")
                require(1 <= len(ends) <= 2)
                vals = [number(n, 0, 4294967295) for n in ends]
                require(vals[0] <= vals[-1])
            else:
                number(value, 0, 128 if key == "jc" else 2048)
        if any(k.startswith("i") for k in extra):
            variant = "awg-1.5"
        if extra.intersection({"s3", "s4"}) or any("-" in interface[k] for k in extra if k.startswith("h")):
            variant = "awg-2"
        require(int(interface.get("jmin", 0)) <= int(interface.get("jmax", 0)))
    for peer in peers:
        if set(peer) - WG_PEER:
            blocked.add("unknown_field")
        public = _key(peer["publickey"])
        require(public not in seen)
        seen.add(public)
        if "presharedkey" in peer:
            _key(peer["presharedkey"])
        if "persistentkeepalive" in peer:
            peer["persistentkeepalive"] = number(peer["persistentkeepalive"], 0)
        if "endpoint" in peer:
            peer["endpoint"] = authority(*endpoint(peer["endpoint"]))
        else:
            blocked.add("passive_peer")
        allowed = [str(ipaddress.ip_network(x, strict=False)) for x in _csv(peer["allowedips"])]
        require(not set(allowed).intersection(subnets))
        subnets.update(allowed)
        peer["allowedips"] = allowed
    address, port = endpoint(peers[0]["endpoint"]) if "endpoint" in peers[0] else ("", 0)
    return record(
        "amneziawg" if extra else "wireguard",
        address,
        port,
        dict(interface=interface, peers=peers, variant=variant),
        blocked=blocked,
        warnings=["key_in_use"],
    )


def vless_uri(uri, options=None):
    spec = links.parse_vless(uri)
    opts = dict(uri=uri.partition("#")[0])
    warnings, blocked = [], []
    q = _query(urlsplit(uri).query)
    if set(q) - {
        "type",
        "security",
        "encryption",
        "flow",
        "sni",
        "serverName",
        "peer",
        "fp",
        "pbk",
        "sid",
        "pqv",
        "spx",
        "pcs",
        "vcn",
        "alpn",
        "host",
        "path",
        "serviceName",
        "mode",
        "authority",
        "headerType",
        "allowInsecure",
        "insecure",
        "packetEncoding",
        "packet_encoding",
        "mux",
        "extra",
    }:
        blocked.append("vless_option")
    require(len({q[k] for k in ("sni", "serverName", "peer") if q.get(k)}) <= 1)
    require(len({q[k] for k in ("packetEncoding", "packet_encoding") if q.get(k)}) <= 1)
    enc = q.get("packetEncoding", q.get("packet_encoding", ""))
    if enc:
        require(enc in ("xudp", "packet", "none"))
        opts["packet"] = enc
        if enc != "xudp":
            blocked.append("packet_encoding")
    if q.get("mux") and flag(q["mux"]):
        opts["mux"] = {"enabled": True}
    if options:
        opts.update(options)
    if opts.get("mux", {}).get("enabled") and (spec["flow"] or spec["type"] in ("xhttp", "grpc")):
        blocked.append("mux_incompatible")
    return record(
        "vless", spec["host"], spec["port"], opts, blocked=blocked, warnings=warnings, remark=spec["remark"]
    )


def _emitted(value):
    return {
        k: (",".join(v) if isinstance(v, list) else v)
        for k, v in value.items()
        if v is not None and v != "" and v != []
    }


def vless_json(out):
    require(isinstance(out, dict))
    sing = out.get("type") == "vless"
    unknown = False
    if sing:
        name, port, user = host(out["server"]), number(out["server_port"]), out
        tls = out.get("tls", {})
        reality = tls.get("reality", {})
        transport = out.get("transport", {})
        sec = "reality" if reality.get("enabled") else ("tls" if tls.get("enabled") else "none")
        require(not tls.get("insecure") and (sec != "reality" or tls.get("enabled")))
        headers = transport.get("headers", {})
        net = transport.get("type", "tcp")
        q = dict(
            type=net,
            security=sec,
            sni=tls.get("server_name"),
            alpn=tls.get("alpn"),
            fp=tls.get("utls", {}).get("fingerprint"),
            pbk=reality.get("public_key"),
            sid=reality.get("short_id"),
            path=transport.get("path"),
            host=headers.get("Host", transport.get("host")),
            serviceName=transport.get("service_name"),
            packetEncoding=out.get("packet_encoding"),
        )
        mux = out.get("multiplex", {})
        uid = out["uuid"]
        if (
            set(out)
            - {
                "type",
                "tag",
                "server",
                "server_port",
                "uuid",
                "flow",
                "packet_encoding",
                "tls",
                "transport",
                "multiplex",
                "encryption",
            }
            or set(tls) - {"enabled", "insecure", "server_name", "alpn", "utls", "reality"}
            or set(tls.get("utls", {})) - {"enabled", "fingerprint"}
            or tls.get("utls", {}).get("enabled") is False
            and tls.get("utls", {}).get("fingerprint")
            or set(reality) - {"enabled", "public_key", "short_id"}
            or set(transport) - {"type", "path", "host", "headers", "service_name"}
            or set(headers) - {"Host"}
            or mux.get("enabled")
        ):
            unknown = True
    else:
        require(out.get("protocol") == "vless")
        settings = out["settings"]
        if set(out) - {"protocol", "tag", "settings", "streamSettings", "mux"}:
            unknown = True
        if "vnext" in settings:
            require(len(settings["vnext"]) == 1 and "address" not in settings)
            if set(settings) - {"vnext", "packetEncoding"}:
                unknown = True
            settings = settings["vnext"][0]
        user_keys = {"id", "flow", "encryption", "level", "email", "packetEncoding"}
        if "users" in settings:
            require(len(settings["users"]) == 1 and "id" not in settings)
            user = settings["users"][0]
            if set(settings) - {"address", "port", "users", "packetEncoding"} or set(user) - user_keys:
                unknown = True
        else:
            user = settings
            if set(settings) - user_keys - {"address", "port"}:
                unknown = True
        encodings = {x.get("packetEncoding") for x in (user, settings, out["settings"]) if x.get("packetEncoding")}
        require(len(encodings) <= 1)
        uid = user["id"]
        name, port = host(settings["address"]), number(settings["port"])
        stream = out.get("streamSettings", {})
        net, sec = stream.get("network", "tcp"), stream.get("security", "none")
        tls = stream.get(sec + "Settings", {})
        part = stream.get(net + "Settings", {})
        require(not tls.get("allowInsecure") and not tls.get("insecure"))
        require(not (tls.get("password") and tls.get("publicKey")) or tls["password"] == tls["publicKey"])
        q = dict(
            type=net,
            security=sec,
            sni=tls.get("serverName"),
            alpn=tls.get("alpn"),
            fp=tls.get("fingerprint"),
            pbk=tls.get("password") or tls.get("publicKey"),
            sid=tls.get("shortId"),
            spx=tls.get("spiderX"),
            pqv=tls.get("mldsa65Verify"),
            pcs=tls.get("pinnedPeerCertSha256"),
            vcn=tls.get("verifyPeerCertByName"),
            path=part.get("path"),
            host=part.get("host") or part.get("headers", {}).get("Host"),
            authority=part.get("authority"),
            serviceName=part.get("serviceName"),
            mode="multi" if part.get("multiMode") else part.get("mode"),
            packetEncoding=next(iter(encodings), None),
        )
        mux = out.get("mux", {})
        if (
            set(tls)
            - {
                "allowInsecure",
                "insecure",
                "serverName",
                "alpn",
                "fingerprint",
                "password",
                "publicKey",
                "shortId",
                "spiderX",
                "mldsa65Verify",
                "pinnedPeerCertSha256",
                "verifyPeerCertByName",
                "show",
            }
            or set(part) - {"path", "host", "headers", "authority", "serviceName", "multiMode", "mode"}
            or set(part.get("headers", {})) - {"Host"}
            or set(stream) - {"network", "security", "sockopt", net + "Settings", sec + "Settings"}
            or set(stream.get("sockopt", {})) - {"interface"}
        ):
            unknown = True
    q.update(flow=user.get("flow"), encryption=user.get("encryption", "none"))
    require(isinstance(mux, dict))
    if mux and (
        set(mux) - {"enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443"}
        or type(mux.get("enabled")) is not bool
    ):
        unknown = True
    uri = "vless://" + quote(text(uid), safe="") + "@" + authority(name, port) + "?" + urlencode(_emitted(q))
    item = vless_uri(uri, {"mux": mux} if mux else None)
    if unknown or item["blocked"]:
        item["config"]["raw"] = out
    if unknown:
        item["blocked"].append("vless_option")
    item["remark"] = str(out.get("tag", ""))
    return item


def nexus_json(data):
    require(isinstance(data, dict))
    if "profile" in data and "secret" in data:
        data = {"protocol": "nexus", "bundle": data}
    require(data.get("protocol") == "nexus")
    version = data.get("version", 1)
    if type(version) is not int or version != 1:
        return record("nexus", "", 0, dict(raw=data), blocked=["nexus_version"], warnings=["experimental"])
    clean = {k: v for k, v in data.items() if k != "version"}
    if set(clean) - {"host", "port", "sni", "token", "ca", "pin", "protocol", "bundle"}:
        return record("nexus", "", 0, dict(raw=data), blocked=["nexus_extension"], warnings=["experimental"])
    spec = nexus.normalize(clean)
    return record("nexus", spec["host"], spec["port"], dict(spec, version=1), warnings=["experimental"])


def uri(value):
    require(len(value) <= 16384 and not CONTROL.search(value) and not re.search(r"%(?![0-9a-fA-F]{2})", value))
    if value.lower().startswith("vless://"):
        return vless_uri(value)
    if nexus.is_link(value):
        return nexus_json(nexus.parse(value)["nexus"])
    val = urlsplit(value)
    require(
        val.scheme in ("hysteria2", "hy2", "socks5", "socks5h", "http", "https")
        and val.hostname
        and val.port
        and val.path in ("", "/")
    )
    name, port = host(val.hostname), number(val.port)
    creds = val.netloc.rpartition("@")[0]
    remark = unquote(val.fragment, errors="strict")
    if val.scheme in ("hysteria2", "hy2"):
        params = _query(val.query)
        tls = {k: params.pop(k) for k in ("sni", "insecure", "pinSHA256", "alpn") if k in params}
        require(not set(params).intersection({"auth", "server", "tls"}))
        return hysteria(
            dict(params, server=authority(name, port), auth=unquote(creds, errors="strict"), tls=tls), remark=remark
        )
    require(not val.query)
    user, _, password = creds.partition(":")
    options = dict(
        user=text(unquote(user, errors="strict"), 255, True),
        password=text(unquote(password, errors="strict"), 255, True),
    )
    require(bool(options["user"]) == bool(options["password"]))
    return record("socks5" if val.scheme == "socks5h" else val.scheme, name, port, options, remark=remark)


def document(obj, ca_files):
    if isinstance(obj, list):
        require(0 < len(obj) <= 128 and all(isinstance(row, dict) for row in obj))
        return [v for row in obj for v in document(row, ca_files)]
    require(isinstance(obj, dict))
    if obj.get("protocol") == "nexus" or ("profile" in obj and "secret" in obj):
        return [nexus_json(obj)]
    if "server" in obj and "auth" in obj:
        return [hysteria(obj, ca_files)]
    if "outbounds" in obj:
        require(isinstance(obj["outbounds"], list))
        result = [
            vless_json(out)
            for out in obj["outbounds"]
            if isinstance(out, dict) and (out.get("type") or out.get("protocol")) == "vless"
        ]
        require(result)
        return result
    if obj.get("type") == "vless" or obj.get("protocol") == "vless":
        return [vless_json(obj)]
    if obj.get("type") == "direct" and not set(obj) - {"type", "tag"}:
        return [record("direct", "", 0, {}, remark=str(obj.get("tag", "WAN")))]
    raise ValueError(INVALID)


def xray_out(item, address, wan):
    require(item["type"] == "vless" and not item["blocked"])
    settings = item["config"]
    output = links.xray_conf("vlmain", links.parse_vless(settings["uri"]), address, 1400, wan)["outbounds"][0]
    if settings.get("mux"):
        output["mux"] = settings["mux"]
    return output


def export(item, local=None):
    """For an explicit root-only file export. Never called by the status view."""
    data, proto = item["config"], item["type"]
    listener = {}
    if local is not None:
        require(proto == "hysteria2" and type(local) is int and 1 <= local <= len(item["local"]))
        listener = item["local"][local - 1]
    if "raw" in data:
        return json.dumps(dict(data["raw"], **listener) if listener else data["raw"], ensure_ascii=False)
    if proto == "nexus":
        return json.dumps(data)
    if proto == "vless":
        if data.get("mux") and not item["blocked"]:
            output = xray_out(item, "192.0.2.1", "wan")
            output["settings"]["address"] = item["server"]
            output["streamSettings"].pop("sockopt", None)
            return json.dumps(output)
        return data["uri"]
    if proto == "direct":
        return '{"type":"direct"}'
    if proto in ("wireguard", "amneziawg"):
        parts = []
        fields = "PrivateKey Address MTU DNS ListenPort Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4 I1 I2 I3 I4 I5 PublicKey PresharedKey AllowedIPs Endpoint PersistentKeepalive"
        names = {k.lower(): k for k in fields.split()}
        for name, cfg in [("Interface", data["interface"]), *(("Peer", p) for p in data["peers"])]:
            parts.append("[" + name + "]")
            for key, value in cfg.items():
                parts.append(
                    names.get(key, key) + " = " + (", ".join(value) if isinstance(value, list) else str(value))
                )
        return "\n".join(parts) + "\n"
    dest = authority(item["server"], item["port"])
    if proto == "hysteria2":
        tls = dict(data["tls"])
        tls["pinSHA256"] = tls.pop("pin")
        obj = dict(data, tls=tls, server=dest, **listener)
        return json.dumps(obj, ensure_ascii=False)
    user = quote(data["user"], safe="") + ":" + quote(data["password"], safe="") + "@" if data["user"] else ""
    return proto + "://" + user + dest
