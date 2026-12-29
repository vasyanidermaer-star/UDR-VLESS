"""Nexus v1 profiles for the router. No file names or TLS overrides from a client.

The canonical string is private configuration, just like a VLESS share URL.
Only the public endpoint summary may be returned by status and diagnostics.
"""
import base64
import hashlib
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile

PREFIX = "nexus://"
MTU = 1280
TYPE = "nexus · QUIC / HTTP/3"
SECURITY = "TLS 1.3"
INVALID = "Проверьте профиль Nexus, токен и сертификат CA."
UNAVAILABLE = "Не удалось запустить клиент Nexus. Проверьте комплект UDR-VLESS."
BAD_PATH = "Nexus не подтвердил CONNECT-IP. Проверьте адрес, UDP-порт, доступность HTTP/3 и MTU 1280."
PROBE_ERRORS = {2: INVALID, 3: "Сервер Nexus отклонил токен устройства.",
                4: "Проверка TLS или версии Nexus не прошла. Проверьте имя сервера и CA.", 5: BAD_PATH}
_FIELDS = {"protocol", "host", "port", "sni", "token", "ca", "pin"}


def architecture():
    arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}.get(platform.machine().lower())
    if not arch:
        raise ValueError(UNAVAILABLE)
    return arch


def bundled(directory):
    return Path(directory) / "app" / "vless" / ("nexus-" + architecture())


def binary(directory):
    from . import nexus_module
    return nexus_module.selected(directory,architecture()) or bundled(directory)


def checked(directory):
    from . import connection_engine
    exe=binary(directory)
    if exe==bundled(directory) and not connection_engine.bundled_nexus_ready(directory):
        raise ValueError(UNAVAILABLE)
    return exe


def is_link(value):
    return isinstance(value, str) and value.startswith(PREFIX)


def _text(value, limit):
    if not isinstance(value, str) or len(value) > limit or not value.isascii():
        raise ValueError(INVALID)
    return value.strip()


def _unpack(bundle):
    # config.Bundle uses Go's []byte JSON encoding. Ignore local secret paths,
    # never import a cert/key pair or downgrade an explicitly TCP-only profile.
    if not isinstance(bundle, dict) or set(bundle) - {"profile", "ca", "secret", "replace", "certificate"}:
        raise ValueError(INVALID)
    p = bundle.get("profile")
    if (not isinstance(p, dict) or p.get("Transport", "") not in ("auto", "h3", "")
            or p.get("Auth", "") not in ("token", "") or p.get("Cert") or bundle.get("certificate")
            or p.get("CA") and not bundle.get("ca")):
        raise ValueError(INVALID)
    try:
        token = base64.b64decode(_text(bundle.get("secret"), 128), validate=True).decode("ascii")
        ca = base64.b64decode(_text(bundle.get("ca", ""), 5500), validate=True).decode("ascii")
    except (ValueError, UnicodeError):
        raise ValueError(INVALID) from None
    return dict(protocol="nexus", host=p.get("Host"), port=p.get("Port"),
                sni=p.get("TLSName", ""), ca=ca, pin=p.get("Pin", ""), token=token)


def normalize(data):
    from .links import _host
    if not isinstance(data, dict) or data.get("protocol") != "nexus":
        raise ValueError(INVALID)
    if set(data) == {"protocol", "bundle"}:
        data = _unpack(data["bundle"])
    if set(data) - _FIELDS or type(data.get("port")) is not int or not 1 <= data["port"] <= 65535:
        raise ValueError(INVALID)
    host = _host(_text(data.get("host"), 253))
    sni = _host(_text(data.get("sni", ""), 253) or host)
    token = _text(data.get("token"), 64)
    if not re.fullmatch(r"[a-zA-Z0-9_-]{43}", token) or base64.urlsafe_b64encode(
            base64.urlsafe_b64decode(token + "=")).decode().rstrip("=") != token:
        raise ValueError("Для Nexus нужен токен устройства из 43 символов Base64URL.")
    ca = _text(data.get("ca", ""), 4096).replace("\r\n", "\n")
    pin = _text(data.get("pin", ""), 64).lower()
    if ca:
        cert = re.fullmatch(r"-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)\n-----END CERTIFICATE-----", ca)
        if not cert:
            raise ValueError(INVALID)
        try:
            der = base64.b64decode(cert[1].replace("\n", ""), validate=True)
        except ValueError:
            raise ValueError(INVALID) from None
        digest = hashlib.sha256(der).hexdigest()
        if pin and pin != digest:
            raise ValueError("Отпечаток CA не совпадает с профилем Nexus.")
        pin = digest
        ca += "\n"
    elif pin:
        raise ValueError(INVALID)
    return dict(protocol="nexus", host=host, port=data["port"], sni=sni, token=token, ca=ca, pin=pin)


def encode(data):
    raw = json.dumps(normalize(data), sort_keys=True, separators=(",", ":")).encode("ascii")
    link = PREFIX + base64.urlsafe_b64encode(raw).decode().rstrip("=")
    if len(link) > 8192:
        raise ValueError(INVALID)
    return link


def input_link(item):
    if isinstance(item, dict):
        return encode(item)
    if not isinstance(item, str) or is_link(item.strip()) or item.strip().startswith("udr-tunnel:"):
        raise ValueError("Выберите способ подключения Nexus для импорта профиля.")
    return item.strip()


def parse(link):
    try:
        if not is_link(link) or len(link) > 8192:
            raise ValueError
        raw = base64.urlsafe_b64decode(link[len(PREFIX):] + "===")
        spec = json.loads(raw.decode("ascii"))
        if encode(spec) != link:
            raise ValueError
    except (ValueError, TypeError, RecursionError):
        raise ValueError(INVALID) from None
    return dict(host=spec["host"], port=spec["port"], type=TYPE, security=SECURITY, flow="",
                encryption="tls13", sni=spec["sni"], remark="", nexus=spec)


def render(name, server, ip, wan):
    spec = {k: v for k, v in server["nexus"].items() if k != "protocol"}
    return {"inbounds": [{"protocol": "tun", "settings": {"name": name, "mtu": MTU}}],
            "nexus": dict(spec, ip=ip, wan=wan)}


def runtime(data, name, address):
    from . import chain, ipv6
    slots = chain.SLOTS if chain.primary(name) else (name[3],)
    return dict(data, local4=address, local6=[ipv6.address(slot, name) for slot in slots])


def invoke(directory, path, *, probe=False):
    action = "probe" if probe else "verify"
    try:
        proc = subprocess.run([str(checked(directory)), action, "-c", str(path)], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE if probe else subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL, timeout=14 if probe else 5)
    except subprocess.TimeoutExpired:
        raise ValueError(BAD_PATH if probe else UNAVAILABLE) from None
    except OSError:
        raise ValueError(UNAVAILABLE) from None
    if proc.returncode:
        raise ValueError(PROBE_ERRORS.get(proc.returncode, UNAVAILABLE))
    if not probe:
        return
    try:
        info = json.loads(proc.stdout)
        if (isinstance(info, dict) and info.get("transport") == "h3" and info.get("protocol") == "connect-ip"
                and info.get("mtu") == MTU and type(info.get("rtt_ms")) is int and 1 <= info["rtt_ms"] <= 15000
                and type(info.get("ipv6")) is bool):
            return {k: info[k] for k in ("transport", "protocol", "mtu", "rtt_ms", "ipv6")}
    except (ValueError, RecursionError):
        pass
    raise ValueError(BAD_PATH)


def probe(directory, link, wan, ip=None):
    """Authenticate and test the full IP path without creating a TUN or changing routes."""
    from . import config
    server = parse(link)
    address = config._validate_ip(ip) if ip else config.resolve(server["host"])
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / "probe.json"
        config.save(path, render("probe", server, address, wan))
        return invoke(directory, path, probe=True)
