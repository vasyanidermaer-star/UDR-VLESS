"""Read-only UniFi discovery and safe handling of the disposable WireGuard file."""
import base64
from dataclasses import dataclass, field
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from typing import Optional

from . import config, pbr, profiles
from .setup_log import Problem

ADDRESS = "10.255.254.2/32"
ENDPOINT = "192.0.2.1:51820"
MAX_SIZE = 16384


@dataclass(frozen=True)
class Identity:
    address: str
    peer: str = field(repr=False)
    stamp: tuple = field(repr=False)


@dataclass(frozen=True)
class Candidate:
    name: str
    address: str = ""
    pbr_state: str = "Нет"
    code: Optional[str] = None
    hint: str = ""
    route: Optional[dict] = None
    signature: tuple = field(default=(), repr=False)

    @property
    def ready(self):
        return not self.code and self.route is not None


def _stamp(meta):
    return (meta.st_dev, meta.st_ino, meta.st_mtime_ns, meta.st_ctime_ns, meta.st_size)


def read_file(base):
    path = base / "rail.conf"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src:
            meta = os.fstat(fd)
            if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
                    or meta.st_nlink != 1 or meta.st_mode & 0o077 or not 1 <= meta.st_size <= MAX_SIZE):
                raise ValueError
            raw = src.read(MAX_SIZE + 1)
            if len(raw) != meta.st_size or _stamp(os.fstat(fd)) != _stamp(meta):
                raise ValueError
        return raw.decode("utf-8-sig"), (*_stamp(meta), hashlib.sha256(raw).digest())
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError):
        raise Problem("RAIL_CONFIG_INVALID", "Нужен обычный файл root с правами 0600.") from None


def _key(value):
    key = base64.b64decode(value, validate=True)
    if len(key) != 32 or not any(key) or base64.b64encode(key).decode() != value:
        raise ValueError
    return value


def identity(text, stamp):
    if text is None:
        return None
    # Only recognize our disconnected template. No hooks, custom endpoints or extra peers.
    try:
        fields = {}
        section = None
        for raw in text.splitlines():
            line = raw.partition("#")[0].strip()
            if not line:
                continue
            if line in ("[Interface]", "[Peer]") and line not in fields:
                section = line
                fields[section] = {}
                continue
            key, sep, value = line.partition("=")
            key = key.strip().lower()
            if not section or not sep or key in fields[section]:
                raise ValueError
            fields[section][key] = value.strip()
        interface, peer = fields["[Interface]"], fields["[Peer]"]
        address = ipaddress.IPv4Interface(interface["address"])
        if (set(interface) - {"address", "privatekey", "dns"}
                or set(peer) != {"publickey", "allowedips", "endpoint"}
                or peer["endpoint"] != ENDPOINT or peer["allowedips"] != "0.0.0.0/0"
                or address.network.prefixlen != 32 or not address.ip.is_private
                or address.ip.is_loopback or address.ip.is_unspecified):
            raise ValueError
        if "dns" in interface:
            ipaddress.IPv4Address(interface["dns"])
        _key(interface["privatekey"])
        return Identity(str(address), _key(peer["publickey"]), stamp)
    except (KeyError, ValueError):
        raise Problem("RAIL_CONFIG_INVALID", "Файл не похож на технический профиль UDR-VLESS.") from None


def _generate(public):
    der = subprocess.check_output(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"],
                                  timeout=10, stderr=subprocess.DEVNULL)
    if public:
        der = subprocess.check_output(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                                      input=der, timeout=10, stderr=subprocess.DEVNULL)
    return _key(base64.b64encode(der[-32:]).decode())


def repair_dns(base):
    """Compatibility helper for an explicitly requested legacy file repair only."""
    path = base / "rail.conf"
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid()
            or meta.st_nlink != 1 or meta.st_size > MAX_SIZE):
        raise Problem("RAIL_CONFIG_INVALID")
    lines = path.read_text(encoding="utf-8").splitlines()
    try:
        first = next(i for i, line in enumerate(lines) if line.strip() == "[Interface]")
        last = next((i for i in range(first + 1, len(lines))
                     if lines[i].strip().startswith("[")), len(lines))
        keys = {lines[i].partition("=")[0].strip().lower(): i for i in range(first + 1, last)}
        address = keys["address"]
    except (KeyError, StopIteration):
        raise Problem("RAIL_CONFIG_INVALID") from None
    if "dns" not in keys:
        lines.insert(address + 1, "DNS = 1.1.1.1")
        fd, tmp = tempfile.mkstemp(prefix=".rail-", dir=base)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
                out.write("\n".join(lines) + "\n")
                out.flush()
                os.fsync(out.fileno())
            if _stamp(path.lstat()) != _stamp(meta):
                raise Problem("RAIL_CHANGED")
            os.replace(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)


def prepare(base, *, replace_stamp=None):
    path = base / "rail.conf"
    existing, stamp = read_file(base)
    if existing is not None and replace_stamp is None:
        identity(existing, stamp)
        return False
    if stamp != replace_stamp:
        raise Problem("RAIL_CHANGED")
    value = ("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = 1.1.1.1\n\n"
             "[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n"
             % (_generate(False), ADDRESS, _generate(True), ENDPOINT))
    identity(value, None)
    fd, tmp = tempfile.mkstemp(prefix=".rail-", dir=base)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as out:
            out.write(value)
            out.flush()
            os.fsync(out.fileno())
        if stamp is None:
            # Never replace a file written between discovery and creation.
            try:
                os.link(tmp, path)
            except FileExistsError:
                raise Problem("RAIL_CHANGED") from None
        else:
            if read_file(base)[1] != stamp:
                raise Problem("RAIL_CHANGED")
            os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return True


def _addresses():
    result = {}
    for item in json.loads(pbr._run("ip", "-j", "addr", "show")):
        name = item.get("ifname", "")
        if pbr.RAIL.fullmatch(name):
            ips = tuple(sorted(str(ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}"))
                               for a in item["addr_info"] if a.get("family") == "inet"))
            result[name] = (item["ifindex"], ips)
    return result


def _peers(names):
    # Do not use showconf or dump: they also export private and preshared keys.
    rows = {name: {} for name in names}
    for column in ("endpoints", "allowed-ips", "latest-handshakes"):
        for line in pbr._run("wg", "show", "all", column).splitlines():
            parts = line.split()
            if not parts or parts[0] not in rows:
                continue
            if len(parts) < 3:
                raise ValueError
            name, key, *values = parts
            peer = rows[name].setdefault(_key(key), {})
            if column in peer:
                raise ValueError
            peer[column] = tuple(values)
    return rows


def _rule_problem(lines, name, address):
    related = [line for line in lines if re.search(r"\b" + name + r"\b", line)]
    if not related:
        return None
    # UniFi adds an ingress skip around the marked rule and a source rule
    # for the technical /32. Neither can stand in for the marked PBR.
    marked = [line for line in related if pbr.RULE.match(line)]
    other = [line for line in related if not pbr.RULE.match(line)]
    if len(marked) == 1 and address.endswith("/32"):
        priority = int(marked[0].split(":", 1)[0])
        table = pbr.RULE.match(marked[0])[2]
        client = re.escape(name)
        source = re.escape(address[:-3])
        skip = re.compile(rf"\s*{priority-1}:\s+from all iif {client} goto {priority+1}\s*")
        own = re.compile(rf"\s*\d+:\s+from {source}(?:/32)? lookup {table}\.{client}\s*")
        other = [line for line in other if not (skip.fullmatch(line) or own.fullmatch(line))]
    if other:
        return ("Не удалось определить таблицу маршрутизации."
                if any(not re.search(r"\blookup\s+[0-9]+\." + name + r"\b", line) for line in other)
                else "Проверьте метку fwmark и условия правила UniFi.")
    return None


def _candidate(name, info, peers, expected, lines, named, snapshot, registry):
    index, ips = info
    address = ips[0] if len(ips) == 1 else ("несколько" if ips else "")
    invalid = _rule_problem(lines, name, address)
    state = "Ошибка" if invalid else "Да" if name in named else "Нет"

    def fail(code, hint=""):
        return Candidate(name, address, state, code, hint)

    if any(entry.get("rail") == name for entry in registry.values()):
        return fail("RAIL_ALREADY_USED", "Выберите свободный профиль.")
    if not index or not ips:
        return fail("UNIFI_PENDING" if index else "RAIL_NOT_FOUND", "Дождитесь применения настроек UniFi.")
    if peers is None:
        return fail("RAIL_UNVERIFIED", "Не удалось прочитать публичные параметры WireGuard.")
    if not peers:
        return fail("UNIFI_PENDING", "UniFi ещё не применил параметры WireGuard.")
    if len(peers) != 1:
        return fail("RAIL_NOT_DEDICATED", "Нужен отдельный клиент с одним узлом.")
    key, values = next(iter(peers.items()))
    if len(values) != 3:
        return fail("UNIFI_PENDING", "Повторите проверку после применения настроек UniFi.")
    if values["latest-handshakes"] != ("0",):
        return fail("RAIL_NOT_DEDICATED", "Клиент использовался для реального соединения.")
    if (values["endpoints"] != (ENDPOINT,) or values["allowed-ips"] != ("0.0.0.0/0",)):
        return fail("RAIL_NOT_DEDICATED", "Проверьте, что импортирован технический профиль.")
    if expected and (address != expected.address or key != expected.peer):
        return fail("RAIL_CONFIG_MISMATCH", "Проверьте адрес и публичный ключ узла.")
    if not expected and address != ADDRESS:
        return fail("RAIL_UNVERIFIED", "Используйте файл выделенного профиля UDR-VLESS.")
    if invalid:
        return fail("PBR_INVALID", invalid)
    if name not in named:
        return fail("PBR_NOT_FOUND", "Создайте правило Policy-Based Route через этот VPN Client.")
    if not snapshot[1]:
        return fail("WAN_NOT_FOUND", "Проверьте подключение роутера к провайдеру.")
    try:
        route = pbr.detect(name, snapshot=snapshot)
    except (ValueError, RuntimeError) as exc:
        if "WAN" in str(exc):
            return fail("WAN_NOT_FOUND", "Проверьте маршрут в интернет.")
        return fail("PBR_INVALID", "Проверьте таблицу, метку fwmark и дубли правил.")
    try:
        pbr.require_dedicated(route)
        profiles.require_available(route, registry)
    except ValueError:
        return fail("RAIL_ALREADY_USED", "Проверьте профили UDR-VLESS и UDR-Amnezia.")
    except (KeyError, OSError, RuntimeError, TypeError):
        return fail("RAIL_UNVERIFIED", "Не удалось проверить реестр занятых профилей.")
    return Candidate(name, address, state, route=route, signature=(index, key, expected))


def scan(base, *, primary=False):
    """Share one snapshot of IP rules, WAN and WireGuard metadata across all rows."""
    expected = identity(*read_file(base))
    try:
        devices = _addresses()
        lines = pbr._run("ip", "-4", "rule", "show").splitlines()
        rules = pbr._named_rules(lines)
        named = set(pbr.rails(rules=rules))
        registry = profiles.read_registry(base).copy()
        if primary:
            # The existing slot may be edited. Its binding is rechecked by profiles.
            registry.pop(primary, None)
            current = config.read(base / "config.json", {})
            if current:
                registry["primary"] = current
        for entry in registry.values():
            pbr._validate(entry)
    except (AttributeError, TypeError, OSError, ValueError, RuntimeError, KeyError, RecursionError):
        raise Problem("RAIL_UNVERIFIED", "Проверьте состояние сети и реестра профилей.") from None
    try:
        peers = _peers(devices) if devices else {}
    except RuntimeError as exc:
        if isinstance(exc.__cause__, FileNotFoundError):
            from . import rail_netlink
            peers = rail_netlink.peers(devices)
        else:
            peers = {}
    except ValueError:
        peers = {}
    try:
        wan = pbr._run("ip", "-4", "route", "get", "1.1.1.1") if rules else ""
    except RuntimeError:
        wan = ""
    names = sorted((x for x in named | devices.keys() if pbr.RAIL.fullmatch(x)),
                   key=lambda x: (int(x[5:]), x))
    return [_candidate(name, devices.get(name, (None, ())), peers.get(name),
                       expected, lines, named, (rules, wan), registry) for name in names]


def selected(rows, name):
    row = next((item for item in rows if item.name == name), None)
    if row is None:
        raise Problem("RAIL_NOT_FOUND", "Проверьте импорт в UniFi и повторите проверку.")
    if not row.ready:
        raise Problem(row.code, row.hint)
    return row


def confirm(base, row, *, primary=False):
    fresh = selected(scan(base, primary=primary), row.name)
    if fresh != row:
        raise Problem("RAIL_CHANGED", "Проверьте настройки и подтвердите новый выбор.")
    return fresh.route
