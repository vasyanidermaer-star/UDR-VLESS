"""Origin and peer restrictions for the existing private HTTPS listener."""
import ipaddress
import re

from . import access, chain, config, core, dnswire, web_sessions

FILE = "web-network.json"
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
_LISTEN = tuple(ipaddress.IPv4Network(net) for net in PRIVATE)
RANGES = (*_LISTEN, ipaddress.IPv4Network("100.64.0.0/10"))
INVALID = "Укажите от 1 до 32 частных подсетей IPv4 и до 16 дополнительных имён панели без порта."
LOCKOUT = "Текущий адрес или имя панели отсутствует в новом списке. Доступ не изменён."
STALE = "Настройки сети панели изменились. Обновите список."
DEFAULT = {"allow":list(PRIVATE), "hosts":[]}


def local(address):
    """The listener is restricted to RFC 1918 and loopback, even for CGNAT clients."""
    ip = ipaddress.IPv4Address(address)
    return any(ip in net for net in _LISTEN)


def _host(value):
    if not isinstance(value, str) or not value.isascii() or len(value) > 253:
        raise ValueError(INVALID)
    name = value.lower()
    if name == "localhost":
        return name
    if re.fullmatch(r"[0-9.]+", name):
        address = ipaddress.IPv4Address(name)
        if not any(address in net for net in RANGES):
            raise ValueError(INVALID)
        return str(address)
    if not re.search("[a-z]", name.rsplit(".", 1)[-1]):
        raise ValueError(INVALID)
    return dnswire.hostname(name)


def normalize(data):
    if (not isinstance(data, dict) or set(data) != {"allow", "hosts"} or not isinstance(data["allow"],list)
            or not 1 <= len(data["allow"]) <= 32 or not isinstance(data["hosts"],list) or len(data["hosts"]) > 16):
        raise ValueError(INVALID)
    nets = []
    try:
        for value in data["allow"]:
            if not isinstance(value,str) or len(value) > 18:
                raise ValueError
            net = ipaddress.IPv4Network(value, strict=True)
            if not any(net.subnet_of(parent) for parent in RANGES):
                raise ValueError
            if str(net) not in nets:
                nets.append(str(net))
        hosts = list(dict.fromkeys(_host(value) for value in data["hosts"]))
    except (ValueError, TypeError):
        raise ValueError(INVALID) from None
    return dict(allow=nets, hosts=hosts)


def read(directory):
    return normalize(config.read(directory / FILE, DEFAULT))


def allows(policy, peer):
    ip = ipaddress.IPv4Address(peer)
    return any(ip in ipaddress.IPv4Network(raw) for raw in policy["allow"])


def authorities(policy, canonical, port):
    # The canonical address is always retained for certificate fallback and recovery.
    return {canonical.lower(), *(name if port == 443 else f"{name}:{port}" for name in policy["hosts"])}


def view(panel, peer):
    policy = panel.network_policy
    return dict(policy, expected=chain.revision([panel.host,policy]), canonical=panel.host, peer=peer)


def change(panel, data, ip, token, identity, host):
    if (set(data) != {"allow", "hosts", "expected", "password", "confirm"} or data["confirm"] is not True
            or not isinstance(data["password"], str) or not isinstance(data["expected"], str)):
        raise ValueError(INVALID)
    policy = normalize(dict(allow=data["allow"], hosts=data["hosts"]))
    code, _ = panel.auth.login(ip, identity["user"], data["password"], check_only=True)
    if code != 200:
        return (429 if code == 429 else 403), {"error":"Не удалось подтвердить пароль."}
    with panel.certificate_lock, core._lock(panel.directory / "install.lock", False), panel.auth.lock:
        if (panel.closed or panel.next_listener or (panel.port_trial and panel.port_trial.valid())
                or identity["role"] != "admin" or panel.auth.get(ip,token) != identity
                or data["expected"] != view(panel,ip)["expected"]):
            raise ValueError(STALE)
        if not allows(policy, ip) or host.lower() not in authorities(policy,panel.host,panel.server_port):
            raise ValueError(LOCKOUT)
        with access._lock(panel.directory):
            if read(panel.directory) != panel.network_policy:
                raise ValueError(STALE)
            if panel.network_policy == policy:
                return 200, {"reauth":False}
            web_sessions.change(panel.directory)
            config.save(panel.directory / FILE, policy)
            panel.network_policy = policy
        panel.auth.refresh()
    return 200, {"reauth":True}


def reset(directory):
    with access._lock(directory):
        web_sessions.change(directory)
        config.save(directory / FILE, normalize(DEFAULT))
