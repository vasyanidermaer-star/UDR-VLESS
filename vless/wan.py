"""Opt-in IPv4 forwarding over the ordinary WAN, leased only while all VLESS probes fail."""
import fcntl
import hashlib
import ipaddress
import json
import re
import shlex
import shutil
import time

from . import config, pbr, profiles

FILE = "wan-fallback.json"
LEASE = 20
RANGES = ("0.0.0.0/1", "128.0.0.0/1")
SLOTS = ("primary", *profiles.IDS)
HASH = re.compile("[0-9a-f]{64}")


def signature(cfg):
    binding = pbr._validate(cfg)
    # A new pair, rebind or change of WAN must not inherit consent.
    binding["pair"] = sorted(cfg[role] for role in config.base_roles(cfg))
    if cfg.get("standbys"):
        binding["standbys"] = [row["link"] for row in cfg["standbys"]]
    return hashlib.sha256(json.dumps(binding, sort_keys=True).encode()).hexdigest()


def records(base):
    data = config.read(base / FILE, {})
    if (not isinstance(data, dict) or set(data) - set(SLOTS)
            or not all(isinstance(s, str) and HASH.fullmatch(s) for s in data.values())):
        raise ValueError("Проверьте настройки аварийного WAN.")
    return data


def _entry(slot, base):
    if slot == "primary":
        return config.read(base / "config.json", {})
    return profiles.read_registry(base).get(slot)


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) != {"profile", "allowed", "current", "confirm_direct"}
            or fields["profile"] not in SLOTS or type(fields["allowed"]) is not bool
            or fields["allowed"] is not fields["confirm_direct"]
            or not isinstance(fields["current"], str) or not HASH.fullmatch(fields["current"])):
        raise ValueError("Выберите профиль и явно подтвердите прямой выход без VLESS.")


def configure(fields, base=config.BASE):
    validate(fields)
    slot = fields["profile"]
    with (base / ".config.lock").open("a") as lock, (base / ".wan.lock").open("a") as gate:
        fcntl.flock(lock, fcntl.LOCK_EX)
        fcntl.flock(gate, fcntl.LOCK_EX)
        cfg = _entry(slot, base)
        if not cfg or not config.configured(cfg) or signature(cfg) != fields["current"]:
            raise ValueError("Привязка или пара VLESS изменилась. Обновите список.")
        data = records(base)
        if fields["allowed"]:
            if (not cfg.get("enabled", True)
                    or pbr.detect(cfg["rail"]) != pbr._validate(cfg)):
                raise ValueError("Нужен работающий профиль с подтверждённой привязкой UniFi.")
            if not shutil.which("ipset"):
                raise ValueError("Для ограничения времени доступа нужен ipset.")
            gateway(cfg)
            data[slot] = signature(cfg)
        else:
            data.pop(slot, None)
        config.save(base / FILE, data)
        if not fields["allowed"]:
            revoke(cfg)


def forget(base, slot, cfg, *, flush=True):
    """Call under the configuration lock when disabling or removing a binding."""
    if not (base / FILE).exists():
        return
    with (base / ".wan.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        data = records(base)
        if data.pop(slot, None) is not None:
            config.save(base / FILE, data)
            if flush:
                revoke(cfg)


def listing(base=config.BASE, runtime=config.RUN):
    allowed = records(base)
    output = {}
    for slot, cfg in {"primary": _entry("primary", base), **profiles.read_registry(base)}.items():
        if not config.configured(cfg):
            continue
        key = signature(cfg)
        path = base / ("config.json" if slot == "primary" else profiles.REGISTRY)
        folder = runtime if slot == "primary" else runtime / ("profile-" + slot)
        state = config.read(folder / "state.json", {})
        fresh = state.get("generation") == path.stat().st_mtime_ns
        permitted = allowed.get(slot) == key and cfg.get("enabled", True)
        output[slot] = dict(current=key, rail=cfg["rail"], allowed=permitted,
                            active=permitted and fresh and leased(state), enabled=cfg.get("enabled", True))
    return output


def leased(state):
    deadline = state.get("wan_until")
    return (not state.get("active") and state.get("pbr_ok") is True
            and type(deadline) in (float, int) and 0 < deadline - time.monotonic() <= LEASE)


def protection(state):
    """Expose only a confirmed observation from a current worker snapshot."""
    if leased(state):
        return False
    value = state.get("kill_switch")
    if (state.get("pbr_ok") is True and not state.get("wan_until")
            and isinstance(value, bool)):
        return value
    return None


def eligible(cfg, windows, latency, fails, *, trial=False):
    return bool(config.configured(cfg) and cfg.get("enabled", True) and not trial
                and len(windows) == len(config.base_roles(cfg)) + len(cfg.get("standbys", [])) and windows.keys() == latency.keys()
                and all(window.failed >= fails and name in latency and latency[name] is None
                        for name, window in windows.items()))


def gateway(cfg):
    try:
        row, = json.loads(pbr._run("ip", "-j", "-4", "-N", "route", "get", "1.1.1.1", "fibmatch"))
        if (row.get("dst") != "default" or row.get("dev") != cfg["wan"] or row.get("nexthops")
                or str(row.get("table")) == str(cfg["table"])):
            raise ValueError
        if not row.get("gateway"):
            return None
        address = ipaddress.IPv4Address(row["gateway"])
        if address.is_loopback or address.is_multicast or address.is_unspecified:
            raise ValueError
        return str(address)
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise RuntimeError("Не удалось однозначно определить обычный IPv4-маршрут WAN.") from None


def _owned(cfg):
    name = pbr.lease_name(cfg)
    if name not in pbr._run("ipset", "list", "-n").splitlines():
        return False
    rows = pbr._run("ipset", "save", name).splitlines()
    head = rows[0].split() if rows else []
    if (head[:3] != ["create", name, "hash:net"] or "timeout" not in head
            or head[head.index("timeout") + 1:head.index("timeout") + 2] != [str(LEASE)]
            or "family inet " not in rows[0]):
        raise RuntimeError("Набор аварийного WAN имеет другой формат.")
    for row in rows[1:]:
        parts = row.split()
        if (len(parts) != 5 or parts[:2] != ["add", name] or parts[2] not in RANGES
                or parts[3] != "timeout" or not parts[4].isdigit() or not 0 < int(parts[4]) <= LEASE):
            raise RuntimeError("Посторонняя запись в наборе аварийного WAN.")
    return True


def revoke(cfg):
    if shutil.which("ipset") and _owned(cfg):
        pbr._run("ipset", "flush", pbr.lease_name(cfg))


def _router_guard(cfg):
    return "-o " + cfg["wan"] + " -m mark --mark " + cfg["mark"] + " -m addrtype --src-type LOCAL -j DROP"


def _protect(cfg, install):
    rules = [("router", _router_guard(cfg))] if install else []
    pbr._sync_chain("iptables", "mangle", "POSTROUTING", pbr.firewall_tag(cfg), rules)


def cleanup(cfg):
    revoke(cfg)
    _protect(cfg, False)
    if shutil.which("ipset") and _owned(cfg):
        try:
            pbr._run("ipset", "destroy", pbr.lease_name(cfg))
        except RuntimeError:
            # A stopped primary may still own an independent, fail-closed domain guard.
            pass


def verify(cfg):
    try:
        if not _owned(cfg) or not pbr.effective_route(cfg, pbr.WAN, gateway(cfg)):
            return False
        for ip in ("1.1.1.1", "192.0.2.1"):
            pbr._run("ipset", "test", pbr.lease_name(cfg), ip)
        text = pbr._run("iptables", "-w", "3", "-t", "mangle", "-S", "POSTROUTING")
        matches = []
        for line in text.splitlines():
            if pbr.firewall_tag(cfg) in line:
                label, args = pbr.split_comment(shlex.split(line)[2:])
                if label.startswith(pbr.firewall_tag(cfg)):
                    matches.append(pbr.normalize_rule(args))
        return matches == [pbr.normalize_rule(_router_guard(cfg).split())]
    except (ValueError, RuntimeError):
        return False


def activate(cfg, slot, names, base, generation):
    """No WAN permission until the binding, alternate FIB, local guard and timed set are ready."""
    if not (base / FILE).exists():
        return None
    with (base / ".wan.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if records(base).get(slot) != signature(cfg):
            return None
        path = base / ("config.json" if slot == "primary" else profiles.REGISTRY)
        if path.stat().st_mtime_ns != generation:
            return None
        if pbr.detect(cfg["rail"]) != pbr._validate(cfg):
            raise RuntimeError("Привязка PBR изменилась.")
        gw = gateway(cfg)
        name = pbr.lease_name(cfg)
        if not _owned(cfg):
            pbr._run("ipset", "create", name, "hash:net", "family", "inet", "timeout", str(LEASE), "maxelem", "4")
        _protect(cfg, True)
        pbr.reconcile_wan(cfg, names, gw)
        if not pbr.effective_route(cfg, pbr.WAN, gw):
            raise RuntimeError("Ядро не подтвердило аварийный маршрут WAN.")
        deadline = time.monotonic() + LEASE
        for subnet in RANGES:
            pbr._run("ipset", "add", name, subnet, "timeout", str(LEASE), "-exist")
        return deadline
