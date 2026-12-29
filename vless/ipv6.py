"""Per-binding IPv6 over the selected Xray TUN. Never forward via the native WAN."""
import fcntl
import hashlib
import ipaddress
import json
import shutil
import subprocess
import time

from . import config, pbr, profiles, chain, netfilter

PROTO = "198"
METRIC, STOP = 5, 6
SLOTS = ("primary", *profiles.IDS)
TARGET = "2606:4700:4700::1111"
SOURCES = ipaddress.IPv6Network("fd75:6472:766c:6573::/64")
MODES = ("block", "route")


def mode(cfg):
    value = cfg.get("ipv6", "block")
    if value not in MODES:
        raise ValueError("Для IPv6 выберите блокировку или маршрут через туннель.")
    return value


def revision(cfg):
    return hashlib.sha256(json.dumps(dict(pbr._validate(cfg), mode=mode(cfg)), sort_keys=True).encode()).hexdigest()


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) != {"profile", "mode", "current"}
            or fields["profile"] not in SLOTS or fields["mode"] not in MODES
            or not isinstance(fields["current"], str) or len(fields["current"]) != 64
            or any(c not in "0123456789abcdef" for c in fields["current"])):
        raise ValueError("Проверьте режим IPv6 и выбранный профиль.")


def configure(fields, base=config.BASE):
    validate(fields)
    slot = fields["profile"]
    with (base / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        entries = profiles.read_registry(base)
        primary = slot == "primary"
        path = base / ("config.json" if primary else profiles.REGISTRY)
        cfg = config.read(path, {}) if primary else entries.get(slot, {})
        if (not config.configured(cfg) and "shared" not in cfg) or revision(cfg) != fields["current"]:
            raise ValueError("Настройки изменились. Обновите список профилей IPv6.")
        if fields["mode"] == mode(cfg):
            return
        if fields["mode"] == "route":
            if not cfg.get("enabled", True) or pbr.detect(cfg["rail"]) != pbr._validate(cfg):
                raise ValueError("Проверьте действующую привязку UniFi.")
            policy(cfg, slot, check_only=True)
            defaults(cfg, chain.names(slot, cfg))
            pbr._run("ip6tables", "-w", "3", "-t", "nat", "-S", "POSTROUTING")
            cfg["ipv6"] = "route"
        else:
            cfg.pop("ipv6", None)
        from . import guard_policy
        guard_policy.forget(base, {slot}, flush=cfg)
        config.save(path, cfg if primary else entries)


def names_for(slot):
    return config.NAMES if slot == "primary" else profiles.layout(slot)[0]


def address(slot, dev):
    if slot != "primary" and chain.primary(dev):
        # A shared TUN gets a distinct source per policy table. Withdrawing
        # a borrower must never remove the owner's own IPv6 address.
        index = chain.layout("primary", count=chain.LIMIT)[0].index(dev)
        dev = chain.layout(slot, count=chain.LIMIT)[0][index]
    if dev in names_for(slot):
        return str(SOURCES[2 * SLOTS.index(slot) + names_for(slot).index(dev) + 1])
    devices = chain.layout(slot, count=chain.LIMIT)[0]
    return str(SOURCES[32 + SLOTS.index(slot) * chain.LIMIT + devices.index(dev) - 2])


def _addr(dev):
    rows = json.loads(pbr._run("ip", "-j", "-6", "address", "show", "dev", dev))
    return [(str(ipaddress.IPv6Address(item["local"])), item["prefixlen"])
            for row in rows for item in row.get("addr_info", []) if item.get("family") == "inet6"]


def ensure_address(slot, dev):
    local = address(slot, dev)
    if (local, 128) not in _addr(dev):
        pbr._run("ip", "-6", "addr", "add", local + "/128", "dev", dev, "nodad")
    return local


def _rules():
    return json.loads(pbr._run("ip", "-j", "-details", "-6", "-N", "rule", "show"))


def _number(value):
    return value if type(value) is int else int(value, 0)


def binding(row, cfg):
    number, _, mask = cfg["mark"].partition("/")
    return (row.get("src", "all") == "all" and row.get("dst", "all") == "all"
            and not any(k in row for k in ("iif", "oif", "not", "ipproto", "uidrange", "sport", "dport", "goto",
                                           "suppress_prefixlen", "suppress_prefixlength", "suppress_ifgroup",
                                           "l3mdev", "tun_id", "tos", "dsfield", "flowlabel", "dscp"))
            and str(row.get("table")) == str(cfg["table"])
            and _number(row.get("fwmark", 0)) == int(number, 16)
            and _number(row.get("fwmask", 0xffffffff)) == int(mask or "ffffffff", 16))


def _unifi_kill_switch(row, native, rows):
    """UniFi's late 251.blackhole lookup tests a separate bit, not another client rail."""
    from . import routing
    if (str(native.get("protocol")) != "0" or native.get("priority", 65533) >= 65533
            or _number(native.get("fwmask", 0xffffffff)) & routing.KS):
        return False
    if (str(row.get("table")) != "251" or row.get("priority") != 65533 or str(row.get("protocol")) != "0"
            or _number(row["fwmark"]) != routing.KS or _number(row.get("fwmask", 0xffffffff)) != routing.KS
            or row.get("src", "all") != "all" or row.get("dst", "all") != "all"
            or row.keys() - {"table", "priority", "protocol", "src", "dst", "fwmark", "fwmask"}
            or sum(str(r.get("table")) == "251" for r in rows) != 1):
        return False
    # An empty v6 table is normal on UDR. Never exempt a forwarding table.
    routes = json.loads(pbr._run("ip", "-j", "-6", "-N", "route", "show", "table", "251"))
    return isinstance(routes, list) and all(isinstance(r, dict) and str(r.get("type")) in ("6", "blackhole")
                                            for r in routes)


def policy(cfg, slot, *, remove=False, check_only=False):
    """Reuse the native v6 rule. Add a private one only for an unambiguous empty binding."""
    route = pbr._validate(cfg)
    pref = 30780 + SLOTS.index(slot)
    rows = _rules()
    here = [row for row in rows if str(row.get("table")) == str(route["table"])]
    exact = [row for row in here if binding(row, route)]
    owned = [row for row in exact if row.get("priority") == pref and str(row.get("protocol")) == PROTO]
    spec = ("priority", str(pref), "fwmark", route["mark"], "lookup", str(route["table"]), "protocol", PROTO)
    if remove:
        for _ in owned:
            pbr._run("ip", "-6", "rule", "del", *spec)
        return
    if len(exact) != len(here) or len(exact) > 1:
        raise RuntimeError("У таблицы IPv6 нет однозначной привязки к метке.")
    for row in rows:
        if row in exact or not row.get("fwmark") or not row.get("table"):
            continue
        num = _number(row["fwmark"])
        mask = _number(row.get("fwmask", 0xffffffff))
        if num and pbr.marks_overlap("%s/%s" % (hex(num), hex(mask)), route["mark"]):
            if exact and _unifi_kill_switch(row, exact[0], rows):
                continue
            raise RuntimeError("С этой меткой IPv6 уже связано другое правило.")
    if exact:
        return "managed" if owned else "unifi"
    if any(row.get("priority") == pref for row in rows):
        raise RuntimeError("Приоритет правила IPv6 уже занят.")
    if check_only:
        return "absent"
    pbr._run("ip", "-6", "rule", "add", *spec)
    if not any(binding(row, route) and row.get("priority") == pref and str(row.get("protocol")) == PROTO
               for row in _rules()):
        raise RuntimeError("Не удалось подтвердить собственное правило IPv6.")
    return "managed"


def defaults(cfg, names, *, remove=False):
    table = str(pbr._validate(cfg)["table"])
    rows = json.loads(pbr._run("ip", "-j", "-6", "-N", "route", "show", "table", table))
    block, current = False, []
    for row in rows:
        if row.get("dst") not in ("default", "::/0"):
            continue
        metric = int(row.get("metric", 0))
        own = (str(row.get("protocol")) == PROTO and not row.get("gateway") and not row.get("nexthops")
               and not any(k in row for k in ("from", "src", "nhid", "encap", "via")))
        if own and metric == STOP and str(row.get("type")) in ("unreachable", "7"):
            block = True
        elif own and metric == METRIC and row.get("dev") in names and str(row.get("type", "1")) in ("1", "unicast"):
            current.append(row["dev"])
        elif metric <= STOP and not remove:
            raise RuntimeError("Уже есть приоритетный маршрут в таблице IPv6.")
    return block, current


def routes(cfg, names, active, *, remove=False):
    if active is not None and active not in names:
        raise ValueError("Неизвестный интерфейс IPv6.")
    table = str(pbr._validate(cfg)["table"])
    block, current = defaults(cfg, names, remove=remove)

    def change(action, dev=None):
        target = ("default", "dev", dev) if dev else ("unreachable", "default")
        pbr._run("ip", "-6", "route", action, *target, "metric", str(METRIC if dev else STOP),
                 "proto", PROTO, "table", table)

    if not block and not remove:
        change("add")
    pbr.handover(change, current, active, lambda: defaults(cfg, names))
    if block and remove:
        change("del")


def lookup(mark=None):
    labels = ("mark", mark.split("/")[0]) if mark else ()
    try:
        row, = json.loads(pbr._run("ip", "-j", "-6", "-N", "route", "get", TARGET, *labels, "fibmatch"))
        return row if isinstance(row, dict) else {}
    except (ValueError, RuntimeError, TypeError):
        return {}


def effective(cfg, active):
    row = lookup(cfg["mark"])
    return bool(active and row.get("dev") == active and row.get("dst") in ("default", "::/0")
                and str(row.get("table")) == str(cfg["table"])
                and str(row.get("protocol")) == PROTO and row.get("metric") == METRIC)


def _path(row, cfg, names):
    dev = row.get("dev")
    if not row or str(row.get("type")) in ("unreachable", "blackhole", "prohibit", "6", "7", "8"):
        return "blocked"
    return "wan" if dev == cfg["wan"] else "vless" if dev in names else "other"


def inspect(base=config.BASE, runtime=config.RUN):
    from . import guard_policy
    counts, output = {}, {}
    for row in json.loads(pbr._run("ip", "-j", "-6", "address", "show")):
        counts[row["ifname"]] = sum(1 for addr in row.get("addr_info", [])
                                    if addr.get("family") == "inet6" and ipaddress.IPv6Address(addr["local"]).is_global)
    ordinary = lookup()
    primary = config.read(base / "config.json", {})
    rules = _rules()
    raw = pbr._run("ip6tables", "-w", "3", "-t", "filter", "-S", "FORWARD")
    for slot, cfg in {"primary": primary, **profiles.read_registry(base)}.items():
        if not config.configured(cfg) and "shared" not in cfg:
            continue
        route = pbr._validate(cfg)
        names = chain.names(slot, cfg)
        path = base / ("config.json" if slot == "primary" else profiles.REGISTRY)
        worker = runtime if slot == "primary" else runtime / ("profile-" + slot)
        state = config.read(worker / "state.json", {})
        generation = path.stat().st_mtime_ns
        fresh = (state.get("generation") == generation
                 and 0 <= time.monotonic() - state.get("stamp", -100) <= 25)
        status = state.get("ipv6", {}) if fresh else {}
        dev = status.get("active")
        marked = lookup(route["mark"])
        if "shared" in cfg and fresh:
            cfg = dict(cfg, _shared_vision=state.get("shared_vision", []))
        forwarding = pbr.startup_policy(cfg, fresh and state.get("vision_pending") is True)
        guard = verified_guard(pbr.firewall_policy(forwarding, dev, names), raw, dev if dev in names else None)
        active = (dev in names and dev == state.get("active") and mode(cfg) == "route"
                  and guard and effective(route, dev))
        status_name = status.get("status", "waiting" if mode(cfg) == "route" else "blocked")
        if 6 in guard_policy.observed(cfg, slot, base, state, generation):
            native = pbr.firewall_policy(dict(forwarding, _native=(6,)), state.get("active"), names)
            status_name = "native" if verified_guard(native, raw, None) else "guard_error"
        elif status_name == "blocked" and not guard:
            status_name = "guard_error"
        output[slot] = dict(current=revision(cfg), rail=cfg["rail"], mode=mode(cfg),
                            enabled=cfg.get("enabled", True), wan_global=bool(counts.get(route["wan"])),
                            marked_route=_path(marked, route, names), unmarked_route=_path(ordinary, route, names),
                            rule=any(binding(row, route) for row in rules), guard=guard, active=bool(active),
                            status=status_name,
                            latency_ms=status.get("latency_ms") if active else None)
    return dict(profiles=output, lan_global=sum(1 for dev, count in counts.items() if dev.startswith("br") and count))


def verified_guard(cfg, raw, active):
    """Include order in the check. A late DROP below a foreign ACCEPT is not a guard."""
    tag = pbr.firewall_tag(cfg)
    found, head = [], True
    for line in raw.splitlines():
        if not line.startswith("-A "):
            continue
        label, rule = pbr.split_comment(netfilter.split_rule(line)[2:])
        if not pbr.FIREWALL_LABEL.fullmatch(label):
            head = False
        if label.startswith(tag):
            found.append((head, pbr.normalize_rule(rule)))
    return found == [(True, pbr.normalize_rule(rule.split())) for _, rule in pbr.forward6(cfg, active)]


def guard(cfg, active):
    pbr._sync_chain("ip6tables", "filter", "FORWARD", pbr.firewall_tag(cfg), pbr.forward6(cfg, active))


def ancillary(cfg, names, *, slot, remove=False):
    tag = pbr.firewall_tag(cfg)
    mss, nat = [], []
    if not remove:
        for name in names:
            # One Xray TUN can carry several PBR marks. MASQUERADE on the
            # interface alone could pick another profile's ULA. Its cleanup
            # would then also evict this profile's live conntrack entries.
            nat.append((name, "-o %s -m mark --mark %s -j SNAT --to-source %s"
                        % (name, cfg["mark"], address(slot, name))))
            for direction in ("i", "o"):
                mss.append((direction + name, "-%s %s -p tcp -m tcp --tcp-flags SYN,RST SYN "
                            "-j TCPMSS --clamp-mss-to-pmtu" % (direction, name)))
    pbr._sync_chain("ip6tables", "mangle", "FORWARD", tag, mss)
    pbr._sync_chain("ip6tables", "nat", "POSTROUTING", tag, nat)


def withdraw(cfg, slot, names, *, addresses=False):
    """Remove only this slot's exact routes, optional private rule and private ULA addresses."""
    route = pbr._validate(cfg)
    routes(route, names, None, remove=True)
    policy(route, slot, remove=True)
    ancillary(route, names, slot=slot, remove=True)
    if addresses:
        from pathlib import Path
        for dev in names:
            local = address(slot, dev)
            if (Path("/sys/class/net") / dev).exists() and (local, 128) in _addr(dev):
                pbr._run("ip", "-6", "addr", "del", local + "/128", "dev", dev)


def cleanup(base, slot, cfg):
    worker = Manager(slot, base, base=base)
    if worker.managed:
        worker.names = chain.names(slot, cfg)
        worker.close(cfg)


def forget_flows(slot, dev):
    if dev and shutil.which("conntrack"):
        try:
            subprocess.run(["conntrack", "-D", "-f", "ipv6", "--reply-dst", address(slot, dev)],
                           capture_output=True, timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            pass


def probe(dev, local, mark):
    from . import monitor

    for ip, server, path in ((TARGET, "one.one.one.one", "/cdn-cgi/trace"),
                             ("2001:4860:4860::8888", "dns.google", "/")):
        started = time.monotonic()
        try:
            if monitor.https_status(dev, "https://[" + ip + "]" + path, timeout=3,
                                    source6=local, mark6=mark, server6=server):
                return max(1, round(1000 * (time.monotonic() - started)))
        except (OSError, ValueError):
            continue
    return None


class Manager:
    """IPv6 probes never hold up IPv4. Only the same active TUN may carry both families."""
    def __init__(self, slot, runtime, *, base=None):
        self.slot, self.names, self.runtime = slot, names_for(slot), runtime
        self.active = self.pending = self.token = None
        self.latency = None
        self.next = 0
        # RuntimeDirectory may be removed by systemd after a crash. Keep a
        # binding-only cleanup record next to the persistent configuration.
        self.marker = (base or runtime) / (".ipv6-" + slot + ".json")
        self.managed = self.marker.exists()

    def previous(self, cfg):
        return self.active if cfg.get("ipv6") == "route" and cfg.get("enabled", True) else None

    def close(self, cfg):
        if self.managed:
            previous = pbr._validate(config.read(self.marker))
            if pbr._validate(cfg) != previous:
                raise RuntimeError("Изменилась привязка маршрута IPv6.")
            guard(previous, None)
            withdraw(previous, self.slot, self.names, addresses=True)
            self.marker.unlink(missing_ok=True)
            self.managed = False
        self.token, self.pending, self.latency, self.next = None, None, None, 0
        forget_flows(self.slot, self.active)
        self.active = None

    def reconcile(self, cfg, active, pid, pool):
        try:
            if mode(cfg) != "route" or not cfg.get("enabled", True):
                self.close(cfg)
                return {"status": "blocked"}
            route = pbr._validate(cfg)
            if pbr.detect(route["rail"]) != route:
                raise RuntimeError("PBR changed")
            if not self.managed:
                config.save(self.marker, route)
                self.managed = True
            elif pbr._validate(config.read(self.marker)) != route:
                raise RuntimeError("Обновите привязку маршрута IPv6.")
            return self._apply(pbr.firewall_policy(cfg, active, self.names), active, pid, pool)
        except (ValueError, KeyError, TypeError, RecursionError, RuntimeError, OSError):
            old, self.active = self.active, None
            self.latency = self.token = None
            try:
                guard(cfg, None)
            except (RuntimeError, OSError):
                return {"status": "guard_error"}
            forget_flows(self.slot, old)
            return {"status": "route_error"}

    def _apply(self, cfg, active, pid, pool):
        key = (active, pid) if active in self.names and pid else None
        if key != self.token:
            guard(cfg, None)
            forget_flows(self.slot, self.active)
            self.token, self.active, self.latency, self.pending, self.next = key, None, None, None, 0
        policy(cfg, self.slot, check_only=True)
        if not key:
            routes(cfg, self.names, None)
            policy(cfg, self.slot)
            return {"status": "no_channel"}
        now = time.monotonic()
        if self.pending and self.pending.done():
            value = self.pending.result()
            self.pending = None
            self.next = now + (45 if value else 15)
            self.latency = value
        if self.latency is None and not self.pending and now < self.next:
            if self.active:
                guard(cfg, None)
                forget_flows(self.slot, self.active)
                self.active = None
            routes(cfg, self.names, None)
            return {"status": "probe_failed"}
        local = ensure_address(self.slot, active)
        ancillary(cfg, self.names, slot=self.slot)
        routes(cfg, self.names, active)
        policy(cfg, self.slot)
        if not effective(cfg, active):
            raise RuntimeError("IPv6 FIB mismatch")
        if not self.pending and now >= self.next:
            self.pending = pool.submit(probe, active, local, cfg["mark"])
        if self.latency is None:
            return {"status": "checking"}
        if self.active != active:
            guard(cfg, active)
        self.active = active
        return dict(status="routed", active=active, latency_ms=self.latency)
