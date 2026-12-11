"""Routing above the dedicated UniFi PBR. Never change other VPN profiles."""
import hashlib
import ipaddress
import json
import re
import shlex
import shutil
import socket
import subprocess
import threading
import time

from . import config, dnswire, pbr, routeconfig as policy, routelists

DIRECT = "UVR_DIRECT4"
TUNNEL = "UVR_TUN4"
TUNNEL6 = "UVR_TUN6"
DOMSETS = (DIRECT, TUNNEL, TUNNEL6)
KS = 0x10000
TAG = "udr-vless-routing"
SETNAME = re.compile(r"[A-Za-z0-9_.:-]{1,31}")
TABLES = (
    ("iptables", "mangle", "PREROUTING", "UVR4P", ("UVR4P", "UVR4C", "UVR4V", "UVR4D", "UVR4E")),
    ("iptables", "filter", "FORWARD", "UVR4G", ("UVR4G", "UVR4Q", "UVR4B", "UVR4H")),
    ("ip6tables", "mangle", "PREROUTING", "UVR6P", ("UVR6P", "UVR6D")),
    ("ip6tables", "filter", "FORWARD", "UVR6G", ("UVR6G", "UVR6Q")),
)


def mark_parts(mark):
    a, _, b = mark.partition("/")
    return int(a, 16), int(b or "ffffffff", 16)


def native_keep(mark, lines, sets):
    """Recognize native explicit destination rules. Unknown rules => no narrowing."""
    num, mask = mark_parts(mark)
    found, keep = False, []
    for line in lines.splitlines():
        try:
            a = shlex.split(line)
            if "-j" not in a or a[a.index("-j")+1] != "MARK":
                continue
            action = "--set-xmark" if "--set-xmark" in a else "--set-mark"
            raw = a[a.index(action)+1]
            val, _, bits = raw.partition("/")
            value, changed = int(val, 0), int(bits, 0) if bits else 0xffffffff
            if (value & mask) != num or changed & mask != mask:
                continue
            found = True
            terms = []
            for i, word in enumerate(a):
                neg = i > 0 and a[i-1] == "!"
                if word in ("-d", "--destination"):
                    net = ipaddress.IPv4Network(a[i+1], strict=False)
                    if neg:
                        if not any(net.subnet_of(n) for n in policy.LOCAL4):
                            return None
                    elif net.prefixlen:
                        terms.append("-d " + str(net))
                elif word == "--match-set" and a[i+2] == "dst":
                    name = a[i+1]
                    if neg:
                        if not name.startswith("UBIOS_local_network"):
                            return None
                        continue
                    if not SETNAME.fullmatch(name):
                        return None
                    alt = "UBIOS4" + name[len("UBIOS_"):] if name.startswith("UBIOS_") else name
                    name = alt if alt in sets else name
                    if name not in sets:
                        return None
                    terms.append("-m set --match-set %s dst" % name)
                elif word in ("--dport", "--dports", "--destination-port", "--destination-ports",
                              "--dst-range", "--dscp", "--dscp-class"):
                    # Cannot reconstruct arbitrary native matches without
                    # widening them. Keep all PBR traffic in this case.
                    return None
            if terms:
                keep.append(" ".join(terms))
        except (ValueError, IndexError):
            return None
    return list(dict.fromkeys(keep)) if found else None


def read_keep(cfg, sets):
    try:
        lines = pbr._run("iptables", "-w", "3", "-t", "mangle", "-S", "UBIOS_PREROUTING_PBR")
        return native_keep(cfg["mark"], lines, sets)
    except RuntimeError:
        return None


def local_routes(cfg, d):
    """Use only connected/explicit non-WAN routes, never a default route."""
    bridges = {name for _, name in socket.if_nameindex()
               if name != cfg["wan"] and re.fullmatch(r"br[0-9]{1,10}", name)}
    rows = json.loads(pbr._run("ip", "-j", "-4", "route", "show", "table", "main"))
    candidates, local = [], set(str(n) for n in policy.LOCAL4)
    for row in rows:
        try:
            net = ipaddress.IPv4Network(row["dst"], strict=False)
            iface = row["dev"]
        except (KeyError, ValueError):
            continue
        if not net.prefixlen or iface in ("lo", cfg["wan"], *config.NAMES, cfg["rail"]):
            continue
        if not pbr.IFNAME.fullmatch(iface) or iface.startswith("wgclt"):
            continue
        if row.get("type", "unicast") != "unicast":
            continue
        if iface in bridges or iface.startswith(("wgsrv", "tun", "ppp", "wgserver")):
            candidates.append((net, iface))
            if not row.get("gateway"):
                local.add(str(net))
    extras, missing = [], []
    for s in d["extra_subnets"].split():
        net = ipaddress.IPv4Network(s)
        matches = [(n.prefixlen, iface) for n, iface in candidates if net.subnet_of(n)]
        if matches:
            iface = max(matches)[1]
            extras.append((iface, s))
            local.add(s)
        else:
            missing.append(s)
    return sorted(bridges), extras, sorted(local), missing


def _match_set(name):
    return "-m set --match-set %s dst" % name


def _destinations(d, key, setname=None):
    rows = ["-d " + x for x in d[key + "_subnets"].split()]
    if d[key + "_domains"]:
        rows.append(_match_set(setname))
    return rows


def decision_rules(d, cfg, bridges, extras, local, listset, keep, active):
    """Build the same precedence for marking and the independent WAN guard."""
    num, mask = mark_parts(cfg["mark"])
    marked, empty = "-m mark --mark " + cfg["mark"], "-m mark --mark 0x0/" + hex(mask)
    clear = "0x0/" + hex(mask | KS)
    devices = policy.device_map(d["devices"])
    direct = _destinations(d, "direct", DIRECT)
    tunnel = _destinations(d, "tunnel", TUNNEL)
    native = keep or []
    # Missing list/cache/unknown native rules => keep all traffic under PBR.
    narrowing = listset is not None and keep is not None and d["mode"] != "all"

    def rule(match, action):
        return (match + " " + action).strip()

    def entry(chain):
        return [rule("-m conntrack --ctdir REPLY", "-j RETURN")] + [
            rule("-i " + iface, "-g " + chain) for iface in sorted(set(bridges) | {i for i, _ in extras})]

    def decisions(vpn, direct_action, extra_chain, guard=False, force_base=False):
        result = []
        # An unrelated VPN's mark is never overwritten by this module.
        result.append(rule(marked.replace("--mark", "! --mark") + " " + empty.replace("--mark", "! --mark"), "-j RETURN"))
        for dest in ["-m addrtype --dst-type LOCAL"] + ["-d " + x for x in local]:
            result.append(rule(dest, direct_action))
        for mac, mode in sorted(devices.items()):
            for iface in bridges:
                result.append(rule("-i %s -m mac --mac-source %s" % (iface, mac),
                                   vpn if mode == "vpn" else direct_action))
        if not force_base:
            for iface, subnet in extras:
                action = vpn if d["extra_mode"] == "all" else "-g " + extra_chain
                result.append(rule("-i %s -s %s" % (iface, subnet), action))
        for dest in direct:
            result.append(rule(dest, direct_action))
        for dest in tunnel:
            for source in d["tunnel_clients"].split() or [""]:
                result.append(rule(("-s " + source + " " if source else "") + dest, vpn))
            # Explicit destinations already selected by PBR survive narrowing
            # even if this source was not in the force-tunnel list.
            result.append(rule(marked + " " + dest, vpn if guard else "-j RETURN"))
        for dest in native:
            result.append(rule(("" if force_base else marked + " ") + dest,
                               vpn if force_base or guard else "-j RETURN"))
        if narrowing:
            spec = _match_set(listset)
            if d["mode"] in ("blocked", "only_countries"):
                spec = spec.replace("--match-set", "! --match-set")
            result.append(rule(("" if force_base else marked + " ") + spec, direct_action))
        if force_base:
            result.append(vpn)
        return result

    # goto returns to PREROUTING/FORWARD, not to the subsequent decision
    # rules. No accidental second match after clearing a mark.
    m = {
        "UVR4P": entry("UVR4C"),
        "UVR4C": decisions("-g UVR4V", "-g UVR4D", "UVR4E"),
        "UVR4E": decisions("-g UVR4V", "-g UVR4D", "UVR4E", force_base=True),
        "UVR4V": [rule("", "-j CONNMARK --set-xmark " + clear),
                  rule("", "-j MARK --set-xmark " + cfg["mark"])],
        "UVR4D": [rule(marked, "-j CONNMARK --set-xmark " + clear),
                  rule(marked, "-j MARK --set-xmark " + clear)],
    }
    # For extra policy sources the same decisions work even after their
    # mark was cleared by an intentional direct exception.
    guard = {
        "UVR4G": entry("UVR4Q"),
        "UVR4Q": decisions("-g UVR4B", "-j RETURN", "UVR4H", guard=True),
        "UVR4H": decisions("-g UVR4B", "-j RETURN", "UVR4H", guard=True, force_base=True),
        "UVR4B": [("! -o " + active + " " if active in config.NAMES else "") + "-j DROP"],
    }
    # Independent IPv6 guard for explicit device/domain VPN selections.
    # No IPv6 VLESS transport is claimed. Native marked IPv6 stays blocked
    # by the existing PBR firewall; direct MAC override may clear our mark.
    m6, g6 = {"UVR6P": [], "UVR6D": []}, {"UVR6G": [], "UVR6Q": []}
    m6["UVR6P"].append("-m conntrack --ctdir REPLY -j RETURN")
    g6["UVR6G"].append("-m conntrack --ctdir REPLY -j RETURN")
    g6["UVR6G"] += [rule("-i " + iface, "-g UVR6Q") for iface in sorted(bridges)]
    g6["UVR6Q"].append(rule(marked.replace("--mark", "! --mark") + " " + empty.replace("--mark", "! --mark"), "-j RETURN"))
    g6["UVR6Q"] += [rule("-d " + net, "-j RETURN") for net in policy.LOCAL6]
    for mac, mode in sorted(devices.items()):
        for iface in bridges:
            src = "-i %s -m mac --mac-source %s" % (iface, mac)
            if mode == "direct":
                m6["UVR6P"].append(rule(src + " " + marked, "-g UVR6D"))
            g6["UVR6Q"].append(rule(src, "-j DROP" if mode == "vpn" else "-j RETURN"))
    if d["tunnel_domains"]:
        # IPv4 client CIDRs have no safe IPv6 equivalent. Conservatively
        # prevent these learned IPv6 destinations on LAN for all clients.
        g6["UVR6Q"].append(rule(_match_set(TUNNEL6), "-j DROP"))
    m6["UVR6D"] = [rule(marked, "-j CONNMARK --set-xmark " + clear),
                   rule(marked, "-j MARK --set-xmark " + clear)]
    return (m, guard, m6, g6)


def _owned(snapshot, parent, names, hook):
    a = [line for line in snapshot.splitlines() if line.startswith("-A ")]
    parent_rows = [line for line in a if line.startswith("-A " + parent + " ")]
    own_rows = [line for line in snapshot.splitlines()
                if line in ["-N " + n for n in names]
                or any(line.startswith("-A " + n + " ") for n in names)]
    hooks = []
    for i, line in enumerate(parent_rows):
        parts = shlex.split(line)
        if "--comment" in parts and parts[parts.index("--comment")+1].startswith(TAG + ".") and parts[-2:] == ["-j", hook]:
            hooks.append((i, line))
    return own_rows, parent_rows, hooks


def _restore(tool, table, lines):
    executable = "iptables-restore" if tool == "iptables" else "ip6tables-restore"
    payload = "*" + table + "\n" + "\n".join(lines) + "\nCOMMIT\n"
    try:
        proc = subprocess.run([executable, "-w", "5", "--noflush"], input=payload, text=True,
                              capture_output=True, timeout=12)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Не удалось атомарно обновить " + tool + " " + table) from None
    if proc.returncode:
        raise RuntimeError(executable + ": " + proc.stderr.strip()[:200])


class Chains:
    def __init__(self):
        self.applied = {}

    def sync(self, tabledef, rules=None):
        tool, table, parent, hook, names = tabledef
        snapshot = pbr._run(tool, "-w", "3", "-t", table, "-S")
        own, parent_rows, hooks = _owned(snapshot, parent, names, hook)
        if rules is None:
            if not own and not hooks:
                return
            ops = ["-D " + line[3:] for _, line in hooks]
            existing = [n for n in names if "-N " + n in own]
            ops += ["-F " + n for n in existing] + ["-X " + n for n in reversed(existing)]
            _restore(tool, table, ops)
            self.applied.pop(tabledef, None)
            return
        signature = hashlib.sha256(json.dumps(rules, sort_keys=True).encode()).hexdigest()[:16]
        tag = TAG + "." + signature
        # Mangle must come AFTER UniFi's marking. Guard must precede all
        # ordinary FORWARD decisions, but can follow our existing PBR block.
        if table == "mangle":
            pos = len(parent_rows)-1
        else:
            pos = next((i for i,l in enumerate(parent_rows)
                        if "udr-vless." not in l), len(parent_rows))
        same_place = len(hooks) == 1 and hooks[0][0] == pos and tag in hooks[0][1]
        if same_place and self.applied.get(tabledef) == (signature, own):
            return
        ops = ["-D " + line[3:] for _, line in hooks]
        for n in names:
            ops.append(("-F " if "-N " + n in own else "-N ") + n)
        for n in names:
            ops += ["-A " + n + " " + r for r in rules[n]]
        comment = "-m comment --comment " + tag + " -j " + hook
        if table == "mangle":
            ops.append("-A " + parent + " " + comment)
        else:
            remaining = [l for i,l in enumerate(parent_rows) if i not in {j for j,_ in hooks}]
            pos = next((i for i,l in enumerate(remaining) if "udr-vless." not in l), len(remaining))
            ops.append("-I %s %d %s" % (parent, pos+1, comment))
        _restore(tool, table, ops)
        own_after, _, _ = _owned(pbr._run(tool, "-w", "3", "-t", table, "-S"), parent, names, hook)
        self.applied[tabledef] = signature, own_after


def set_names():
    return set(pbr._run("ipset", "list", "-n").splitlines())


def ensure_domains(d):
    existing = set_names()
    for name in DOMSETS:
        if name in existing:
            continue
        family = "inet6" if name == TUNNEL6 else "inet"
        pbr._run("ipset", "create", name, "hash:ip", "family", family, "timeout", "3600",
                 "hashsize", "1024", "maxelem", "16384", "-exist")


def answer_records(answer):
    """Learn only A/AAAA of the question/CNAME chain, not arbitrary glue."""
    (name, _, cls), pos = dnswire.question(answer, True)
    count = int.from_bytes(answer[6:8], "big")
    if cls != 1 or count > 128:
        return []
    aliases, records = {}, []
    for _ in range(count):
        owner, typ, rr_cls, ttl, start, pos = dnswire.rr_at(answer, pos)
        if rr_cls != 1:
            continue
        if typ == 5:
            alias, end = dnswire.name_at(answer, start)
            if end == pos:
                aliases[owner] = alias, ttl
        elif (typ == 1 and pos-start == 4) or (typ == 28 and pos-start == 16):
            addr = ipaddress.ip_address(answer[start:pos])
            if addr.is_global and not addr.is_multicast and not addr.is_reserved:
                records.append((owner, addr, ttl))
    reachable = {name: 86400}
    for _ in range(16):
        if name not in aliases:
            break
        target, ttl = aliases[name]
        if target in reachable:
            break
        reachable[target] = min(reachable[name], ttl)
        name = target
    return [(addr, max(1, min(ttl, reachable[owner], 86400)))
            for owner, addr, ttl in records if owner in reachable][:64]


class Manager:
    def __init__(self, base=config.BASE, runtime=config.RUN):
        self.lock = threading.RLock()
        self.chains = Chains()
        self.lists = routelists.Lists(base, runtime)
        self.d = policy.normalize()
        self.error = None
        self.warning = None
        self.initialized = False
        self.ready = False
        self.listset = None
        self.keep = None
        self.protected = set()
        self.missing = []
        self.last_active = None
        self.next_keep = 0

    def reconcile(self, cfg, active, ips, pbr_ok=True):
        d = policy.normalize(cfg.get("routing"))
        with self.lock:
            if not policy.enabled(d) and self.initialized and not policy.enabled(self.d) and not self.error:
                self.d = d
                return
            try:
                if not policy.enabled(d):
                    self.cleanup()
                    self.d, self.error, self.warning = d, None, None
                    self.listset, self.keep, self.last_active = None, None, active
                    self.initialized, self.ready = True, False
                    return
                if not shutil.which("ipset"):
                    raise RuntimeError("Для списков и маршрутизации нужен ipset.")
                # Build list cache/sets separately from DNS rules. A failed
                # list refresh does not take down either VLESS channel.
                old = self.d
                ensure_domains(d)
                if old["direct_domains"] != d["direct_domains"]:
                    pbr._run("ipset", "flush", DIRECT)
                if old["tunnel_domains"] != d["tunnel_domains"]:
                    for n in (TUNNEL, TUNNEL6):
                        pbr._run("ipset", "flush", n)
                self.d = d
                protected = set(ips) | set(cfg.get("ips", []))
                for ip in protected - self.protected:
                    pbr._run("ipset", "del", DIRECT, ip, "-exist")
                    pbr._run("ipset", "del", TUNNEL, ip, "-exist")
                self.protected = protected
                bridges, extras, local, self.missing = local_routes(cfg, d)
                self.listset = self.lists.prepare(d, active)
                # Re-check native destination sets each pass to avoid using
                # an obsolete KEEP policy after UniFi reprovisioning.
                self.keep = read_keep(cfg, set_names()) if self.listset else []
                effective = d
                if not pbr_ok:
                    # Don't clear an obsolete mark or force traffic using an
                    # unknown routing table. Keep the independent guards.
                    active = None
                    self.keep = None
                    effective = dict(d, mode="all", direct_domains="", direct_subnets="",
                        devices="\n".join(mac+" vpn" for mac,mode in policy.device_map(d["devices"]).items()
                                          if mode == "vpn"), extra_mode="all")
                rules = decision_rules(effective, cfg, bridges, extras, local,
                                       self.listset, self.keep, active)
                if not pbr_ok:
                    rules = ({n: [] for n in TABLES[0][4]}, rules[1],
                             {n: [] for n in TABLES[2][4]}, rules[3])
                # Install independent leak guards before introducing marks.
                for i in (1, 3, 0, 2):
                    self.chains.sync(TABLES[i], rules[i])
                self.ready, self.initialized, self.error = bool(pbr_ok), True, None
                self.last_active = active
                self.warning = ("PBR не подтверждён: правила прямого доступа приостановлены." if not pbr_ok
                                else "Нет готовых списков: пока всё выбранное PBR через VLESS."
                                if d["mode"] != "all" and not self.listset
                                else "Не удалось безопасно прочитать явные маршруты UniFi: сужение списков выключено."
                                if self.listset and self.keep is None else None)
                if self.missing:
                    self.warning = (self.warning or "") + " Не найдены VPN-интерфейсы для: " + ", ".join(self.missing)
                dns = dnswire.normalize(cfg.get("dns"))
                if (d["direct_domains"] or d["tunnel_domains"]) and not (dns["router"] or
                        (dns["intercept"] and dns["intercept_target"] == "proxy")):
                    self.warning = (self.warning or "") + " Для доменных наборов включите контролируемый DNS."
                if not (self.lists.thread and self.lists.thread.is_alive()):
                    key = routelists.key_for(d)
                    # A worker may have finished AFTER prepare() took its
                    # readiness snapshot. Never prune the current key.
                    self.lists.prune(self.listset or (routelists.PREFIX + key if key else None))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                self.error = str(exc)[:220]
                self.ready = False
                self.initialized = True

    def learn(self, msg, answer):
        # Called only by the controlled DNS resolver, before replying.
        with self.lock:
            if not (self.d["direct_domains"] or self.d["tunnel_domains"]):
                return
            q, _ = dnswire.question(msg)
            try:
                name = b".".join(q[0]).decode("ascii").lower()
            except UnicodeError:
                return
            kind = policy.domain_kind(name, self.d)
            if not kind:
                return
            if not self.ready:
                raise ValueError("Маршрутизация доменов пока не готова.")
            lines = []
            for addr, ttl in answer_records(answer):
                if str(addr) in self.protected:
                    continue
                target = (TUNNEL6 if addr.version == 6 and kind == "vpn"
                          else TUNNEL if addr.version == 4 and kind == "vpn"
                          else DIRECT if addr.version == 4 else None)
                if target:
                    lines.append("add %s %s timeout %d -exist" % (target, addr, ttl))
            if lines:
                routelists.restore("\n".join(lines) + "\n", timeout=3)

    def cleanup(self):
        for definition in reversed(TABLES):
            self.chains.sync(definition)
        if shutil.which("ipset"):
            names = set_names()
            for name in DOMSETS:
                if name in names:
                    pbr._run("ipset", "destroy", name)
            if not (self.lists.thread and self.lists.thread.is_alive()):
                self.lists.prune()

    def status(self):
        with self.lock:
            return dict(ready=self.ready, error=self.error, warning=self.warning,
                        effective_mode=self.d["mode"] if self.listset and self.keep is not None else "all",
                        lists=self.lists.status(), missing=self.missing,
                        native_keep=self.keep is not None,
                        listset=self.listset, active=self.last_active)


def cleanup():
    Manager().cleanup()
