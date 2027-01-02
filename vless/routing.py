"""Routing above the dedicated UniFi PBR. Never change other VPN profiles."""
import hashlib
import ipaddress
import json
import re
import shutil
import socket
import subprocess
import threading
import time

from . import chain, config, dnswire, geourl, netfilter, pbr, profiles, return_routes, routeconfig as policy, routelists
from . import route_exits, route_sets

DIRECT = "UVR_DIRECT4"
TUNNEL = "UVR_TUN4"
TUNNEL6 = "UVR_TUN6"
CN4, CN6 = "UVR_CN4", "UVR_CN6"
DOMSETS = (DIRECT, TUNNEL, TUNNEL6, CN4, CN6)
KS = 0x10000
TAG = "udr-vless-routing"
SETNAME = re.compile(r"[A-Za-z0-9_.:-]{1,31}")
TABLES = (
    ("iptables", "mangle", "PREROUTING", "UVR4P", ("UVR4P", "UVR4C", "UVR4V", "UVR4D", "UVR4E")),
    ("iptables", "filter", "FORWARD", "UVR4G", ("UVR4G", "UVR4Q", "UVR4B", "UVR4H", "UVR4U")),
    ("ip6tables", "mangle", "PREROUTING", "UVR6P", ("UVR6P", "UVR6D", "UVR6V", "UVR6A")),
    ("ip6tables", "filter", "FORWARD", "UVR6G", ("UVR6G", "UVR6Q")),
)


def mark_parts(mark):
    a, _, b = mark.partition("/")
    return int(a, 16), int(b or "ffffffff", 16)


def _local_set(name):
    # Both spellings occur in UniFi-generated v4 and mixed-family sets.
    return bool(re.fullmatch(r"UBIOS(?:4)?_?local_network[A-Za-z0-9_.:-]*", name, re.I))


def _dest_terms(args, sets):
    """Return safe over-approximation of explicit native destinations.
    Preserve a superset for compound selectors; never accidentally narrow
    an explicit route merely because the source selector is more specific.
    """
    terms = []
    for i, word in enumerate(args):
        neg = i > 0 and args[i-1] == "!"
        if word in ("-d", "--destination"):
            net = ipaddress.IPv4Network(args[i+1], strict=False)
            if neg:
                if not any(net.subnet_of(n) for n in policy.LOCAL4):
                    return [], "Неподдерживаемое отрицание адреса назначения: " + str(net)
            elif net.prefixlen:
                terms.append("-d " + str(net))
        elif word == "--match-set":
            name, flags = args[i+1:i+3]
            if "dst" not in flags.split(","):
                continue
            if flags != "dst":
                return [], "Сложное назначение ipset: " + name
            if neg:
                if not _local_set(name):
                    return [], "Неподдерживаемое отрицание набора назначения: " + name
                continue
            if not SETNAME.fullmatch(name):
                return [], "Нераспознанное имя набора назначения."
            alternatives = []
            if name.startswith("UBIOS_"):
                alternatives += ["UBIOS4" + name[6:], "UBIOS4_" + name[6:]]
            alternatives.append(name)
            actual = next((n for n in alternatives if n in sets), None)
            if actual is None:
                return [], "Не найден IPv4-набор назначения UniFi: " + name
            terms.append("-m set --match-set %s dst" % actual)
        elif word in ("--dport", "--dports", "--destination-port", "--destination-ports",
                      "--dst-range", "--dscp", "--dscp-class"):
            return [], "Неподдерживаемый селектор назначения: " + word
        elif word in ("-p", "--protocol") and args[i+1] not in ("all", "0"):
            return [], "Маршрут UniFi ограничен протоколом: " + args[i+1]
    return terms, None


def _native_local_dns_companions(chain, rules):
    """Return MARK indices for complete UniFi 6.1.7 TCP + UDP DNS pairs.

    Each MARK needs its own adjacent RETURN, and both local DNS rules must
    refer to the same preceding non-local assignment, including its mask.
    NFLOG lines preceding a MARK are immaterial. Unknown shapes are left
    for the normal conservative selector checks.
    """
    if chain != "UBIOS_PREROUTING_PBR":
        return set()

    def without_comment(rule):
        for i in range(len(rule) - 3):
            if rule[i:i+3] == ["-m", "comment", "--comment"]:
                return rule[:i] + rule[i+4:]
        return rule

    plain = [without_comment(rule) for rule in rules]
    assignments, pairs = {}, {}
    for index, args in enumerate(plain[:-1]):
        if (args[-4:-1] != ["-j", "MARK", "--set-xmark"] or
                plain[index+1] != args[:-4] + ["-j", "RETURN"]):
            continue
        if len(args) == 15:
            assignments[tuple(args)] = index
            continue
        if len(args) != 20 or args[0] != "-p" or args[1] not in ("tcp", "udp"):
            continue
        proto, source, local = args[1], args[5], args[10]
        if (args[2:5] != ["-m", "set", "--match-set"]
                or not re.fullmatch(r"UBIOS(?:4)?_?trafficroute_net4_[0-9]+", source, re.I)
                or args[6:10] != ["src", "-m", "set", "--match-set"]
                or not _local_set(local)
                or args[11:16] != ["dst", "-m", proto, "--dport", "53"]):
            continue
        broad = ("-m", "set", "--match-set", source, "src",
                 "-m", "set", "!", "--match-set", local, "dst", *args[-4:])
        parent = assignments.get(broad)
        if parent is not None:
            pairs.setdefault(parent, []).append((proto, index))
    return {index for group in pairs.values()
            if len(group) == 2 and {p for p, _ in group} == {"tcp", "udp"}
            for _, index in group}


def native_keep_detail(mark, lines, sets, *, exact=False):
    """Recognize native PBR marks, also in reachable nested chains.

    None means it is not safe to narrow PBR by countries/lists automatically.
    The second return value explains exactly why. Never guess a full-traffic
    route from a missing chain or a partial mark assignment.
    """
    num, mask = mark_parts(mark)
    chains = {}
    try:
        for line in lines.splitlines():
            args = netfilter.split_rule(line)
            if len(args) >= 3 and args[0] == "-A":
                chains.setdefault(args[1], []).append(args[2:])
    except ValueError:
        return None, "Не удалось разобрать синтаксис iptables."
    if not chains:
        return None, "Не найдены правила mangle PREROUTING."
    def target(args):
        for opt in ("-j", "--jump", "-g", "--goto"):
            if opt in args:
                return args[args.index(opt)+1]
        return ""
    def native(name):
        return name.startswith("UBIOS") or name == "PREROUTING"

    # Full snapshot permits traversal of UniFi PBR subchains. The isolated
    # chain form remains supported for diagnostics and regression tests.
    if "PREROUTING" in chains:
        roots = ["PREROUTING"]
    else:
        roots = [n for n in chains if native(n) and
                 ("PBR" in n.upper() or "TRAFFICROUTE" in n.upper())]
        if "UBIOS_PREROUTING_PBR" in roots:
            roots = ["UBIOS_PREROUTING_PBR"]
    if not roots:
        return None, "Не найдена цепочка PBR UniFi."
    found = 0
    local_dns = 0
    keep = []
    visits = 0

    def walk(chain, inherited=(), inherited_error=None, trail=()):
        nonlocal found, visits, local_dns
        if chain in trail or len(trail) >= 16:
            raise ValueError("Цикл или слишком глубокая цепочка PBR.")
        rules = chains.get(chain, ())
        companions = _native_local_dns_companions(chain, rules) if not (inherited_error or inherited) else set()
        for index, args in enumerate(rules):
            visits += 1
            if visits > 20000:
                raise ValueError("Слишком много правил для безопасного анализа PBR.")
            jump = target(args)
            if jump == "MARK":
                # A partially overlapping operation may affect our PBR
                # bits. Only exact, full assignments qualify as a match.
                action = next((o for o in ("--set-xmark", "--set-mark") if o in args), None)
                if action is None:
                    if chain == "PREROUTING" or "PBR" in chain.upper():
                        raise ValueError("Неподдерживаемая операция MARK в " + chain)
                    continue
                raw = args[args.index(action)+1]
                val, _, bits = raw.partition("/")
                value, changed = int(val, 0), int(bits, 0) if bits else 0xffffffff
                if (value & mask) != num:
                    continue
                if changed & mask != mask:
                    raise ValueError("Метка PBR найдена, но маска неполная: " + raw)
                found += 1
                if index in companions:
                    local_dns += 1
                    continue
                terms, error = _dest_terms(args, sets)
                if inherited_error or error:
                    raise ValueError(inherited_error or error)
                if exact:
                    from . import router_policy
                    match = router_policy.conjunction((*inherited, *terms))
                    if match:
                        keep.append(match)
                else:
                    keep.extend(inherited)
                    keep.extend(terms)
            elif jump in chains and native(jump):
                terms, error = _dest_terms(args, sets)
                walk(jump, (*inherited, *terms), inherited_error or error, (*trail, chain))
            # Non-native project chains aren't inspected. Never use our
            # own UVR4V MARK rules as evidence of a native full PBR route.

    try:
        for root in roots:
            walk(root)
    except (ValueError, IndexError, TypeError) as exc:
        return None, str(exc)[:180] or "Неподдерживаемый формат правила UniFi."
    if not found:
        return None, "Не найдено присваивание метки %s в доступных цепочках PBR UniFi." % mark
    return list(dict.fromkeys(keep)), ("Распознано правил UniFi: %d; явных назначений: %d; "
                                      "служебных DNS-правил: %d." % (found, len(set(keep)), local_dns))


def native_keep(mark, lines, sets):
    return native_keep_detail(mark, lines, sets)[0]


def read_keep_detail(cfg, sets):
    d = policy.normalize(cfg.get("routing"))
    if d["native_scope"] == "full":
        # Explicit operator choice. Only intended for native Internet/All
        # Traffic PBR, NOT destination-specific policies.
        return [], "Оператор подтвердил PBR на весь интернет."
    try:
        lines = pbr.rule_snapshot("iptables", "mangle")
    except RuntimeError as exc:
        return None, "Не удалось прочитать mangle: " + str(exc)[:140]
    return native_keep_detail(cfg["mark"], lines, sets)


def read_keep(cfg, sets):
    return read_keep_detail(cfg, sets)[0]


def managed_profiles(base, runtime, cfg):
    """Return only enabled rails confirmed by the worker AND the current RPDB.

    An old registry, a reassigned table, or a stale worker must never authorize
    changing someone else's PBR mark. A failed check is local to that profile.
    """
    path = base / profiles.REGISTRY
    try:
        version = path.stat().st_mtime_ns
    except FileNotFoundError:
        return {}, {}
    entries = profiles.read_registry(base)
    confirmed, skipped = {}, {}
    snapshot = None
    for slot, entry in sorted(entries.items()):
        if entry.get("enabled") is not True:
            continue
        try:
            route = pbr._validate(entry)
            profiles.require_available(route, entries, slot)
            if profiles.overlaps(cfg, route):
                raise ValueError("overlap")
            state = config.read(runtime / ("profile-" + slot) / "state.json", {})
            if (not isinstance(state, dict) or state.get("pbr_ok") is not True
                    or state.get("generation") != version
                    or not 0 <= time.monotonic() - state.get("stamp", -100) <= 25):
                raise ValueError("stale")
            if state.get("kill_switch") is not True:
                from . import guard_policy, wan
                if not wan.leased(state) and not guard_policy.observed(entry, slot, base, state, version):
                    raise ValueError("guard")
            if snapshot is None:
                snapshot = pbr.discover()
            if pbr.detect(route["rail"], snapshot=snapshot) != route:
                raise ValueError("binding")
            # A native exception has already supplied its own proof and cannot
            # authorize an exit. Only reuse a strict shared rail with confirmation
            # of both the physical owner generation and the borrower's order.
            if ("shared" in entry and state.get("kill_switch") is True
                    and (state.get("shared_order") != entry["shared"]
                         or state.get("owner_generation") != (base / "config.json").stat().st_mtime_ns)):
                raise ValueError("stale owner")
            if not all(isinstance(state.get(key, {}), dict) for key in ("pids", "latency")):
                raise ValueError("invalid channel report")
            live = tuple(name for name, pid in state.get("pids", {}).items()
                         if type(pid) is int and pid > 0 and not state.get("mtu_test")
                         and type(state.get("latency", {}).get(name)) in (int, float)
                         and 0 <= state["latency"][name] < float("inf"))
            confirmed[slot] = dict(entry, _guard_confirmed=state.get("kill_switch") is True,
                                   _exit_live=live, _exit_active=state.get("active"),
                                   _connection_group=state.get("connection_group"),
                                   _active6=(state.get("ipv6") or {}).get("active"))
        except (RuntimeError, ValueError, OSError, TypeError, KeyError, AttributeError, RecursionError):
            skipped[slot] = dict(confirmed=False)
    if path.stat().st_mtime_ns != version:
        return {}, {slot: dict(confirmed=False) for slot in entries}
    return confirmed, skipped


def profile_policies(entries, narrow, sets):
    """An explicit destination belongs to its own rail, never another rail.

    The manual 'full' override applies to primary only. An unknown native rule
    retains that rail's original selection instead of opening a direct path.
    """
    marks, view = {}, {}
    if narrow and entries:
        try:
            snapshot = pbr.rule_snapshot("iptables", "mangle")
        except RuntimeError:
            snapshot = ""
    for slot, entry in entries.items():
        mark = pbr._mark(entry["mark"])
        keep = native_keep_detail(mark, snapshot, sets)[0] if narrow else []
        marks[mark] = keep
        view[slot] = dict(confirmed=True, native_keep=keep is not None,
                          destinations=len(keep or ()), narrowing=bool(narrow and keep is not None))
    return marks, view


def local_dns_rules(marks):
    """Keep the PBR selection. Clear just UniFi's extra flag on router DNS.

    Never change a bit that is itself part of the routing selector. Quarantine
    unrelated connection marks, even when a local DNS packet has a valid mark.
    """
    rules = []
    for mark in marks:
        value, mask = mark_parts(mark)
        if mask & KS:
            continue
        flagged = "%s/%s" % (hex(value | KS), hex(mask | KS))
        for protocol in ("udp", "tcp"):
            query = ("-i br+ -m conntrack --ctdir ORIGINAL -m addrtype --dst-type LOCAL "
                     "-p %s -m %s --dport 53 -m mark --mark %s" % (protocol, protocol, mark))
            for cm in (flagged, "0x10000/" + hex(mask | KS)):
                rules.append(query + " -m connmark --mark " + cm + " -j CONNMARK --set-xmark 0x0/0x10000")
            rules.append(query + " -j MARK --set-xmark 0x0/0x10000")
    return rules


def _client_routes(cfg, *, gateways=None):
    """Return candidate IPv4 routes from the main table and their interfaces."""
    bridges = {name for _, name in socket.if_nameindex()
               if name != cfg["wan"] and re.fullmatch(r"br[0-9]{1,10}", name)}
    rows = json.loads(pbr._run("ip", "-j", "-4", "route", "show", "table", "main"))
    # A default route, including an OpenVPN-style pair of /1 routes, is
    # never a remote LAN. Otherwise it could exempt all internet traffic.
    uplinks = {r.get("dev") for r in rows if r.get("dst") in (
        "default", "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1")}
    candidates = []
    for row in rows:
        try:
            net = ipaddress.IPv4Network(row["dst"], strict=False)
        except (KeyError, ValueError):
            continue
        if net.prefixlen < 2 or any(flag in ("dead", "linkdown") for flag in row.get("flags", ())):
            continue
        iface = row.get("dev", "")
        if (row.get("type", "unicast") != "unicast" or iface in uplinks
                or any(k in row for k in ("via", "multipath", "nexthops", "nhid"))):
            # An ineligible route may still shadow a selected subnet.
            candidates.append((net, None, bool(iface and iface in uplinks and not row.get("gateway"))))
            continue
        if (iface in ("lo", cfg["wan"], cfg["rail"]) or not pbr.IFNAME.fullmatch(iface)
                or chain.allowed(iface) or iface.startswith("wgclt")):
            continue
        kind = policy.vpn_kind(iface)
        if iface in bridges or kind:
            candidates.append((net, iface, not row.get("gateway")))
            if gateways is not None and kind in ("site", "ipsec") and row.get("gateway"):
                gateways.setdefault(iface, set()).add(ipaddress.IPv4Address(row["gateway"]))
    return bridges, candidates


def _source_iface(net, candidates, pin=""):
    """Never use the interface's lexical order to resolve an ambiguous source."""
    matches = [(subnet.prefixlen, dev, connected) for subnet, dev, connected in candidates
               if net.subnet_of(subnet)]
    if not matches:
        return None
    longest = max(prefix for prefix, _, _ in matches)
    owners = {dev for prefix, dev, _ in matches if prefix == longest}
    if len(owners) != 1:
        return None
    iface = next(iter(owners))
    if pin and (iface != pin or policy.VPN_SERVER.fullmatch(pin) and (longest, pin, True) not in matches):
        return None
    # A host route on a different link may cover just one client. Treat
    # the whole advertised prefix as uncertain, including during reprovisioning.
    if any(dev != iface and net.overlaps(other) and (connected or other.subnet_of(net))
           for other, dev, connected in candidates):
        return None
    return iface


def discover_vpn_subnets(directory=config.BASE):
    """Suggest observed UniFi VPN routes without editing the saved policy."""
    cfg = config.read(directory / "config.json")
    saved = policy.configured_vpns(policy.normalize(cfg.get("routing")))
    gateways = {}
    _, candidates = _client_routes(cfg, gateways=gateways)
    # A site-to-site gateway's transit network stays reachable, but is
    # not offered as a group of clients by the bulk-selection control.
    vpn = {(net, iface) for net, iface, connected in candidates
           if policy.vpn_kind(iface) and (connected or not policy.VPN_SERVER.fullmatch(iface))
           and not (connected and any(addr in net for addr in gateways.get(iface, ())))}
    suggestions = []
    for net, iface in sorted(vpn):
        if (_source_iface(net, candidates, iface) != iface
                or policy.VPN_SERVER.fullmatch(iface) and any(
                    iface == peer and net != other and net.subnet_of(other) for other, peer in vpn)):
            continue
        cidr = str(net)
        suggestions.append({"cidr": cidr, "interface": iface, "configured": saved.get(cidr) in ("", iface),
                            "kind": policy.vpn_kind(iface)})
    return suggestions


def local_routes(cfg, d, *, returns=None):
    """Use only connected/explicit non-WAN routes, never a default route."""
    bridges, candidates = _client_routes(cfg)
    local = {str(n) for n in policy.LOCAL4}
    # A remote site can have a public prefix behind a next hop. Keep the
    # native inter-site path even when another subnet selects all internet.
    local.update(str(net) for net, dev, connected in candidates if dev and (connected or policy.vpn_kind(dev)))
    extras, missing = [], []
    bound = policy.vpn_targets(d)
    sources = policy.configured_vpns(d)
    for s in sorted(sources, key=lambda n: -ipaddress.IPv4Network(n).prefixlen):
        iface = _source_iface(ipaddress.IPv4Network(s), candidates, sources[s])
        if iface and (s not in bound or policy.vpn_kind(iface)):
            extras.append((iface, s))
            local.add(s)
            if (returns is not None and policy.VPN_SERVER.fullmatch(iface)
                    and _source_iface(ipaddress.IPv4Network(s), candidates, iface) == iface):
                returns[s] = iface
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


def single_wan_mark(cfg, mangle, rules):
    """Identify UniFi's automatic single-WAN choice, never a user-selected exit.

    UniFi runs policy routing, then WAN failover, then our PREROUTING hook.
    On UDR the latter sees the automatic WAN mark even for a new, otherwise
    unassigned LAN client. Refuse to infer its meaning from a number alone.
    """
    if not re.fullmatch(r"(?:eth|wan)[0-9]+", cfg.get("wan", "")):
        return None
    paths = {
        "PREROUTING": [], "UBIOS_PREROUTING_JUMP": [], "UBIOS_PREROUTING_PBR": [],
        "UBIOS_WF_PRE_JUMP": [], "UBIOS_WF_GROUP_0_SINGLE": [], "UBIOS_WF_IN_WANS": [],
        "UBIOS_WF_RESTORE_MARK": [],
    }
    for line in mangle.splitlines():
        prefix = line.split(None, 2)
        if len(prefix) != 3 or prefix[0] != "-A" or prefix[1] not in paths:
            continue
        label, args = pbr.split_comment(netfilter.split_rule(line)[2:])
        if prefix[1] == "PREROUTING" and args == ["-j", "UVR4P"] and label.startswith(TAG + "."):
            continue
        paths[prefix[1]].append(" ".join(args))
    if (paths["PREROUTING"] != ["-j UBIOS_PREROUTING_JUMP"]
            or paths["UBIOS_PREROUTING_JUMP"] != ["-j UBIOS_PREROUTING_PBR", "-j UBIOS_WF_PRE_JUMP"]
            or paths["UBIOS_WF_PRE_JUMP"] != ["-j UBIOS_WF_RESTORE_MARK", "-j UBIOS_WF_IN_WANS",
                                            "-j UBIOS_WF_GROUP_0_SINGLE"]):
        return None
    # A native policy can explicitly select even the same WAN. If a rule
    # could do that, keep all foreign marks untouched.
    found = False
    for args in paths["UBIOS_PREROUTING_PBR"]:
        head, sep, action = (" " + args).partition(" -j ")
        if not sep or " -g " in head:
            return None
        if action == "RETURN" or action.startswith("NFLOG "):
            continue
        if action != "MARK --set-xmark " + cfg["mark"]:
            return None
        found = True
    gate = "-m state ! --state NEW -j RETURN"
    ingress = paths["UBIOS_WF_IN_WANS"]
    if (not found or ingress[:1] != [gate] or not all(
            re.fullmatch(r"-i (?:" + re.escape(cfg["wan"]) + r"|wgclt[0-9]+) -j UBIOS_WF_IFACE_[A-Z0-9_]+",
                         s) for s in ingress[1:])):
        return None
    mask = " --nfmask 0x3ffe0000 --ctmask 0x3ffe0000"
    if paths["UBIOS_WF_RESTORE_MARK"] != [
            "-m connmark ! --mark 0x20000000/0x20000000 -j RETURN",
            "-j CONNMARK --restore-mark" + mask]:
        return None
    group = paths["UBIOS_WF_GROUP_0_SINGLE"]
    if (len(group) != 5 or group[0] != gate or group[-1] != "-j CONNMARK --save-mark" + mask
            or set(group[1:3]) != {
                f"-p {proto} -m {proto} --dport 53 -m addrtype --dst-type LOCAL -j RETURN"
                for proto in ("tcp", "udp")}):
        return None
    matched = re.fullmatch(r"-m mark ! --mark 0x20000000/0x20000000 -j MARK --set-xmark "
                           r"(0x[23][0-9a-f]{7}/0x3ffe0000)", group[3])
    if not matched:
        return None
    try:
        mark = pbr._mark(matched[1])
        rail, mask = mark_parts(pbr._mark(cfg["mark"]))
    except (RuntimeError, ValueError):
        return None
    if not rail & 0x20000000 or mask != 0x3ffe0000 or pbr.marks_overlap(cfg["mark"], mark):
        return None
    hits = [" ".join(line.split()) for line in rules.splitlines()
            if re.search(r"\bfwmark\s+" + re.escape(mark) + r"\b", line)]
    pattern = (r"\d+:\s+from all fwmark " + re.escape(mark)
               + r" lookup ([0-9]+)\." + re.escape(cfg["wan"]))
    lookup = re.fullmatch(pattern, hits[0]) if len(hits) == 1 else None
    if not lookup or int(lookup[1]) in (0, 253, 254, 255, cfg["table"]):
        return None
    # A separately set UniFi kill-switch bit is not the default WAN.
    return "%s/%s" % (mark.partition("/")[0], hex(0x3ffe0000 | KS))


def decision_rules(d, cfg, bridges, extras, local, listset, keep, active, *, peers=None):
    """Build the same precedence for marking and the independent WAN guard."""
    num, mask = mark_parts(cfg["mark"])
    peers = peers or {}
    owned = [(cfg["mark"], keep), *peers.items()]
    union = mask
    for i, (other, _) in enumerate(owned[1:], 1):
        if any(pbr.marks_overlap(other, previous) for previous, _ in owned[:i]):
            raise ValueError("Пересекающиеся метки PBR.")
        union |= mark_parts(other)[1]
    marked = "-m mark --mark " + cfg["mark"]
    foreign = " ".join("-m mark ! --mark " + m for m, _ in owned) + " -m mark ! --mark 0x0/" + hex(union)
    clear = "0x0/" + hex(union | KS)
    devices = policy.device_map(d["devices"])
    choices = d.get("_exits", ())
    ingress = d.get("_connection_rules", ())
    # Missing proof is a DROP, never implicit use of primary or WAN.
    vpn_choices = {net: d.get("_vpn_exits", {}).get(net) for net in policy.vpn_targets(d)}
    direct = _destinations(d, "direct", DIRECT)
    tunnel = _destinations(d, "tunnel", TUNNEL)
    # A direct decision must clear only the bits owned by the matched rail.
    # A positive client override deliberately selects primary, as in UniFi.
    direct_rules = []
    for mark, _ in owned:
        reset = "0x0/" + hex(mark_parts(mark)[1] | KS)
        direct_rules.extend("-m mark --mark %s -j %s --set-xmark %s" % (mark, target, reset)
                            for target in ("CONNMARK", "MARK"))
    vpn_rules = ["-j CONNMARK --set-xmark " + clear,
                 "-j MARK --set-xmark %s/%s" % (hex(num), hex(union | KS))]

    def rule(match, action):
        return (match + " " + action).strip()

    def vpn_match(iface, subnet):
        return "-i %s -s %s" % (iface, subnet)

    def entry(chain):
        # A site tunnel may carry many networks. Never extend LAN destination
        # policies to other clients merely because one prefix was selected.
        selectors = ["-i " + dev for dev in sorted(set(bridges))]
        selectors.extend(vpn_match(dev, net) for dev, net in extras if dev not in bridges)
        return ["-m conntrack --ctdir REPLY -j RETURN"] + [rule(s, "-g " + chain) for s in selectors]

    def decisions(vpn, direct_action, extra_chain, guard=False, force_base=False):
        result = []
        default = d.get("_single_wan") if not force_base else None
        if not default:
            result.append(rule(foreign, "-j RETURN"))
        for dest in ["-m addrtype --dst-type LOCAL"] + ["-d " + x for x in local]:
            result.append(rule(dest, direct_action))
        if default:
            # Only a new connection from a specifically included LAN and with
            # both automatic marks may join the policy. Established sessions
            # keep their NAT mapping. Drop if the marking hook failed to run.
            for dev, net in extras:
                if dev in bridges:
                    match = (vpn_match(dev, net) + " -m conntrack --ctstate NEW"
                             + " -m mark --mark " + default + " -m connmark --mark " + default)
                    result.append(rule(match, "-j DROP" if guard else "-j MARK --set-xmark " + cfg["mark"]))
            result.append(rule(foreign, "-j RETURN"))
        if ingress and not force_base:
            from . import connection_policy
            result += connection_policy.actions(ingress,direct_action,clear,guard=guard)
        for mac, mode in sorted(devices.items()):
            for iface in bridges:
                result.append(rule("-i %s -m mac --mac-source %s" % (iface, mac),
                                   vpn if mode == "vpn" else direct_action))
        if not force_base:
            for iface, subnet in extras:
                selector = vpn_match(iface, subnet)
                if subnet in vpn_choices:
                    result += route_exits.action(selector, vpn_choices[subnet], direct_action, clear, guard=guard)
                else:
                    action = vpn if d["extra_mode"] == "all" else "-g " + extra_chain
                    result.append(rule(selector, action))
        result += route_exits.rules(choices, direct_action, clear, guard=guard)
        for dest in direct:
            result.append(rule(dest, direct_action))
        for dest in tunnel:
            for source in d["tunnel_clients"].split() or [""]:
                result.append(rule(("-s " + source + " " if source else "") + dest, vpn))
            # Explicit destinations already selected by PBR survive narrowing
            # even if this source was not in the force-tunnel list.
            for mark, _ in owned:
                result.append(rule("-m mark --mark " + mark + " " + dest,
                                   vpn if guard and mark == cfg["mark"] else "-j RETURN"))
        for mark, native in (owned[:1] if force_base else owned):
            scope = "" if force_base else "-m mark --mark " + mark + " "
            stay = vpn if force_base or (guard and mark == cfg["mark"]) else "-j RETURN"
            if native is None:
                continue  # Unknown rules never authorize a list-based bypass.
            for dest in native:
                result.append(rule(scope + dest, stay))
            if d.get("_cn_ready"):
                if d["mode"] == "geoip":
                    result.append(rule(scope + _match_set(CN4), direct_action))
                else:
                    result.append(rule(scope + _match_set(CN4), stay))
                    if not policy.list_sources(d):
                        result.append(rule(scope, direct_action))
            if listset is not None and d["mode"] != "all":
                spec = _match_set(listset)
                if d["mode"] in ("blocked", "only_countries"):
                    spec = spec.replace("--match-set", "! --match-set")
                result.append(rule(scope + spec, direct_action))
        if force_base:
            result.append(vpn)
        return result

    # goto returns to PREROUTING/FORWARD, not to the subsequent decision
    # rules. No accidental second match after clearing a mark.
    extra_rules = bool(extras and d["extra_mode"] != "all")
    m = {
        "UVR4P": entry("UVR4C"),
        "UVR4C": decisions("-g UVR4V", "-g UVR4D", "UVR4E"),
        "UVR4E": decisions("-g UVR4V", "-g UVR4D", "UVR4E", force_base=True) if extra_rules else [],
        "UVR4V": vpn_rules,
        "UVR4D": direct_rules,
    }
    # For extra policy sources the same decisions work even after their
    # mark was cleared by an intentional direct exception.
    guard = {
        "UVR4G": entry("UVR4Q"),
        "UVR4Q": decisions("-g UVR4B", "-j RETURN", "UVR4H", guard=True),
        "UVR4H": decisions("-g UVR4B", "-j RETURN", "UVR4H", guard=True, force_base=True) if extra_rules else [],
        "UVR4B": [("! -o " + active + " " if chain.primary(active) else "") + "-j DROP"],
    }
    sources = policy.configured_vpns(d)
    guard["UVR4U"] = []
    if sources:
        # A server interface can return between observations. Check ingress
        # and source before ordinary exceptions or the implicit WAN route.
        # Unknown LAN clients and unrelated VPN marks keep their usual policy.
        links = {"wgsrv+", "wgserver+", "tlprt+"}
        links.update(dev for dev in sources.values() if dev)
        links.update(d.get("_previous_servers", ()))
        if vpn_choices or any(not dev or not policy.VPN_SERVER.fullmatch(dev) for dev in sources.values()):
            links.update(dev for _, dev in socket.if_nameindex()
                         if policy.vpn_kind(dev) and dev != cfg.get("wan"))
        confirmed = {net: dev for dev, net in extras if policy.vpn_kind(dev)}
        if any(not sources[net] and net not in confirmed for net in vpn_choices):
            # An unbound site may appear between observations. Match only
            # VPN prefixes here. "wg+" would include outgoing wgclt rails.
            prefixes = {p for group in policy.VPN_PREFIXES.values() for p in group if p != "wg"}
            prefixes.update("wg%d" % n for n in range(10))
            links.update(p + "+" for p in prefixes if not cfg["wan"].startswith(p))
        links.discard(cfg.get("wan"))
        guard["UVR4G"][1:1] = [rule("-i " + dev, "-j UVR4U") for dev in sorted(links)]
        pending = guard["UVR4U"]
        pending.append(rule(foreign, "-j RETURN"))
        pending += [rule("-d " + dest, "-j RETURN") for dest in local]
        # An unresolved host exception must not inherit a broader exit.
        for net in sorted(sources, key=lambda n: -ipaddress.IPv4Network(n).prefixlen):
            if net in confirmed:
                pending.append(rule(vpn_match(confirmed[net], net), "-j RETURN"))
            pending.append(rule("-s " + net, "-j DROP"))
    if cfg.get("_wan_lease") is True and active is None:
        # Keep the independent guard closed to unmarked traffic. Only a
        # packet still marked for this profile may use the live WAN lease.
        guard["UVR4B"].insert(0, "-o %s %s -m set --match-set %s dst -j RETURN" %
                               (cfg["wan"], marked, pbr.lease_name(cfg)))
    route_exits.guard_pins(guard, choices, [(vpn_match(dev, net), vpn_choices[net])
                                            for dev, net in extras if net in vpn_choices])
    # Independent IPv6 guard for explicit device/domain VPN selections.
    # Mark positive selectors only when the verified IPv6 route is up.
    # Otherwise the independent forwarding drops below remain in force.
    v6 = bool(active and cfg.get("_active6") == active and cfg.get("ipv6") == "route")
    m6, g6 = {"UVR6P": [], "UVR6D": [], "UVR6V": [], "UVR6A": []}, {"UVR6G": [], "UVR6Q": []}
    m6["UVR6P"].append("-m conntrack --ctdir REPLY -j RETURN")
    g6["UVR6G"].append("-m conntrack --ctdir REPLY -j RETURN")
    # Only the configured VPN server interfaces get a guard for external
    # unmarked IPv6. IPv4 source prefixes cannot identify an IPv6 client.
    vpn_ifaces = sorted({dev for dev, _ in extras if policy.vpn_kind(dev)}
                        | {pin for pin in sources.values() if pin}
                        | set(d.get("_previous_servers", ())))
    for iface in vpn_ifaces:
        if iface == cfg.get("wan"):
            continue
        for net in policy.LOCAL6:
            g6["UVR6G"].append(rule("-i " + iface + " -d " + net, "-j RETURN"))
        g6["UVR6G"].append(rule("-i " + iface, "-j DROP"))
    g6["UVR6G"] += [rule("-i " + iface, "-g UVR6Q") for iface in sorted(bridges)]
    assigned6 = bool(ingress) or any(item[1] for item in choices)
    if v6 or assigned6:
        m6["UVR6P"].append(rule(foreign, "-j RETURN"))
        if assigned6:
            m6["UVR6P"].append("-m addrtype --dst-type LOCAL -j RETURN")
        m6["UVR6P"] += [rule("-d " + net, "-j RETURN") for net in policy.LOCAL6]
        m6["UVR6V"] = list(vpn_rules)
    g6["UVR6Q"].append(rule(foreign, "-j RETURN"))
    g6["UVR6Q"] += [rule("-d " + net, "-j RETURN") for net in policy.LOCAL6]
    if ingress:
        from . import connection_policy
        g6["UVR6Q"].append("-m addrtype --dst-type LOCAL -j RETURN")
        m6["UVR6P"] += connection_policy.actions(ingress,"-g UVR6D",clear,v6=True)
        g6["UVR6Q"] += connection_policy.actions(ingress,"-j RETURN",clear,guard=True,v6=True)
    for mac, mode in sorted(devices.items()):
        for iface in bridges:
            src = "-i %s -m mac --mac-source %s" % (iface, mac)
            if mode == "direct":
                m6["UVR6P"].append(rule(src, "-g UVR6D"))
            elif v6:
                m6["UVR6P"].append(rule(src, "-g UVR6V"))
            elif assigned6:
                m6["UVR6P"].append(rule(src, "-j RETURN"))
            g6["UVR6Q"].append(rule(src, "-j DROP" if mode == "vpn" else "-j RETURN"))
    # One common decision chain instead of repeating all domain rules on
    # every bridge. Goto preserves the first-match policy, including WAN.
    if assigned6:
        m6["UVR6P"] += [rule("-i " + iface, "-g UVR6A") for iface in bridges]
        m6["UVR6A"] += route_exits.rules(choices, "-g UVR6D", clear, v6=True)
        g6["UVR6Q"] += route_exits.rules(choices, "-j RETURN", clear, guard=True, v6=True)

    def force_ipv6(key):
        if assigned6:
            m6["UVR6A"].append(rule(_match_set(key), "-g UVR6V"))
        else:
            m6["UVR6P"] += [rule("-i " + iface + " " + _match_set(key), "-g UVR6V") for iface in bridges]

    if d.get("_cn_ready") and d["mode"] == "only_countries":
        g6["UVR6Q"].append(rule(_match_set(CN6), "-j DROP"))
        if v6:
            force_ipv6(CN6)
    if d["tunnel_domains"]:
        # IPv4 client CIDRs have no safe IPv6 equivalent. Conservatively
        # prevent these learned IPv6 destinations on LAN for all clients.
        g6["UVR6Q"].append(rule(_match_set(TUNNEL6), "-j DROP"))
        if v6 and not d["tunnel_clients"]:
            force_ipv6(TUNNEL6)
    m6["UVR6D"] = list(direct_rules)
    return (m, guard, m6, g6)


def _owned(snapshot, parent, names, hook):
    a = [line for line in snapshot.splitlines() if line.startswith("-A ")]
    parent_rows = [line for line in a if line.startswith("-A " + parent + " ")]
    own_rows = [line for line in snapshot.splitlines()
                if line in ["-N " + n for n in names]
                or any(line.startswith("-A " + n + " ") for n in names)]
    hooks = []
    for i, line in enumerate(parent_rows):
        parts = netfilter.split_rule(line)
        if "--comment" in parts and parts[parts.index("--comment")+1].startswith(TAG + ".") and parts[-2:] == ["-j", hook]:
            hooks.append((i, line))
    return own_rows, parent_rows, hooks


def _restore(tool, table, lines):
    netfilter.commit(tool, table, lines)


class Chains:
    def __init__(self):
        self.applied = {}

    def sync(self, tabledef, rules=None):
        tool, table, parent, hook, names = tabledef
        snapshot = pbr.rule_snapshot(tool, table)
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
        def earlier(line):
            return "udr-vless." in line or (parent == "POSTROUTING" and "udr-vless-dns." in line)

        if table == "mangle" and parent != "POSTROUTING":
            pos = len(parent_rows)-1
        else:
            pos = next((i for i,l in enumerate(parent_rows)
                        if not earlier(l)), len(parent_rows))
        same_place = len(hooks) == 1 and hooks[0][0] == pos and tag in hooks[0][1]
        if same_place and self.applied.get(tabledef) == (signature, own):
            return
        ops = ["-D " + line[3:] for _, line in hooks]
        for n in names:
            ops.append(("-F " if "-N " + n in own else "-N ") + n)
        for n in names:
            ops += ["-A " + n + " " + r for r in rules[n]]
        comment = "-m comment --comment " + tag + " -j " + hook
        if table == "mangle" and parent != "POSTROUTING":
            ops.append("-A " + parent + " " + comment)
        else:
            remaining = [l for i,l in enumerate(parent_rows) if i not in {j for j,_ in hooks}]
            pos = next((i for i,l in enumerate(remaining) if not earlier(l)), len(remaining))
            ops.append("-I %s %d %s" % (parent, pos+1, comment))
        _restore(tool, table, ops)
        own_after, _, _ = _owned(pbr.rule_snapshot(tool, table), parent, names, hook)
        self.applied[tabledef] = signature, own_after


def set_names():
    return set(pbr._run("ipset", "list", "-n").splitlines())


def ensure_domains(d):
    existing = set_names()
    for name in DOMSETS:
        if name in existing:
            continue
        family = "inet6" if name in (TUNNEL6, CN6) else "inet"
        pbr._run("ipset", "create", name, "hash:ip", "family", family, "timeout", "3600",
                 "hashsize", "1024", "maxelem", "16384", "-exist")
    return existing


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
        self.base, self.runtime = base, runtime
        self.profile_view = {}
        self.group_rules = {}
        self.had_group_rules = False
        self.dns_marks = ()
        from . import router_policy
        self.chains = Chains()
        self.origin = router_policy.Manager(base, runtime, self.chains)
        self.lists = routelists.Lists(base, runtime)
        self.exits = route_exits.Exits(base)
        self.domains = geourl.Domains(self.lists.base)
        self.cn_ready = False
        self.d = policy.normalize()
        self.error = None
        self.warning = None
        self.initialized = False
        self.ready = False
        self.listset = None
        self.keep = None
        self.keep_reason = None
        self.protected = set()
        self.missing = []
        self.servers = {}
        self.lan_default = False
        self.last_active = None
        self.prune_pending = False

    def reconcile(self, cfg, active, ips, pbr_ok=True):
        d = policy.normalize(cfg.get("routing"))
        with self.lock:
            try:
                self.lan_default = False
                entries, skipped = managed_profiles(self.base, self.runtime, cfg) if pbr_ok else ({}, {})
                self.profile_view = skipped
                # Only a verified fail-closed rail can replace the UniFi bit
                # on local DNS. No general relaxation on a WAN or a foreign PBR.
                dns_marks = [cfg["mark"]] if pbr_ok and cfg.get("_guard_confirmed") is True else []
                dns_marks.extend(pbr._mark(row["mark"]) for row in entries.values() if row["_guard_confirmed"])
                dns_rules = local_dns_rules(dns_marks)
                self.origin.reconcile(cfg, active if pbr_ok else None, ips, d["router_pbr"])
                group_policies = {}
                if (self.base / "connections.json").exists():
                    from . import connection_policy
                    group_policies=connection_policy.planned(self.base)
                self.group_rules = {}
                if not policy.lan_enabled(d) and not group_policies:
                    self.profile_view.update(profile_policies(entries, False, ())[1])
                    if self.initialized and not policy.lan_enabled(self.d) and not self.had_group_rules and not self.error:
                        # A worker may have been inside ipset swap during
                        # cleanup. Wait for a later tick, never block failover.
                        if self.prune_pending and not self.lists.busy():
                            self.lists.prune()
                            self.prune_pending = False
                        if self.exits.prune_pending and not self.exits.bank.busy():
                            self.exits.prune([], set_names())
                        self._sync_local_dns(dns_marks, dns_rules)
                        self.d = d
                        return
                    self._cleanup_lan(cfg if pbr_ok else None)
                    self.had_group_rules=False
                    self._sync_local_dns(dns_marks, dns_rules)
                    self.d, self.error, self.warning = d, None, None
                    self.listset, self.keep, self.last_active = None, None, active
                    self.keep_reason = None
                    self.missing = []
                    self.servers.clear()
                    self.initialized, self.ready = True, False
                    return
                if not shutil.which("ipset"):
                    raise RuntimeError("Для списков и маршрутизации нужен ipset.")
                # Build list cache/sets separately from DNS rules. A failed
                # list refresh does not take down either VLESS channel.
                old = self.d
                enabled = policy.use_domains(d)
                if enabled:
                    self.domains.prepare(active, d["list_path"])
                dns = dnswire.normalize(cfg.get("dns"))
                controlled = dns["router"] or (dns["intercept"] and dns["intercept_target"] == "proxy")
                self.cn_ready = enabled and controlled and bool(self.domains.names)
                existing = ensure_domains(d)
                if enabled and (not policy.use_domains(old) or old["mode"] != d["mode"]
                                or old["tunnel_domains"] != d["tunnel_domains"] or not self.initialized):
                    for n in (CN4, CN6):
                        pbr._run("ipset", "flush", n)
                if old["direct_domains"] != d["direct_domains"]:
                    pbr._run("ipset", "flush", DIRECT)
                if old["tunnel_domains"] != d["tunnel_domains"]:
                    for n in (TUNNEL, TUNNEL6):
                        pbr._run("ipset", "flush", n)
                self.d = d
                protected = set(ips) | set(chain.addresses(cfg))
                for slot, entry in entries.items():
                    protected.update(chain.addresses(entry))
                    endpoints = config.read(self.runtime / ("profile-" + slot) / "endpoints.json", [])
                    protected.update(str(ipaddress.IPv4Address(ip)) for ip in endpoints)
                for ip in protected - self.protected:
                    pbr._run("ipset", "del", CN4, ip, "-exist")
                    pbr._run("ipset", "del", DIRECT, ip, "-exist")
                    pbr._run("ipset", "del", TUNNEL, ip, "-exist")
                self.protected = protected
                connected = {}
                bridges, extras, local, self.missing = local_routes(cfg, d, returns=connected)
                if pbr_ok:
                    conflicts = return_routes.reconcile(self.base, cfg, connected)
                    if conflicts:
                        self.missing.extend(conflicts)
                        extras = [(dev, net) for dev, net in extras if net not in conflicts]
                # Retain IPv6 protection for a temporarily missing unpinned
                # network, but forget it immediately on removal or reassignment.
                sources = policy.configured_vpns(d)
                self.servers = {net: dev for net, dev in self.servers.items()
                                if net in self.missing and sources.get(net) in ("", dev)}
                self.servers.update({net: dev for dev, net in extras if policy.vpn_kind(dev)})
                self.listset = self.lists.prepare(d, active)
                choices = self.exits.prepare(cfg, entries, d, active, existing, controlled, pbr_ok,
                                             ingress={net: dev for dev, net in extras})
                # Re-check native destination sets each pass to avoid using
                # an obsolete KEEP policy after UniFi reprovisioning.
                narrow = bool(self.listset or self.cn_ready)
                sets = set_names() if narrow else set()
                self.keep, self.keep_reason = read_keep_detail(cfg, sets) if narrow else ([], None)
                peers, view = profile_policies(entries, narrow, sets)
                self.profile_view.update(view)
                if enabled and d["mode"] == "only_countries" and not self.cn_ready:
                    self.keep, self.keep_reason = None, "Ожидается Geo URL CN и контролируемый DNS."
                    peers = dict.fromkeys(peers)
                    for row in view.values():
                        row["narrowing"] = False
                effective = dict(d, _cn_ready=self.cn_ready)
                if not pbr_ok:
                    # Don't clear an obsolete mark or force traffic using an
                    # unknown routing table. Keep the independent guards.
                    active = None
                    self.keep = None
                    self.keep_reason = "Профиль PBR не подтверждён."
                    effective = dict(d, mode="all", direct_domains="", direct_subnets="",
                        devices="\n".join(mac+" vpn" for mac,mode in policy.device_map(d["devices"]).items()
                                          if mode == "vpn"), extra_mode="all")
                pending_exits = any(row["state"] == "pending" for row in self.exits.view)
                if pending_exits:
                    # Do not broaden an existing PBR client's access to WAN
                    # until the more-specific country / list data is known.
                    self.keep = None
                    self.keep_reason = "Загружаются списки назначений."
                    peers = dict.fromkeys(peers)
                effective["_exits"] = choices
                effective["_vpn_exits"] = self.exits.sources
                effective["_previous_servers"] = tuple(self.servers.values())
                if any(dev in bridges for dev, _ in extras):
                    try:
                        default = single_wan_mark(cfg, pbr.rule_snapshot("iptables", "mangle"),
                                                  pbr._run("ip", "-4", "rule", "show"))
                    except (ValueError, RuntimeError, OSError):
                        default = None
                    if default and not any(pbr.marks_overlap(default, mark) for mark in peers):
                        effective["_single_wan"] = default
                        self.lan_default = True
                applied={}
                if group_policies:
                    self.had_group_rules=True
                    effective["_connection_rules"],applied=connection_policy.resolve(
                        group_policies,self.base,cfg,entries,bridges,active,pbr_ok)
                rules = decision_rules(effective, cfg, bridges, extras, local,
                                       self.listset, self.keep, active, peers=peers)
                rules[0]["UVR4P"][1:1] = dns_rules
                if not pbr_ok:
                    rules = ({n: [] for n in TABLES[0][4]}, rules[1],
                             {n: [] for n in TABLES[2][4]}, rules[3])
                # Install independent leak guards before introducing marks.
                for i in (1, 3, 0, 2):
                    self.chains.sync(TABLES[i], rules[i])
                self.exits.prune(d.get("assignments", []), existing)
                self.dns_marks = tuple(dns_marks)
                self.ready, self.initialized, self.error = bool(pbr_ok), True, None
                self.group_rules=applied
                self.had_group_rules=bool(group_policies)
                self.last_active = active
                self.warning = ("PBR не подтверждён: правила прямого доступа приостановлены." if not pbr_ok
                                else "Списки ещё не готовы. Весь трафик выбранного PBR пока идёт через туннель."
                                if d["mode"] != "all" and not (self.listset or self.cn_ready)
                                else "Сужение списков выключено: " + (self.keep_reason or "Не распознан PBR.")
                                if (self.listset or self.cn_ready) and self.keep is None
                                else "PBR на весь интернет подтверждён вручную; явные назначения UniFi не сохраняются."
                                if self.listset and d["native_scope"] == "full" else None)
                if self.missing:
                    self.warning = (self.warning or "") + " Нет однозначного маршрута для VPN-подсетей: " + ", ".join(self.missing)
                paused = [slot for slot, row in self.profile_view.items()
                          if not row["confirmed"] or (narrow and not row["narrowing"])]
                if paused:
                    self.warning = ((self.warning or "") + " Приостановлено сужение PBR для профилей: " +
                                    ", ".join(paused) + ".").strip()
                if pending_exits:
                    self.warning = (self.warning or "") + " Ожидается загрузка списков назначений."
                if any(row["state"] == "blocked" for row in self.exits.view):
                    self.warning = (self.warning or "") + " Недоступные выходы заблокированы."
                if (enabled or d["direct_domains"] or d["tunnel_domains"] or
                        any(row["kind"] == "domain" for row in d.get("assignments", []))) and not controlled:
                    self.warning = (self.warning or "") + " Для доменных наборов включите контролируемый DNS."
                if not self.lists.busy():
                    key = routelists.key_for(d)
                    # A worker may have finished AFTER prepare() took its
                    # readiness snapshot. Never prune the current key.
                    self.lists.prune(self.listset or (routelists.PREFIX + key if key else None))
                    self.prune_pending = False
            except (OSError, ValueError, RuntimeError, TypeError, KeyError, RecursionError, subprocess.SubprocessError) as exc:
                self.error = str(exc)[:220]
                self.ready = False
                self.initialized = True
                # A failed registry read or partial refresh must not keep an
                # obsolete direct-access rule. Preserve the forwarding guards.
                for i in (0, 2):
                    try:
                        self.chains.sync(TABLES[i])
                    except (OSError, RuntimeError, subprocess.SubprocessError):
                        pass
                self.dns_marks = ()

    def _sync_local_dns(self, marks, rules):
        if rules:
            spec = {name: [] for name in TABLES[0][4]}
            spec["UVR4P"] = rules
            self.chains.sync(TABLES[0], spec)
        elif self.dns_marks:
            self.chains.sync(TABLES[0])
        self.dns_marks = tuple(marks)

    def use_ali(self, q):
        if q[2] != 1 or any(b"." in label for label in q[0]):
            return False
        try:
            name = b".".join(q[0]).decode("ascii").lower()
        except UnicodeError:
            return False
        with self.lock:
            if not self.ready or not policy.use_domains(self.d) or self.d["mode"] != "geoip":
                return False
            if selected := policy.domain_exit(name, self.d):
                return selected["target"] == "wan"
            manual = policy.domain_kind(name, self.d)
            if manual:
                return manual == "direct"
            return name.endswith(".cn") or self.domains.matches(name)

    def learn(self, msg, answer):
        # Called only by the controlled DNS resolver, before replying.
        with self.lock:
            if not (self.cn_ready or self.d["direct_domains"] or self.d["tunnel_domains"] or self.d.get("assignments")):
                return
            q, _ = dnswire.question(msg)
            try:
                name = b".".join(q[0]).decode("ascii").lower()
            except UnicodeError:
                return
            if any(b"." in label for label in q[0]):
                return
            selected = policy.domain_exit(name, self.d)
            kind = "assigned" if selected else policy.domain_kind(name, self.d)
            if not kind and self.cn_ready and self.domains.matches(name):
                kind = "cn"
            if not kind:
                return
            if not self.ready:
                raise ValueError("Маршрутизация доменов пока не готова.")
            lines = []
            for addr, ttl in answer_records(answer):
                if str(addr) in self.protected:
                    continue
                target = (route_sets.name(selected, addr.version) if selected else
                          CN4 if kind == "cn" and addr.version == 4 else
                          CN6 if kind == "cn" and self.d["mode"] == "only_countries" else
                          TUNNEL6 if addr.version == 6 and kind == "vpn"
                          else TUNNEL if addr.version == 4 and kind == "vpn"
                          else DIRECT if addr.version == 4 else None)
                if target:
                    lines.append("add %s %s timeout %d -exist" % (target, addr, ttl))
            if lines:
                routelists.restore("\n".join(lines) + "\n", timeout=3)

    def cleanup(self):
        self.origin.cleanup()
        self._cleanup_lan()

    def _cleanup_lan(self, binding=None):
        self.dns_marks = ()
        return_routes.reconcile(self.base, binding)
        self.cn_ready = False
        self.lists.reset()
        for definition in reversed(TABLES):
            self.chains.sync(definition)
        if shutil.which("ipset"):
            names = set_names()
            self.exits.prune([], names)
            self.exits.view = []
            self.exits.sources = {}
            for name in DOMSETS:
                if name in names:
                    pbr._run("ipset", "destroy", name)
            self.prune_pending = self.lists.busy()
            if not self.prune_pending:
                self.lists.prune()

    def status(self):
        with self.lock:
            return dict(ready=self.ready, error=self.error, warning=self.warning,
                        **({"lan_default": True} if self.lan_default and self.ready else {}),
                        **({"connection_rules":dict(self.group_rules)} if self.group_rules else {}),
                        effective_mode=self.d["mode"] if (self.listset or self.cn_ready) and self.keep is not None else "all",
                        cn_ready=self.cn_ready, geourl=self.domains.status() if policy.use_domains(self.d) else None,
                        lists=self.lists.status(), missing=self.missing, exits=self.exits.status(),
                        native_keep=self.keep is not None, native_reason=self.keep_reason,
                        listset=self.listset, active=self.last_active, router_pbr=self.origin.view,
                        lan_profiles={slot: dict(row) for slot, row in self.profile_view.items()})


def cleanup():
    Manager().cleanup()
