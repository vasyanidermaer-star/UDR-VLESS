"""Одно выделенное правило UniFi PBR. Основа: awg-detect.sh, failover.sh и
guard.sh из stebasha/UDR-Amnezia. Таблицы main и правил ip rule не меняем.
"""
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from . import netfilter

TUNNELS = ("vlmain", "vlbackup")
PROTO = "196"  # локальный номер для отличия своих маршрутов при удалении
# В таблице UniFi встречается default dev wgcltN metric 37. Оба наших
# маршрута обязаны быть приоритетнее, в том числе при исчезновении TUN.
METRIC, BLOCK_METRIC = 5, 6
WAN, WAN_METRIC, WAN_PROTO = "@wan", 4, "199"
RAIL = re.compile(r"wgclt[0-9]{1,10}")
RAIL_PREFIX = re.compile(
    r"^\s*\d+:\s+from\s+all\s+fwmark\s+(\S+)\s+lookup\s+(\d+)\.(wgclt[0-9]+)(?:\s|$)"
)
# 'suppress_prefixlength 0' excludes the very default we need. Only accept
# a global rule and optional iproute2 protocol metadata for route discovery.
RULE = re.compile(RAIL_PREFIX.pattern + r"(?:\s*(?:proto|protocol)\s+\S+)?\s*$")
IFNAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}")
FIREWALL_LABEL = re.compile(r"udr-vless\.\d+\.0x[\da-f]+(?:-0x[\da-f]+)?\.\d+\.[\w.-]+")
DNS_GUARD_LABEL = re.compile(r"udr-vless-dns\.\d+\.[0-9a-f]{16}")


def _run(*cmd):
    try:
        proc = subprocess.run(cmd, text=True, errors="replace", stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=8, env={**os.environ, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError("Не удалось запустить " + cmd[0]) from exc
    if proc.returncode:
        # После загрузки UniFi правило уже может быть, а таблица ещё пуста.
        if (cmd[:6] == ("ip", "-4", "-N", "route", "show", "table")
                and "FIB table does not exist" in proc.stderr):
            return ""
        if (cmd[:7] in (("ip", "-j", "-4", "-N", "route", "show", "table"),
                        ("ip", "-j", "-6", "-N", "route", "show", "table"))
                and "FIB table does not exist" in proc.stderr):
            return "[]"
        raise RuntimeError("%s: %s" % (" ".join(cmd), proc.stderr.strip()[:200] or proc.returncode))
    return proc.stdout


def _mark(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"0x[0-9a-fA-F]{1,8}(?:/0x[0-9a-fA-F]{1,8})?", value):
        raise RuntimeError("Некорректная метка UniFi PBR")
    num, _, mask = value.partition("/")
    num, mask = int(num, 16), int(mask or "ffffffff", 16)
    if not num or num & ~mask:
        raise RuntimeError("Метка UniFi PBR равна нулю или не соответствует маске")
    return hex(num) if mask == 0xffffffff else "%s/%s" % (hex(num), hex(mask))


def _validate(cfg):
    if not isinstance(cfg, dict):
        raise RuntimeError("Нет настроек UniFi PBR")
    table, rail, wan = cfg.get("table"), cfg.get("rail"), cfg.get("wan")
    if type(table) is not int or table in (253, 254, 255) or not 1 <= table <= 0xffffffff:
        raise RuntimeError("Недопустимая или системная таблица маршрутов")
    if not isinstance(rail, str) or not RAIL.fullmatch(rail):
        raise RuntimeError("Нужен профиль UniFi вида wgclt1")
    if (not isinstance(wan, str) or not IFNAME.fullmatch(wan)
            or wan.startswith(("wg", "tun", "awg", "vlmain", "vlbackup", "vlr", "vlex", "lo"))):
        raise RuntimeError("Не определён внешний интерфейс WAN")
    return {"rail": rail, "table": table, "mark": _mark(cfg.get("mark")), "wan": wan}


def _named_rules(lines=None):
    if lines is None:
        lines = _run("ip", "-4", "rule", "show").splitlines()
    return {m.groups() for line in lines
            if (m := RULE.match(line))}


def discover():
    """Resolve several rails against one set of UniFi rules per pass."""
    return _named_rules(), _run("ip", "-4", "route", "get", "1.1.1.1")


def detect(rail=None, *, snapshot=None):
    """Ищем только именованные правила VPN Client из iproute2 на UniFi."""
    rules = snapshot[0] if snapshot is not None else _named_rules()
    matches = [r for r in rules if rail is None or r[2] == rail]
    if not matches:
        raise RuntimeError("Не найдено правило UniFi PBR для %s" % (rail or "wgcltN"))
    if len(matches) > 1:
        raise RuntimeError("Укажите один профиль с однозначной меткой PBR: " +
                           ", ".join(sorted({r[2] for r in matches})))
    mark, table, name = matches[0]
    if any(n != name and (int(t) == int(table) or marks_overlap(m, mark)) for m, t, n in rules):
        raise RuntimeError("Метка или таблица используется другим профилем UniFi")
    route = snapshot[1] if snapshot is not None else _run("ip", "-4", "route", "get", "1.1.1.1")
    wan = re.search(r"\bdev\s+(\S+)", route)
    return _validate({"rail": name, "table": int(table), "mark": mark,
                      "wan": wan.group(1) if wan else ""})


def rails(*, rules=None):
    return sorted({name for _, _, name in (_named_rules() if rules is None else rules)})


def require_dedicated(route, root=Path("/data/awg")):
    for file in [root / "awg.env", *(root / "route.d").glob("*.env")]:
        if not file.exists():
            continue
        entries = {}
        for line in file.read_text(errors="replace").splitlines():
            key, _, value = line.strip().partition("=")
            entries[key] = value.strip(" '\"")
        if (entries.get("TABLE") == str(route["table"]) or entries.get("RAIL_IF") == route["rail"]
                or entries.get("MARK") == route["mark"]):
            raise ValueError("Профиль занят UDR-Amnezia. Выберите отдельный профиль UniFi.")
    return route


def marks_overlap(first, second):
    def parts(value):
        number, _, mask = _mark(value).partition("/")
        return int(number, 16), int(mask or "ffffffff", 16)

    left, left_mask = parts(first)
    right, right_mask = parts(second)
    return not ((left ^ right) & left_mask & right_mask)


def split_comment(args):
    for at in range(len(args) - 3):
        if args[at:at + 3] == ["-m", "comment", "--comment"]:
            return args[at + 3], args[:at] + args[at + 4:]
    return "", args


def normalize_rule(args):
    args = list(args)
    try:
        if "--mark" in args:
            index = args.index("--mark") + 1
            args[index] = _mark(args[index])
        for option in ("--ctstate", "--tcp-flags"):
            if option in args:
                index = args.index(option) + 1
                args[index] = ",".join(sorted(args[index].split(",")))
    except (IndexError, RuntimeError):
        return None
    return args


def _dns_rule(tokens):
    """Compare the structure including negation, target and ports after xtables normalization."""
    fields, rest = [], []
    i = 0
    while i < len(tokens):
        inverted = tokens[i] == "!"
        index = i + int(inverted)
        if index + 1 < len(tokens) and tokens[index] in ("-i", "-o", "-d", "-s", "-p"):
            option, value = tokens[index:index + 2]
            if option in ("-d", "-s"):
                value = value.removesuffix("/32")
            fields.append((option, value, inverted))
            i = index + 2
        else:
            rest.append(tokens[i])
            i += 1
    # Saving a rule spells out the implicit tcp or udp match module.
    if (len(rest) >= 3 and rest[0] == "-m" and rest[1] in ("tcp", "udp")
            and rest[2] == "--dport" and ("-p", rest[1], False) in fields):
        rest = rest[2:]
    return sorted(fields), normalize_rule(rest)


def _operation(*tokens):
    if any(not re.fullmatch(r"[a-zA-Z0-9_.,:/!+=-]+", token) for token in tokens):
        raise RuntimeError("Недопустимое поле сетевого правила.")
    return " ".join(tokens)


def rule_snapshot(tool, table, chain=None):
    return netfilter.read(_run, tool, table, chain)


def inbound_hook(args):
    label, rule = split_comment(args)
    match = re.fullmatch(r"udr-vless\.wan\.([a-f0-9]{12})", label)
    return bool(match and len(rule) == 4 and rule[0] == "-i" and IFNAME.fullmatch(rule[1])
                and rule[2:] == ["-j", "UVWF" + match[1]])


def _chain_changes(cmd, table, chain, tag, rules):
    """Plan a reconciliation without changing the table. An empty plan means an exact match."""
    own = tag.startswith("udr-vless.")
    label_type = FIREWALL_LABEL if own else DNS_GUARD_LABEL
    if not own and tag != "udr-vless-dns.":
        raise RuntimeError("Неподдерживаемая группа правил.")
    lines = [line for line in rule_snapshot(cmd, table, chain).splitlines() if line.startswith("-A ")]
    # В mangle/FORWARD и POSTROUTING делим начало цепочки с DNS. Его блок
    # DROP идёт первым, затем TCPMSS. Не пропускаем чужие правила
    # или разрывы между этими блоками после перенастройки UniFi.
    after_dns = ((cmd, table) == ("iptables", "mangle") and chain in ("FORWARD", "POSTROUTING")
                 and tag.startswith("udr-vless."))
    offset = 0
    head = 0
    old = []
    for pos, line in enumerate(lines):
        if tag not in line and not (tag.startswith("udr-vless.") and pos == head and "udr-vless" in line):
            continue
        try:
            args = netfilter.split_rule(line)
        except ValueError:
            raise RuntimeError("Не удалось разобрать комментарий сетевого правила.") from None
        if "--comment" not in args or args[-1] == "--comment":
            continue
        label = args[args.index("--comment") + 1]
        if (pos == 0 and own and (cmd, table, chain) == ("iptables", "filter", "FORWARD")
                and inbound_hook(args[2:])):
            head = offset = 1
        if (after_dns and pos == offset and args[-2:] == ["-j", "DROP"]
                and DNS_GUARD_LABEL.fullmatch(label)):
            offset += 1
            head = offset
        if pos == head and tag.startswith("udr-vless.") and FIREWALL_LABEL.fullmatch(label):
            head += 1
        if label.startswith(tag) and label_type.fullmatch(label):
            old.append((pos, label, args[2:]))

    # Also compare the rule body. A restored label on a changed target must
    # never make a missing DROP or an accidental ACCEPT look correct.
    normalize = normalize_rule if own else _dns_rule
    limit = head if own else offset + len(rules)
    if len(old) == len(rules) and all(
            pos < limit and label.split(".")[-1] == key
            and normalize(split_comment(args)[1]) == normalize(spec.split())
            for (pos, label, args), (key, spec) in zip(old, rules)):
        return []
    used = {label[len(tag):].split(".")[0] for _, label, _ in old}
    generation = next(str(i) for i in range(len(used) + 1) if str(i) not in used)
    operations = []
    for key, spec in reversed(rules):
        label = tag + generation + "." + key
        if not label_type.fullmatch(label):
            raise RuntimeError("Недопустимый идентификатор сетевого правила.")
        operations.append(_operation("-I", chain, str(offset + 1), "-m", "comment", "--comment", label,
                                     *spec.split()))
    # Exact old rules, never positional deletes. If any disappears during a
    # UniFi rebuild, the whole transaction fails and the next pass reads anew.
    operations.extend(_operation("-D", chain, *args) for _, _, args in old)
    return operations


def _sync_chain(cmd, table, chain, tag, rules):
    """Atomically replace only our tagged rules. No UniFi chain is flushed."""
    operations = _chain_changes(cmd, table, chain, tag, rules)
    if operations:
        netfilter.commit(cmd, table, operations)


def firewall_tag(cfg):
    return "udr-vless.%d.%s." % (cfg["table"], cfg["mark"].replace("/", "-"))


def lease_name(cfg):
    return "uvw_" + hashlib.sha256(firewall_tag(cfg).encode("ascii")).hexdigest()[:16]


def native_set(cfg, family):
    return "uvn%d_" % family + hashlib.sha256(firewall_tag(cfg).encode("ascii")).hexdigest()[:16]


def native(cfg):
    # Only the running controller can supply a tuple. JSON on disk cannot enable this.
    value = cfg.get("_native")
    return value if isinstance(value, tuple) and value in ((4,), (6,), (4, 6)) else ()


def startup_policy(cfg, pending):
    # Old installers compare the exact FORWARD chain after restarting us.
    # Until their transaction commits, keep the full original guard and
    # postpone only the new, optional UDP/443 acceleration.
    if pending:
        route = dict(_validate(cfg), ipv6=cfg.get("ipv6", "block"), enabled=cfg.get("enabled", True))
        if "shared" in cfg:
            route["shared"] = cfg["shared"]
        return route
    return cfg


def firewall_policy(cfg, active, tunnels=TUNNELS):
    """Keep only the verified binding and the selected channel's transport restriction."""
    route = _validate(cfg)
    if active and active in tunnels and native(cfg):
        route["_native"] = native(cfg)
    if "shared" in cfg:
        route["_shared"] = True
        if active and active in tunnels and active in cfg.get("_shared_vision", ()):
            route["_vision"] = active
        return route
    if active and active != WAN and active in tunnels and cfg.get("main"):
        from . import chain
        try:
            server = chain.servers(cfg)[tunnels.index(active)]
        except (ValueError, KeyError, IndexError, TypeError):
            return route
        if server.get("flow") == "xtls-rprx-vision":
            route["_vision"] = active
    return route


def vision_rules(cfg, active, tool):
    # Plain Vision refuses UDP/443 in Xray. Answer the LAN client before
    # sending the packet to the TUN. Never infer this from REALITY or TLS.
    if not active or cfg.get("_vision") != active or not netfilter.can_reject(tool):
        return []
    return [("quic" + active, "-o %s -p udp -m mark --mark %s -m udp --dport 443 "
             "-j REJECT --reject-with %s" % (active, cfg["mark"], netfilter.UNREACHABLE[tool]))]


def _last_guard(cfg, family):
    marked = "-m mark --mark " + cfg["mark"]
    label = "block6" if family == 6 else "block"
    if family not in native(cfg):
        return [(label, marked + " -j DROP")]
    # A short lease may defer the WAN decision to UniFi. No WAN ACCEPT or
    # default route is added, and any other marked egress remains blocked.
    return [("other%d" % family, "! -o %s %s -j DROP" % (cfg["wan"], marked)),
            (label, "-o %s %s -m set ! --match-set %s dst -j DROP" %
             (cfg["wan"], marked, native_set(cfg, family)))]


def forward6(cfg, active=None):
    marked = "-m mark --mark " + cfg["mark"]
    rules = []
    if active:
        rules += vision_rules(cfg, active, "ip6tables")
        rules += [("out6" + active, "-o %s %s -j ACCEPT" % (active, marked)),
                 ("in6" + active, "-i %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT" % active)]
    return rules + _last_guard(cfg, 6)


def firewall_rules(cfg, active, tunnels=TUNNELS, *, active6=None):
    mark = cfg["mark"]
    marked = "-m mark --mark " + mark
    forward = []
    if active == WAN:
        # Permit only the leased egress. Leave UniFi's ordinary forwarding
        # and NAT policy in control, without a broad ACCEPT on the WAN.
        forward += [
            ("other", "! -o %s %s -j DROP" % (cfg["wan"], marked)),
            ("expired", "-o %s %s -m set ! --match-set %s dst -j DROP" %
                        (cfg["wan"], marked, lease_name(cfg))),
        ]
    elif active:
        forward += vision_rules(cfg, active, "iptables")
        forward += [
            ("out" + active, "-o %s %s -j ACCEPT" % (active, marked)),
            ("in" + active, "-i %s -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT" % active),
        ]
    # Последнее правило ставится первым. Срабатывает и при смене WAN, и
    # при пропавшей таблице PBR. Защита касается только метки этого профиля.
    if active != WAN:
        forward.extend(_last_guard(cfg, 4))
    mss, nat = [], []
    # A borrowed TUN already has exactly one set of MSS and NAT rules on
    # the owner. Its forwarding guard and routing table remain per mark.
    for dev in (() if cfg.get("_shared") else tunnels):
        nat.append((dev, "-o %s -j MASQUERADE" % dev))
        for direction in ("i", "o"):
            mss.append((direction + dev, "-%s %s -p tcp -m tcp --tcp-flags SYN,RST SYN "
                        "-j TCPMSS --clamp-mss-to-pmtu" % (direction, dev)))
    return [
        ("iptables", "filter", "FORWARD", forward),
        ("ip6tables", "filter", "FORWARD", forward6(cfg, active6 if active6 == active else None)),
        ("iptables", "mangle", "FORWARD", mss),
        ("iptables", "nat", "POSTROUTING", nat),
    ]


def _firewall(cfg, active, remove=False, tunnels=TUNNELS, *, active6=None):
    tag = firewall_tag(cfg)
    chains = firewall_rules(cfg, active, tunnels, active6=active6)
    for cmd, table, chain, rules in (reversed(chains) if remove else chains):
        _sync_chain(cmd, table, chain, tag, [] if remove else rules)


def _owned_defaults(cfg, tunnels, ignore_foreign=False):
    table = str(cfg["table"])
    raw = _run("ip", "-4", "-N", "route", "show", "table", table)
    block, current = False, []
    for line in raw.splitlines():
        fields = line.split()
        if "default" not in fields[:2]:
            continue
        try:
            metric = int(fields[fields.index("metric") + 1]) if "metric" in fields else 0
            own = "proto" in fields and fields[fields.index("proto") + 1] == PROTO
        except (IndexError, ValueError):
            raise RuntimeError("Нераспознанный маршрут в таблице " + table) from None
        # iproute2 с -N может печатать тип RTN_BLACKHOLE числом 6.
        if own and metric == BLOCK_METRIC and fields[:2] in (["blackhole", "default"], ["6", "default"]):
            block = True
        elif own and metric == METRIC and fields[:2] == ["default", "dev"] and fields[2] in tunnels:
            current.append(fields[2])
        elif (fields[0] == "default" and metric == WAN_METRIC and "proto" in fields
              and fields[fields.index("proto") + 1] == WAN_PROTO and "dev" in fields
              and fields[fields.index("dev") + 1:fields.index("dev") + 2] == [cfg["wan"]]):
            current.append(WAN)
        elif not ignore_foreign and metric <= BLOCK_METRIC:
            raise RuntimeError("Посторонний default с метрикой ≤ %d в таблице %s. "
                               "Нужен отдельный профиль PBR." % (BLOCK_METRIC, table))
    return block, current


def inspect_defaults(cfg, tunnels):
    return _owned_defaults(_validate(cfg), tunnels)


def kill_switch(cfg, active, tunnels=TUNNELS, *, active6=None):
    if active == WAN or active and native(cfg):
        return False
    return verified_forwarding(cfg, active, tunnels, active6=active6)


def verified_forwarding(cfg, active, tunnels=TUNNELS, *, active6=None):
    """Inspect both FORWARD guards and the IPv4 defaults after reconciliation.

    Reuse the monitor's per-pass snapshots. A commit invalidates its family.
    Distinguish an observed mismatch from missing evidence or a failed read.
    """
    if active == WAN:
        return False
    if (active is not None and active not in tunnels) or active6 not in (None, active):
        return None
    try:
        route = firewall_policy(cfg, active, tunnels)
        blocked, current = _owned_defaults(route, tunnels)
        if not blocked or current != ([active] if active else []):
            return False
        for cmd, table, chain, rules in firewall_rules(route, active, tunnels, active6=active6):
            if table == "filter" and _chain_changes(cmd, table, chain, firewall_tag(route), rules):
                return False
    except (RuntimeError, ValueError, OSError, TypeError, IndexError, KeyError):
        return None
    return True


def handover(change, current, active, read_defaults):
    """Keep the previous TUN until the kernel confirms a new one and its stop route."""
    if current and active and active not in current and WAN not in current and active != WAN:
        # append keeps existing routes, including any concurrent foreign route.
        # The forwarding guard is already restricted to the candidate (or closed).
        change("append", active)
        block, observed = read_defaults()
        if not block or active not in observed or set(observed) - set(current) - {active}:
            raise RuntimeError("Ядро не подтвердило новый маршрут VLESS и защиту таблицы.")
        current = observed
    # Emergency WAN must always be withdrawn before normal routing resumes.
    for dev in current:
        if dev != active:
            change("del", dev)
    if active and active not in current:
        change("add", active)


def _routes(cfg, active, remove=False, tunnels=TUNNELS, check_only=False, gateway=None):
    """Меняем только свои default. Никогда не заменяем чужой маршрут."""
    table = str(cfg["table"])
    block, current = _owned_defaults(cfg, tunnels, ignore_foreign=remove)

    if check_only:
        return

    def change(op, dev):
        if dev == WAN:
            via = ("via", gateway) if gateway and op == "add" else ()
            flags = ("onlink",) if via else ()
            _run("ip", "-4", "route", op, "default", *via, "dev", cfg["wan"],
                 "metric", str(WAN_METRIC), "proto", WAN_PROTO, "table", table, *flags)
            return
        spec = ("default", "dev", dev) if dev else ("blackhole", "default")
        _run("ip", "-4", "route", op, *spec, "metric", str(METRIC if dev else BLOCK_METRIC),
             "proto", PROTO, "table", table)

    if not block and not remove:
        change("add", None)
    handover(change, current, active, lambda: _owned_defaults(cfg, tunnels))
    if block and remove:
        change("del", None)


def reconcile(cfg, active, tunnels=TUNNELS, *, active6=None):
    """Вызывать до запуска (None), после каждой проверки и при остановке (None)."""
    binding = _validate(cfg)
    if active is not None and active not in tunnels:
        raise RuntimeError("Неверный интерфейс VLESS")
    try:
        if detect(binding["rail"]) != binding:
            raise RuntimeError("Изменились таблица, метка PBR или WAN. Повторите настройку.")
    except RuntimeError:
        # Не пишем маршруты в таблицу, которую UniFi мог отдать другому профилю.
        _firewall(firewall_policy(cfg, None, tunnels), None, tunnels=tunnels)
        raise
    _firewall(firewall_policy(cfg, active, tunnels), active, tunnels=tunnels, active6=active6)
    _routes(binding, active, tunnels=tunnels)


def reconcile_wan(cfg, tunnels, gateway):
    binding = _validate(cfg)
    if detect(binding["rail"]) != binding:
        raise RuntimeError("Выбранный WAN или профиль PBR изменился.")
    _firewall(firewall_policy(cfg, WAN, tunnels), WAN, tunnels=tunnels)
    _routes(binding, WAN, tunnels=tunnels, gateway=gateway)


def _resolved_default(entry, target, table, mark):
    """Corroborate a resolved lookup on UniFi kernels that ignore RTM_F_FIB_MATCH.

    A successful lookup alone does not prove ownership. Match its mark and
    selected table against the unique best default in that table. Reject
    host/subnet overrides, ECMP, ties and any change between both reads.
    """
    if (entry.get("dst") != target or entry.get("cache") != []
            or str(entry.get("table")) != str(table)
            or type(entry.get("mark")) is not int or entry["mark"] != int(mark, 16)
            or str(entry.get("type", "1")) not in ("1", "unicast")
            or not entry.get("dev") or entry.get("flags") or "nexthops" in entry
            or "nhid" in entry or "encap" in entry or "via" in entry):
        return None
    raw = _run("ip", "-j", "-4", "-N", "route", "show", "table", str(table),
               "match", target + "/32")
    try:
        paths = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(paths, list) or not paths:
        return None
    for path in paths:
        if (not isinstance(path, dict) or path.get("dst") != "default"
                or str(path.get("table", table)) != str(table)
                or type(path.get("metric", 0)) is not int or path.get("metric", 0) < 0
                or "tos" in path or "from" in path):
            return None
    best = min(path.get("metric", 0) for path in paths)
    winners = [path for path in paths if path.get("metric", 0) == best]
    if len(winners) != 1:
        return None
    chosen = winners[0]
    if (chosen.get("dev") != entry["dev"] or chosen.get("gateway") != entry.get("gateway")
            or str(chosen.get("type", "1")) not in ("1", "unicast")
            or any(key in chosen for key in ("nexthops", "nhid", "encap", "via", "cache"))
            or any(flag != "onlink" for flag in (chosen.get("flags") or []))
            or any(k in entry and str(entry[k]) != str(chosen.get(k)) for k in ("protocol", "metric"))):
        return None
    return dict(chosen, table=str(table))


def effective_route(cfg, active, gateway=None):
    """Ask the kernel which route a marked packet would use, without sending it."""
    targets = ("1.1.1.1",) if active == WAN else ("192.0.2.1", "198.51.100.1")
    for target in targets:
        raw = _run("ip", "-j", "-4", "-N", "route", "get", target,
                   "mark", cfg["mark"].split("/", 1)[0], "fibmatch")
        try:
            routes = json.loads(raw)
        except (ValueError, RecursionError):
            return False
        if not isinstance(routes, list) or len(routes) != 1 or not isinstance(routes[0], dict):
            return False
        entry = routes[0]
        # An address owned by this router hits the local table before policy
        # routing. Only this exact case permits a different documentation IP.
        if (str(entry.get("table")) in ("255", "local") and str(entry.get("type")) in ("2", "local")
                and entry.get("dst") == target):
            continue
        if str(entry.get("type", "unicast")) not in ("1", "unicast"):
            return False
        if entry.get("dst") == target:
            entry = _resolved_default(entry, target, cfg["table"], cfg["mark"].split("/", 1)[0])
            if not entry:
                return False
        break
    else:
        return False
    if active == WAN:
        return (entry.get("dev") == cfg["wan"] and entry.get("dst") == "default"
                and str(entry.get("table")) == str(cfg["table"])
                and str(entry.get("protocol")) == WAN_PROTO and entry.get("metric") == WAN_METRIC
                and entry.get("gateway") == gateway)
    return (entry.get("dev") == active and entry.get("dst") == "default" and not entry.get("gateway")
            and str(entry.get("table")) == str(cfg["table"])
            and str(entry.get("protocol")) == PROTO and entry.get("metric") == METRIC)


def check_routes(cfg, tunnels):
    _routes(_validate(cfg), None, tunnels=tunnels, check_only=True)


def rail_in_use(cfg):
    cfg = _validate(cfg)
    for family in ("-4", "-6"):
        for line in _run("ip", family, "rule", "show").splitlines():
            table = re.search(r"\blookup\s+(\S+)", line)
            if table and table[1].split(".", 1)[0] == str(cfg["table"]):
                return True
            match = RAIL_PREFIX.match(line)
            if match and (match[3] == cfg["rail"] or marks_overlap(match[1], cfg["mark"])):
                return True
    return False


def cleanup(cfg, tunnels=TUNNELS):
    """Удаление при деинсталляции, не при перезапуске службы."""
    cfg = _validate(cfg)
    _routes(cfg, None, remove=True, tunnels=tunnels)
    _firewall(cfg, None, remove=True, tunnels=tunnels)
