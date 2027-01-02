"""Preview and explicitly refresh stale, outbound router sessions after an IPv4 policy change."""
from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import time

from . import chain, config, netfilter, pbr, router_policy as router, routeconfig, routing

MAX_BATCH = 8
MAX_LOOKUPS = 96
_LIMIT = 4 * 1024 * 1024
_SAFE = frozenset((22, 53, 67, 68, 123, 4433, 4443, 853))
_STALE = "Правила или соединения изменились. Повторите предварительную проверку."
_NO_PATH = "Проверьте активные профили и правила трафика UDR."


@dataclass(frozen=True, order=True)
class Flow:
    proto: str
    src: str
    dst: str
    sport: int
    dport: int

    def ss(self):
        return ("src", self.src, "sport", "=", ":" + str(self.sport),
                "dst", self.dst, "dport", "=", ":" + str(self.dport))

    def remove_udp(self):
        if self.proto != "udp":
            raise ValueError(_STALE)
        return ("conntrack", "-D", "-f", "ipv4", "-p", "udp", "--orig-src", self.src, "--orig-dst", self.dst,
                "--orig-port-src", str(self.sport), "--orig-port-dst", str(self.dport),
                "--reply-src", self.dst, "--reply-dst", self.src,
                "--reply-port-src", str(self.dport), "--reply-port-dst", str(self.sport), "--mark", "0")


def _conntrack(text, sources, skip):
    rows = set()
    for line in text.splitlines():
        terms = line.split()
        if line.startswith("ipv4 "):
            terms = terms[2:]
        if len(terms) < 4 or terms[0] not in ("tcp", "udp") or "mark=0" not in terms:
            continue
        if terms[0] == "tcp" and "ESTABLISHED" not in terms:
            continue
        if "[UNREPLIED]" in terms or any(x.startswith("zone=") and x != "zone=0" for x in terms):
            continue
        pairs = netfilter.IPV4_TUPLE.findall(line)
        if len(pairs) != 2:
            continue
        (src, dst, sport, dport), reply = pairs
        # Both directions must be visible and symmetric. A translated reply
        # address may be the Xray TUN itself. Don't touch a routed session.
        if src not in sources or dst in sources or reply != (dst, src, dport, sport):
            continue
        try:
            ip = ipaddress.IPv4Address(dst)
        except ValueError:
            continue
        if (not routeconfig.public4(ip) or any(ip in net for net in skip) or
                int(sport) < 1024 or int(sport) > 65535 or not 1 <= int(dport) <= 65535 or
                int(sport) in _SAFE or int(dport) in _SAFE):
            continue
        rows.add(Flow(terms[0], src, dst, int(sport), int(dport)))
    return sorted(rows)


def table_snapshot():
    """Bounded local read. Callers immediately reduce rows to their specific view."""
    try:
        with Path("/proc/net/nf_conntrack").open("rb") as stream:
            raw = stream.read(_LIMIT + 1)
    except FileNotFoundError:
        raw = pbr._run("conntrack", "-L", "-f", "ipv4", "-o", "extended").encode()
    if len(raw) > _LIMIT:
        raise ValueError("Таблица соединений слишком велика для безопасной проверки.")
    return raw.decode(errors="replace")


def _records(sources, skip):
    return _conntrack(table_snapshot(), sources, skip)


def _sockets(proto, selector=()):
    data = pbr._run("ss", "-4", "-n", "-H", "-e", "-O", "-t" if proto == "tcp" else "-u",
                    "state", "established", *selector)
    sockets = {}
    for line in data.splitlines():
        pair = re.search(r"(?:^|\s)([0-9.]+):([0-9]+)\s+([0-9.]+):([0-9]+)\s", line)
        inode = re.search(r"\bino:([1-9][0-9]*)\b", line)
        cookie = re.search(r"\bsk:([a-fA-F0-9]+)\b", line)
        if not pair or not inode or not cookie or "fwmark:" in line or "cgroup:/system.slice/udr-vless" in line:
            continue
        row = Flow(proto, pair[1], pair[3], int(pair[2]), int(pair[4]))
        sockets[row] = None if row in sockets else (inode[1], cookie[1])
    return sockets


def _local(wan):
    records = json.loads(pbr._run("ip", "-j", "-4", "address", "show", "dev", wan))
    return {str(ipaddress.IPv4Address(row["local"])) for record in records
            for row in record["addr_info"] if row.get("family") == "inet" and row.get("scope") == "global"}


def _in_set(name, dst, memo, depth=0):
    if (depth > 3 or not routing.SETNAME.fullmatch(name) or name.startswith("-")
            or len(memo) >= MAX_LOOKUPS or time.monotonic() > memo["deadline"]):
        raise ValueError("Слишком много назначений для переподключения за один раз.")
    if (name, dst) in memo:
        return memo[name, dst]
    if name not in memo:
        kind = re.search(r"^Type: (\S+)$", pbr._run("ipset", "list", "-t", name), re.M)
        if not kind or kind[1] not in ("hash:ip", "hash:net", "bitmap:ip", "list:set"):
            raise ValueError(_NO_PATH)
        if kind[1] == "list:set":
            rows = pbr._run("ipset", "save", name).splitlines()
            memo[name] = [row.split()[2] for row in rows if row.startswith("add " + name + " ")]
        else:
            memo[name] = None
    if memo[name] is None:
        result = subprocess.run(["ipset", "test", name, dst], capture_output=True, timeout=2)
        if result.returncode not in (0, 1):
            raise ValueError(_NO_PATH)
        present = result.returncode == 0
    else:
        present = any(_in_set(subset, dst, memo, depth + 1) for subset in memo[name])
    memo[name, dst] = present
    return present


def _matches(terms, dst, memo):
    parts = terms.split()
    if parts[:1] == ["-d"]:
        if ipaddress.IPv4Address(dst) not in ipaddress.IPv4Network(parts[1]):
            return False
        parts = parts[2:]
    while parts:
        if len(parts) < 5 or parts[:3] != ["-m", "set", "--match-set"] or parts[4] != "dst":
            raise ValueError(_NO_PATH)
        if not _in_set(parts[3], dst, memo):
            return False
        parts = parts[5:]
    return bool(terms.strip())


def _kernel(entry, active, flow):
    """Check the exact destination, not just the profile's default probe."""
    row = pbr._validate(entry)
    raw = pbr._run("ip", "-j", "-4", "-N", "route", "get", flow.dst, "from", flow.src,
                   "mark", row["mark"].split("/", 1)[0], "fibmatch")
    values = json.loads(raw)
    if not isinstance(values, list) or len(values) != 1 or not isinstance(values[0], dict):
        return False
    route = values[0]
    if route.get("dst") == flow.dst:
        route = pbr._resolved_default(route, flow.dst, row["table"], row["mark"].split("/", 1)[0])
        if not route or route.get("gateway"):
            return False
    return (route.get("dev") == active and route.get("dst") == "default"
            and str(route.get("table")) == str(row["table"])
            and str(route.get("protocol")) == pbr.PROTO and route.get("metric") == pbr.METRIC)


def _path(base, runtime):
    cfg = config.read(base / "config.json", {})
    mode = routeconfig.normalize(cfg.get("routing"))["router_pbr"]
    if mode == "off":
        return mode, None
    state = config.read(runtime / "state.json", {})
    view = (state.get("routing") or {}).get("router_pbr") or {}
    active = state.get("active")
    if (state.get("generation") != (base / "config.json").stat().st_mtime_ns
            or not 0 <= time.monotonic() - state.get("stamp", -1e9) <= 25
            or view.get("mode") != mode or view.get("error")):
        raise ValueError(_NO_PATH)
    if not state.get("pbr_ok"):
        active = None
    entries, links = router._paths(cfg, active, base, runtime, mode)
    with netfilter.snapshots():
        matches, summary = router.scan(entries, links)
        if not matches:
            return mode, None
        exclude = router.exclusions(cfg, entries, runtime, config.read(runtime / "endpoints.json", []))
        if (summary != view.get("profiles") or not router.installed(matches, exclude, view.get("receipt"))):
            raise ValueError(_NO_PATH)
    masks = {pbr._validate(entries[slot])["mark"]: slot for slot in links}
    if len(masks) != len(links):
        raise ValueError(_NO_PATH)
    eligible = {}
    for slot, link in links.items():
        current = state if slot == "primary" else config.read(runtime / ("profile-" + slot) / "state.json", {})
        if (link and current.get("pbr_ok") is True and current.get("active") == link
                and current.get("latency", {}).get(link) is not None):
            eligible[slot] = link
    sources = _local(pbr._validate(cfg)["wan"])
    if not sources:
        raise ValueError(_NO_PATH)
    skip = [*routeconfig.LOCAL4, *(ipaddress.IPv4Network(x) for x in exclude)]
    return mode, (state["generation"], view["receipt"], matches, entries, masks, eligible, sources, skip)


def _batch(base, runtime):
    mode, context = _path(base, runtime)
    if context is None:
        return mode, None, [], False
    _, _, matches, entries, masks, eligible, sources, skip = context
    records = _records(sources, skip)
    current = {kind: _sockets(kind) for kind in sorted({row.proto for row in records})}
    memo = {"deadline": time.monotonic() + 4}
    selected = []
    for flow in records:
        identity = current[flow.proto].get(flow)
        if not identity:
            continue
        for dest, mark, active in matches:
            if not _matches(dest, flow.dst, memo):
                continue
            slot = masks[mark]
            if active and active == eligible.get(slot) and _kernel(entries[slot], active, flow):
                if len(selected) == MAX_BATCH:
                    return mode, context, selected, True
                selected.append((flow, identity, slot, active))
            break  # first matching policy wins, including a blocked one
    return mode, context, selected, False


def _code(context, batch, epoch):
    sample = [(vars(flow), identity, slot, active) for flow, identity, slot, active in batch]
    return hashlib.sha256(json.dumps((context[:2], sample, epoch), sort_keys=True).encode()).hexdigest()[:24]


def _release(flow, identity):
    # Recheck the kernel socket cookie with exactly the selector used below.
    if _sockets(flow.proto, flow.ss()) != {flow: identity}:
        return False
    if flow.proto == "tcp":
        pbr._run("ss", "-4", "-n", "-H", "-t", "-K", "state", "established", *flow.ss())
        return _sockets("tcp", flow.ss()).get(flow) != identity
    # UDP sockets can remain open. Remove only the previous symmetric,
    # non-translated mapping. The next datagram sets up a new mapping.
    pbr._run(*flow.remove_udp())
    return flow not in _records({flow.src}, [])


def validate(fields):
    if (not isinstance(fields, dict) or set(fields) != {"code", "confirm"} or fields.get("confirm") is not True
            or not isinstance(fields.get("code"), str) or not re.fullmatch(r"[a-f0-9]{24}", fields["code"])):
        raise ValueError("Подтвердите выбранные соединения роутера.")


def run(base=config.BASE, runtime=config.RUN, *, fields=None):
    if fields is not None:
        from . import backup
        validate(fields)
        with backup._lock(base / ".config.lock", fcntl.LOCK_SH):
            return _perform(base, runtime, fields)
    return _perform(base, runtime, None)


def _perform(base, runtime, fields):
    try:
        mode, context, batch, more = _batch(base, runtime)
        epoch = int(time.monotonic()) // 60
        summary = {"mode": mode, "count": len(batch), "more": more, "profiles": {},
                   "tcp": sum(flow.proto == "tcp" for flow, *_ in batch)}
        summary["udp"] = len(batch) - summary["tcp"]
        for _, _, slot, _ in batch:
            summary["profiles"][slot] = summary["profiles"].get(slot, 0) + 1
        if fields is None:
            if batch:
                summary["code"] = _code(context, batch, epoch)
            return summary
        if not batch or not any(hmac.compare_digest(fields["code"], _code(context, batch, bucket))
                                for bucket in (epoch, epoch - 1)):
            raise ValueError(_STALE)
    except (OSError, RuntimeError, TypeError, KeyError, IndexError, subprocess.SubprocessError, RecursionError):
        raise ValueError(_NO_PATH) from None
    issued = time.monotonic()
    summary.update(released=0, failed=0, skipped=0)
    for index, (flow, identity, slot, active) in enumerate(batch):
        try:
            if time.monotonic() - issued > 7:
                summary["skipped"] += len(batch) - index
                break
            # Reacquire fresh policy / set membership / route and conntrack
            # before each destructive operation. Never expand the preview.
            _, now, current, _ = _batch(base, runtime)
            if not now or context[:2] != now[:2] or (flow, identity, slot, active) not in current:
                summary["skipped"] += 1
                continue
            key = "released" if _release(flow, identity) else "skipped"
            summary[key] += 1
        except (OSError, ValueError, RuntimeError, TypeError, KeyError, IndexError, subprocess.SubprocessError, RecursionError):
            summary["failed"] += 1
    return summary
