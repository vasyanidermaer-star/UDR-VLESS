"""Private IPv4 paths to running VLESS TUNs, including inactive standbys.

One deterministic exact mark per physical interface. Neither UniFi's table nor
the profile's active channel is changed. Only remove the full owned signature.
"""
import json

from . import chain, pbr

PROTO = "201"
PRIORITY = 85
METRIC = 27081
DEVICES = tuple(dev for slot in chain.SLOTS for dev in chain.layout(slot, count=chain.LIMIT)[0])


def binding(dev):
    index = DEVICES.index(dev) + 1
    # Include the UniFi kill-switch bit. The independent filter guard also
    # refuses any other output if the rule or TUN disappears between ticks.
    return hex(0x7d010000 | (index << 17)), 27800 + index


def _rows(*args):
    rows = json.loads(pbr._run("ip", "-j", "-4", "-N", *args))
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Не удалось проверить маршруты VLESS.")
    return rows


def _own_rule(row, mark, table):
    return (set(row) <= {"src", "priority", "fwmark", "table", "protocol"}
            and row.get("src") == "all" and row.get("priority") == PRIORITY
            and str(row.get("protocol")) == PROTO and str(row.get("table")) == str(table)
            and row.get("fwmark") == mark)


def _own_route(row, dev):
    return (row.get("dst") == "default" and row.get("dev") == dev and not row.get("gateway")
            and str(row.get("protocol")) == PROTO and row.get("metric") == METRIC
            and str(row.get("type", "1")) in ("1", "unicast")
            and set(row) <= {"type", "dst", "dev", "table", "protocol", "scope", "metric", "flags"})


def _rule(action, dev):
    mark, table = binding(dev)
    pbr._run("ip", "-4", "rule", action, "priority", str(PRIORITY), "fwmark", mark,
             "lookup", str(table), "protocol", PROTO)


def _route(action, dev):
    _, table = binding(dev)
    pbr._run("ip", "-4", "route", action, "table", str(table), "default", "dev", dev,
             "proto", PROTO, "metric", str(METRIC))


def _verify(dev):
    mark, table = binding(dev)
    for probe in ("192.0.2.1", "198.51.100.1"):
        paths = _rows("route", "get", probe, "mark", mark, "fibmatch")
        if len(paths) != 1:
            return False
        path = paths[0]
        if (str(path.get("table")) == "255" and str(path.get("type")) == "2" and path.get("dst") == probe):
            continue
        if path.get("dst") == probe:
            path = pbr._resolved_default(path, probe, table, mark)
            if not path:
                return False
        return str(path.get("table")) == str(table) and _own_route(path, dev) and not path.get("flags")
    return False


def _install(dev, rules, marks):
    mark, table = binding(dev)
    found = False
    if any(pbr.marks_overlap(mark, other) for other in marks):
        return False
    for row in rules:
        if _own_rule(row, mark, table):
            if found:
                return False
            found = True
            continue
        if str(row.get("table")) == str(table):
            return False
        foreign = row.get("fwmark")
        if foreign:
            value, _, mask = foreign.partition("/")
            mask = int(row.get("fwmask", mask or "ffffffff"), 16)
            if mask == 0x10000 and row.get("priority", 0) > PRIORITY:
                continue
            if (int(mark, 16) ^ int(value, 16)) & mask == 0:
                return False
    paths = _rows("route", "show", "table", str(table))
    if paths and (len(paths) != 1 or not _own_route(paths[0], dev) or paths[0].get("flags")):
        return False
    if not paths:
        _route("add", dev)
    if not found:
        _rule("add", dev)
    return _verify(dev)


class Pins:
    def __init__(self):
        self.dirty = True

    def reconcile(self, wanted, marks=()):
        """A missing, ambiguous or stale path is a block, never a fallback."""
        if not wanted and not self.dirty:
            return set()
        self.dirty = True
        rules = _rows("rule", "show")
        owned = _rows("route", "show", "table", "all", "proto", PROTO)
        working = set()
        for dev in sorted(wanted):
            if dev not in DEVICES:
                continue
            try:
                if _install(dev, rules, marks):
                    working.add(dev)
            except (OSError, RuntimeError, TypeError, ValueError):
                continue
        for dev in DEVICES:
            if dev in working:
                continue
            mark, table = binding(dev)
            for row in rules:
                if _own_rule(row, mark, table):
                    _rule("del", dev)
            for row in owned:
                # iproute2 omits the field used as its protocol filter.
                if (str(row.get("table")) == str(table)
                        and _own_route({"protocol": PROTO, **row}, dev)):
                    _route("del", dev)
        self.dirty = bool(wanted)
        return working
