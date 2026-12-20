"""Scoped replies to directly connected Teleport and VPN-server clients."""
import ipaddress
import json

from . import config, pbr, routeconfig

PROTO = "195"
METRIC = 195
FILE = "vpn-return-routes.json"


def _snapshot(table):
    rows = json.loads(pbr._run("ip", "-j", "-4", "-N", "route", "show", "table", str(table)))
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("Не удалось проверить обратные маршруты.")
    found = []
    for row in rows:
        dst = row.get("dst", "default")
        if dst not in ("default", "0.0.0.0/0"):
            found.append((ipaddress.IPv4Network(dst), row))
    return found


def _direct(row, dev):
    return (row.get("dev") == dev and not any(k in row for k in ("gateway", "via", "nexthops", "multipath", "nhid"))
            and str(row.get("type", "1")) in ("1", "unicast")
            and not set(row.get("flags", ())) & {"linkdown", "dead"})


def _ours(row, dev):
    return (_direct(row, dev) and str(row.get("protocol")) == PROTO and row.get("metric") == METRIC
            and str(row.get("scope")) in ("253", "link"))


def _change(op, table, network, dev):
    pbr._run("ip", "-4", "route", op, str(network), "dev", dev, "scope", "link",
             "proto", PROTO, "metric", str(METRIC), "table", str(table))


def _validate(mapping):
    if not isinstance(mapping, dict) or len(mapping) > 32:
        raise ValueError("Некорректный список обратных маршрутов.")
    for cidr, iface in mapping.items():
        network = ipaddress.IPv4Network(cidr)
        if (not network.prefixlen or cidr != str(network) or not isinstance(iface, str)
                or len(iface) > 15 or not routeconfig.VPN_SERVER.fullmatch(iface)):
            raise ValueError("Некорректная запись обратного маршрута.")


def reconcile(base, binding=None, wanted=None):
    """Only delete exact live tuples also recorded after our successful add.

    No wildcard deletes or route replace. A conflicting native route keeps its
    ownership. The caller blocks an ambiguous ingress until the next scan.
    """
    # PBR tables survive a service restart and systemd clears RuntimeDirectory.
    # Keep the ledger with the installation, outside the portable settings.
    path = base / FILE
    ledger = config.read(path, {})
    wanted = wanted or {}
    _validate(wanted)
    if not ledger and not wanted:
        return []
    previous = pbr._validate(ledger["binding"]) if ledger else None
    current = pbr._validate(binding) if binding else None
    if previous and current and previous != current:
        # Never carry ownership from an old table into an unrelated one.
        if previous["table"] != current["table"]:
            reconcile(base)
        ledger, previous = {}, None
    target = current or previous
    owned = ledger.get("routes", {})
    _validate(owned)
    if not current:
        # The table may have been reassigned by UniFi while we were stopped.
        try:
            if pbr.detect(previous["rail"]) != previous:
                return []
        except RuntimeError:
            return []
    table = target["table"]
    rows = _snapshot(table)
    live, conflicts = {}, []
    for cidr, dev in owned.items():
        network = ipaddress.IPv4Network(cidr)
        if any(net == network and _ours(row, dev) for net, row in rows):
            live[cidr] = dev

    def save():
        if live:
            config.save(path, {"binding": target, "routes": live})
        else:
            path.unlink(missing_ok=True)

    for cidr, old in list(live.items()):
        if cidr in wanted:
            continue
        _change("del", table, cidr, old)
        del live[cidr]
        save()
    for cidr, dev in wanted.items():
        network = ipaddress.IPv4Network(cidr)
        old = live.get(cidr)
        other = [(net, row) for net, row in rows if net.subnet_of(network)
                 and not (net == network and old and _ours(row, old))]
        if any(not _direct(row, dev) for _, row in other):
            conflicts.append(cidr)
            continue
        exact = any(net == network for net, _ in other)
        if old == dev:
            continue
        if old:
            _change("del", table, cidr, old)
            del live[cidr]
        if not exact:
            try:
                _change("add", table, cidr, dev)
                live[cidr] = dev
            except RuntimeError:
                if old:
                    try:
                        _change("add", table, cidr, old)
                        live[cidr] = old
                    except RuntimeError:
                        pass
                conflicts.append(cidr)
        save()
    if not live or live != owned:
        save()
    return conflicts
