"""Expire only old UDP/53 translations when a live interception policy changes."""
from dataclasses import dataclass
import ipaddress
import json
import re
import subprocess
import time

from . import dnswire as wire, netfilter, routeconfig

_TUN = ipaddress.IPv4Network(wire.TUN_SOURCE)
_LOOP = ipaddress.IPv4Address("127.0.0.1")
_BUDGET = 1.0
_BATCH = 64
_TRIES = 3


def exemptions(cfg, d):
    if d["intercept"] and d["mac_exempt"]:
        return frozenset(routeconfig.device_map((cfg.get("routing") or {}).get("devices", "")))
    return frozenset()


@dataclass(frozen=True)
class Policy:
    router: bool
    bridges: frozenset = frozenset()
    scopes: frozenset = frozenset()
    omit: frozenset = frozenset()
    port: int = 0

    @classmethod
    def from_settings(cls, cfg, d, bridges):
        if not d["intercept"] or not bridges:
            return cls(d["router"])
        return cls(d["router"], frozenset(bridges), frozenset(wire.scopes(d)),
                   exemptions(cfg, d), wire.PORT if d["intercept_target"] == "proxy" else 53)

    def lan_target(self, iface, source, mac):
        if iface in self.bridges and mac not in self.omit and any(source in net for net in self.scopes):
            return self.port
        return 0


def _interfaces(data, bridges):
    local, lans = set(), []
    for item in data:
        name = item["ifname"]
        for addr in item.get("addr_info", []):
            if addr.get("family") != "inet":
                continue
            ip = ipaddress.IPv4Address(addr["local"])
            local.add(ip)
            if name in bridges:
                network = ipaddress.IPv4Network((ip, addr["prefixlen"]), strict=False)
                if network.prefixlen:
                    lans.append((network, name, ip))
    return local, lans


def _neighbors(data):
    result = {}
    for item in data:
        mac = item.get("lladdr", "").lower()
        if routeconfig.MAC.fullmatch(mac) and not {"FAILED", "INCOMPLETE"}.intersection(item.get("state", [])):
            result[item["dev"], item["dst"]] = mac
    return result


def _transition(before, after, src, local, lans, neighbors):
    if src in local:
        # Only the router OUTPUT hook redirects to the loopback proxy.
        return wire.PORT if before.router else 0, wire.PORT if after.router else 0, {_LOOP}
    matches = [(name, ip) for net, name, ip in lans if src in net and src != net.broadcast_address]
    if len({name for name, ip in matches}) != 1:
        return None  # Unknown or overlapping LANs.
    iface = matches[0][0]
    mac = neighbors.get((iface, str(src)))
    if not mac and (before.omit or after.omit):
        return None
    return (before.lan_target(iface, src, mac), after.lan_target(iface, src, mac),
            {ip for name, ip in matches})


def _unicast(ip):
    return not (ip.is_multicast or ip.is_unspecified or ip.is_reserved
                or ip.is_loopback or ip.is_link_local or ip in _TUN)


def _stale(before, after, local, lans, neighbors, listing):
    # Check both directions after committing NAT. A fresh query may have
    # already created the right mapping while the user changed settings.
    for line in listing.splitlines():
        terms = line.split()
        if terms[:4] != ["ipv4", "2", "udp", "17"]:
            continue
        if any("zone" in s and s != "zone=0" for s in terms):
            continue
        pairs = netfilter.IPV4_TUPLE.findall(line)
        marks = [s[5:] for s in terms if s.startswith("mark=")]
        if len(pairs) != 2 or len(marks) != 1 or not re.fullmatch(r"[0-9]{1,10}", marks[0]):
            continue
        (source, dest, sport, dport), (reply, peer, rport, peerport) = pairs
        if dport != "53" or not 1024 <= int(sport) <= 65535 or int(marks[0]) > 0xffffffff:
            continue
        try:
            src, dst, sender, client = map(ipaddress.IPv4Address, (source, dest, reply, peer))
        except ValueError:
            continue
        if not _unicast(src) or not _unicast(dst) or dst in local or src == dst:
            continue
        change = _transition(before, after, src, local, lans, neighbors)
        if not change:
            continue
        old, new, redirects = change
        if old == new:
            continue
        if old:
            if sender not in redirects or rport != str(old) or client != src or peerport != sport:
                continue
        else:
            # Previously direct, possibly masqueraded by this router. Do
            # not match somebody else's DNS redirect or an unrelated SNAT.
            if sender != dst or rport != "53":
                continue
            if client == src:
                if peerport != sport:
                    continue
            elif src in local or client not in local or not 1024 <= int(peerport) <= 65535:
                continue
        yield ("conntrack", "-D", "-f", "ipv4", "-p", "udp", "--zone", "0", "--mark", marks[0],
               "--orig-src", source, "--orig-dst", dest, "--orig-port-src", sport, "--orig-port-dst", "53",
               "--reply-src", reply, "--reply-dst", peer, "--reply-port-src", rport, "--reply-port-dst", peerport)


def _run(deadline, *args):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
                          timeout=remaining, text=True, errors="replace").stdout


class Refresh:
    """Track only committed policies. No queries on startup or normal monitor ticks."""

    def __init__(self):
        self.current = self.previous = None
        self.attempts = self.updated = 0
        self.incomplete = False

    def apply(self, policy):
        if policy != self.current:
            self.previous, self.current = self.current, policy
            self.attempts = 0
            self.incomplete = False
        if self.previous is None:
            return
        before = self.previous
        self.attempts += 1
        self.incomplete = True
        deadline = time.monotonic() + _BUDGET
        try:
            addresses = json.loads(_run(deadline, "ip", "-j", "-4", "addr", "show"))
            local, lans = _interfaces(addresses, before.bridges | policy.bridges)
            if not local:
                raise ValueError
            neighbors = {}
            if before.omit or policy.omit:
                neighbors = _neighbors(json.loads(_run(deadline, "ip", "-j", "-4", "neigh", "show")))
            listing = _run(deadline, "conntrack", "-L", "-f", "ipv4", "-p", "udp",
                           "--orig-port-dst", "53", "-o", "extended")
            if len(listing) > 4 * 1024 * 1024:
                raise ValueError
            for number, action in enumerate(_stale(before, policy, local, lans, neighbors, listing)):
                if number >= _BATCH:
                    return
                _run(deadline, *action)
                self.updated += 1
            self.incomplete = False
        except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
            # A mapping can time out first. Re-read rather than widening
            # the selector. Never invalidate the new firewall or log tuples.
            pass
        finally:
            if not self.incomplete or self.attempts >= _TRIES:
                self.previous = None
