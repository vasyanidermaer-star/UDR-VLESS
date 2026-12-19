"""Isolated rules for an explicitly enabled WAN policy. Never insert an ACCEPT."""
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex

from . import netfilter, pbr, routelists

_MAX_ENTRIES = 4096
# Linux ipset limits one timeout to INT_MAX / 1000 seconds. A second,
# independently ticking set represents the part above a 14-day tail.
MAX_TIMEOUT = 2147483
TAIL = 14 * 86400


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _save(name):
    entries = {}
    for line in pbr._run("ipset", "save", name).splitlines():
        terms = line.split()
        if len(terms) < 5 or terms[:2] != ["add", name] or "timeout" not in terms:
            continue
        ip = str(ipaddress.IPv4Address(terms[2]))
        seconds = int(terms[terms.index("timeout") + 1])
        packets = int(terms[terms.index("packets") + 1]) if "packets" in terms else 0
        if seconds > 0:
            entries[ip] = {"seconds": seconds, "packets": packets}
    return entries


def _net(name, networks, existing, temp):
    if not networks or len(networks) > routelists.MAX_NETS:
        raise ValueError("Недопустимый размер сети для защиты WAN.")
    if name in existing:
        head = pbr._run("ipset", "list", name, "-terse")
        count = re.search(r"^Number of entries:\s*(\d+)$", head, re.M)
        if "Type: hash:net" not in head or not count:
            raise ValueError("Проверьте тип набора защиты WAN.")
        if int(count[1]) == len(networks):
            return
    if temp in existing:
        pbr._run("ipset", "destroy", temp)
        existing.discard(temp)
    # A content-addressed set is invisible to the firewall until the single
    # table COMMIT. Repair an incomplete set via swap, never by live flush.
    size = "16384" if len(networks) > 1024 else "256"
    options = ["hash:net", "family", "inet", "hashsize", size, "maxelem", str(routelists.MAX_NETS)]
    lines = ["create " + temp + " " + " ".join(options)]
    lines.extend("add " + temp + " " + str(ipaddress.IPv4Network(x)) for x in networks)
    try:
        routelists.restore("\n".join(lines) + "\n")
        if name in existing:
            pbr._run("ipset", "swap", temp, name)
        else:
            pbr._run("ipset", "rename", temp, name)
            existing.add(name)
    finally:
        if temp in pbr._run("ipset", "list", "-n").splitlines():
            pbr._run("ipset", "destroy", temp)


class Firewall:
    def __init__(self, owner):
        if not isinstance(owner, str) or not re.fullmatch(r"[a-f0-9]{12}", owner):
            raise ValueError("Неверная привязка защиты WAN.")
        self.owner = owner
        self.prefix = "UVW_" + owner + "_"
        self.chains = {"INPUT": "UVWI" + owner, "FORWARD": "UVWF" + owner}
        self.tag = "udr-vless.wan." + owner
        self.recent = "UVW" + owner
        self.sets = {"closed": self.prefix + "T", "rate": self.prefix + "R"}
        self.extension = self.prefix + "L"
        self.peer = self.prefix + "P"

    def _owned(self):
        pattern = re.compile(self.prefix + r"(?:[TPRSL]|[AG][a-f0-9]{10})")
        return {name for name in pbr._run("ipset", "list", "-n").splitlines() if pattern.fullmatch(name)}

    def _snapshot(self):
        lines = pbr.rule_snapshot("iptables", "filter").splitlines()
        seen = set()
        found = {"chains": [], "body": [], "hooks": [], "first": {}}
        for line in lines:
            if line in ("-N " + x for x in self.chains.values()):
                found["chains"].append(line[3:])
            if not line.startswith("-A "):
                continue
            name = line.split(" ", 2)[1]
            first = name not in seen
            seen.add(name)
            if self.owner not in line:
                continue
            parts = shlex.split(line)
            label, rule = pbr.split_comment(parts[2:])
            if name in self.chains.values():
                if label != self.tag:
                    raise ValueError("В цепочке защиты WAN есть постороннее правило.")
                found["body"].append(line)
            elif name in self.chains and label == self.tag and rule[-2:] == ["-j", self.chains[name]]:
                found["hooks"].append(line)
                found["first"][name] = first
            elif any(x in self.chains.values() for x in parts) or any(x.startswith(self.prefix) for x in parts):
                raise ValueError("Постороннее правило использует объект защиты WAN.")
        return found

    def _cleanup(self, live):
        for name in sorted(self._owned() - live):
            pbr._run("ipset", "destroy", name)

    @staticmethod
    def _detach(old):
        # A saved set/recent rule need not round-trip as a spec delete on
        # iptables-nft. Only the two random, completely tagged chains passed
        # _snapshot above. Parent hooks are still removed by exact value.
        return (["-D " + row[3:] for row in old["hooks"]] +
                ["-F " + name for name in old["chains"]])

    def remove(self):
        old = self._snapshot()
        ops = self._detach(old)
        ops.extend("-X " + name for name in old["chains"])
        if ops:
            netfilter.commit("iptables", "filter", ops)
        self._cleanup(set())

    def _rules(self, wan, policy, closed, allow, geo):
        from . import wan_policy
        desired = []
        settings = wan_policy.modern(policy)
        duration = 3600 * settings["closed_hours"]
        closed_timeout = str(min(MAX_TIMEOUT, duration))
        rate_timeout = str(3600 * settings["rate_hours"])
        comment = "-m comment --comment " + self.tag

        for parent, chain in self.chains.items():
            local = parent == "INPUT"

            def add(match, target="RETURN"):
                suffix = (" -j " + target) if target else ""
                desired.append("-A " + chain + " " + match + " " + comment + suffix)

            add("-m conntrack --ctstate RELATED,ESTABLISHED")
            add("-m set --match-set " + allow + " src")
            add("-m set --match-set " + self.peer + " src")
            if closed and local:
                match = "-p tcp -m tcp --syn -m conntrack --ctstate NEW -m multiport --dports "
                if duration > MAX_TIMEOUT:
                    add("-m set --match-set " + self.sets["closed"] + " src", "DROP")
                    add(match + ",".join(map(str, closed)), "SET --add-set " + self.extension +
                        " src --timeout " + str(duration - TAIL))
                add(match + ",".join(map(str, closed)), "SET --add-set " + self.sets["closed"] + " src --timeout " + closed_timeout)
            if policy["closed"]:
                add("-m set --match-set " + self.sets["closed"] + " src", "DROP")
            if not local and policy["rate"]:
                add("-m set --match-set " + self.sets["rate"] + " src", "DROP")
            add("-m conntrack ! --ctstate NEW")
            if geo:
                for proto in ("tcp", "udp"):
                    for port in policy["ports"]:
                        check = ("-m " + proto + " --dport " if local else
                                 "-m conntrack --ctstate DNAT --ctdir ORIGINAL --ctorigdstport ")
                        add("-p " + proto + " " + check + str(port) + " -m set ! --match-set " + geo + " src", "DROP")
            if not local and policy["rate"]:
                for port in policy["skip"]:
                    add("-p tcp -m conntrack --ctorigdstport " + str(port))
                new = "-p tcp -m tcp --syn -m conntrack --ctstate DNAT --ctdir ORIGINAL -m recent --name " + self.recent
                add(new + " --set --rsource", "")
                add(new + " --rcheck --seconds 60 --hitcount %d --rsource" % policy["rate"],
                    "SET --add-set " + self.sets["rate"] + " src --timeout " + rate_timeout)
                add("-m set --match-set " + self.sets["rate"] + " src", "DROP")
            desired.append(f"-I {parent} 1 -i {wan} {comment} -j {chain}")
        return desired

    def _extend(self):
        extra = _save(self.extension)
        if not extra:
            return
        current = _save(self.sets["closed"])
        changes = []
        for ip, entry in extra.items():
            remaining = TAIL + entry["seconds"]
            if remaining > MAX_TIMEOUT - 60 or ip not in current:
                continue
            # First update the live restriction, then retire the marker.
            # Retry is idempotent and a marker alone never blocks traffic.
            changes.append(f"add {self.sets['closed']} {ip} timeout {remaining} -exist")
            changes.append(f"del {self.extension} {ip} -exist")
        if changes:
            routelists.restore("\n".join(changes) + "\n")

    def _exempt_peers(self, peers):
        if peers:
            for ip in peers:
                pbr._run("ipset", "add", self.peer, str(ipaddress.IPv4Address(ip)), "timeout", "86400", "-exist")
        active = _save(self.peer)
        # Revoke any matching entry even if the handshake was noted between
        # two maintenance passes. Existing peer exemptions expire in-kernel.
        for kind, name in self.sets.items():
            for ip in active.keys() & _save(name).keys():
                self.release(kind, ip)
        return len(active)

    def sync(self, wan, policy, closed, exempt, peers, geo, last=None):
        from . import wan_policy
        policy = wan_policy.validate(policy, effective=True)
        if (not pbr.IFNAME.fullmatch(wan) or not set(closed) <= set(policy["closed"]) or
                bool(geo) != bool(policy["countries"]) or geo and geo["countries"] != policy["countries"]):
            raise ValueError("Неполные параметры защиты WAN.")
        old = self._snapshot()
        existing = self._owned()
        allow = self.prefix + "A" + _digest(exempt)[:10]
        temp = self.prefix + "S"
        _net(allow, exempt, existing, temp)
        country = None
        if geo:
            country = self.prefix + "G" + geo["digest"][:10]
            if not re.fullmatch(self.prefix + "G[a-f0-9]{10}", country):
                raise ValueError("Неверная привязка списка стран.")
            _net(country, geo["networks"], existing, temp)
        required = [*self.sets.values(), self.peer]
        if self.extension in existing or closed and 3600 * wan_policy.modern(policy)["closed_hours"] > MAX_TIMEOUT:
            required.append(self.extension)
        for name in required:
            if name not in existing:
                pbr._run("ipset", "create", name, "hash:ip", "family", "inet", "timeout", "3600",
                         "maxelem", str(_MAX_ENTRIES), "counters")
        peers_count = self._exempt_peers(peers)
        desired = self._rules(wan, policy, closed, allow, country)
        signature = _digest(desired)
        clean = (last and last.get("signature") == signature and last.get("observed") == _digest(old)
                 and len(old["hooks"]) == 2 and all(old["first"].values()))
        if not clean:
            ops = self._detach(old)
            ops.extend("-N " + name for name in self.chains.values() if name not in old["chains"])
            netfilter.commit("iptables", "filter", ops + desired)
            old = self._snapshot()
            if (len(old["hooks"]) != 2 or not all(old["first"].values()) or
                    len(old["body"]) + 2 != len(desired)):
                raise RuntimeError("Правила WAN не подтверждены после применения.")
        if self.extension in required:
            self._extend()
        self._cleanup({allow, country, *required})
        return dict(signature=signature, observed=_digest(old), peers=peers_count, repaired=not clean)

    def bans(self, key):
        rows = []
        existing = self._owned()
        extra = _save(self.extension) if self.extension in existing else {}
        for kind, name in self.sets.items():
            if name not in existing:
                continue
            for ip, entry in _save(name).items():
                if kind == "closed" and ip in extra:
                    entry = dict(entry, seconds=TAIL + extra[ip]["seconds"])
                ident = hmac.new(key, (self.owner + "/" + kind + "/" + ip).encode(), "sha256").hexdigest()[:32]
                label = hmac.new(self.owner.encode(), ip.encode(), "sha256").hexdigest()[:10]
                rows.append(dict(entry, ip=ip, kind=kind, id=ident, label=label))
        return sorted(rows, key=lambda x: (-x["seconds"], x["id"]))

    def release(self, kind, ip):
        addr = str(ipaddress.IPv4Address(ip))
        name = self.sets[kind]
        if kind == "closed" and self.extension in self._owned():
            pbr._run("ipset", "del", self.extension, addr, "-exist")
        if kind == "rate":
            recent = Path("/proc/net/xt_recent") / self.recent
            if recent.exists():
                # Remove just this source's rolling sample. Never flush a table.
                fd = os.open(recent, os.O_WRONLY | os.O_NOFOLLOW)
                try:
                    os.write(fd, ("-" + addr + "\n").encode())
                finally:
                    os.close(fd)
        pbr._run("ipset", "del", name, addr, "-exist")
