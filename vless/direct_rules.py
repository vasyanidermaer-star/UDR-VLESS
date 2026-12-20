"""Temporary, expiring opt-out of UDR-VLESS routing on confirmed UniFi client rails.

Only packets already selected by our rails lose their PBR bits. Leave conntrack,
foreign policies and the ordinary firewall in control. Suspend our additional
selectors by adding a negative lease match to their existing hooks. After expiry
the original guards apply again even if the Python process is no longer alive.
"""
from pathlib import Path
import re
import secrets
import shlex
import shutil
import time

from . import cloud_dns, config, dns, guard_policy, netfilter, pbr, router_policy, routing, wan

RECEIPT = Path("/run/udr-vless-direct.json")
LEASE = 20
TOKEN = re.compile(r"[0-9a-f]{24}")
TAG = "udr-vless-direct."
_TABLES = (("iptables", "filter"), ("ip6tables", "filter"), ("iptables", "nat"),
           ("iptables", "mangle"), ("ip6tables", "mangle"))
_HOOKS = {(tool, table, parent, target)
          for tool, table, parent, target, _ in (*routing.TABLES, router_policy.OUTPUT, router_policy.GUARD)}
ERROR = "Не удалось проверить временные правила прямого выхода."


def _name(token, family):
    return "UVP%d_" % family + token


def _family(tool):
    return 4 if tool == "iptables" else 6


def _owned(token, family, *, full=False):
    return wan.owned_set(_name(token, family), guard_policy.FAMILY[family], guard_policy.RANGES[family],
                         LEASE, require_full=full)


def _hook(tool, table, parent, args):
    label, rest = pbr.split_comment(args)
    if (tool, table, parent) in dns.CHAINS and pbr.DNS_GUARD_LABEL.fullmatch(label):
        # The local listener is stopped. Retain the INPUT guard on its port.
        return parent != "INPUT"
    return bool(re.fullmatch(r"udr-vless-routing\.[0-9a-f]{16}", label) and len(rest) == 2
                and rest[0] == "-j" and (tool, table, parent, rest[1]) in _HOOKS)


def _selectors(token, family, marks, interfaces, *, reply=False):
    for iface in interfaces:
        if not pbr.IFNAME.fullmatch(iface):
            raise ValueError(ERROR)
        for mark in marks:
            mark = pbr._mark(mark)
            _, mask = routing.mark_parts(mark)
            # UniFi saves the PBR bits before our hook and restores them on the
            # WAN reply. A marked reply would hit the still-active FORWARD drop.
            # Require the same rail in both marks and never rewrite conntrack.
            owner = ["-m", "connmark", "--mark", mark] if reply else []
            yield ["-i", iface, "-m", "conntrack", "--ctdir", "REPLY" if reply else "ORIGINAL",
                   "-m", "mark", "--mark", mark, *owner,
                   "-m", "set", "--match-set", _name(token, family), "dst",
                   "-m", "comment", "--comment", TAG + token, "-j", "MARK",
                   "--set-xmark", "0x0/" + hex(mask | routing.KS)]


def _is_selector(args, token, family):
    try:
        mark = args[args.index("--mark") + 1]
        iface = args[args.index("-i") + 1]
        reply = args[args.index("--ctdir") + 1] == "REPLY"
    except (ValueError, IndexError):
        return False
    return pbr.normalize_rule(args) == next(_selectors(token, family, [mark], [iface], reply=reply))


def _plan(snapshot, tool, table, token, selectors, *, restore=False, hooks=None):
    """Edit only exact tagged rules, in place. Never delete or flush by position."""
    family = _family(tool)
    gate = ["-m", "set", "!", "--match-set", _name(token, family), "dst"]
    label = TAG + token
    changes = []
    counts = {}
    seen = []
    for line in snapshot.splitlines():
        if not line.startswith("-A "):
            continue
        parent = line.split()[1]
        counts[parent] = counts.get(parent, 0) + 1
        if "udr-vless-" not in line:
            continue
        args = shlex.split(line)[2:]
        if pbr.split_comment(args)[0] == label:
            # A matching comment alone is never permission to delete a rule.
            if (table, parent) != ("mangle", "PREROUTING") or not _is_selector(args, token, family):
                raise RuntimeError(ERROR)
            seen.append((counts[parent], args))
            if restore:
                changes.append(pbr._operation("-D", parent, *args))
            continue
        if "-j" not in args:
            continue
        jump = args.index("-j")
        gated = args[max(0, jump - len(gate)):jump] == gate
        stripped = args[:jump - len(gate)] + args[jump:] if gated else args
        if not _hook(tool, table, parent, stripped):
            continue
        if hooks is not None:
            hooks.append((parent, tuple(stripped)))
        if gated != restore:
            continue
        replace = stripped if restore else args[:jump] + gate + args[jump:]
        changes += [pbr._operation("-D", parent, *args),
                    pbr._operation("-I", parent, str(counts[parent]), *replace)]
    if not restore and table == "mangle":
        if not seen:
            changes += [pbr._operation("-A", "PREROUTING", *row) for row in selectors]
        elif (len(seen) != len(selectors) or any(
                n != counts["PREROUTING"] - len(seen) + index or pbr.normalize_rule(args) != row
                for index, ((n, args), row) in enumerate(zip(seen, selectors), 1))):
            raise RuntimeError(ERROR)
    return changes


class Lease:
    def __init__(self, path=RECEIPT):
        self.path = path
        self.token = secrets.token_hex(12)
        self.rules = {}
        self.hooks = {}
        self.started = False
        self.until = 0

    def _plan(self, tool, table, restore=False):
        snapshot = pbr.rule_snapshot(tool, table)
        hooks = []
        changes = _plan(snapshot, tool, table, self.token, self.rules.get(_family(tool), ()),
                        restore=restore, hooks=hooks)
        if not restore and self.hooks.setdefault((tool, table), hooks) != hooks:
            raise RuntimeError(ERROR)
        return changes

    def prepare(self, marks, interfaces, wan_interface):
        if (not marks or not interfaces or not wan_interface or wan_interface in interfaces
                or not shutil.which("ipset")):
            raise ValueError(ERROR)
        if self.path.is_symlink() or self.path.exists():
            raise ValueError(ERROR)
        self.rules = {f: [*_selectors(self.token, f, marks, interfaces),
                          *_selectors(self.token, f, marks, [wan_interface], reply=True)] for f in (4, 6)}
        if any(_owned(self.token, f) for f in self.rules):
            raise ValueError(ERROR)
        # Journal before the first kernel write, outside systemd's service runtime
        # directory. Nothing from this journal can turn on direct routing at boot.
        config.save(self.path, {"token": self.token})
        self.started = True
        for family in self.rules:
            pbr._run("ipset", "create", _name(self.token, family), "hash:net", "family",
                     guard_policy.FAMILY[family], "timeout", str(LEASE), "maxelem", "4")
        for tool, table in _TABLES:
            if changes := self._plan(tool, table):
                netfilter.commit(tool, table, changes)
        return cloud_dns.sync()

    def renew(self):
        started = time.monotonic()
        if (not self.started or not self.rules or _receipt(self.path) != self.token
                or any(self._plan(*pair) for pair in _TABLES)):
            raise RuntimeError(ERROR)
        # A stopped process must never silently re-open WAN when it wakes up.
        if not all(_owned(self.token, family, full=bool(self.until)) for family in self.rules):
            raise RuntimeError(ERROR)
        for family in self.rules:
            for network in guard_policy.RANGES[family]:
                if self.until and time.monotonic() >= self.until:
                    raise RuntimeError(ERROR)
                pbr._run("ipset", "add", _name(self.token, family), network, "timeout", str(LEASE), "-exist")
        if not all(_owned(self.token, family, full=True) for family in self.rules):
            raise RuntimeError(ERROR)
        self.until = started + LEASE
        if time.monotonic() >= self.until - 5:
            raise RuntimeError(ERROR)

    def close(self):
        self.until = 0
        if not self.started:
            return
        # Revoke both families first, even if a rule has been removed externally.
        failed = False
        for family in (4, 6):
            try:
                if _owned(self.token, family):
                    pbr._run("ipset", "flush", _name(self.token, family))
            except (OSError, RuntimeError):
                failed = True
        for tool, table in reversed(_TABLES):
            try:
                if changes := self._plan(tool, table, restore=True):
                    netfilter.commit(tool, table, changes)
            except (ValueError, OSError, RuntimeError):
                failed = True
        for family in (4, 6):
            try:
                if _owned(self.token, family):
                    pbr._run("ipset", "destroy", _name(self.token, family))
            except (OSError, RuntimeError):
                failed = True
        if failed:
            raise RuntimeError(ERROR)
        item = _receipt(self.path)
        if item is not None:
            if item != self.token:
                raise ValueError(ERROR)
            self.path.unlink(missing_ok=True)
        self.started = False


def _receipt(path):
    item = config.read_settings(path, limit=256, default=None, error=ERROR)
    if item is None:
        return None
    if set(item) != {"token"} or not isinstance(item["token"], str) or not TOKEN.fullmatch(item["token"]):
        raise ValueError(ERROR)
    return item["token"]


def recover(path=RECEIPT):
    if token := _receipt(path):
        lease = Lease(path)
        lease.token = token
        lease.started = True
        lease.close()
