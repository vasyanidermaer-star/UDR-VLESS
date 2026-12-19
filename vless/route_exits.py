"""Resolve destinations and incoming VPN sources to trusted live exits, never to client-supplied marks."""
from . import chain, netfilter, pbr, pin_routes, routeconfig as policy, route_sets


def resolve(target, entries, base):
    """None means block. A pinned VLESS never follows the profile's fallback."""
    if target == "wan":
        return {"wan": True}
    kind, slot, rail, node = policy.EXIT.fullmatch(target).groups()
    cfg = entries.get(slot)
    if not cfg or rail != cfg["rail"] or cfg.get("_guard_confirmed") is not True:
        return None
    names = chain.names(slot, cfg, base=base)
    active = cfg.get("_exit_active")
    if kind == "channel":
        if active not in names:
            return None
        return dict(dev=active, mark=pbr._mark(cfg["mark"]),
                    v6=active == cfg.get("_active6") and cfg.get("ipv6") == "route")
    if "shared" in cfg or not cfg.get("_exit_live") or not cfg.get("main"):
        return None
    for role, dev, server in zip(chain.ROLES, names, chain.servers(cfg)):
        if node == (role if kind == "role" else chain.node_id(server)) and dev in cfg["_exit_live"]:
            return dict(dev=dev, mark=pin_routes.binding(dev)[0], pin=True,
                        vision=server.get("flow") == "xtls-rprx-vision",
                        v6=dev == active == cfg.get("_active6") and cfg.get("ipv6") == "route",
                        mark6=pbr._mark(cfg["mark"]))
    return None


class Exits:
    def __init__(self, base):
        self.base = base
        self.bank = route_sets.Bank(base)
        self.pins = pin_routes.Pins()
        self.view = []
        self.sources = {}
        self.used = self.prune_pending = False

    def prepare(self, cfg, entries, d, active, existing, controlled, pbr_ok, *, ingress=None):
        rows = d.get("assignments", [])
        self.sources = {}
        ingress = ingress or {}
        if not rows:
            self.view = []
            return []
        self.used = True
        route_sets.ensure_domains(rows, existing)
        ready = self.bank.prepare(rows, d["list_path"], active, existing)
        owners = {"primary": dict(cfg, _exit_active=active), **entries}
        targets = {row["target"] for row in rows
                   if row["kind"] != "vpn" or row["value"].split("@")[0] in ingress}
        targets = {target: resolve(target, owners, self.base) if pbr_ok else None for target in targets}
        wanted = {t["dev"] for t in targets.values() if t and t.get("pin")}
        marks = [row["mark"] for row in owners.values()]
        try:
            verified = self.pins.reconcile(wanted, marks)
        except (ValueError, RuntimeError, OSError, TypeError):
            verified = set()
        view, rules = [], []
        for row in rows:
            match = route_sets.name(row)
            dest = targets.get(row["target"])
            if dest and dest.get("pin") and dest["dev"] not in verified:
                dest = None
            if row["kind"] == "vpn":
                subnet = row["value"].split("@")[0]
                iface = ingress.get(subnet)
                self.sources[subnet] = dest if iface else None
                view.append(dict(set=match, ingress=iface, state="missing" if not iface else
                                 "ready" if dest else "blocked",
                                 device=dest.get("dev") if dest and iface else None,
                                 mark=dest.get("mark") if dest and iface else None, ipv6=False))
                continue
            domain = row["kind"] == "domain"
            member = domain or match in ready
            state = ("pending" if not member else "blocked" if not dest else
                     "dns" if domain and not controlled else "ready")
            view.append(dict(set=match, state=state, device=dest.get("dev") if dest else None,
                             mark=dest.get("mark") if dest else None,
                             ipv6=bool(domain and dest and (dest.get("wan") or dest.get("v6")))))
            if member:
                rules.append((match, route_sets.name(row, 6) if domain else None, dest))
        self.view = view
        return rules

    def prune(self, rows, existing):
        if not rows:
            self.bank.reset()
            if self.used or any(route_sets.OWNED.fullmatch(n) for n in existing):
                self.pins.reconcile(set())
            self.used = False
        busy = self.bank.busy()
        self.prune_pending = busy
        route_sets.prune(existing, rows, busy)

    def status(self):
        return dict(rows=self.view, **self.bank.status()) if self.view else None


def match(key):
    return "-m set --match-set " + key + " dst"


def action(selector, dest, direct, clear, *, guard=False, v6=False):
    """Emit the same decision for an incoming subnet or a destination set."""
    prefix = selector + " "
    if not dest or (v6 and not (dest.get("wan") or dest["v6"])):
        return [prefix + "-j DROP"]
    if dest.get("wan"):
        return [prefix + direct]
    if guard:
        return [prefix + "! -o " + dest["dev"] + " -j DROP", prefix + "-j RETURN"]
    if not v6 and dest.get("pin"):
        mark = dest["mark"] + "/0xffffffff"
    else:
        value = dest.get("mark6", dest["mark"]) if v6 else dest["mark"]
        mark = value.split("/")[0] + "/" + clear.split("/")[1]
    return [prefix + "-j CONNMARK --set-xmark " + clear,
            prefix + "-j MARK --set-xmark " + mark, prefix + "-j RETURN"]


def rules(choices, direct, clear, *, guard=False, v6=False):
    """Ordered overrides after local/client policy. The first match always terminates."""
    result = []
    for key4, key6, dest in choices:
        if v6 and not key6:
            continue
        result += action(match(key6 if v6 else key4), dest, direct, clear, guard=guard, v6=v6)
    return result


def guard_pins(guard, choices, sources=()):
    """Normal rails have their own Kill Switch. A dedicated mark needs its own guard."""
    accept = []
    pins = {}
    selectors = list(sources) + [(match(key), dest) for key, _, dest in choices]
    for condition, dest in selectors:
        if dest and dest.get("pin"):
            dev, mark = dest["dev"], dest["mark"]
            pins[dev] = mark
            selector = "-m mark --mark %s -o %s %s" % (mark, dev, condition)
            if dest.get("vision") and netfilter.can_reject("iptables"):
                accept.append(selector + " -p udp -m udp --dport 443 -j REJECT --reject-with icmp-port-unreachable")
            accept.append(selector + " -j ACCEPT")
    if not pins:
        return
    # PREROUTING only selects a pin on a managed ingress. Match the mark,
    # destination and actual TUN again before permitting the outbound packet.
    guard["UVR4Q"][:0] = accept + ["-m mark --mark " + mark + " -j DROP" for mark in pins.values()]
    guard["UVR4G"][:0] = ["-i %s -m conntrack --ctstate ESTABLISHED,RELATED --ctdir REPLY -j ACCEPT" % dev
                          for dev in pins]
