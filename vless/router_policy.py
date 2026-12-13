"""Mirror explicit UniFi IPv4 destinations for connections from the router."""
import hashlib
import ipaddress
import shlex
import json
from pathlib import Path
import time

from . import chain, config, dnswire, pbr, profiles, routeconfig, routing

OUTPUT = ("iptables", "mangle", "OUTPUT", "UVS4M", ("UVS4M", "UVS4D"))
GUARD = ("iptables", "mangle", "POSTROUTING", "UVS4G", ("UVS4G", "UVS4F"))
MAX_TERMS = 512


def conjunction(terms):
    """Preserve AND across nested selectors. A rule with no destination is never copied."""
    net, sets = None, []
    for term in dict.fromkeys(terms):
        if term.startswith("-d "):
            part = ipaddress.IPv4Network(term[3:])
            if not part.prefixlen or any(part.subnet_of(local) for local in routeconfig.LOCAL4):
                return None
            if net and not net.overlaps(part):
                return None
            if not net or part.subnet_of(net):
                net = part
        elif term.startswith("-m set --match-set ") and term.endswith(" dst"):
            if routing._local_set(term.split()[3]):
                return None
            sets.append(term)
        else:
            raise ValueError("Неизвестный тип назначения для трафика UDR.")
    return " ".join((["-d " + str(net)] if net else []) + sets) or None


def gateways(route):
    """Exclude the attached WAN network even when the ISP uses public addresses."""
    result = set()
    for row in json.loads(pbr._run("ip", "-j", "-4", "route", "show", "dev", route["wan"])):
        if row.get("gateway"):
            result.add(str(ipaddress.IPv4Address(row["gateway"])))
        elif row.get("dst", "default") != "default":
            net = ipaddress.IPv4Network(row["dst"], strict=False)
            if net.prefixlen:
                result.add(str(net))
    return result


def exclusions(cfg, entries, runtime, ips):
    d = dnswire.normalize(cfg.get("dns"))
    addresses = set(ips) | {d["primary"], d["secondary"], d["cloud_ip"]}
    addresses.update(d["encrypted_ips"].split())
    addresses.update(("223.5.5.5", "223.6.6.6"))
    for slot, entry in entries.items():
        addresses.update(chain.addresses(entry))
        if slot != "primary":
            addresses.update(config.read(runtime / ("profile-" + slot) / "endpoints.json", []))
    addresses = {str(ipaddress.IPv4Address(ip)) for ip in addresses}
    for dev in {pbr._validate(e)["wan"] for e in entries.values()}:
        addresses.update(gateways(dict(wan=dev)))
    return sorted(addresses)


def _paths(cfg, active, base, runtime, mode):
    registry = profiles.read_registry(base)
    entries = {"primary": cfg, **registry}
    links = {"primary": active if chain.primary(active) else None}
    if mode == "all" and registry:
        version = (base / profiles.REGISTRY).stat().st_mtime_ns
        for slot, row in sorted(registry.items()):
            if not row.get("enabled"):
                continue
            state = config.read(runtime / ("profile-" + slot) / "state.json", {})
            names = chain.names(slot, row)
            ok = (state.get("pbr_ok") is True and state.get("active") in names
                  and state.get("generation") == version
                  and 0 <= time.monotonic() - state.get("stamp", -100) <= 25)
            links[slot] = state["active"] if ok else None
    return entries, links


def scan(entries, links):
    snapshot = pbr.rule_snapshot("iptables", "mangle")
    sets = routing.set_names()
    matches, summary = [], {}
    for slot, active in links.items():
        row = pbr._validate(entries[slot])
        terms, diagnostic = routing.native_keep_detail(row["mark"], snapshot, sets, exact=True)
        if terms is None:
            raise ValueError(row["rail"] + " · " + diagnostic)
        if len(terms) + len(matches) > MAX_TERMS:
            raise ValueError("Слишком много явных назначений PBR для роутера.")
        matches.extend((dest, row["mark"], active) for dest in terms)
        summary[slot] = dict(rail=row["rail"], destinations=len(terms), active=active)
    return matches, summary


def preview(base=config.BASE, runtime=config.RUN):
    cfg = config.read(base / "config.json", {})
    if not cfg.get("rail"):
        raise ValueError("Сначала настройте профиль PBR.")
    active = config.status(base, runtime)["active"]
    entries, links = _paths(cfg, active, base, runtime, "all")
    _, summary = scan(entries, links)
    protected = exclusions(cfg, entries, runtime, [])
    return dict(profiles=summary, excluded=len(protected), mode=routeconfig.normalize(cfg.get("routing"))["router_pbr"])


def rules(matches, exclude):
    common = [
        "-s 198.18.253.0/24 -j RETURN",
        "-m addrtype --dst-type LOCAL,BROADCAST,MULTICAST -j RETURN",
        "-p udp -m multiport --dports 53,67,68 -j RETURN",
        "-p tcp --dport 53 -j RETURN",
    ]
    common.extend("-d %s -j RETURN" % value for value in (*routeconfig.LOCAL4, *exclude))
    mark, guard = [], []
    masks = set()
    for _, value, _ in matches:
        masks.add(routing.mark_parts(value)[1])
    # Don't take control of traffic already marked for another policy.
    for mask in sorted(masks):
        marked = "-m mark ! --mark 0x0/" + hex(mask)
        mark.append(marked + " -j RETURN")
        other = "".join(" -m mark ! --mark " + m for m in sorted({m for _, m, _ in matches}))
        guard.append(marked + other + " -j RETURN")
    for destination, value, active in matches:
        # Keep the first matching profile. MARK alone is non-terminating.
        mark.extend((destination + " -j MARK --set-xmark " + value, destination + " -j RETURN"))
        guard.append(destination + " -m mark ! --mark " + value + " -j DROP")
        if active:
            guard.append(destination + " -o " + active + " -j RETURN")
        guard.append(destination + " -j DROP")
    return ({"UVS4M": common + ["-m conntrack --ctdir ORIGINAL -g UVS4D"], "UVS4D": mark},
            {"UVS4G": ["-m addrtype ! --src-type LOCAL -j RETURN"] + common +
                      ["-m conntrack --ctdir ORIGINAL -g UVS4F"], "UVS4F": guard})


def receipt(applied):
    """Fingerprint the kernel-normalized contents accepted by the most recent reconcile."""
    if not isinstance(applied, dict) or OUTPUT not in applied or GUARD not in applied:
        return None
    data = [(applied[key][0], [line.split() for line in applied[key][1]]) for key in (OUTPUT, GUARD)]
    return hashlib.sha256(json.dumps(data).encode()).hexdigest()


def installed(matches, exclude, proof):
    if not proof:
        return False
    snapshot = pbr.rule_snapshot("iptables", "mangle")
    seen = {}
    for key, block in zip((OUTPUT, GUARD), rules(matches, exclude)):
        _, table, parent, hook, chains = key
        body, parents, hooks = routing._owned(snapshot, parent, chains, hook)
        if len(hooks) != 1:
            return False
        index, row = hooks[0]
        if parent == "OUTPUT" and index != len(parents) - 1:
            return False
        if parent == "POSTROUTING" and any("udr-vless-dns." not in line and "udr-vless." not in line
                                           for line in parents[:index]):
            return False
        signature = hashlib.sha256(json.dumps(block, sort_keys=True).encode()).hexdigest()[:16]
        if shlex.split(row) != ["-A", parent, "-m", "comment", "--comment", routing.TAG + "." + signature, "-j", hook]:
            return False
        seen[key] = (signature, body)
    return proof == receipt(seen)


class Manager:
    def __init__(self, base, runtime, chains):
        self.base, self.runtime, self.chains = Path(base), Path(runtime), chains
        self.view = {}
        self.initialized = False

    def cleanup(self):
        self.chains.sync(OUTPUT)
        self.chains.sync(GUARD)
        self.view = {}
        self.initialized = True

    def reconcile(self, cfg, active, ips, mode):
        try:
            if mode == "off":
                if self.view or not self.initialized:
                    self.cleanup()
                return
            entries, links = _paths(cfg, active, self.base, self.runtime, mode)
            matches, summary = scan(entries, links)
            if matches:
                exclude = exclusions(cfg, entries, self.runtime, ips)
                mark, guard = rules(matches, exclude)
                # OUTPUT still sees the initial device on some kernels. Check the
                # final local egress after rerouting, before SNAT, and before marking.
                self.chains.sync(GUARD, guard)
                self.chains.sync(OUTPUT, mark)
            else:
                self.cleanup()
            self.view = dict(mode=mode, profiles=summary, destinations=len(matches),
                             receipt=receipt(getattr(self.chains, "applied", {})) if matches else None)
        except (ValueError, KeyError, TypeError, RecursionError, RuntimeError, OSError) as exc:
            # Unknown or partially reprovisioned rules must not become an
            # unrestricted router policy. Keep the last complete generation.
            self.view = dict(self.view, mode=mode, error=str(exc)[:180])
