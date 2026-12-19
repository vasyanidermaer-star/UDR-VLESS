"""Local read-only policy comparison. Fingerprints are never executable restore data."""
import re
import time

from . import chain, config, pbr, profiles, return_routes

FILE = "drift-baseline.json"
APP = ("release", "services", "policy", "routes", "firewall")
UNIFI = ("firmware", "bindings", "ip_rules", "foreign_routes", "native_pbr")
SECTIONS = (*APP, *UNIFI)
FAILURE = "Не удалось получить полный снимок правил и служб. Проверьте конфигурацию по SSH."
UNHEALTHY = "Эталон можно сохранить только после успешной проверки установки, служб и маршрутов."
_DEV = re.compile(r"\b(?:vlmain|vlbackup|vlex[1-6]|vlr[1-8](?:m|b|e[1-6]))\b")
_GENERATION = re.compile(r"(udr-vless\.\d+\.0x[\da-f]+(?:-0x[\da-f]+)?\.)\d+\.")
_TAG = re.compile(r"(udr-vless-(?:dns|routing)\.)[\da-f.]+\b")
_OWN = re.compile(r"udr-vless[.-]|\b(?:UV[RS][46][A-Z]|UVR_[A-Z0-9_]+|UDRVLESS_[A-Z0-9_]+)\b")


def normalized(line):
    # TUN names, MSS and transaction counters change on normal failover.
    value = _DEV.sub("<tun>", " ".join(line.split()))
    value = re.sub(r"--set-mss \d+", "--set-mss <mtu>", value)
    return _TAG.sub(r"\1<id>", _GENERATION.sub(r"\1<gen>.", value))


def capture(base, verified, report, inspection):
    cfg = config.read(base / "config.json")
    entries = {"primary": cfg, **profiles.read_registry(base)}
    bindings = {slot: pbr._validate(e) for slot, e in entries.items() if slot == "primary" or e.get("enabled")}
    tables = sorted({row["table"] for row in bindings.values()})
    rules, own, other, firewall, native = [], [], [], [], []
    for line in pbr._run("ip", "-4", "-N", "rule", "show").splitlines():
        lookup = re.search(r"\blookup (\d+)(?:\.[\w.-]+)?(?:\s|$)", line)
        if lookup and int(lookup[1]) in tables:
            rules.append(normalized(line))
    if not rules or not tables:
        raise ValueError(FAILURE)
    for table in tables:
        rows = pbr._run("ip", "-4", "-N", "route", "show", "table", str(table)).splitlines()
        if not rows:
            raise ValueError(FAILURE)
        for line in rows:
            protocol = re.search(r"\bproto (\d+)\b", line)
            managed = protocol and protocol[1] in (pbr.PROTO, pbr.WAN_PROTO, return_routes.PROTO)
            (own if managed else other).append([table, normalized(line)])
    for tool, tables in (("iptables", ("filter", "nat", "mangle")), ("ip6tables", ("filter", "mangle"))):
        for table in tables:
            for line in pbr._run(tool, "-w", "3", "-t", table, "-S").splitlines():
                if _OWN.search(line) or _DEV.search(line):
                    firewall.append([tool, table, normalized(line)])
                elif "UBIOS_" in line and ("PBR" in line or "--set-xmark" in line or "--set-mark" in line):
                    native.append([tool, table, normalized(line)])
    if not firewall:
        raise ValueError(FAILURE)
    parts = dict(release=[verified["sha256"], inspection.get("xray")],
                 services=[report["services"], report["boot"].get("hook"), report["boot"].get("cli")],
                 policy=[cfg.get("routing"), cfg.get("dns"),
                         {slot: [e.get("ipv6"), e.get("shared")] for slot, e in entries.items()}],
                 routes=sorted(own), firewall=firewall,
                 firmware=(report["boot"].get("firmware") or {}).get("observed"),
                 bindings=bindings, ip_rules=rules, foreign_routes=sorted(other), native_pbr=native)
    return {key: chain.revision(parts[key]) for key in SECTIONS}


def compare(base, verified, report, inspection, *, save=False, show=False):
    path = base / FILE
    if not save and not show and not path.exists():
        return
    if save and (not report["ok"] or not inspection.get("ok") or not inspection.get("profiles", {}).get("primary")):
        raise ValueError(UNHEALTHY)
    try:
        current = capture(base, verified, report, inspection)
        if show:
            report["fingerprints"] = current
        if save:
            config.save(path, dict(schema=1, time=int(time.time()), sections=current))
        if not path.exists():
            return
        stored = config.read(path)
        if (not isinstance(stored, dict) or stored.get("schema") != 1
                or type(stored.get("time")) is not int or not 0 < stored["time"] < 2**35
                or not isinstance(stored.get("sections"), dict) or set(stored["sections"]) != set(SECTIONS)
                or not all(isinstance(value, str) and chain.HASH.fullmatch(value) for value in stored["sections"].values())):
            raise ValueError(FAILURE)
        result = dict(time=stored["time"])
        for category, keys in (("application", APP), ("unifi", UNIFI)):
            result[category] = [key for key in keys if stored["sections"][key] != current[key]]
        report["baseline"] = result
        report["ok"] &= not result["application"] and not result["unifi"]
    except (OSError, RuntimeError, TypeError, RecursionError, KeyError, ValueError):
        if save or show:
            raise ValueError(FAILURE) from None
        report["ok"] = False
        report["baseline"] = {"error": True}
