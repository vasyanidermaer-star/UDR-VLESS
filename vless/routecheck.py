"""Read-only device discovery and IPv4 route inspection."""
import ipaddress
import json
import re
import secrets
import shlex
import subprocess
import time

from . import config, dnswire, pbr, routeconfig as policy, routing


def devices():
    rows = json.loads(pbr._run("ip", "-j", "-4", "neigh", "show"))
    out = {}
    for r in rows:
        try:
            mac, ip, iface = r["lladdr"].lower(), str(ipaddress.IPv4Address(r["dst"])), r["dev"]
        except (KeyError, ValueError):
            continue
        if not policy.MAC.fullmatch(mac) or not re.fullmatch(r"br[0-9]{1,10}", iface):
            continue
        out[mac] = dict(mac=mac, ip=ip, interface=iface)
        if len(out) >= 256:
            break
    return sorted(out.values(), key=lambda row: (row["interface"], ipaddress.IPv4Address(row["ip"])))


def contains(name, addr, depth=0):
    if not routing.SETNAME.fullmatch(name) or depth > 3:
        return False
    result = subprocess.run(["ipset", "test", name, addr], capture_output=True, timeout=3)
    if result.returncode == 0:
        return True
    # list:set userspace tests set names rather than packet addresses.
    try:
        raw = pbr._run("ipset", "list", "-t", name)
    except RuntimeError:
        return False
    if "Type: list:set" not in raw:
        return False
    raw = pbr._run("ipset", "save", name)
    members = [line.split()[2] for line in raw.splitlines() if line.startswith("add " + name + " ")]
    return any(contains(n, addr, depth+1) for n in members[:256])


def matches_term(term, addr):
    args = shlex.split(term)
    if "-d" in args and ipaddress.IPv4Address(addr) not in ipaddress.IPv4Network(args[args.index("-d")+1]):
        return False
    if "--match-set" in args and not contains(args[args.index("--match-set")+1], addr):
        return False
    return True


def resolve(domain):
    try:
        r = subprocess.run(["getent", "ahostsv4", domain], capture_output=True,
                           text=True, timeout=10)
        values = {str(ipaddress.IPv4Address(l.split()[0])) for l in r.stdout.splitlines() if l.strip()}
    except (OSError, ValueError, subprocess.SubprocessError):
        return []
    return sorted(values, key=ipaddress.IPv4Address)[:8]


def validate(domain, mac="", source=""):
    domain = dnswire.hostname(domain.rstrip(".")) if isinstance(domain, str) else dnswire.hostname(domain)
    if not isinstance(mac, str) or (mac and not policy.MAC.fullmatch(mac)):
        raise ValueError("Неверный MAC.")
    if not isinstance(source, str):
        raise ValueError("Неверный IPv4 клиента.")
    src = str(ipaddress.IPv4Address(source)) if source else ""
    return dict(domain=domain, mac=mac.lower(), source=src)


def check(domain, mac="", source="", directory=config.BASE, runtime=config.RUN):
    args = validate(domain, mac, source)
    domain, mac = args["domain"], args["mac"]
    src = ipaddress.IPv4Address(args["source"]) if args["source"] else None
    cfg = config.read(directory / "config.json")
    status = config.status(directory, runtime)
    d = policy.normalize(cfg.get("routing"))
    state = status.get("routing_status") or {}
    active, mark = status.get("active"), cfg["mark"]
    ready = bool(state.get("ready"))
    sets = routing.set_names() if policy.enabled(d) and ready else set()
    addresses = resolve(domain)
    selected = policy.device_map(d["devices"]).get(mac.lower())
    extra = bool(src and any(src in ipaddress.IPv4Network(n) for n in d["extra_subnets"].split()))
    rows = []
    keep = routing.read_keep(cfg, sets) if ready and state.get("effective_mode") != "all" else None
    for ip in addresses:
        addr = ipaddress.IPv4Address(ip)
        action, reason = "vpn", "UniFi PBR (предполагаемый выбранный клиент)"
        if ready:
            if any(addr in net for net in policy.LOCAL4):
                action, reason = "direct", "локальная сеть"
            elif selected:
                action, reason = selected, "ручное правило MAC"
            elif extra and d["extra_mode"] == "all":
                action, reason = "vpn", "подсеть VPN-сервера: весь интернет"
            elif any(addr in ipaddress.IPv4Network(n) for n in d["direct_subnets"].split()):
                action, reason = "direct", "IP/CIDR напрямую"
            elif routing.DIRECT in sets and contains(routing.DIRECT, ip):
                action, reason = "direct", "доменный набор напрямую"
            elif any(addr in ipaddress.IPv4Network(n) for n in d["tunnel_subnets"].split()) or (
                    routing.TUNNEL in sets and contains(routing.TUNNEL, ip)):
                action, reason = "vpn", "явный адрес через туннель"
            else:
                listset = state.get("listset")
                if keep and any(matches_term(term, ip) for term in keep):
                    reason = "явное назначение UniFi PBR"
                elif (keep is not None and policy.use_domains(d) and
                      state.get("cn_ready") and routing.CN4 in sets
                      and contains(routing.CN4, ip)):
                    action = "direct" if d["mode"] == "geoip" else "vpn"
                    reason = "Geo URL CN"
                elif keep is not None and d["mode"] == "only_countries" and not policy.list_sources(d):
                    action, reason = "direct", "вне Geo URL CN"
                elif listset in sets and keep is not None:
                    hit = contains(listset, ip)
                    mode = state.get("effective_mode")
                    if (mode == "geoip" and hit) or (mode in ("blocked", "only_countries") and not hit):
                        action, reason = "direct", "правило GeoIP/списка"
        try:
            route = pbr._run("ip", "-4", "route", "get", ip, "mark",
                             mark.split("/")[0] if action == "vpn" else "0")
            found = re.search(r"\bdev\s+(\S+)", route)
            iface = found.group(1) if found else None
        except RuntimeError:
            iface = None
        effective = "blocked" if action == "vpn" and (not active or iface != active) else action
        rows.append(dict(ip=ip, requested=action, effective=effective, interface=iface, reason=reason))
    return dict(domain=domain, active=active, rows=rows,
                note="Оценка IPv4 для устройства под выделенным PBR; фактические правила других профилей, кэш DNS и IPv6 могут отличаться.")



def request_check(domain, mac="", source="", directory=config.BASE, runtime=config.RUN, timeout=22):
    """Submit a bounded read-only check to the existing privileged controller.

    The web service retains an empty CapabilityBoundingSet and read-only /run.
    Only the data-directory mailbox is writable by the web service.
    """
    args = validate(domain, mac, source)
    token = secrets.token_hex(16)
    request = directory / "route-check-request.json"
    config.save(request, {"token": token, "created": time.time(), "args": args})
    try:
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            reply = config.read(runtime / "route-check-result.json", {})
            if reply.get("token") == token:
                if "error" in reply:
                    raise ValueError(reply["error"])
                return reply["result"]
            time.sleep(.15)
        raise ValueError("Контроллер не ответил на диагностику. Проверьте udr-vless или выполните команду domain через SSH.")
    finally:
        try:
            if config.read(request, {}).get("token") == token:
                request.unlink(missing_ok=True)
        except (OSError, ValueError):
            pass


def serve_requests(stop, directory=config.BASE, runtime=config.RUN):
    """One bounded diagnostic worker, separate from the failover loop."""
    previous = None
    while not stop.is_set():
        try:
            job = config.read(directory / "route-check-request.json", {})
            token, created = job.get("token"), job.get("created")
            if (isinstance(token, str) and re.fullmatch(r"[a-f0-9]{32}", token)
                    and token != previous and type(created) in (float, int)
                    and 0 <= time.time() - created < 30):
                previous = token
                reply = {"token": token}
                try:
                    args = job.get("args")
                    if not isinstance(args, dict) or set(args) != {"domain", "mac", "source"}:
                        raise ValueError("Неверные параметры диагностики.")
                    reply["result"] = check(directory=directory, runtime=runtime, **args)
                except (ValueError, TypeError):
                    reply["error"] = "Неверные параметры или не удалось прочитать конфигурацию маршрутизации."
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    reply["error"] = "Не удалось прочитать маршруты или ipset. Проверьте состояние контроллера."
                if not stop.is_set():
                    config.save(runtime / "route-check-result.json", reply)
        except (OSError, ValueError, AttributeError, TypeError):
            pass
        stop.wait(.2)
