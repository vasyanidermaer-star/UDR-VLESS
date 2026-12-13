"""Read-only device discovery and IPv4 route inspection."""
import fcntl
import ipaddress
import json
import re
import secrets
import shlex
import subprocess
import time

from . import chain, clients, config, dnswire, pbr, profiles, routeconfig as policy, routing, wantrace

TRACE_HOPS = 24


def devices():
    rows = json.loads(pbr._run("ip", "-j", "-4", "neigh", "show"))
    out = {}
    for r in rows:
        try:
            mac, ip, iface = r["lladdr"].lower(), str(ipaddress.IPv4Address(r["dst"])), r["dev"]
        except (KeyError, ValueError, TypeError, AttributeError):
            continue
        if not isinstance(iface, str) or not policy.MAC.fullmatch(mac) or not re.fullmatch(r"br[0-9]{1,10}", iface):
            continue
        out[mac] = dict(mac=mac, ip=ip, interface=iface)
        if len(out) >= 256:
            break
    ordered = sorted(out.values(), key=lambda row: (row["interface"], ipaddress.IPv4Address(row["ip"])))
    return clients.attach_names(ordered)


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
    sources = policy.vpn_sources(d["extra_subnets"])
    extra = [net for net in sources if src and src in ipaddress.IPv4Network(net)]
    pinned = any(sources[net] for net in extra)
    unresolved = bool(extra and all(net in (state.get("missing") or []) for net in extra))
    rows = []
    keep = routing.read_keep(cfg, sets) if ready and state.get("effective_mode") != "all" else None
    for ip in addresses:
        addr = ipaddress.IPv4Address(ip)
        action, reason = "vpn", "UniFi PBR (предполагаемый выбранный клиент)"
        if ready:
            if any(addr in net for net in policy.LOCAL4):
                action, reason = "direct", "локальная сеть"
            elif unresolved:
                reason = ("Для VPN-подсети нет подтверждённого маршрута. "
                          "На входе WireGuard Server и Teleport действует блокировка."
                          if pinned else "Для VPN-подсети не удалось подтвердить интерфейс.")
                rows.append(dict(ip=ip, requested="vpn", effective="blocked" if pinned else "unknown",
                                 interface=None, reason=reason))
                continue
            elif selected and not pinned:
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
    return _request("domain", validate(domain, mac, source), directory, runtime, timeout)


def _trace_args(profile, role):
    if profile not in ("primary", *profiles.IDS) or role not in chain.ROLES:
        raise ValueError("Проверьте профиль и канал.")
    return {"profile": profile, "role": role}


def request_trace(profile, role, directory=config.BASE, runtime=config.RUN, timeout=40):
    return _request("trace", _trace_args(profile, role), directory, runtime, timeout)


def _request(kind, args, directory, runtime, timeout):
    """Submit a bounded read-only check to the existing privileged controller.

    The web service retains an empty CapabilityBoundingSet and read-only /run.
    Only the data-directory mailbox is writable by the web service.
    """
    token = secrets.token_hex(16)
    request = directory / "route-check-request.json"
    with (directory / ".route-check.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Дождитесь завершения текущей диагностики маршрута.") from None
        config.save(request, {"token": token, "created": time.time(), "kind": kind, "args": args})
        try:
            until = time.monotonic() + timeout
            while time.monotonic() < until:
                reply = config.read(runtime / "route-check-result.json", {})
                if isinstance(reply, dict) and reply.get("token") == token:
                    if "error" in reply:
                        raise ValueError(reply["error"])
                    return reply["result"]
                time.sleep(.15)
            raise ValueError("Контроллер не ответил на диагностику. Проверьте службу udr-vless.")
        finally:
            try:
                if config.read(request, {}).get("token") == token:
                    request.unlink(missing_ok=True)
            except (OSError, ValueError, AttributeError):
                pass


def _run_request(job, directory, runtime):
    args = job.get("args")
    if isinstance(args, dict):
        if job.get("kind") == "trace" and set(args) == {"profile", "role"}:
            return wantrace.trace(**_trace_args(**args), max_hops=TRACE_HOPS, directory=directory)
        if job.get("kind", "domain") == "domain" and set(args) == {"domain", "mac", "source"}:
            return check(directory=directory, runtime=runtime, **args)
    raise ValueError("Неверные параметры диагностики.")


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
                    reply["result"] = _run_request(job, directory, runtime)
                except (ValueError, TypeError):
                    reply["error"] = "Проверьте параметры диагностики и настройки выбранного профиля."
                except (OSError, RuntimeError, subprocess.SubprocessError):
                    reply["error"] = "Диагностика не завершилась. Проверьте состояние контроллера."
                if not stop.is_set():
                    config.save(runtime / "route-check-result.json", reply)
        except (OSError, ValueError, AttributeError, TypeError):
            pass
        stop.wait(.2)
