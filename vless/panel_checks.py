"""One-shot local checks. This interface cannot change the active route or send a packet."""
import ipaddress

from . import chain, config, host_audit, inspection, pbr, reports, return_routes, routeconfig, routing, selftest, support

CHECKS = ("quick", "audit", "guard-check", "self-check", "subnets-check")


def guard(base, runtime):
    rows = {}
    report = selftest.report(base, runtime)
    for slot in chain.SLOTS:
        view = report["profiles"].get(slot, {})
        if not view.get("enabled"):
            continue
        tests = {key: view.get(key) is True for key in ("binding", "blackhole")}
        tests.update(selftest.blocked_direct(view))
        tests["route"] = bool(view.get("monitor") and view.get("selected_route") and view.get("effective_route"))
        tests["duplicates"] = not any(view.get("duplicates", {}).values())
        rows[slot] = dict(checks=tests, channels={})
        if view.get("native_mode") in ("ipv4", "ipv6", "both"):
            rows[slot]["native_mode"] = view["native_mode"]
    return dict(ok=bool(rows) and all(all(row["checks"].values()) for row in rows.values()),
                checks={"configuration": bool(rows)}, profiles=rows)


def origin(base, runtime):
    from . import router_reconnect
    mode, path = router_reconnect._path(base, runtime)
    if mode == "off":
        return {}
    if not path:
        return {"router_rules": False}
    _, _, matches, _, masks, eligible, *_ = path
    return dict(router_rules=bool(matches), router_paths=bool(masks) and set(masks.values()) <= set(eligible))


def subnets(base, runtime):
    cfg = config.read(base / "config.json")
    policy = routeconfig.normalize(cfg.get("routing"))
    if not routeconfig.configured_vpns(policy):
        return {}
    wanted = {}
    _, _, _, missing = routing.local_routes(cfg, policy, returns=wanted)
    checks = dict(vpn_subnets=reports.vpn_check(base, runtime).get("vpn_subnets") is True,
                  connected=not missing)
    if wanted:
        binding = pbr._validate(cfg)
        routes = return_routes._snapshot(binding["table"])
        def valid(cidr, device):
            net = ipaddress.IPv4Network(cidr)
            matches = [(n, row) for n, row in routes if n.subnet_of(net)]
            return (any(n == net for n, _ in matches) and
                    all(return_routes._direct(row, device) for _, row in matches))
        checks["return_routes"] = (pbr.detect(binding["rail"]) == binding
                                   and all(valid(cidr, device) for cidr, device in wanted.items()))
    return checks


def run(action, base, runtime):
    if action == "quick":
        return inspection.panel_report(full=False)
    if action == "audit":
        return support._audit(host_audit.inspect(base, runtime))
    if action == "guard-check":
        return guard(base, runtime)
    name, check = {"self-check": ("router_rules", origin), "subnets-check": ("vpn_subnets", subnets)}[action]
    try:
        values = check(base, runtime)
    except (OSError, ValueError, RuntimeError, TypeError, KeyError, RecursionError):
        values = {name: False}
    return dict(ok=all(values.values()), checks=values, profiles={}, disabled=not values)
