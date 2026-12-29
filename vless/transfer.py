"""Checked, profile-scoped browser transfers. No router identities or raw files."""
import fcntl
import hashlib
import hmac
import json
import secrets
import shutil
import time

from . import chain, config, display, dnswire, links, maintenance, pbr, profiles, routeconfig, settings_json, versions, wan_policy

LIMIT = 512 * 1024
PROFILE = "UDR-VLESS-profile-1"
POLICY = "UDR-VLESS-policy-1"
SETTINGS = "UDR-VLESS-settings-1"
PATHS = ("/api/transfer/export", "/api/transfer/preview", "/api/transfer/apply")
INVALID = "Проверьте тип файла и выбранный раздел настроек."
STALE = "Файл, профиль или сеанс изменился. Повторите проверку перед импортом."


def _digest(data):
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    return hashlib.sha256(raw).digest()


def _current(base, target):
    if target not in ("settings", "policy", *chain.SLOTS):
        raise ValueError(INVALID)
    cfg = (config.read(base / "config.json", {}) if target in ("primary", "policy", "settings")
           else profiles.read_registry(base).get(target))
    if not cfg or not cfg.get("rail"):
        raise ValueError("Сначала настройте профиль PBR.")
    pbr._validate(cfg)
    if "shared" in cfg:
        raise ValueError("Общие каналы настраиваются в основном профиле.")
    return cfg


def _quality(cfg):
    return dict(config.checks(cfg), preferred=config.preference(cfg), loss_limit_pct=config.loss_limit(cfg),
                latency_limit_ms=config.latency_limit(cfg))


def services(values):
    """Portable choices only. Never copy a listener, network ACL, accounting key or WAN consent."""
    if (not isinstance(values, dict) or set(values) != {"traffic", "metrics_port", "metrics_compat", "emergency_wan"}
            or not all(type(values[key]) is bool for key in ("traffic", "metrics_compat", "emergency_wan"))
            or type(values["metrics_port"]) is not int
            or values["metrics_port"] != 0 and not 1024 <= values["metrics_port"] <= 65535):
        raise ValueError(INVALID)
    return dict(values)


def export(base, target):
    entry = _current(base, target)
    if target == "settings":
        from . import accounting, exporter, guard_policy, wan
        policy = routeconfig.normalize(entry.get("routing"))
        # Feed URLs can contain unstructured credentials even in a path.
        policy.pop("list_urls")
        policy.pop("assignments", None)  # may include private list URLs and local tunnel IDs
        metrics = exporter.settings(base)
        choices = dict(traffic=bool((accounting.settings(base) or {}).get("enabled")),
                       metrics_port=metrics.get("port", 0), metrics_compat=metrics["compat"],
                       emergency_wan=config.configured(entry) and wan.records(base).get("primary") == wan.signature(entry))
        binding = wan.signature(entry) if config.configured(entry) else None
        mode = guard_policy.permitted(guard_policy.records(base).get("primary"), binding, entry)
        return dict(format=SETTINGS, dns=dnswire.stored(entry.get("dns")), routing=policy,
                    quality=_quality(entry), display=display.normalize(entry.get("display", {})),
                    services=choices,
                    forwarding=dict(mode=mode, ipv6=entry.get("ipv6", "block")),
                    wan_draft=(wan_policy.settings(base) or {}).get("policy"))
    if target == "policy":
        return dict(format=POLICY, dns=dnswire.stored(entry.get("dns")),
                    routing=routeconfig.normalize(entry.get("routing")))
    if not config.configured(entry):
        raise ValueError("Сначала настройте VLESS в выбранном профиле.")
    channels = [dict(link=entry[role], mtu=config.mtu_for(entry, role)) for role in config.base_roles(entry)]
    channels.extend(dict(link=row["link"], mtu=row["mtu"]) for row in chain.items(entry))
    return dict(format=PROFILE, channels=channels, quality=_quality(entry),
                **({"same_ip": True} if entry.get("same_ip") else {}))


def _policy(bundle, old):
    if (set(bundle) != {"format", "dns", "routing"} or bundle["format"] != POLICY
            or not isinstance(bundle["dns"], dict)
            or not (set(dnswire.DEFAULT) - {"mac_exempt", "doh_backoff"} <= set(bundle["dns"]) <= set(dnswire.DEFAULT))
            or not isinstance(bundle["routing"], dict) or set(bundle["routing"]) - {"assignments"} != set(routeconfig.DEFAULT)):
        raise ValueError(INVALID)
    dns = dnswire.stored(bundle["dns"])
    routing = routeconfig.normalize(bundle["routing"])
    routes = routeconfig.enabled(routing)
    if (routes or dns["router"] or dns["cloud"] or dns["intercept"] or dns["block_dot"]) and not config.configured(old):
        raise ValueError("Сначала настройте VLESS в выбранном профиле.")
    if (dns["cloud"] or routes) and not shutil.which("ipset"):
        raise ValueError("Для маршрутизации нужен ipset на UDR.")
    return dict(old, dns=dns, routing=routing)


def _settings(bundle, old, review=None, *, include_sources=False):
    from . import guard_policy
    sources = routeconfig.normalize(old.get("routing"))["list_urls"]
    if bundle.get("format") in settings_json.FORMATS:
        original = bundle
        bundle, detail = settings_json.convert(bundle, old, _quality(old), SETTINGS, include_sources=include_sources)
        if include_sources:
            urls = routeconfig.words(original["settings"]["LIST_URLS"], 8)
            sources = "\n".join(routeconfig.source_url(url) for url in urls)
            detail["source_count"] = len(urls)
        if review is not None:
            review["imported"] = detail
    elif include_sources:
        raise ValueError(INVALID)
    if (set(bundle) - {"services", "forwarding"} != {"format","dns","routing","quality","display","wan_draft"}
            or bundle["format"] != SETTINGS or not isinstance(bundle["routing"], dict)
            or set(bundle["routing"]) != set(routeconfig.DEFAULT) - {"list_urls"}
            or not isinstance(bundle["quality"], dict) or set(bundle["quality"]) != set(_quality({}))):
        raise ValueError(INVALID)
    routing = dict(bundle["routing"], list_urls=sources)
    if saved := (old.get("routing") or {}).get("assignments"):
        routing["assignments"] = saved
    updated = _policy(dict(format=POLICY, dns=bundle["dns"], routing=routing), old)
    updated.update(_quality(dict(old, **bundle["quality"])))
    updated["display"] = display.normalize(bundle["display"])
    if "forwarding" in bundle:
        updated["forwarding_draft"] = guard_policy.draft(bundle["forwarding"])
    if "services" in bundle:
        updated["service_draft"] = services(bundle["services"])
    else:
        updated.pop("service_draft", None)
    if bundle["wan_draft"] is None:
        updated.pop("wan_draft", None)
    else:
        updated["wan_draft"] = wan_policy.validate(bundle["wan_draft"])
    return updated


def _profile(bundle, old, target, base, pinned=None):
    if (set(bundle) - {"same_ip"} != {"format", "channels", "quality"} or bundle["format"] != PROFILE
            or "same_ip" in bundle and bundle["same_ip"] is not True
            or not isinstance(bundle["channels"], list) or not 1 <= len(bundle["channels"]) <= len(chain.ROLES)
            or not isinstance(bundle["quality"], dict) or set(bundle["quality"]) not in
            (set(_quality({})), set(_quality({})) - config.ADVANCED_CHECKS.keys())):
        raise ValueError(INVALID)
    channels = bundle["channels"]
    rows = []
    for row in channels:
        if (not isinstance(row, dict) or set(row) != {"link", "mtu"} or
                not isinstance(row["link"], str) or not 1 <= len(row["link"]) <= 8192):
            raise ValueError(INVALID)
        config.integer(row["mtu"], 1280, 1500, "MTU")
        rows.append(links.parse_channel(row["link"]))
    entry = dict(old, main=channels[0]["link"], mtu_main=channels[0]["mtu"], **bundle["quality"])
    for key in ("standbys", "single", "same_ip", "mtu_backup", "follow"):
        entry.pop(key, None)
    if len(channels) == 1:
        entry.update(single=True, backup="")
    else:
        entry.update(backup=channels[1]["link"], mtu_backup=channels[1]["mtu"])
    if bundle.get("same_ip"):
        config.select_address_mode(entry, True, True)
        config.settings(entry)
    _quality(entry)
    ips = [config.resolve(row["host"]) for row in rows] if pinned is None else list(pinned)
    if len(ips) != len(rows) or not chain.safe(ips, same_ip=entry.get("same_ip")):
        raise ValueError("Для всех каналов профиля нужны разные IPv4 вне диапазона служебных интерфейсов.")
    entry["ips"] = ips[:2]
    if len(ips) > 2:
        entry["standbys"] = [dict(row, ip=ip) for row, ip in zip(channels[2:], ips[2:])]
    if pinned is None:
        chain.check(base, target, entry)
    return entry, [{"host": row["host"], "port": row["port"], "type": row["type"],
                    "security": row["security"], "mtu": channel["mtu"]}
                   for row, channel in zip(rows, channels)]


def _public_policy(entry):
    dns, routing = entry["dns"], entry["routing"]
    counts = {k: len(routing[k].splitlines()) for k in ("direct_domains", "direct_subnets",
              "tunnel_domains", "tunnel_subnets", "devices")}
    counts["extra_subnets"] = len(routeconfig.configured_vpns(routing))
    return dict(dns=dns["mode"], router=dns["router"], intercept=dns["intercept"], block_dot=dns["block_dot"],
                cloud=dns["cloud"], mac_exempt=dns.get("mac_exempt", False), doh_backoff=dns.get("doh_backoff", False),
                mode=routing["mode"], scope=routing["native_scope"],
                countries=routing["countries"], router_pbr=routing["router_pbr"], list_path=routing["list_path"],
                counts=counts)


class Reviews:
    """The panel serializes operations. Keep only expiring digests and checked IPs."""
    def __init__(self):
        self.items = {}

    def preview(self, base, session, target, bundle, *, include_sources=False):
        old = _current(base, target)
        if not isinstance(bundle, dict) or type(include_sources) is not bool or include_sources and target != "settings":
            raise ValueError(INVALID)
        if target == "settings":
            extra = {}
            new = _settings(bundle, old, extra, include_sources=include_sources)
            profiles.require_available_role(base, config.preference(new))
            details = dict(_public_policy(new), display_count=len(new["display"]), quality=_quality(new),
                           forwarding=new.get("forwarding_draft"), wan_draft="wan_draft" in new,
                           services=new.get("service_draft"), **extra)
            ips = None
        elif target == "policy":
            details = _public_policy(_policy(bundle, old))
            ips = None
        else:
            entry, channels = _profile(bundle, old, target, base)
            if target == "primary":
                profiles.require_available_role(base, config.preference(entry))
            ips = chain.addresses(entry)
            details = dict(channels=channels, quality=_quality(entry), same_ip=entry.get("same_ip", False),
                           previous=len(chain.addresses(old)), following=bool(old.get("follow")))
        ticket = secrets.token_hex(24)
        digest = _digest([session, ticket, target, bundle, old, include_sources])
        now = time.monotonic()
        self.items = {k: v for k, v in self.items.items() if v[0] > now}
        key = _digest(session)
        self.items.pop(key, None)
        while len(self.items) >= 16:
            del self.items[next(iter(self.items))]
        self.items[key] = (now + 300, digest, ips)
        return dict(ticket=ticket, target=target, rail=old["rail"], **details)

    def apply(self, base, session, target, bundle, ticket, confirm, *, include_sources=False):
        item = self.items.pop(_digest(session), None)
        old = _current(base, target)
        if (not item or confirm is not True or not isinstance(ticket, str) or len(ticket) != 48
                or item[0] <= time.monotonic() or not hmac.compare_digest(
                    item[1], _digest([session, ticket, target, bundle, old, include_sources]))):
            raise ValueError(STALE)
        if maintenance.pending(base):
            raise ValueError("Проверьте незавершённое обслуживание VPS.")
        if target in ("policy", "settings"):
            updated = (_settings(bundle, old, include_sources=include_sources)
                       if target == "settings" else _policy(bundle, old))
            with (base / ".config.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if old != _current(base, target):
                    raise ValueError(STALE)
                if updated == old or target == "policy" and config.policy_etag(updated) == config.policy_etag(old):
                    return False
                routeconfig.validate_exits(updated["routing"], old.get("routing"), base)
                if target == "settings":
                    # Reservations are stored in the separate profile registry
                    # and can change between preview and the locked write.
                    profiles.require_available_role(base, config.preference(updated))
                    versions.remember(base, "primary", old, updated)
                config.save(base / "config.json", updated)
                return True
        updated, _ = _profile(bundle, old, target, base, pinned=item[2])
        return versions.replace(base, target, old, updated, ips=updated["ips"], initial=True)
