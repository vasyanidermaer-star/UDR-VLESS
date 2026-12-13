"""Checked, profile-scoped browser transfers. No router identities or raw files."""
import fcntl
import hashlib
import hmac
import json
import secrets
import shutil
import time

from . import chain, config, dnswire, links, maintenance, pbr, profiles, routeconfig, versions

LIMIT = 512 * 1024
PROFILE = "UDR-VLESS-profile-1"
POLICY = "UDR-VLESS-policy-1"
PATHS = ("/api/transfer/export", "/api/transfer/preview", "/api/transfer/apply")
INVALID = "Проверьте тип файла и выбранный раздел настроек."
STALE = "Файл, профиль или сеанс изменился. Повторите проверку перед импортом."


def _digest(data):
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    return hashlib.sha256(raw).digest()


def _current(base, target):
    if target not in ("policy", *chain.SLOTS):
        raise ValueError(INVALID)
    cfg = (config.read(base / "config.json", {}) if target in ("primary", "policy")
           else profiles.read_registry(base).get(target))
    if not cfg or not cfg.get("rail"):
        raise ValueError("Сначала настройте профиль PBR.")
    pbr._validate(cfg)
    return cfg


def _quality(cfg):
    return dict(config.checks(cfg), preferred=config.preference(cfg), loss_limit_pct=config.loss_limit(cfg),
                latency_limit_ms=config.latency_limit(cfg))


def export(base, target):
    entry = _current(base, target)
    if target == "policy":
        return dict(format=POLICY, dns=dnswire.normalize(entry.get("dns")),
                    routing=routeconfig.normalize(entry.get("routing")))
    if not config.configured(entry):
        raise ValueError("Сначала настройте VLESS в выбранном профиле.")
    channels = [dict(link=entry[role], mtu=config.mtu_for(entry, role)) for role in config.base_roles(entry)]
    channels.extend(dict(link=row["link"], mtu=row["mtu"]) for row in chain.items(entry))
    return dict(format=PROFILE, channels=channels, quality=_quality(entry))


def _policy(bundle, old):
    if (set(bundle) != {"format", "dns", "routing"} or bundle["format"] != POLICY
            or not isinstance(bundle["dns"], dict) or set(bundle["dns"]) != set(dnswire.DEFAULT)
            or not isinstance(bundle["routing"], dict) or set(bundle["routing"]) != set(routeconfig.DEFAULT)):
        raise ValueError(INVALID)
    dns = dnswire.normalize(bundle["dns"])
    routing = routeconfig.normalize(bundle["routing"])
    routes = routeconfig.enabled(routing)
    if (routes or dns["router"] or dns["intercept"] or dns["block_dot"]) and not config.configured(old):
        raise ValueError("Сначала настройте VLESS в выбранном профиле.")
    if (dns["cloud"] or routes) and not shutil.which("ipset"):
        raise ValueError("Для маршрутизации нужен ipset на UDR.")
    return dict(old, dns=dns, routing=routing)


def _profile(bundle, old, target, base, pinned=None):
    if (set(bundle) != {"format", "channels", "quality"} or bundle["format"] != PROFILE
            or not isinstance(bundle["channels"], list) or not 1 <= len(bundle["channels"]) <= len(chain.ROLES)
            or not isinstance(bundle["quality"], dict) or set(bundle["quality"]) != set(_quality({}))):
        raise ValueError(INVALID)
    channels = bundle["channels"]
    rows = []
    for row in channels:
        if (not isinstance(row, dict) or set(row) != {"link", "mtu"} or
                not isinstance(row["link"], str) or not 1 <= len(row["link"]) <= 8192):
            raise ValueError(INVALID)
        config.integer(row["mtu"], 1280, 1500, "MTU")
        rows.append(links.parse_vless(row["link"]))
    entry = dict(old, main=channels[0]["link"], mtu_main=channels[0]["mtu"], **bundle["quality"])
    for key in ("standbys", "single", "mtu_backup", "follow"):
        entry.pop(key, None)
    if len(channels) == 1:
        entry.update(single=True, backup="")
    else:
        entry.update(backup=channels[1]["link"], mtu_backup=channels[1]["mtu"])
    _quality(entry)
    ips = [config.resolve(row["host"]) for row in rows] if pinned is None else list(pinned)
    if len(ips) != len(rows) or not chain.safe(ips):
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
    return dict(dns=dns["mode"], router=dns["router"], intercept=dns["intercept"], block_dot=dns["block_dot"],
                cloud=dns["cloud"], mode=routing["mode"], scope=routing["native_scope"],
                countries=routing["countries"], router_pbr=routing["router_pbr"], list_path=routing["list_path"],
                counts={k: len(routing[k].splitlines()) for k in ("direct_domains", "direct_subnets",
                        "tunnel_domains", "tunnel_subnets", "devices", "extra_subnets")})


class Reviews:
    """The panel serializes operations. Keep only expiring digests and checked IPs."""
    def __init__(self):
        self.items = {}

    def preview(self, base, session, target, bundle):
        old = _current(base, target)
        if not isinstance(bundle, dict):
            raise ValueError(INVALID)
        if target == "policy":
            details = _public_policy(_policy(bundle, old))
            ips = None
        else:
            entry, channels = _profile(bundle, old, target, base)
            ips = chain.addresses(entry)
            details = dict(channels=channels, quality=_quality(entry),
                           previous=len(chain.addresses(old)), following=bool(old.get("follow")))
        ticket = secrets.token_hex(24)
        digest = _digest([session, ticket, target, bundle, old])
        now = time.monotonic()
        self.items = {k: v for k, v in self.items.items() if v[0] > now}
        key = _digest(session)
        self.items.pop(key, None)
        while len(self.items) >= 16:
            del self.items[next(iter(self.items))]
        self.items[key] = (now + 300, digest, ips)
        return dict(ticket=ticket, target=target, rail=old["rail"], **details)

    def apply(self, base, session, target, bundle, ticket, confirm):
        item = self.items.pop(_digest(session), None)
        old = _current(base, target)
        if (not item or confirm is not True or not isinstance(ticket, str) or len(ticket) != 48
                or item[0] <= time.monotonic() or not hmac.compare_digest(
                    item[1], _digest([session, ticket, target, bundle, old]))):
            raise ValueError(STALE)
        if maintenance.pending(base):
            raise ValueError("Проверьте незавершённое обслуживание VPS.")
        if target == "policy":
            updated = _policy(bundle, old)
            with (base / ".config.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if old != _current(base, target):
                    raise ValueError(STALE)
                if config.policy_etag(updated) == config.policy_etag(old):
                    return False
                config.save(base / "config.json", updated)
                return True
        updated, _ = _profile(bundle, old, target, base, pinned=item[2])
        return versions.replace(base, target, old, updated, ips=updated["ips"], initial=True)
