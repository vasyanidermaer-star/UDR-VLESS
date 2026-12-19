"""Translate public settings to the existing, reviewed settings transaction."""
import re

from . import chain, config, display, dnswire, routeconfig, wan_policy

AMNEZIA = "udr-amnezia-settings"
PUBLIC = "udr-vless-public-settings"
FORMATS = (AMNEZIA, PUBLIC)
INVALID = "Проверьте поля общего файла JSON и допустимые значения на этом UDR."
CHECK_KEYS = dict(RECOVER_SEC="recover", MIN_DWELL="min_dwell", CHECK_RX_MIN="check_rx_min",
                  CHECK_MAX_AGE="check_max_age", RECHECK_AFTER="retry_after", RECHECK_SLOW="retry_every",
                  RECHECK_MAX="retry_late_every", QUALITY_LOSS="network_loss", QUALITY_RTT="network_ms")
DNS_FLAGS = dict(DNS_INTERCEPT="intercept", DNS_BLOCK_DOT="block_dot", DNS_ALL_TUNNEL="router", UI_FIX="cloud")
ROUTES = dict(EXTRA_SUBNETS="extra_subnets", EXTRA_SUBNETS_MODE="extra_mode", TUN_DOMAINS="tunnel_domains",
              TUN_CLIENTS="tunnel_clients", DIRECT_DOMAINS="direct_domains", DIRECT_SUBNETS="direct_subnets",
              GEO_COUNTRIES="countries")
SERVICE = {"TRAFFIC_ACCT", "FAILOVER_WAN", "METRICS_PORT"}
SECURITY = {"SEC_PROTECT", "SEC_GEO_ALLOW", "SEC_GEO_PORTS", "SEC_GEO_TUNNELS", "SEC_TRAP", "SEC_TRAP_PORTS",
            "SEC_RATE", "SEC_RATE_SKIP", "SEC_BAN_HOURS", "SEC_RATE_BAN_HOURS", "SEC_ALLOW_IPS"}
FORWARDING = {"LEAK_GUARD", "LEAK_V6"}
LOCAL = {"AUTO_TUNE", "AUTO_TUNE_RECOVERY", "LIST_URLS"}
COMMON = {*CHECK_KEYS, *DNS_FLAGS, "QUALITY", "LISTS_MODE", "EXTRA_SUBNETS_MODE", "GEO_COUNTRIES"}
SUPPORTED = COMMON | SERVICE | SECURITY | FORWARDING | LOCAL | set(ROUTES) | {"CLIENT_ROUTES", "DNS_CLIENTS", "UI_DOMAINS", "UI_DNS"}


def _number(value):
    if not re.fullmatch(r"[0-9]{1,10}", value):
        raise ValueError(INVALID)
    return int(value)


def _yes(value):
    if value not in ("yes", "no"):
        raise ValueError(INVALID)
    return value == "yes"


def _security(fields):
    def ports(key):
        return [_number(v) for v in fields[key].split()]
    return wan_policy.validate(dict(
        closed=ports("SEC_TRAP_PORTS") if _yes(fields["SEC_TRAP"]) else [],
        ports=ports("SEC_GEO_PORTS"), countries=fields["SEC_GEO_ALLOW"].lower().split(),
        geo_tunnels=_yes(fields["SEC_GEO_TUNNELS"]), allow=fields["SEC_ALLOW_IPS"].split(),
        rate=_number(fields["SEC_RATE"]), skip=ports("SEC_RATE_SKIP"),
        closed_hours=_number(fields["SEC_BAN_HOURS"]), rate_hours=_number(fields["SEC_RATE_BAN_HOURS"])))


def _devices(value):
    rows = value.lower().split()
    if any(row.count(",") != 1 for row in rows):
        raise ValueError(INVALID)
    text = "\n".join(rows)
    devices = routeconfig.device_map(text)
    if len(devices) != len(rows) or any(int(m[:2], 16) & 1 or m == "00:00:00:00:00:00" for m in devices):
        raise ValueError(INVALID)
    return text


def _labels(old, labels, donor):
    names = display.normalize(old.get("display", {}))
    primary = names.setdefault("primary", {})
    channels = primary.setdefault("channels", {})
    mapped = {}
    for key, name in labels.items():
        role = {"awgmain": "main", "awgbackup": "backup"}.get(key, key) if donor else key
        if role in chain.ROLES:
            if role in mapped.values():
                raise ValueError(INVALID)
            mapped[key] = role
            channels[role] = display.label(name)
    return display.normalize(names), mapped


def _dns(dns, fields, skipped):
    for source, field in DNS_FLAGS.items():
        if source in fields:
            dns[field] = _yes(fields[source])
    for source, field in (("UI_DOMAINS", "cloud_domains"), ("DNS_CLIENTS", "clients")):
        if source in fields:
            dns[field] = fields[source]
    if "UI_DNS" in fields and fields["UI_DNS"] != dns["cloud_ip"]:
        # A plain IP cannot establish a new TLS identity. Only reuse a known local pair.
        address = dnswire.ipv4(fields["UI_DNS"])
        pairs = {d[key]: d[key + "_host"] for d in (dnswire.DEFAULT, dns) for key in ("primary", "secondary")}
        if address in pairs:
            dns.update(cloud_ip=address, cloud_host=pairs[address])
        else:
            skipped.add("UI_DNS")


def _forwarding(fields):
    v6 = fields["LEAK_V6"]
    if v6 not in ("off", "block", "route"):
        raise ValueError(INVALID)
    ipv4 = not _yes(fields["LEAK_GUARD"])
    mode = ("both" if ipv4 else "ipv6") if v6 == "off" else ("ipv4" if ipv4 else "strict")
    return dict(mode=mode, ipv6="route" if v6 == "route" else "block")


def convert(bundle, old, quality, native_format, *, include_sources=False):
    """Pure conversion, repeated before committing the exact same reviewed inputs."""
    donor = bundle["format"] == AMNEZIA
    fields, labels = bundle.get("settings"), bundle.get("labels", {})
    if (set(bundle) - {"format", "settings", "labels", "note", "version", "time"}
            or not isinstance(fields, dict) or set(fields) - (SUPPORTED if donor else COMMON)
            or not isinstance(labels, dict) or len(labels) > 64 or not fields and not labels
            or any(not isinstance(value, str) or len(value) > 32768 for value in fields.values())
            or any(not isinstance(value, str) for value in labels.values())):
        raise ValueError(INVALID)
    skipped = LOCAL.intersection(fields)
    if include_sources:
        if not donor or not fields.get("LIST_URLS", "").strip() or "," in fields["LIST_URLS"]:
            raise ValueError(INVALID)
        skipped.remove("LIST_URLS")
    names, mapped = _labels(old, labels, donor)
    dns = dnswire.normalize(old.get("dns"))
    _dns(dns, fields, skipped)
    routing = routeconfig.normalize(old.get("routing"))
    routing.pop("list_urls")
    routing.pop("assignments", None)
    routing.update({name: fields[k] for k, name in ROUTES.items() if k in fields})
    if "CLIENT_ROUTES" in fields:
        routing["devices"] = _devices(fields["CLIENT_ROUTES"])
    if "LISTS_MODE" in fields:
        mode = fields["LISTS_MODE"]
        if donor and mode not in ("off", "blocked", "geoip"):
            raise ValueError(INVALID)
        routing["mode"] = "all" if mode == "off" else mode
    if "QUALITY" in fields:
        if _yes(fields["QUALITY"]):
            if donor or not quality["network_interval"]:
                for key in ("network_interval", "network_samples", "network_bad", "check_target"):
                    quality[key] = config.COMPAT_CHECKS[key]
        else:
            quality["network_interval"] = 0
    if donor and "RECHECK_MAX" in fields:
        quality["retry_late_after"] = 600
    quality.update({key: _number(fields[k]) for k, key in CHECK_KEYS.items() if k in fields})
    native = dict(format=native_format, dns=dns, routing=routing, quality=quality, display=names,
                  wan_draft=old.get("wan_draft"))
    if FORWARDING <= fields.keys():
        native["forwarding"] = _forwarding(fields)
    else:
        skipped.update(FORWARDING.intersection(fields))
        if "forwarding_draft" in old:
            native["forwarding"] = old["forwarding_draft"]
    ingress = None
    if SECURITY <= fields.keys():
        enabled = _yes(fields["SEC_PROTECT"])
        try:
            native["wan_draft"] = _security(fields)
            ingress = enabled
        except ValueError:
            if enabled:
                raise
            # A disabled guard may have no ports or active thresholds at all.
            skipped.update(SECURITY)
    else:
        skipped.update(SECURITY.intersection(fields))
    if SERVICE <= fields.keys():
        native["services"] = dict(traffic=_yes(fields["TRAFFIC_ACCT"]), emergency_wan=_yes(fields["FAILOVER_WAN"]),
                                  metrics_port=_number(fields["METRICS_PORT"] or "0"), metrics_compat=True)
    else:
        skipped.update(SERVICE.intersection(fields))
        if "service_draft" in old:
            native["services"] = old["service_draft"]
    if len(fields) == len(skipped) and not mapped:
        raise ValueError(INVALID)
    info = dict(source=bundle["format"], keys=sorted(set(fields) - skipped), skipped=sorted(skipped),
                labels=mapped, other_labels=len(labels) - len(mapped))
    if ingress is not None:
        info["inbound_enabled"] = ingress
    return native, info
