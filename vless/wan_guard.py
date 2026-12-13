"""Opt-in WAN policy lifecycle. The failover loop never waits for a check or a country list."""
import argparse
import fcntl
import hmac
import ipaddress
import json
import re
import secrets
import time
import threading

from . import config, events, wan_policy as policy
from .wan_filter import Firewall

STATUS = "wan-security-status.json"
_PENDING = ".wan-security-pending.json"
_KEY = secrets.token_bytes(32)
_ERRORS = (ValueError, RuntimeError, OSError, TypeError, KeyError, IndexError, RecursionError)


def _lock(base):
    from . import backup
    return backup._lock(base / ".wan-security.lock", fcntl.LOCK_EX)


def _tag(epoch=None):
    if epoch is None:
        epoch = int(time.time()) // 60
    return hmac.new(_KEY, str(epoch).encode(), "sha256").digest()


def _status(runtime):
    state = config.read(runtime / STATUS, {})
    return state if isinstance(state, dict) else {}


def _log_change(base, old, rows):
    # Store only non-reversible tags in the ephemeral snapshot. No addresses in the event journal.
    keys = sorted(hmac.new(_KEY, (x["kind"] + "/" + x["ip"]).encode(), "sha256").hexdigest()[:16] for x in rows)
    if set(keys) - set(old.get("members", ())):
        events.record("monitor", "security.block", True, directory=base)
    return keys


def _reconcile(base, runtime, item, geo=None):
    fw = Firewall(item["owner"])
    cfg = item["policy"]
    if cfg is None:
        fw.remove()
        (runtime / STATUS).unlink(missing_ok=True)
        return
    wan = policy.interface(base)
    safe = policy.closed(cfg, wan)
    if cfg["countries"] and geo is None:
        geo = policy.load_geo(base, cfg["countries"])
        if not geo:
            raise ValueError("Нет проверенного списка стран для защиты WAN.")
    exemptions = policy.exemptions(base, cfg)
    active = policy.peers(int(time.time()))
    previous = _status(runtime)
    state = fw.sync(wan, cfg, safe, exemptions, active, geo, previous)
    rows = fw.bans(_tag())
    state.update(time=int(time.time()), owner=item["owner"], closed=safe, ok=True,
                 members=_log_change(base, previous, rows), geo_time=geo["time"] if geo else None,
                 geo_count=len(geo["networks"]) if geo else 0)
    config.save(runtime / STATUS, state)


def _recover(base, runtime):
    marker = base / _PENDING
    if not marker.exists():
        return
    # The durable policy is the commit point. If it is absent remove only the
    # interrupted first generation identified by the private marker.
    saved = policy.settings(base)
    owner = config.read(marker)["owner"]
    if saved and saved["owner"] != owner:
        raise ValueError("Привязка прерванной операции WAN изменилась.")
    _reconcile(base, runtime, saved or {"owner": owner, "policy": None})
    marker.unlink()


def _drop_caches(base, keep):
    for path in base.glob("wan-geo-*.json"):
        if (re.fullmatch(r"wan-geo-[a-f0-9]{16}\.json", path.name) and not path.is_symlink()
                and (not keep or path != policy._geo_path(base, keep))):
            path.unlink(missing_ok=True)


def change(base, runtime, requested):
    from . import backup
    cfg = policy.validate(requested) if requested is not None else None
    original = policy.settings(base)
    if cfg and cfg["closed"] and not policy.closed(cfg, policy.interface(base)):
        raise ValueError("Нет подтверждённых закрытых портов. Проверьте предварительный просмотр.")
    countries = cfg["countries"] if cfg else []
    geo = policy.load_geo(base, countries)
    if countries and policy.expired(geo):
        geo = policy.fetch_geo(runtime, countries)
    with backup._lock(base / ".config.lock", fcntl.LOCK_SH), _lock(base):
        _recover(base, runtime)
        if original != policy.settings(base):
            raise ValueError("Правила изменились. Повторите предварительный просмотр.")
        if not cfg and not original:
            return
        owner = original["owner"] if original else secrets.token_hex(6)
        next_item = {"owner": owner, "policy": cfg}
        if geo:
            policy.store_geo(base, geo)
        config.save(base / _PENDING, {"owner": owner})
        try:
            _reconcile(base, runtime, next_item, geo)
            if cfg:
                config.save(base / policy.FILE, next_item)
            else:
                (base / policy.FILE).unlink(missing_ok=True)
        except _ERRORS:
            _recover(base, runtime)
            raise
        (base / _PENDING).unlink(missing_ok=True)
        _drop_caches(base, countries)


def cleanup(base, runtime, *, preserve=False):
    if not ((base / policy.FILE).exists() or (base / _PENDING).exists()):
        return
    if not preserve:
        change(base, runtime, None)
        return
    with _lock(base):
        _recover(base, runtime)
        previous = policy.settings(base)
        if previous:
            _reconcile(base, runtime, {"owner": previous["owner"], "policy": None})


def refresh(base, runtime):
    old = policy.settings(base)
    if not old or not old["policy"] or not old["policy"]["countries"]:
        raise ValueError("Ограничение по странам не включено.")
    geo = policy.fetch_geo(runtime, old["policy"]["countries"])
    with _lock(base):
        if old != policy.settings(base) or (base / _PENDING).exists():
            raise ValueError("Правила изменились. Повторите предварительный просмотр.")
        policy.store_geo(base, geo)
        _reconcile(base, runtime, old, geo)


def tick(base, runtime, cache):
    if not (base / policy.FILE).exists() and not (base / _PENDING).exists():
        cache.clear()
        return False
    with _lock(base):
        _recover(base, runtime)
        item = policy.settings(base)
        if not item or not item["policy"]:
            cache.clear()
            return False
        countries = item["policy"]["countries"]
        geo = None
        if countries:
            path = policy._geo_path(base, countries)
            stamp = (path.name, path.stat().st_mtime_ns) if path.exists() else None
            if stamp is None or stamp != cache.get("stamp"):
                cache.update(stamp=stamp, data=policy.load_geo(base, countries))
            geo = cache.get("data")
            if not geo:
                return True
        _reconcile(base, runtime, item, geo)
        return bool(countries and policy.expired(geo))


def _refresh_later(base, runtime):
    try:
        refresh(base, runtime)
    except _ERRORS:
        events.record("monitor", "security.geo", False, directory=base)
    else:
        events.record("monitor", "security.geo", True, directory=base)


def run(stop, base, runtime):
    cache = {}
    worker = None
    next_geo = 0
    failed = False
    while not stop.is_set():
        try:
            due = tick(base, runtime, cache)
            if due and time.monotonic() >= next_geo and not (worker and worker.is_alive()):
                next_geo = time.monotonic() + 1800
                worker = threading.Thread(target=_refresh_later, args=(base, runtime), daemon=True)
                worker.start()
            if failed:
                events.record("monitor", "security.ensure", True, directory=base)
            failed = False
        except _ERRORS:
            if not failed:
                events.record("monitor", "security.ensure", False, directory=base)
            failed = True
            try:
                config.save(runtime / STATUS, dict(_status(runtime), ok=False))
            except _ERRORS:
                pass
        stop.wait(60)


def _configured(base):
    item = policy.settings(base)
    if not item or not item["policy"]:
        raise ValueError("Защита WAN не включена.")
    return item, Firewall(item["owner"])


def bans(base):
    """The full address is available only in the explicit local CLI listing."""
    with _lock(base):
        _, fw = _configured(base)
        return [{k: v for k, v in row.items() if k != "id"} for row in fw.bans(_tag())]


def summary(base, runtime):
    if (base / _PENDING).exists():
        return {"enabled": None, "pending": True}
    if not (base / policy.FILE).exists():
        return {"enabled": False}
    try:
        item, fw = _configured(base)
        cfg = item["policy"]
        state = _status(runtime)
        recent = (state.get("owner") == item["owner"] and
                  0 <= time.time() - state.get("time", 0) <= 150 and state.get("ok") is True)
        rows = fw.bans(_tag())
        return {"enabled": True, "current": recent, "time": state.get("time"),
                "closed": state.get("closed", []), "skipped": sorted(set(cfg["closed"]) - set(state.get("closed", []))),
                "countries": cfg["countries"], "ports": cfg["ports"], "rate": cfg["rate"], "hours": cfg["hours"],
                "peers": state.get("peers", 0), "allow_count": len(cfg["allow"]), "skip": cfg["skip"],
                "geo_count": state.get("geo_count", 0), "geo_time": state.get("geo_time"),
                "total": len(rows), "bans": [{k: v for k, v in row.items() if k != "ip"} for row in rows[:16]]}
    except _ERRORS:
        return {"enabled": None, "pending": False}


def validate_unban(fields):
    if (not isinstance(fields, dict) or set(fields) != {"id", "confirm"} or fields["confirm"] is not True
            or not isinstance(fields["id"], str) or not re.fullmatch(r"[a-f0-9]{32}", fields["id"])):
        raise ValueError("Выберите временную блокировку и подтвердите снятие.")


def unban(base, *, ip=None, fields=None):
    if fields is not None:
        validate_unban(fields)
    else:
        ip = str(ipaddress.IPv4Address(ip))
    with _lock(base):
        _, fw = _configured(base)
        if (base / _PENDING).exists():
            raise ValueError("Настройки заняты другой операцией. Повторите попытку.")
        epoch = int(time.time()) // 60
        for period in (epoch, epoch - 1):
            matched = []
            for row in fw.bans(_tag(period)):
                if (fields is not None and hmac.compare_digest(fields["id"], row["id"])
                        or fields is None and ip == row["ip"]):
                    matched.append(row)
            if matched:
                for row in matched:
                    fw.release(row["kind"], row["ip"])
                return {"released": len(matched)}
            if fields is None:
                break
        raise ValueError("Блокировка отсутствует или устарела. Обновите список.")


def add_commands(parser):
    parser.add_argument("--json", action="store_true", help="Вывести результат в JSON")
    sub = parser.add_subparsers(dest="action")
    for action in ("status", "preview", "apply", "geo", "bans", "unban", "off"):
        cmd = sub.add_parser(action)
        if action == "status":
            cmd.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        if action in ("apply", "off", "unban", "geo"):
            cmd.add_argument("--confirm", action="store_true", required=True, help="Подтвердить изменение")
        if action == "unban":
            cmd.add_argument("address", help="Один заблокированный IPv4")
        if action in ("preview", "apply"):
            cmd.add_argument("--allow", default="", help="Доверенные IP и сети через запятую")
            cmd.add_argument("--closed-ports", default="", help="Заведомо закрытые TCP-порты через запятую")
            cmd.add_argument("--geo-ports", default="", help="Внешние TCP/UDP порты ограничения по странам")
            cmd.add_argument("--countries", default="", help="Разрешённые страны через запятую")
            cmd.add_argument("--skip-ports", default="25,80", help="Исключения из подсчёта частоты")
            cmd.add_argument("--rate", type=int, default=0, help="Порог TCP SYN к DNAT за 60 секунд, 2–20 или 0")
            cmd.add_argument("--hours", type=int, default=1, help="Блокировка от 1 до 24 часов")


def cli(args, base, runtime):
    from . import security
    action = args.action or "status"
    if action == "status":
        report = security.inspect(base)
        view = summary(base, runtime)
        if not args.json:
            print("\n".join(security.lines(report)))
            enabled = {True: "включена", False: "выключена", None: "нет подтверждения"}[view["enabled"]]
            print("Дополнительная защита WAN · " + enabled)
            if view.get("enabled"):
                print("Активных блокировок ·", view["total"], "· применено", view["current"])
            return
        result = dict(report, protection=view)
    elif action == "preview":
        result = policy.preview(base, policy.parse(args))
    elif action == "bans":
        result = bans(base)
    elif action == "unban":
        result = unban(base, ip=args.address)
    else:
        if action == "geo":
            refresh(base, runtime)
        else:
            change(base, runtime, policy.parse(args) if action == "apply" else None)
        result = summary(base, runtime)
    print(json.dumps(result, ensure_ascii=False, indent=2))
