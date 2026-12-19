"""Opt-in notifications. Persist small, target-bound jobs, never credentials in the queue."""
from contextlib import contextmanager, nullcontext
import calendar
import fcntl
import hashlib
import re
import secrets
import time

from . import chain, config, delivery, events, integrations, notification_target, reports

FILE = "notifications.json"
QUEUE = "notification-queue.json"
KINDS = ("telegram", "ntfy", "webhook")
MAX_JOBS = 150
MAX_AGE = 7 * 86400
COMMON = {"wan", "daily", "weekly"}
TIMING = {"at", "clock"}
CHAT = re.compile(r"-?[1-9][0-9]{0,17}")
PARAMS = {"telegram": {"token", "chat"}, "ntfy": {"url", "token"}, "webhook": {"url", "header", "value"}}
TAG = re.compile("[0-9a-f]{24}")
ALERTS = {"cpu_pct": "Высокая загрузка CPU", "memory_pct": "Мало оперативной памяти",
          "temperature_c": "Высокая температура UDR", "conntrack_pct": "Мало свободных записей conntrack",
          "space": "Свободно менее 512 МиБ на /data", "forecast": "Место на /data может закончиться за 14 дней",
          "lan_tso": "TSO IPv4 на проводном порту снова включён. Если VLESS замедлился, проверьте настройки LAN.",
          "workers": "Нет свежих данных по одному из включённых профилей VLESS",
          "vpn_subnets": "Маршрут выбранной VPN-подсети не подтверждён. Проверьте раздел «Маршрутизация».",
          "clock": "Часы не синхронизированы", "udr-vless": "Служба маршрутизации не активна",
          "udr-vless-web": "Панель не активна", "oom": "В журнале ядра есть OOM",
          "io": "В журнале ядра есть ошибки ввода-вывода", "stale": "Устарели показатели UDR"}


def timing(at, clock):
    if (not isinstance(at, str) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", at)
            or clock not in ("utc", "router")):
        raise ValueError("Укажите время ЧЧ:ММ и часы роутера или UTC.")
    return dict(at=at, clock=clock)


def validate(kind, fields):
    if (kind not in KINDS or not isinstance(fields, dict)
            or set(fields) - ({"recipients"} if kind == "telegram" else {"lan_ip", "lan_http", "lan_spki"}) not in
            (COMMON | PARAMS[kind], COMMON | PARAMS[kind] | TIMING)
            or any(type(fields[k]) is not bool for k in COMMON)
            or any(not isinstance(fields[k], str) for k in PARAMS[kind])):
        raise ValueError("Проверьте параметры уведомлений.")
    if "at" in fields:
        timing(fields["at"], fields["clock"])
    if kind == "telegram":
        if (not re.fullmatch(r"[0-9]{5,16}:[a-zA-Z0-9_-]{30,100}", fields["token"])
                or not CHAT.fullmatch(fields["chat"])):
            raise ValueError("Проверьте токен Telegram и числовой ID чата.")
        extra = fields.get("recipients", [])
        if (not isinstance(extra, list) or len(extra) > 9
                or any(not isinstance(chat,str) or not CHAT.fullmatch(chat) for chat in extra)
                or len(set([fields["chat"], *extra])) != len(extra) + 1):
            raise ValueError("Допустимы до девяти дополнительных ID чатов без повторов.")
    else:
        if "lan_ip" in fields and (not isinstance(fields["lan_ip"], str) or fields["wan"]):
            raise ValueError("Для локального получателя отключите резервную отправку через WAN и укажите IPv4.")
        if "lan_http" in fields and (fields["lan_http"] is not True
                                     or any(fields.get(k) for k in ("value", "token", "header"))):
            raise ValueError(notification_target.BAD_HTTP)
        if "lan_spki" in fields and not fields["lan_spki"]:
            raise ValueError(notification_target.BAD_PIN)
        notification_target.endpoint(fields["url"], fields.get("lan_ip"), lan_http=fields.get("lan_http", False),
                                     lan_spki=fields.get("lan_spki"))
        if kind == "ntfy":
            if fields["token"] and not re.fullmatch(r"[a-zA-Z0-9\-_.~+/=]{1,512}", fields["token"]):
                raise ValueError("Неверный формат токена ntfy.")
        elif fields["header"] or fields["value"]:
            if (not re.fullmatch(r"Authorization|X-[a-zA-Z0-9-]{1,46}", fields["header"], re.I)
                    or not re.fullmatch(r"[ -~]{1,512}", fields["value"])):
                raise ValueError("Вебхук допускает заголовок Authorization или X-… и непустое значение.")
    return fields


def settings(base=config.BASE):
    rows = config.read(base / FILE, {})
    if not isinstance(rows, dict) or len(rows) > len(KINDS):
        raise ValueError("Проверьте настройки уведомлений.")
    for kind, row in rows.items():
        if (not isinstance(row, dict) or not isinstance(row.get("tag"), str)
                or not TAG.fullmatch(row["tag"]) or type(row.get("since")) is not int):
            raise ValueError("Неверная запись уведомлений.")
        validate(kind, {k: v for k, v in row.items() if k not in ("tag", "since")})
    return rows


def _channels(rows):
    """Fan out with opaque per-recipient tags. Chat IDs stay in settings only."""
    channels = dict(rows)
    target = rows.get("telegram", {})
    for index, chat in enumerate(target.get("recipients", []), 2):
        key = "telegram-" + str(index)
        tag = hashlib.sha256((target["tag"] + key).encode()).hexdigest()[:24]
        channels[key] = dict(target, tag=tag, chat=chat)
    return channels


def _kind(channel):
    return channel.split("-", 1)[0]


def _muted(state, cfg, now):
    return max(state["mute"], state.get("silence", {}).get(cfg["tag"], 0)) > now


@contextmanager
def _locked(base):
    with (base / ".notifications.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def _state(base, rows, now):
    state = config.read(base / QUEUE, {})
    if not isinstance(state, dict) or not isinstance(state.get("jobs", []), list):
        raise ValueError("Повреждена очередь уведомлений.")
    jobs = []
    dropped = 0
    for job in state.get("jobs", []):
        if not isinstance(job, dict) or job.get("kind") not in rows:
            continue
        if job.get("tag") != rows[job["kind"]]["tag"]:
            continue
        if now - job["event"]["time"] > MAX_AGE:
            dropped += 1
        else:
            jobs.append(job)
    state["jobs"] = jobs
    state["dropped"] = state.get("dropped", 0) + dropped
    state.setdefault("results", {})
    state.setdefault("mute", 0)
    state.setdefault("reports", {})
    alerts = state.get("alerts", {})
    tags = {row["tag"] for row in rows.values()}
    state["silence"] = {tag:until for tag,until in state.get("silence", {}).items()
                        if tag in tags and type(until) is int and until > now}
    if isinstance(alerts, list):  # old shared list
        alerts = {tag: alerts for tag in tags if alerts}
    state["alerts"] = {}
    if isinstance(alerts, dict):
        for tag, keys in alerts.items():
            if tag in tags and isinstance(keys, list) and all(isinstance(key, str) for key in keys):
                state["alerts"][tag] = keys
    return state


def configure(kind, fields, base=config.BASE):
    if kind not in KINDS:
        raise ValueError("Выберите получателя.")
    from . import backup_schedule
    guard = backup_schedule._schedule_lock(base) if kind == "telegram" else nullcontext()
    with guard, _locked(base):
        rows = settings(base)
        now = int(time.time())
        if fields is None:
            rows.pop(kind, None)
        else:
            validated = validate(kind, fields)
            if "lan_ip" in validated:
                notification_target.adjacent(validated["lan_ip"], config.read(base / "config.json", {}).get("wan"))
            rows[kind] = dict(validated, tag=secrets.token_hex(12), since=now)
        # New recipients never inherit pending events or command rights from old ones.
        config.save(base / FILE, rows)
        state = _state(base, _channels(rows), now)
        for field in ("reports", "results"):
            state[field] = {key:value for key,value in state[field].items() if _kind(key) != kind}
        if kind in rows:
            state["alerts"].pop(rows[kind]["tag"], None)
        config.save(base / QUEUE, state if rows else {})


def schedule(kind, *, at, clock, daily, weekly, base=config.BASE):
    if kind not in KINDS or type(daily) is not bool or type(weekly) is not bool:
        raise ValueError("Проверьте параметры уведомлений.")
    with _locked(base):
        rows = settings(base)
        if kind not in rows:
            raise ValueError("Сначала настройте получателя уведомлений.")
        rows[kind].update(timing(at, clock), daily=daily, weekly=weekly)
        config.save(base / FILE, rows)


def status(base=config.BASE):
    saved = settings(base)
    rows = _channels(saved)
    now = int(time.time())
    state = _state(base, rows, now)
    targets = {}
    for kind, cfg in saved.items():
        jobs = [job for job in state["jobs"] if _kind(job["kind"]) == kind]
        result = state["results"].get(kind, {})
        targets[kind] = {key: cfg[key] for key in COMMON}
        if "lan_ip" in cfg:
            targets[kind]["local"] = True
            if cfg.get("lan_http"):
                targets[kind]["http"] = True
            if cfg.get("lan_spki"):
                targets[kind]["pinned"] = True
        targets[kind].update(at=cfg.get("at","08:00"), clock=cfg.get("clock","utc"))
        if kind == "telegram":
            targets[kind]["chats"] = [
                dict(index=index, muted_until=state["silence"].get(row["tag"]),
                     pending=sum(job["kind"] == key for job in jobs),
                     outcome=state["results"].get(key,{}).get("outcome"))
                for index,(key,row) in enumerate(((k,r) for k,r in rows.items() if _kind(k)==kind),1)]
        targets[kind].update(pending=len(jobs), retry=max(result.get("blocked_until", 0), min(job["due"] for job in jobs)) if jobs else None,
                             last=result.get("time"), outcome=result.get("outcome"))
    return {"targets": targets, "dropped": state["dropped"], "muted_until": max(0, state["mute"])
            if state["mute"] > now else None}


def mute(seconds, base=config.BASE, *, index=None, chat=None):
    config.integer(seconds, 0, 86400, "Время тишины")
    with _locked(base):
        now = int(time.time())
        rows = _channels(settings(base))
        state = _state(base, rows, now)
        until = now + seconds if seconds else 0
        if index is None and chat is None:
            state["mute"] = until
        else:
            chats = [row for key,row in rows.items() if _kind(key) == "telegram"]
            if chat is not None:
                index = next((i for i,row in enumerate(chats,1) if row["chat"] == chat),None)
            if type(index) is not int or not 1 <= index <= len(chats):
                raise ValueError("Выберите настроенный чат Telegram.")
            state["silence"][chats[index-1]["tag"]] = until
        config.save(base / QUEUE, state)


def _append(state, rows, now, level, title, text, slot=None):
    if state["mute"] > now and level != "critical":
        return
    if level not in delivery.PRIORITY or not re.fullmatch(r"[a-z][a-z_.0-9-]{0,55}", title):
        raise ValueError("Неверная категория уведомления.")
    event = dict(id=secrets.token_hex(12), time=now, level=level, event=title, text=text[:3000], profile=slot)
    for kind, cfg in rows.items():
        if level != "critical" and _muted(state, cfg, now):
            continue
        state["jobs"].append(dict(kind=kind, tag=cfg["tag"], due=now, tries=0, event=event))
        if len(state["jobs"]) > MAX_JOBS:
            discard = next((i for i, job in enumerate(state["jobs"]) if job["event"]["level"] != "critical"), 0)
            state["jobs"].pop(discard)
            state["dropped"] += 1


def enqueue(level, name, text, slot=None, base=config.BASE, target=None):
    if not (base / FILE).exists():
        return False
    with _locked(base):
        now = int(time.time())
        rows = _channels(settings(base))
        if not rows or (target is not None and target not in rows):
            return False
        state = _state(base, rows, now)
        if state["mute"] > now and level != "critical":
            return False
        if target:
            rows = {k:v for k,v in rows.items() if _kind(k) == target}
        if level != "critical" and all(_muted(state,cfg,now) for cfg in rows.values()):
            return False
        _append(state, rows, now, level, name, text, slot)
        config.save(base / QUEUE, state)
        return True


def _subscription_event(item, label, base):
    """Report a failed refresh or trial once per recipient and hour. No feed metadata."""
    name, slot, ok = item["operation"], item["profile"], item["ok"]
    if name == "subscriptions.refresh" and not ok:
        text = "Не удалось обновить подписку VLESS. Проверьте причину в разделе «Каналы»."
        group = "refresh"
    elif name == "subscriptions.rejected" and not ok:
        text = label + " · замена из подписки не подтверждена. Сохранены прежние каналы."
        group = "trial." + (slot or "primary")
    elif name == "subscriptions.replaced" and ok:
        text = label + " · узел VLESS из подписки заменён после проверки."
        group = "trial." + (slot or "primary")
    else:
        return
    with _locked(base):
        now = int(time.time())
        rows = _channels(settings(base))
        state = _state(base, rows, now)
        recent = state.get("subscription_warnings", {})
        warnings = {key: when for key, when in recent.items() if type(when) is int and 0 <= now - when < 3600}
        targets = {}
        for kind, cfg in rows.items():
            key = cfg["tag"] + "." + group
            if _muted(state, cfg, now) or not ok and key in warnings:
                continue
            targets[kind] = cfg
            if ok:
                warnings.pop(key, None)
            else:
                warnings[key] = now
        if targets:
            state["subscription_warnings"] = warnings
            _append(state, targets, now, "ok" if ok else "warning", name, text, slot)
            config.save(base / QUEUE, state)


def on_event(item, base):
    operation = item["operation"]
    slot = item["profile"]
    label = "Основной профиль" if slot in ("primary", None) else "Профиль " + slot
    if item["origin"] == "monitor" and operation.startswith("switch."):
        _, channel, reason = operation.split(".", 2)
        text = {"main": "основной", "backup": "резервный", "wan": "аварийный WAN без VLESS",
                "blocked": "каналы недоступны"}.get(channel)
        if channel in chain.EXTRAS:
            text = "дополнительный резерв " + channel[5:]
        if not text:
            return
        reason_text = {"loss": "ошибки HTTPS", "network": "серии TLS", "quality": "задержка", "routing": "проверка PBR",
                       "preferred": "возврат на приоритетный", "available": "канал доступен",
                       "temporary": "временный приоритет", "manual": "ручной выбор", "restart": "перезапуск",
                       "test": "проверка переключения",
                       "emergency": "все туннели недоступны", "unavailable": "отказ канала"}.get(reason, "переключение")
        level = ("critical" if channel in ("blocked", "wan") else "info" if reason in ("temporary", "restart", "test")
                 else "warning" if reason in ("quality", "network", "loss", "unavailable", "routing") else "ok")
        enqueue(level, operation, label + " · " + text + " · " + reason_text, slot, base)
    elif item["origin"] == "monitor" and operation.startswith("restart."):
        text = "Перезапуск принят" if item["ok"] else "Перезапуск отменён"
        enqueue("info" if item["ok"] else "warning", operation, label + " · " + text, slot, base)
    elif not item["ok"] and operation in ("backup.local", "backup.sftp", "backup.integrity", "backup.telegram"):
        text = {"backup.local": "Ошибка резервного копирования. Проверьте расписание и свободное место.",
                "backup.telegram": "Не удалось доставить зашифрованную копию в личный чат Telegram.",
                "backup.integrity": "Не прошла проверка контрольной суммы резервной копии.",
                "backup.sftp": "SFTP не подтвердил резервную копию. Проверьте очередь отправки."}
        enqueue("warning", operation, text[operation], base=base)
    elif item["origin"] == "monitor" and operation.startswith("subscriptions."):
        _subscription_event(item, label, base)
    elif operation in ("firmware.failed", "firmware.restored") and item["origin"] == "monitor":
        from . import firmware
        state = firmware.status(base)
        observed = state.get("observed", {})
        versions = [label + " " + observed[key] for key, label in (("os", "UniFi OS"), ("network", "Network"))
                    if observed.get(key)]
        if item["ok"]:
            text = "Службы и маршруты UDR-VLESS проверены"
        else:
            issue = {"registration": "регистрация служб", "versions": "версии UniFi",
                     "selftest": "проверка маршрутов и служб"}.get(state.get("problem"), "проверка")
            text = "Восстановление UDR-VLESS не завершено · " + issue + " · udr-vless boot status"
        enqueue("info" if item["ok"] else "warning", operation, " · ".join([text, *versions]), base=base)
    elif operation == "priority.released":
        enqueue("warning", operation, label + " · ручной выбор снят, работает автовыбор", slot, base)
    elif operation == "reboot.request" and item["ok"]:
        channel = "панель" if item["origin"] == "panel" else "MQTT"
        enqueue("warning", operation, "Запрошена перезагрузка UDR · " + channel, base=base)
    elif operation == "reboot.failed":
        enqueue("warning", operation, "Ошибка при перезагрузке UDR", base=base)
    elif item["ok"] and operation in ("swap", "channels.swap", "profiles.swap"):
        enqueue("info", operation, label + " · роли серверов поменялись", slot, base)


def report_text(data):
    lines = ["Сводка за " + str(data["days"]) + " дн. · минутных отсчётов " + str(data["samples"])]
    for slot, row in data["profiles"].items():
        up = "—" if row["up_pct"] is None else str(row["up_pct"]) + "%"
        extras = sum(row.get(role, 0) for role in chain.EXTRAS)
        lines.append(f"{slot} · доступность {up} · основной {row['main']} мин · резерв {row['backup']} мин"
                     f" · доп. резервы {extras} мин · WAN {row.get('wan', 0)} мин · блокировка {row['blocked']} мин · RX/TX {row['rx']/2**20:.1f}/{row['tx']/2**20:.1f} МиБ")
    return "\n".join(lines)


def _due(cfg, field, now):
    """Keep local calendar days stable across DST, including a repeated report minute."""
    local = cfg.get("clock", "utc") == "router"
    today = time.localtime(now) if local else time.gmtime(now)
    day = calendar.timegm(today) // reports.DAY
    hour, minute = map(int,cfg.get("at","08:00").split(":"))
    due = day if field == "daily" else day - today.tm_wday
    stamp = due * reports.DAY + hour * 3600 + minute * 60
    if local:
        stamp = int(time.mktime((*time.gmtime(stamp)[:8], -1)))
    return due, stamp


def scheduled(base, runtime, now):
    """One report per recipient and scheduled calendar day, for completed UTC days."""
    with _locked(base):
        rows = _channels(settings(base))
        state = _state(base, rows, now)
        changed = False
        cache = {}
        for kind, cfg in rows.items():
            for field, interval in (("daily", 1), ("weekly", 7)):
                due, scheduled_time = _due(cfg, field, now)
                stamps = state["reports"].setdefault(kind, {})
                if (not cfg[field] or due <= stamps.get(field, -1) or not cfg["since"] <= scheduled_time <= now):
                    continue
                end = scheduled_time // reports.DAY - 1
                try:
                    if (interval, end) not in cache:
                        cache[interval, end] = reports.report(interval, base, runtime, end_day=end, now=now)
                    data = cache[interval, end]
                except ValueError:
                    continue
                _append(state, {kind: cfg}, now, "info", "report." + field, report_text(data))
                stamps[field] = due
                changed = True
        if changed:
            config.save(base / QUEUE, state)


def send_one(base, runtime, now, *, deliver=delivery.send):
    with _locked(base):
        rows = _channels(settings(base))
        state = _state(base, rows, now)
        due = [j for j in state["jobs"] if j["due"] <= now
               and state["results"].get(j["kind"], {}).get("blocked_until", 0) <= now and
               (not _muted(state, rows[j["kind"]], now) or j["event"]["level"] == "critical")]
        if not due:
            if config.read(base / QUEUE, {}) != state:
                config.save(base / QUEUE, state)
            return False
        job = min(due, key=lambda j: (j["event"]["level"] != "critical", j["tries"], j["due"]))
        kind = job["kind"]
        cfg = rows[kind]
    outcome, retry = "ok", 0
    try:
        if "lan_ip" in cfg:
            wan = config.read(base / "config.json", {}).get("wan")
            devices = [notification_target.adjacent(cfg["lan_ip"], wan)]
        else:
            devices = delivery.paths(cfg["wan"], base, runtime)
        deliver(_kind(kind), cfg, job["event"], devices)
    except delivery.Failure as exc:
        outcome, retry = exc.code, exc.retry
    except (ValueError, KeyError, TypeError, OSError):
        outcome = "unavailable"
    with _locked(base):
        rows = _channels(settings(base))
        state = _state(base, rows, now)
        if job not in state["jobs"]:
            return True
        state["jobs"].remove(job)
        state["results"][kind] = dict(outcome=outcome, time=now, blocked_until=now + retry if retry else 0)
        if outcome != "ok":
            job["tries"] += 1
            job["due"] = now + max(retry, min(3600, 30 * 2**min(7, job["tries"] - 1)))
            state["jobs"].append(job)
        config.save(base / QUEUE, state)
    # This origin is never routed back into the delivery queue.
    events.record("notify", "delivery." + _kind(kind), outcome == "ok", directory=base)
    return True


def _host_observations(summary, now):
    if not summary["fresh"]:
        observed = dict.fromkeys(ALERTS)
        stamp = summary.get("last_sample")
        if type(stamp) is int and 0 < stamp <= now - 300:
            observed["stale"] = True
        return observed
    active = set(summary["warnings"])
    checks = summary.get("checks", {})
    observed = {key: key in active for key in ALERTS}
    for key in ("udr-vless", "udr-vless-web", "clock", "oom", "io", "vpn_subnets", "workers", "lan_tso"):
        if key not in checks and key not in active:
            observed.pop(key)  # disabled checks retire silently
        elif key in checks and checks[key] is None:
            observed[key] = None
    if "host" in summary:
        for key in ("cpu_pct", "memory_pct", "conntrack_pct", "temperature_c", "space"):
            field = "disk_free_bytes" if key == "space" else key
            if summary["host"].get(field) is None:
                observed[key] = None
        if summary.get("disk_days_left") is None:
            observed["forecast"] = None
    return observed


def _observations(summary, snapshot, now):
    """True means a confirmed problem, False recovery, None no usable evidence."""
    observed = _host_observations(summary, now)
    for slot, profile in snapshot["profiles"].items():
        if not profile["enabled"]:
            continue
        for role, sample in profile["channels"].items():
            key = "channel." + slot + "." + role
            observed[key] = None
            if profile["ready"]:
                if sample["up"]:
                    observed[key] = False
                elif (sample.get("probe_failure_streak") or 0) >= 3:
                    observed[key] = True
    return observed


def _alert_text(key, failing):
    if key.startswith("channel."):
        _, slot, role = key.split(".")
        return slot + " · " + role + (" · канал недоступен" if failing else " · канал снова доступен")
    if key == "stale" and not failing:
        return "Показатели UDR снова обновляются"
    if key == "lan_tso" and not failing:
        return "TSO IPv4 для проводной LAN снова отключён"
    if key == "workers" and not failing:
        return "Все включённые профили VLESS передают свежие данные"
    if key == "vpn_subnets" and not failing:
        return "Маршруты выбранных VPN-подсетей снова доступны"
    return ALERTS[key] if failing else "Снято предупреждение · " + ALERTS[key]


def health(base, runtime, now):
    summary = reports.report(1, base, runtime)
    observed = _observations(summary, integrations.snapshot(base, runtime), now)
    with _locked(base):
        rows = _channels(settings(base))
        state = _state(base, rows, now)
        # Keep alert edges per recipient. A new endpoint must neither miss an
        # active outage nor inherit a recovery from the previous recipient.
        updated = {}
        for kind, cfg in rows.items():
            previous = set(state["alerts"].get(cfg["tag"], []))
            current = set()
            for key, failing in sorted(observed.items()):
                if failing is None:
                    if key in previous:
                        current.add(key)
                    continue
                critical = key in ("io", "space", "oom")
                if failing:
                    if _muted(state, cfg, now) and not critical and key not in previous:
                        continue
                    current.add(key)
                if failing != (key in previous):
                    level = "ok" if not failing else "critical" if critical else "warning"
                    event = "health.warning" if failing else "health.recovered"
                    _append(state, {kind: cfg}, now, level, event, _alert_text(key, failing))
            if current:
                updated[cfg["tag"]] = sorted(current)
        if updated != state["alerts"]:
            state["alerts"] = updated
            config.save(base / QUEUE, state)


def run(stop, directory, runtime):
    alarm_at = 0
    while not stop.is_set():
        try:
            if settings(directory):
                now = int(time.time())
                if time.monotonic() >= alarm_at:
                    scheduled(directory, runtime, now)
                    health(directory, runtime, now)
                    alarm_at = time.monotonic() + 60
                if send_one(directory, runtime, now):
                    stop.wait(1)
                    continue
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            pass
        stop.wait(5)
