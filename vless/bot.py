"""Private Telegram conversations, disabled until separately authorized by an admin."""
import hmac
import re
import secrets
import time

from . import (chain, config, delivery, diagnostics, events, integrations, notify, profiles, reports,
               roles, routecheck, selftest, versions)

FILE = "telegram-commands.json"
OFFSET = "telegram-offset.json"
MODES = ("read", "control")
CHAT = re.compile(r"[1-9][0-9]{0,17}")
SLOTS = ("primary", *profiles.IDS)


def access(base=config.BASE):
    rows = notify.settings(base)
    target = rows.get("telegram")
    saved = config.read(base / FILE, {})
    if not saved or not target or not isinstance(saved, dict) or saved.get("tag") != target["tag"]:
        return None
    viewers = saved.get("viewers")
    if (set(saved) != {"tag", "mode", "viewers", "grant"} or saved["mode"] not in MODES
            or not isinstance(saved["grant"], str) or not notify.TAG.fullmatch(saved["grant"])
            or not CHAT.fullmatch(target["chat"]) or not isinstance(viewers, list) or len(viewers) > 16
            or any(not isinstance(chat, str) or not CHAT.fullmatch(chat) for chat in viewers)):
        raise ValueError("Проверьте доступ Telegram.")
    return dict(target, mode=saved["mode"], viewers=viewers, grant=saved["grant"])


def configure(mode, viewers, base=config.BASE):
    if mode not in (*MODES, "off") or not isinstance(viewers, str) or len(viewers) > 512:
        raise ValueError("Проверьте режим бота и ID читателей.")
    with notify._locked(base):
        if mode == "off":
            (base / FILE).unlink(missing_ok=True)
            return
        target = notify.settings(base).get("telegram")
        if not target or not CHAT.fullmatch(target["chat"]):
            raise ValueError("Сначала настройте уведомления Telegram в личный чат.")
        ids = sorted(set(viewers.replace(",", " ").split()) - {target["chat"]})
        if len(ids) > 16 or any(not CHAT.fullmatch(chat) for chat in ids):
            raise ValueError("Допустимы до 16 числовых ID личных чатов.")
        config.save(base / FILE, dict(tag=target["tag"], mode=mode, viewers=ids, grant=secrets.token_hex(12)))


def public(base=config.BASE):
    target = access(base)
    if not target:
        return {"mode": "off", "viewers": 0}
    return {"mode": target["mode"], "viewers": len(target["viewers"])}


def _authority(message, sender, target):
    chat = message.get("chat")
    if (not isinstance(chat, dict) or chat.get("type") != "private" or type(chat.get("id")) is not int
            or not isinstance(sender, dict) or sender.get("is_bot") is not False
            or type(sender.get("id")) is not int or sender["id"] != chat["id"]
            or any(k in message for k in ("via_bot", "forward_origin", "forward_from", "sender_chat"))):
        return None
    owner = str(chat["id"])
    if owner == target["chat"]:
        return owner, target["mode"]
    if owner in target["viewers"]:
        return owner, "read"
    return None


def _button(text, command):
    return {"text": text, "callback_data": command}


def _view(text, buttons=None):
    response = {"text": text[:3800], "link_preview_options": {"is_disabled": True}}
    if buttons:
        response["reply_markup"] = {"inline_keyboard": buttons}
    return response


def _status(data, control):
    lines, buttons = [], []
    for slot, profile in data["profiles"].items():
        if not profile["enabled"]:
            continue
        name = "Основной" if slot == "primary" else "Профиль " + slot
        path = "WAN без VLESS" if profile.get("emergency_wan") else profile["active"]
        lines.append(name + " · " + (path or ("блокировка" if profile["ready"] else "нет данных")))
        choice = profile.get("temporary_priority") or {}
        if choice and choice.get("role"):
            duration = "до отказа" if choice.get("until_failure") else str(choice.get("remaining_seconds", 0)) + " с"
            lines.append("Ручной выбор · " + choice["role"] + " · " + duration)
        for key, channel in profile["channels"].items():
            ms = channel["latency_seconds"]
            lines.append(key + " · " + (str(round(ms * 1000)) + " мс" if ms is not None else "нет ответа"))
        if control and len(profile["channels"]) > 1:
            buttons.append([_button(name + " · выбрать канал", "/menu " + slot)])
    buttons.extend([[_button("Роутер", "/router"), _button("События", "/events"), _button("Проверка", "/selftest")],
                    [_button("Клиенты", "/clients"), _button("Сутки", "/stats"), _button("Неделя", "/week")]])
    if control:
        buttons.append([_button("Пауза 1 ч", "/mute 60"), _button("Снять паузу", "/mute 0")])
    return _view("\n".join(lines) or "Нет включённых профилей.", buttons)


def _menu(slot, extras=()):
    return _view("Профиль " + slot, [
        [_button("Основной на 5 мин", "/route " + slot + " main"),
         _button("Резерв на 5 мин", "/route " + slot + " backup")],
        [_button("Основной до отказа", "/hold " + slot + " main"),
         _button("Резерв до отказа", "/hold " + slot + " backup")],
        [_button("Автовыбор", "/auto " + slot), _button("Поменять роли", "/swap " + slot)],
        [_button("Перезапуск main", "/restart " + slot + " main"),
         _button("Перезапуск backup", "/restart " + slot + " backup")],
        *[[_button(role + " на 5 мин", "/route " + slot + " " + role),
           _button("До отказа", "/hold " + slot + " " + role),
           _button("Перезапуск " + role, "/restart " + slot + " " + role)] for role in extras],
        [_button("Назад", "/status")]])


def _intent(parts):
    name, args = parts[0], parts[1:]
    if name == "/mute" and len(args) == 1 and re.fullmatch(r"[0-9]{1,4}", args[0]):
        return "mute", None, {"seconds": config.integer(int(args[0]), 0, 1440, "Пауза") * 60}
    if name == "/auto" and len(args) <= 1:
        return "priority", args[0] if args else "primary", {"role": "auto", "seconds": 0}
    if name == "/swap" and len(args) <= 1:
        return "swap", args[0] if args else "primary", {}
    if name in ("/switch", "/route", "/restart", "/hold") and len(args) in (1, 2):
        slot, role = (args[0], args[1]) if len(args) == 2 else ("primary", args[0])
        if role in chain.ROLES:
            if name == "/restart":
                return "restart", slot, {"role": role}
            if name == "/hold":
                return "priority", slot, {"role": role, "seconds": 0, "until_failure": True}
            return "priority", slot, {"role": role, "seconds": 300}
        if name == "/route" and role == "auto":
            return "priority", slot, {"role": "auto", "seconds": 0}
    raise ValueError("Используйте /help.")


class Bot:
    def __init__(self, target, base, runtime):
        self.target, self.base, self.runtime = target, base, runtime
        self.pending = {}
        self.last = {}

    def _confirm(self, chat, command):
        pending = self.pending.get(chat)
        if (not pending or time.monotonic() >= pending["until"]
                or not re.fullmatch(r"(?:yes|no):[a-f0-9]{24}", command)
                or not hmac.compare_digest(command.split(":")[1], pending["key"])):
            return _view("Подтверждение устарело.")
        self.pending.pop(chat)
        if command.startswith("no:"):
            return _view("Отменено.")
        if access(self.base) != self.target:
            return _view("Настройки бота изменились.")
        action, slot, fields = pending["action"], pending["slot"], pending["fields"]
        if slot is not None and roles.revision(versions.current(self.base, slot)) != pending["revision"]:
            return _view("Профиль изменился. Повторите команду.")
        if action in ("restart", "priority"):
            integrations.operate("bot", action, fields, self.base, self.runtime)
        elif action == "swap":
            success = False
            try:
                roles.swap(slot, pending["revision"], self.base, self.runtime)
                success = True
            finally:
                events.record("bot", "swap", success, slot, self.base)
        elif action == "mute":
            notify.mute(fields["seconds"], self.base)
            events.record("bot", "notify.mute", True, None, self.base)
        return _view("Команда принята. Проверьте /status и /events.")

    def _prepare(self, chat, parts):
        action, slot, fields = _intent(parts)
        rev = None
        if slot is not None:
            if slot not in SLOTS:
                raise ValueError("Неверный профиль.")
            old = versions.current(self.base, slot)
            if slot != "primary" and not old.get("enabled"):
                raise ValueError("Профиль выключен.")
            if old.get("single") or (fields.get("role") not in (*chain.roles(chain.names(slot, old)), "auto", None)):
                raise ValueError("Для этого действия нужен доступный резерв или другой канал.")
            rev = roles.revision(old)
            fields.update(id=slot, rail=old["rail"])
        key = secrets.token_hex(12)
        self.pending[chat] = dict(key=key, until=time.monotonic() + 60, slot=slot,
                                  action=action, fields=fields, revision=rev)
        title = {"priority": "Изменить временный приоритет", "restart": "Перезапустить канал",
                 "swap": "Постоянно поменять роли серверов", "mute": "Изменить паузу уведомлений"}[action]
        detail = " · ".join(str(x) for x in (slot, fields.get("role")) if x is not None)
        if fields.get("until_failure"):
            detail += " · до отказа или отмены"
        elif "seconds" in fields and fields.get("role") != "auto":
            detail += " · " + str(fields["seconds"] // 60) + " мин"
        return _view(title + " · " + detail + "?\nПодтвердите в течение минуты.",
                     [[_button("Подтвердить", "yes:" + key), _button("Отмена", "no:" + key)]])

    def reply(self, chat, mode, text, callback=False):
        if not isinstance(text, str) or not 1 <= len(text) <= 96:
            return None
        if callback and text.startswith(("yes:", "no:")):
            return self._confirm(chat, text) if mode == "control" and chat == self.target["chat"] else None
        parts = text.split()
        if not parts or not parts[0].startswith("/"):
            return None
        command = parts[0]
        if command in ("/start", "/status", "/routes"):
            return _status(integrations.snapshot(self.base, self.runtime), mode == "control")
        if command == "/help":
            extra = ("\n/switch main|backup|extra1…6, /route ID канал|auto, /hold [ID] канал до отказа, /auto [ID], /restart [ID] канал,"
                     " /swap [ID], /mute минуты, /ip" if mode == "control" else "")
            return _view("/status, /routes, /events, /stats, /week, /router, /clients, /selftest" + extra)
        if command == "/events":
            rows = events.recent(12, self.base)
            return _view("\n".join(time.strftime("%d.%m %H:%M", time.gmtime(row["time"])) + " UTC · "
                                   + row["operation"] + (" ✓" if row["ok"] else " ×") for row in rows) or "Нет событий.")
        if command in ("/week", "/stats"):
            data = reports.report(7 if command == "/week" else 1, self.base, self.runtime)
            return _view(notify.report_text(data))
        if command == "/router":
            data = reports.report(1, self.base, self.runtime)
            host = data["host"]
            return _view("CPU {}% · RAM {}% · {} °C · conntrack {}%\n{}".format(
                *(host.get(key) if host.get(key) is not None else "—" for key in
                  ("cpu_pct", "memory_pct", "temperature_c", "conntrack_pct")),
                "\n".join(notify.ALERTS.get(w, "") for w in data["warnings"]) or "Предупреждений нет."))
        if command == "/clients":
            return _view("Устройств в таблице соседей LAN · " + str(len(routecheck.devices())))
        if command == "/selftest":
            result = selftest.report(self.base, self.runtime)
            return _view(selftest.explain(result))
        if mode != "control" or chat != self.target["chat"]:
            return _view("Доступен только просмотр.")
        if command == "/ip":
            active = integrations.snapshot(self.base, self.runtime)["profiles"]["primary"]["active"]
            value = diagnostics.external_ip(diagnostics.name_for(active)) if active else None
            return _view("Внешний IPv4 основного профиля · " + (value or "недоступен"))
        if command == "/menu" and len(parts) == 2 and parts[1] in SLOTS:
            slot = parts[1]
            entry = versions.current(self.base, slot)
            if entry.get("single"):
                return _view("В профиле один канал. Добавьте резерв на UDR.")
            return _menu(slot, chain.roles(chain.names(slot, entry))[2:])
        return self._prepare(chat, parts)

    def update(self, event, devices):
        if not isinstance(event, dict):
            return
        query = event.get("callback_query")
        if query is not None and not isinstance(query, dict):
            return
        message = (query if query is not None else event).get("message")
        if not isinstance(message, dict):
            return
        identity = _authority(message, (query if query is not None else message).get("from"), self.target)
        if not identity or access(self.base) != self.target:
            return
        chat, mode = identity
        if query is None:
            if type(message.get("date")) is not int or not -5 <= time.time() - message["date"] <= 90:
                return
            text = message.get("text")
        else:
            text = query.get("data")
            if not isinstance(query.get("id"), str) or len(query["id"]) > 128:
                return
            try:
                delivery.telegram(self.target, "answerCallbackQuery", {"callback_query_id": query["id"]}, devices)
            except delivery.Failure:
                pass
        now = time.monotonic()
        if not isinstance(text, str) or not text.strip() or len(text) > 96:
            return
        expensive = text.split()[0] in ("/selftest", "/ip", "/clients")
        rate = "probe" if expensive else ("callback:" if query else "chat:") + chat
        if now - self.last.get(rate, -1e9) < (20 if expensive else .75):
            return
        self.last[rate] = now
        try:
            view = self.reply(chat, mode, text, query is not None)
        except (ValueError, KeyError, TypeError, OSError, RuntimeError, IndexError):
            view = _view("Команда не выполнена. Проверьте /help, /status и журнал.")
        if view and access(self.base) == self.target:
            delivery.telegram(self.target, "sendMessage", dict(chat_id=chat, **view), devices)


def poll(bot):
    target = bot.target
    devices = delivery.paths(target["wan"], bot.base, bot.runtime)
    if not devices:
        raise delivery.Failure("offline")
    cursor = config.read(bot.base / OFFSET, {})
    start = cursor.get("grant") != target["grant"] or type(cursor.get("offset")) is not int
    params = dict(offset=-1 if start else cursor["offset"], limit=1 if start else 10,
                  timeout=0 if start else 12, allowed_updates=["message", "callback_query"])
    items = delivery.telegram(target, "getUpdates", params, devices, timeout=20)
    if not isinstance(items, list):
        raise delivery.Failure("telegram")
    if access(bot.base) != target:
        return
    offset = params["offset"]
    if start and not items:
        config.save(bot.base / OFFSET, {"grant": target["grant"], "offset": 0})
    for item in items:
        if not isinstance(item, dict) or type(item.get("update_id")) is not int or item["update_id"] < offset:
            continue
        offset = item["update_id"] + 1
        # Commit before dispatch to avoid repeating an operation after a power failure.
        config.save(bot.base / OFFSET, {"grant": target["grant"], "offset": offset})
        if not start:
            bot.update(item, devices)


def run(stop, directory, runtime):
    bot = None
    offline = False
    delay = 5
    while not stop.is_set():
        try:
            target = access(directory)
            if not target:
                bot = None
                offline = False
                stop.wait(5)
                continue
            if not bot or bot.target != target:
                if bot:
                    offline = False
                bot = Bot(target, directory, runtime)
            poll(bot)
            if offline:
                events.record("bot", "poll", True, directory=directory)
                offline = False
            delay = 5
            stop.wait(.5)
        except (OSError, ValueError, RuntimeError, TypeError, RecursionError, KeyError,
                AttributeError, delivery.Failure) as exc:
            if not offline:
                events.record("bot", "poll", False, directory=directory)
                offline = True
            stop.wait(max(delay, min(600, getattr(exc, "retry", 0))))
            delay = min(delay * 2, 300)
