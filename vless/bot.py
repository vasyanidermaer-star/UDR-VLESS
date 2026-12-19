"""Private Telegram conversations, disabled until separately authorized by an admin."""
import hmac
import re
import secrets
import subprocess
import time

from . import (bot_tools, chain, config, delivery, display, events, integrations, notify, profiles,
               reports, roles, selftest)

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
    fields = {"tag", "mode", "viewers", "grant"}
    admins = saved.get("admins", [])
    groups = saved.get("group_read", False)
    if (set(saved) not in (fields, fields | {"admins","group_read","extended"}) or saved["mode"] not in MODES
            or not isinstance(saved["grant"], str) or not notify.TAG.fullmatch(saved["grant"])
            or not CHAT.fullmatch(target["chat"]) or not isinstance(viewers, list) or len(viewers) > 16
            or any(not isinstance(chat, str) or not CHAT.fullmatch(chat) for chat in viewers)
            or not isinstance(admins,list) or len(admins)>9 or type(groups) is not bool
            or type(saved.get("extended",False)) is not bool
            or any(not isinstance(chat,str) or not CHAT.fullmatch(chat) or chat in viewers
                   or chat not in target.get("recipients",[]) for chat in admins)):
        raise ValueError("Проверьте доступ Telegram.")
    return dict(target, mode=saved["mode"], viewers=viewers, admins=admins, group_read=groups,
                extended=saved.get("extended",False), grant=saved["grant"])


def configure(mode, viewers, base=config.BASE, *, admins="", group_read=False, extended=False):
    from . import backup_schedule
    if (mode not in (*MODES, "off") or any(not isinstance(s,str) or len(s)>512 for s in (viewers,admins))
            or type(group_read) is not bool or type(extended) is not bool):
        raise ValueError("Проверьте режим бота и ID читателей.")
    # Revocation must not race an explicitly approved archive delivery.
    with backup_schedule._schedule_lock(base), notify._locked(base):
        if mode == "off":
            (base / FILE).unlink(missing_ok=True)
            return
        target = notify.settings(base).get("telegram")
        if not target or not CHAT.fullmatch(target["chat"]):
            raise ValueError("Сначала настройте уведомления Telegram в личный чат.")
        ids = sorted(set(viewers.replace(",", " ").split()) - {target["chat"]})
        if len(ids) > 16 or any(not CHAT.fullmatch(chat) for chat in ids):
            raise ValueError("Допустимы до 16 числовых ID личных чатов.")
        extra = sorted(set(admins.replace(",", " ").split()) - {target["chat"]})
        if (len(extra) > 9 or any(not CHAT.fullmatch(chat) or chat in ids
                                 or chat not in target.get("recipients",[]) for chat in extra)):
            raise ValueError("Укажите личные ID дополнительных получателей Telegram, не включённых в список читателей.")
        config.save(base / FILE, dict(tag=target["tag"], mode=mode, viewers=ids, admins=extra,
                                      group_read=group_read, extended=extended, grant=secrets.token_hex(12)))


def public(base=config.BASE):
    target = access(base)
    if not target:
        return {"mode": "off", "viewers": 0}
    data = {"mode": target["mode"], "viewers": len(target["viewers"])}
    if target["admins"] or target["group_read"] or target["extended"]:
        data.update(admins=len(target["admins"]), group_read=target["group_read"], extended=target["extended"])
    return data


def _admin(target, chat):
    return chat == target["chat"] or chat in target.get("admins", [])


def _authority(message, sender, target):
    chat = message.get("chat")
    if (not isinstance(chat, dict) or type(chat.get("id")) is not int
            or not isinstance(sender, dict) or sender.get("is_bot") is not False
            or type(sender.get("id")) is not int or sender["id"] <= 0
            or any(k in message for k in ("via_bot", "forward_origin", "forward_from", "sender_chat"))):
        return None
    owner = str(chat["id"])
    if chat.get("type") in ("group", "supergroup"):
        user = str(sender["id"])
        if (target.get("group_read") and chat["id"] < 0 and owner in target.get("recipients", [])
                and (_admin(target,user) or user in target["viewers"])):
            return owner, "group"
        return None
    if chat.get("type") != "private" or sender["id"] != chat["id"]:
        return None
    if _admin(target, owner):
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


def _status(data, control, labels=None, *, extended=False, group=False):
    lines, buttons = [], []
    for slot, profile in data["profiles"].items():
        if not profile["enabled"]:
            continue
        name = "Основной" if slot == "primary" else "Профиль " + slot
        meta = (labels or {}).get(slot,{})
        if meta.get("label"):
            name += " · " + meta["label"]
        path = "WAN без VLESS" if profile.get("emergency_wan") else profile["active"]
        lines.append(name + " · " + (path or ("блокировка" if profile["ready"] else "нет данных")))
        choice = profile.get("temporary_priority") or {}
        if choice and choice.get("role"):
            duration = "до отказа" if choice.get("until_failure") else str(choice.get("remaining_seconds", 0)) + " с"
            lines.append("Ручной выбор · " + choice["role"] + " · " + duration)
        for key, channel in profile["channels"].items():
            ms = channel["latency_seconds"]
            title = meta.get("channels",{}).get(key,key)
            lines.append(title + " · " + (str(round(ms * 1000)) + " мс" if ms is not None else "нет ответа"))
        if control and len(profile["channels"]) > 1:
            buttons.append([_button(name + " · выбрать канал", "/menu " + slot)])
    buttons.append([_button("Сводки", "/stats"), _button("Неделя","/week"), _button("30 дней", "/week 30")])
    if not group:
        buttons.extend([[_button("Роутер", "/router"), _button("События", "/events"), _button("Проверка", "/selftest")],
                        [_button("Клиенты","/clients"), _button("IP","/ip"), _button("Домен","/domain"), _button("Канал","/diag")]])
    if control:
        if extended:
            buttons.append([_button("Скорость","/speed"),_button("Службы","/services"),_button("Отчёт","/report")])
        buttons.append([_button("Пауза 1 ч", "/mute 60"), _button("Снять паузу", "/mute 0")])
    return _view("\n".join(lines) or "Нет включённых профилей.", buttons)


def _menu(slot, extras=(), *, shared=False):
    return _view("Профиль " + slot, [
        [_button("Основной на 5 мин", "/temp " + slot + " main"),
         _button("Резерв на 5 мин", "/temp " + slot + " backup")],
        [_button("Основной до отказа", "/hold " + slot + " main"),
         _button("Резерв до отказа", "/hold " + slot + " backup")],
        [_button("Автовыбор", "/auto " + slot), _button("Поменять роли", "/swap " + slot)],
        *([[_button("Выбрать две роли", "/order " + slot)]] if extras else []),
        *([] if shared else [[_button("Перезапуск main", "/restart " + slot + " main"),
                             _button("Перезапуск backup", "/restart " + slot + " backup")]]),
        *[[_button(role + " на 5 мин", "/temp " + slot + " " + role),
           _button("До отказа", "/hold " + slot + " " + role),
           *([] if shared else [_button("Перезапуск " + role, "/restart " + slot + " " + role)])] for role in extras],
        [_button("Назад", "/status")]])


def _intent(parts):
    name, args = parts[0], parts[1:]
    if name == "/mute" and len(args) == 1 and re.fullmatch(r"[0-9]{1,4}", args[0]):
        return "mute", None, {"seconds": config.integer(int(args[0]), 0, 1440, "Пауза") * 60}
    if name == "/auto" and len(args) <= 1:
        return "priority", args[0] if args else "primary", {"role": "auto", "seconds": 0}
    if name == "/swap" and len(args) <= 1:
        return "swap", args[0] if args else "primary", {}
    if name == "/swap" and len(args) in (2, 3):
        first, second = args[-2:]
        if first in chain.ROLES and second in chain.ROLES and first != second:
            return "swap", args[0] if len(args) == 3 else "primary", {"role": first, "target": second}
    if name in ("/switch", "/route", "/restart", "/hold", "/temp") and len(args) in (1, 2):
        slot, role = (args[0], args[1]) if len(args) == 2 else ("primary", args[0])
        if role in chain.ROLES:
            if name == "/restart":
                return "restart", slot, {"role": role}
            if name != "/temp":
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
        self.domain_wait = {}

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
        if slot is not None and roles.snapshot(self.base, slot)[1] != pending["revision"]:
            return _view("Профиль изменился. Повторите команду.")
        if action in ("restart", "priority"):
            integrations.operate("bot", action, fields, self.base, self.runtime)
        elif action == "swap":
            success = False
            try:
                roles.swap(slot, pending["revision"], self.base, self.runtime,
                           rail=fields["rail"], assignment=(fields["role"], fields["target"]))
                success = True
            finally:
                events.record("bot", "swap", success, slot, self.base)
        elif action == "mute":
            notify.mute(fields["seconds"], self.base, chat=chat)
            events.record("bot", "notify.mute", True, None, self.base)
        elif action in ("service","speed","report"):
            if not self.target.get("extended") or not _admin(self.target,chat):
                return _view("Расширенные команды выключены.")
            if action == "service":
                bot_tools.service(fields,self.base)
            elif action == "speed":
                return _view(bot_tools.speed(fields,self.base,self.runtime))
            else:
                success = False
                try:
                    delivery.telegram_report(self.target,chat,self.base,self.runtime,
                                             authorized=lambda: access(self.base)==self.target)
                    success = True
                    return _view("Отчёт для поддержки отправлен.")
                except delivery.Failure:
                    return _view("Не удалось отправить отчёт. Проверьте личный чат и VLESS.")
                finally:
                    events.record("bot","support.send",success,None,self.base)
        return _view("Команда принята. Проверьте /status и /events.")

    def _ask(self, chat, title, action, fields, slot=None, rev=None):
        key = secrets.token_hex(12)
        self.pending[chat] = dict(key=key, until=time.monotonic() + 60, slot=slot,
                                  action=action, fields=fields, revision=rev)
        return _view(title + "?\nПодтвердите в течение минуты.",
                     [[_button("Подтвердить", "yes:" + key), _button("Отмена", "no:" + key)]])

    def _extended(self, chat, parts):
        from . import modules
        if parts == ["/services"]:
            state = modules.view(self.base)
            buttons=[[_button("Перезапуск монитора","/restart"), _button("Панель HTTPS","/service udr-vless-web")]]
            lines=["Службы UDR-VLESS"]
            for name,row in state["items"].items():
                lines.append(f"{name} · {row['state']}")
                buttons.append([_button(name + " · " + action.split(".")[0],"/service " + action)
                                for action in state["allowed"] if action.endswith("."+name) and action!="pause.bot"])
            return _view("\n".join(lines),buttons)
        if parts == ["/restart"] or parts[0] == "/service" and len(parts)==2:
            action = "udr-vless" if parts[0]=="/restart" else parts[1]
            fields = bot_tools.service_fields(action,self.base)
            title = "Перезапустить " + action + " · возможен перерыв связи" if action.startswith("udr-") else "Изменить модуль · " + action
            return self._ask(chat,title,"service",fields)
        if parts == ["/report"]:
            return self._ask(chat,"Передать в этот личный чат JSON для поддержки через VLESS","report",{})
        if parts[0] == "/speed":
            slot, role = bot_tools.channel(parts[1:],self.base,self.runtime)
            title = f"Измерить скорость {slot} / {role} · Cloudflare, 2 потока, загрузка и отдача"
            return self._ask(chat,title,"speed",dict(profile=slot,role=role),slot,
                             roles.snapshot(self.base, slot)[1])
        raise ValueError("Используйте /help.")

    def _order(self, chat, parts):
        if len(parts) not in (2, 4, 5) or parts[1] not in SLOTS:
            raise ValueError("Используйте /order ID.")
        slot = parts[1]
        entry, rev = roles.snapshot(self.base, slot)
        if not entry.get("enabled", True):
            raise ValueError("Профиль выключен.")
        if len(parts) > 2 and parts[-1] != rev[:16]:
            return _view(roles.CHANGED)
        if len(parts) == 5:
            return self._prepare(chat, ["/swap", *parts[1:4]], expected=rev)
        available = chain.roles(chain.names(slot, entry, base=self.base))
        reserved = profiles.route_only(profiles.read_registry(self.base)) if slot == "primary" else set()
        choices = [key for key in available if key not in reserved]
        first = parts[2] if len(parts) == 4 else None
        if first and first not in choices:
            raise ValueError("Недоступная роль.")
        labels = display.public(self.base).get(slot, {}).get("channels", {})
        buttons = []
        for role in choices:
            if not any(other != role and (not entry.get("same_ip") or
                       (other in chain.EXTRAS) == (role in chain.EXTRAS))
                       for other in ([first] if first else choices)):
                continue
            command = " ".join(["/order", slot, *([first] if first else []), role, rev[:16]])
            buttons.append([_button(" · ".join(filter(None, (role, labels.get(role)))), command)])
        if not buttons:
            return _view("В профиле нет доступной пары каналов.")
        prompt = "Вторая роль для обмена с " + first if first else "Выберите первую роль"
        return _view(prompt + " · " + slot, [*buttons, [_button("Назад", "/menu " + slot)]])

    def _prepare(self, chat, parts, expected=None):
        action, slot, fields = _intent(parts)
        rev = None
        if slot is not None:
            slot = display.resolve(slot,self.base)
            if slot not in SLOTS:
                raise ValueError("Неверный профиль.")
            old, rev = roles.snapshot(self.base, slot)
            if expected is not None and rev != expected:
                raise ValueError(roles.CHANGED)
            if slot != "primary" and not old.get("enabled"):
                raise ValueError("Профиль выключен.")
            available = chain.roles(chain.names(slot, old, base=self.base))
            if len(available) < 2 or fields.get("role") not in (*available, "auto", None):
                raise ValueError("Для этого действия нужен доступный резерв или другой канал.")
            if action == "swap":
                fields.setdefault("role", "main")
                fields.setdefault("target", "backup")
                chain.exchanged(old, fields["role"], fields["target"])
                if slot == "primary":
                    for key in (fields["role"], fields["target"]):
                        profiles.require_available_role(self.base, key)
            if action == "restart" and "shared" in old:
                raise ValueError("Перезапускайте общий канал в основном профиле.")
            fields.update(id=slot, rail=old["rail"])
        title = {"priority": "Изменить временный приоритет", "restart": "Перезапустить канал",
                 "swap": "Постоянно поменять роли серверов", "mute": "Изменить паузу этого чата"}[action]
        detail = " · ".join(str(x) for x in (slot, fields.get("role")) if x is not None)
        if action == "swap":
            detail += " ↔ " + fields["target"]
            if "main" in (fields["role"], fields["target"]):
                detail += " · изменится основной сервер"
        if fields.get("until_failure"):
            detail += " · до отказа или отмены"
        elif "seconds" in fields and fields.get("role") != "auto":
            detail += " · " + str(fields["seconds"] // 60) + " мин"
        return self._ask(chat,title+" · "+detail,action,fields,slot,rev)

    def reply(self, chat, mode, text, callback=False):
        if not isinstance(text, str) or not 1 <= len(text) <= 96:
            return None
        if callback and text.startswith(("yes:", "no:")):
            return self._confirm(chat, text) if mode == "control" and _admin(self.target,chat) else None
        parts = text.split()
        until = self.domain_wait.pop(chat,0)
        if not callback and len(parts)==1 and not text.startswith("/") and time.monotonic()<until:
            parts.insert(0,"/domain")
        if not parts or not parts[0].startswith("/"):
            return None
        command = parts[0]
        if mode == "group" and command not in ("/start", "/status", "/routes", "/stats", "/week", "/weekly", "/router", "/help"):
            return None
        control = mode=="control" and _admin(self.target,chat)
        extended = control and self.target.get("extended",False)
        if command in ("/start", "/status", "/routes"):
            return _status(integrations.snapshot(self.base, self.runtime),control,
                           display.public(self.base) if mode!="group" else {},extended=extended,group=mode=="group")
        if command == "/help":
            help_text = "/status, /routes, /stats, /week [30], /router"
            if mode != "group":
                help_text += "\n/events, /clients, /selftest, /ip [ID] [канал], /domain сайт, /check сайт, /diag [ID] [канал]"
            if control:
                help_text += ("\n/switch канал, /route ID канал, /hold [ID] канал до отказа, /temp [ID] канал на 5 минут,"
                              " /auto [ID], /restart [ID] канал, /swap [ID] [роль1 роль2], /order ID, /mute минуты")
            if extended:
                help_text += "\n/services, /restart (монитор), /speed [ID] [канал], /report"
            return _view(help_text)
        if command == "/events":
            rows = events.recent(12, self.base)
            return _view("\n".join(time.strftime("%d.%m %H:%M", time.gmtime(row["time"])) + " UTC · "
                                   + row["operation"] + (" ✓" if row["ok"] else " ×") for row in rows) or "Нет событий.")
        if command == "/stats":
            return _view(bot_tools.stats(self.base,self.runtime))
        if command in ("/week", "/weekly"):
            if parts[1:] not in ([],["1"],["7"],["30"]):
                raise ValueError("Укажите 1, 7 или 30 дней.")
            data = reports.report(int(parts[1]) if len(parts)==2 else 7, self.base, self.runtime)
            return _view(notify.report_text(data))
        if command == "/router":
            data = reports.report(1, self.base, self.runtime)
            host = data["host"]
            return _view("CPU {}% · RAM {}% · {} °C · conntrack {}%\n{}".format(
                *(host.get(key) if host.get(key) is not None else "—" for key in
                  ("cpu_pct", "memory_pct", "temperature_c", "conntrack_pct")),
                "\n".join(notify.ALERTS.get(w, "") for w in data["warnings"]) or "Предупреждений нет."))
        if command == "/clients":
            return _view(bot_tools.clients(self.base,self.runtime,full=extended))
        if command in ("/domain","/check"):
            if len(parts)==1:
                self.domain_wait[chat] = time.monotonic()+60
                return _view("В течение минуты пришлите домен без пути и параметров.")
            if len(parts)!=2:
                raise ValueError("Укажите один домен.")
            return _view(bot_tools.domain(parts[1],self.base,self.runtime))
        if command in ("/ip","/diag","/diagnose"):
            return _view(bot_tools.diagnostic(command,parts[1:],self.base,self.runtime,full=control))
        if command == "/selftest":
            result = selftest.report(self.base, self.runtime)
            return _view(selftest.explain(result))
        if not control:
            return _view("Доступен только просмотр.")
        if extended and (command in ("/speed","/services","/service","/report") or parts==["/restart"]):
            return self._extended(chat,parts)
        if command == "/order":
            return self._order(chat, parts)
        if command == "/menu" and len(parts) == 2 and parts[1] in SLOTS:
            slot = parts[1]
            entry, _ = roles.snapshot(self.base, slot)
            available = chain.roles(chain.names(slot, entry, base=self.base))
            if len(available) < 2:
                return _view("В профиле один канал. Добавьте резерв на UDR.")
            return _menu(slot, available[2:], shared="shared" in entry)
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
        command = text.split()[0]
        expensive = (command in ("/selftest", "/ip", "/clients", "/diag", "/diagnose", "/stats", "/week", "/weekly")
                     or command in ("/domain","/check") and len(text.split())>1
                     or not text.startswith("/") and chat in self.domain_wait)
        rate = "probe" if expensive else ("callback:" if query else "chat:") + chat
        if now - self.last.get(rate, -1e9) < (20 if expensive else .75):
            return
        self.last[rate] = now
        try:
            view = self.reply(chat, mode, text, query is not None)
        except (ValueError, KeyError, TypeError, OSError, RuntimeError, IndexError, subprocess.SubprocessError):
            view = _view("Команда не выполнена. Проверьте /help, /status и журнал.")
        if view and access(self.base) == self.target:
            delivery.telegram(self.target, "sendMessage", dict(chat_id=chat, **view), devices)


def poll(bot, stop=None):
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
    if (stop and stop.is_set()) or access(bot.base) != target:
        return
    offset = params["offset"]
    if start and not items:
        config.save(bot.base / OFFSET, {"grant": target["grant"], "offset": 0})
    for item in items:
        if stop and stop.is_set():
            return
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
            poll(bot, stop)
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
