"""Interactive SSH status view with no configuration or endpoint secrets."""
import os
import select
import shutil
import sys
import time
import textwrap

from . import config, events, integrations, notify, profiles, profile_control, reports, selftest


def _size(n):
    if n is None:
        return "—"
    for unit in ("Б", "КиБ", "МиБ", "ГиБ"):
        if n < 1024 or unit == "ГиБ":
            return f"{n:.1f} {unit}"
        n /= 1024


def _percent(value):
    return "—" if value is None else f"{100 * value:.1f}%"


def _channel(data):
    mark = "*" if data["active"] else " "
    latency = data.get("latency_seconds")
    if latency is None:
        return mark + "нет ответа"
    return f"{mark}{round(1000 * latency)} мс · {_percent(data.get('probe_loss_ratio'))}"


def overview(snapshot, selected="primary"):
    host = snapshot["host"]
    resources = [
        "CPU " + _percent(host["cpu_ratio"]), "RAM " + _size(host["memory_used_bytes"]),
        "Диск свободно " + _size(host.get("disk_free_bytes"))]
    if host.get("temperature_c") is not None:
        resources.append(f"{host['temperature_c']} °C")
    lines = ["   Профиль    Основной HTTPS       Резервный HTTPS      RX / TX, бит/с"]
    for slot, profile in snapshot["profiles"].items():
        pointer = ">" if selected == slot else " "
        label = "0" if slot == "primary" else slot
        head = f"{pointer}  {label:<10} "
        if not profile["enabled"] or not profile["ready"]:
            lines.append(head + ("Нет свежих данных" if profile["enabled"] else "Отключён"))
            continue
        if profile.get("emergency_wan"):
            lines.append(head + "Аварийный WAN · IPv4 без VLESS")
            continue
        main, backup = (profile["channels"].get(role) for role in config.ROLES)
        active = profile["channels"].get(profile.get("active"), {})
        rates = " / ".join(str(active.get(key) if active.get(key) is not None else "—")
                           for key in ("rx_bps", "tx_bps"))
        spare = _channel(backup) if backup else "без резерва"
        lines.append(head + f"{_channel(main):<21}{spare:<21}{rates}")
        if not active:
            lines.append("              Нет активного канала · проверьте защиту и маршруты")
        choice = profile.get("temporary_priority") or {}
        if choice.get("role"):
            ttl = "до отказа" if choice.get("until_failure") else str(choice["remaining_seconds"]) + " с"
            lines.append("              Ручной выбор · " + choice["role"] + " · " + ttl)
        if active.get("probe_rx"):
            lines.append(f"              Идёт трафик · HTTPS {active.get('probe_age_seconds')} с назад")
        for role, channel in list(profile["channels"].items())[2:]:
            lines.append(f"              {role} · {_channel(channel)}")
    return [" · ".join(resources), "", *lines, "", "* активный канал, рядом задержка и доля ошибок HTTPS"]


def journal(limit=16):
    return ["Последние события", *[
        time.strftime("%d.%m %H:%M:%S", time.localtime(item["time"])) +
        "  " + item["origin"] + " · " + item["operation"] +
        (" · " + item["profile"] if item.get("profile") else "") +
        (" · ок" if item["ok"] else " · ошибка") for item in events.recent(limit)]]


def _priority(slot, role, hold=False):
    entry = config.read(config.BASE / "config.json") if slot == "primary" else profiles.read_registry().get(slot)
    if not entry or not entry.get("enabled", True):
        raise ValueError("Профиль отсутствует или отключён.")
    profile_control.request("priority", {"id": slot, "rail": entry["rail"], "role": role,
                                         "seconds": 0 if role == "auto" or hold else 300,
                                         **({"until_failure": True} if hold and role != "auto" else {})})


PAGES = ("summary", "channels", "services", "events", "diagnose", "audit", "help")
PAGE_KEYS = dict(zip(("o", "c", "s", "j", "d", "u", "?"), PAGES))
TITLES = dict(zip(PAGES, ("Обзор", "Каналы", "Службы", "События", "Диагностика", "Аудит", "Команды")))
COMMANDS = [
    "Проверка состояния",
    "  udr-vless audit                   Файлы, процессы, TUN и защита",
    "  udr-vless diagnose                Первая проблема и следующий шаг",
    "  udr-vless selftest --full         Живые проверки всех каналов",
    "  udr-vless translate --help        Замеры Google Переводчика",
    "  udr-vless domain example.org      Маршрут назначения",
    "  udr-vless report --days 7         Сводка за неделю",
    "  udr-vless events --limit 20       Последние действия",
    "  udr-vless drift                   Отличия от установленной версии",
    "  udr-vless backup schedule status  Состояние копирования",
    "",
    "Управление на экране каналов",
    "  0–8 выбрать профиль, m основной, b резерв, e и 1–6 дополнительный",
    "  h срок приоритета, a автовыбор, y подтвердить, n отменить",
    "  q выход, r обновить, ↑↓ строки, p/n страницы, Home/End начало и конец",
    "  Команды изменения профиля требуют подтверждения.",
]


def services(data):
    lines = ["Службы и предупреждения UDR"]
    if not data.get("fresh"):
        return lines + ["Нет свежей сводки. Выполните udr-vless audit."]
    sampled = time.strftime("%d.%m %H:%M:%S", time.localtime(data["last_sample"]))
    lines.append("Последний замер · " + sampled)
    checks = data.get("checks", {})
    for key, name in (("udr-vless", "Маршрутизация"), ("udr-vless-web", "Веб-панель"), ("clock", "Часы")):
        if key in checks:
            lines.append("  " + name + " · " + {True: "OK", False: "ошибка"}.get(checks[key], "нет данных"))
    for key, name in (("oom", "Ошибки памяти"), ("io", "Ошибки диска")):
        count = checks.get(key)
        lines.append("  " + name + " за сутки · " + (str(count) if type(count) is int else "нет данных"))
    ct = data.get("conntrack") or {}
    if type(ct.get("count")) is int and type(ct.get("max")) is int:
        lines.append(f"  Conntrack · {ct['count']} / {ct['max']}")
    if data.get("disk_days_left") is not None:
        lines.append("  Прогноз заполнения диска · " + str(data["disk_days_left"]) + " дн.")
    messages = [notify.ALERTS.get(key, "Проверьте udr-vless router") for key in data.get("warnings", ())]
    lines.extend(["  ! " + text for text in messages] or ["Предупреждений нет."])
    return lines


def _content(page, selected, report=None):
    if page == "help":
        return COMMANDS
    if page == "events":
        return journal(50)
    if page == "diagnose":
        return selftest.explain(selftest.report()).splitlines()
    if page == "audit":
        from . import host_audit
        return host_audit.lines(host_audit.inspect())
    if page == "channels":
        return overview(integrations.snapshot(), selected)
    status = services(report or reports.report(1))
    if page == "services":
        return status
    return [*overview(integrations.snapshot(), selected), "", *status, "", *journal(5), "",
            "Команды · udr-vless audit · udr-vless diagnose · udr-vless dashboard --page help"]


def _plain(line):
    return "".join(c if c.isprintable() else " " for c in line)


def _fold(lines, width):
    result = []
    for line in lines:
        text = _plain(line)
        if len(text) <= width:
            result.append(text)
        else:
            result.extend(textwrap.wrap(text, width, replace_whitespace=False, break_on_hyphens=False) or [""])
    return result


def _frame(content, page, offset, width, height, term, prompt, focus=False):
    width, height = max(1, width - 1), max(1, height - 1)
    body = _fold(content, width)
    if width >= 68:
        footer = ["o обзор  c каналы  s службы  j события  d проверка  u аудит  ? помощь",
                  f"0–8 профиль  m/b/e канал  h срок ({term})  a авто  p/n листать  q выход"]
    else:
        footer = ["o c s j d u · ? помощь · p/n листать · q выход", "0–8 профиль · m/b/e · h " + term + " · a авто"]
    if height < 9:
        footer = ["? помощь · p/n листать · q выход"]
    footer = (_fold([prompt], width) if prompt else []) + footer
    footer = footer[:max(0, height - 2)]
    visible = max(1, height - len(footer) - 1)
    if focus:
        offset = next((i for i, line in enumerate(body) if line.startswith(">")), 0)
    offset = max(0, min(offset, len(body) - visible))
    position = f" {offset+1}–{min(offset+visible, len(body))}/{len(body)}" if len(body) > visible else ""
    head = "UDR-VLESS · " + TITLES[page] + position + " · " + time.strftime("%d.%m.%Y %H:%M:%S")
    lines = [head, *body[offset:offset + visible], *footer]
    return "\n".join(line[:width] for line in lines[:height]), offset, visible


def _key(fd):
    raw = os.read(fd, 1)
    if raw != b"\x1b":
        return raw.decode("ascii", "replace").lower()
    # Do not interpret the last letter of an arrow sequence as an action.
    seq = b""
    while len(seq) < 12 and select.select([fd], [], [], .08)[0]:
        part = os.read(fd, 1)
        if not part:
            break
        seq += part
        if len(seq) > 1 and 64 <= part[0] <= 126:
            break
    return {b"[A": "up", b"[B": "down", b"OA": "up", b"OB": "down",
            b"[5~": "p", b"[6~": "n", b"[H": "home", b"[F": "end",
            b"[1~": "home", b"[4~": "end"}.get(seq, "cancel")


def run(once=False, page=None):
    if once or page == "all" or not (sys.stdin.isatty() and sys.stdout.isatty()):
        pages = ("summary", "diagnose", "audit", "help") if page == "all" else (page or "summary",)
        for key in pages:
            print("UDR-VLESS · " + TITLES[key])
            print("\n".join(_plain(line) for line in _content(key, "primary")))
        return
    import termios
    import tty

    fd = sys.stdin.fileno()
    original = termios.tcgetattr(fd)
    selected, page, pending, message = "primary", page or "channels", None, ""
    roles = {"m": "main", "b": "backup", "a": "auto"}
    hold = selecting_extra = focus = False
    offset, cache = 0, {}
    try:
        tty.setcbreak(fd)
        print("\033[?1049h\033[?25l", end="")
        while True:
            width, height = shutil.get_terminal_size((92, 24))
            expires, content = cache.get(page, (0, None))
            if expires <= time.monotonic():
                try:
                    content = _content(page, selected)
                except (OSError, ValueError, RuntimeError, TypeError, KeyError, AttributeError):
                    content = ["Нет данных. Проверьте udr-vless audit и состояние служб."]
                delay = 15 if page in ("audit", "services", "diagnose") else 2
                cache[page] = (time.monotonic() + delay, content)
            term = "до отказа" if hold else "на 5 мин"
            action = "автовыбор" if pending == "auto" else f"{pending} {term}"
            prompt = (f"Профиль {selected} · {action} · подтвердить Y, отменить N" if pending else message)
            if selecting_extra:
                prompt = f"Дополнительный резерв 1–6 {term}, отменить N"
            frame, offset, visible = _frame(content, page, offset, width, height, term, prompt, focus)
            focus = False
            print("\033[H\033[2J" + frame, end="", flush=True)
            if not select.select([fd], [], [], 5)[0]:
                continue
            key = _key(fd)
            if key in ("q", "", "\x03"):
                break
            message = ""
            if selecting_extra:
                selecting_extra = False
                if key in "123456":
                    pending = "extra" + key
            elif pending:
                if key == "y":
                    try:
                        _priority(selected, pending, hold)
                        events.record("cli", "dashboard.priority", True, selected)
                        message = "Запрос принят."
                    except (OSError, ValueError):
                        events.record("cli", "dashboard.priority", False, selected)
                        message = "Изменение не подтверждено. Проверьте профиль и контроллер."
                    cache.clear()
                pending = None
            elif key in ("up", "down", "p", "n"):
                offset += {"up": -1, "down": 1, "p": -visible, "n": visible}[key]
            elif key in ("home", "end"):
                offset = 0 if key == "home" else 10**6
            elif key == "r":
                cache.clear()
            elif key in PAGE_KEYS:
                page, offset = PAGE_KEYS[key], 0
            elif key in "012345678":
                selected, page, focus = "primary" if key == "0" else key, "channels", True
                cache.clear()
            elif page in ("channels", "summary"):
                if key == "h":
                    hold = not hold
                elif key == "e":
                    selecting_extra = True
                elif key in roles:
                    pending = roles[key]
    except KeyboardInterrupt:
        pass
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, original)
        print("\033[?25h\033[?1049l", end="", flush=True)
