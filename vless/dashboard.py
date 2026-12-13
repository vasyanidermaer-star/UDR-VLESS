"""Interactive SSH status view with no configuration or endpoint secrets."""
import os
import select
import shutil
import sys
import time

from . import config, events, integrations, profiles, profile_control, selftest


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


def run(once=False):
    if once or not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("\n".join(overview(integrations.snapshot())))
        return
    import termios
    import tty

    fd = sys.stdin.fileno()
    original = termios.tcgetattr(fd)
    selected, page, pending, message = "primary", "c", None, ""
    roles = {"m": "main", "b": "backup", "a": "auto"}
    hold = selecting_extra = False
    try:
        tty.setcbreak(fd)
        print("\033[?1049h\033[?25l", end="")
        while True:
            width, height = shutil.get_terminal_size((92, 24))
            content = (journal() if page == "j" else selftest.explain(selftest.report()).splitlines()
                       if page == "d" else overview(integrations.snapshot(), selected))
            lines = ["UDR-VLESS  ·  " + time.strftime("%d.%m.%Y %H:%M:%S"), "", *content]
            term = "до отказа" if hold else "на 5 мин"
            action = "автовыбор" if pending == "auto" else f"{pending} {term}"
            prompt = (f"Профиль {selected} · {action} · подтвердить Y, отменить N" if pending else message)
            if selecting_extra:
                prompt = f"Дополнительный резерв 1–6 {term}, отменить N"
            footer = ["", prompt, "0–8 профиль  c каналы  j события  d диагностика  q выход",
                      f"m основной  b резерв  e доп. резерв  h срок ({term})  a автовыбор"]
            plain = ["".join(c if c.isprintable() else " " for c in line)[:max(1, width - 1)]
                     for line in [*lines[:max(1, height - 5)], *footer]]
            print("\033[H\033[2J" + "\n".join(plain), end="", flush=True)
            if not select.select([fd], [], [], 5)[0]:
                continue
            key = os.read(fd, 1).decode("ascii", "ignore").lower()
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
                pending = None
            elif key == "h":
                hold = not hold
            elif key == "e":
                selecting_extra = True
            elif key in ("c", "j", "d"):
                page = key
            elif key in "012345678":
                selected, page = "primary" if key == "0" else key, "c"
            elif key in roles:
                pending = roles[key]
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, original)
        print("\033[?25h\033[?1049l", end="", flush=True)
