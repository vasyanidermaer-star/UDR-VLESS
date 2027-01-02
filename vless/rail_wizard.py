"""Line-oriented SSH wizard. Discovery never writes a file or changes UniFi."""
import select
import sys
import time
import textwrap

from . import pbr, rail, setup_log as log
from .setup_log import ERRORS, Problem

INTERVAL = 5
WAIT = 120
HELP = """В UniFi Network откройте настройки VPN, затем VPN Client.
Создайте WireGuard VPN Client, импортируйте rail.conf и сохраните.
Статус Disconnected ожидаем. Это технический профиль UDR-VLESS.
Реальное соединение WireGuard не требуется.

Создайте Policy-Based Route для одного тестового устройства.
Выберите назначение Any и созданный VPN Client.
Включите Kill Switch и сохраните правило."""
DETAILS = """Файл можно скачать по SCP с роутера в локальной сети.
Храните файл в закрытом месте. Он содержит приватный ключ.
В UniFi выберите отдельный VPN Client, не меняйте ваш рабочий VPN.
Для правила выберите источник (Source) и весь трафик (Any).
Оставьте компьютер управления вне тестового правила.
Если правило уже создано, подождите, пока UniFi применит изменения.
Проверьте Kill Switch в редакторе правила вручную."""
LABELS = {
    None: "Рекомендуется",
    "RAIL_NOT_FOUND": "Нет интерфейса",
    "RAIL_ALREADY_USED": "Уже используется",
    "RAIL_NOT_DEDICATED": "Сторонний VPN",
    "RAIL_UNVERIFIED": "Недостаточно данных",
    "RAIL_CONFIG_MISMATCH": "Не совпадает rail.conf",
    "UNIFI_PENDING": "Применяются настройки",
    "PBR_NOT_FOUND": "Требуется PBR",
    "PBR_INVALID": "Проверьте правило",
    "WAN_NOT_FOUND": "Нет WAN",
}


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty()


def _ask(prompt):
    reply = input(prompt).strip().lower()
    if reply == "q":
        raise Problem("USER_CANCELLED")
    return reply


def _line(message):
    print(textwrap.fill(message, 78))


def _help(base):
    print("\nФайл", base / "rail.conf")
    print(HELP, DETAILS, sep="\n\n")


def _show(base):
    if not interactive():
        raise Problem("INPUT_REQUIRED")
    value, stamp = rail.read_file(base)
    if not rail.identity(value, stamp):
        print("Файл rail.conf ещё не создан.")
        return
    print("Внимание! Не отправляйте приватный ключ другим людям.")
    print(value)


def _prepare(base, regenerate=False):
    log.stage("rail_file")
    text, stamp = rail.read_file(base)
    if text is not None:
        if regenerate:
            print("Новые ключи заменят прежние. Потребуется заново импортировать")
            print("rail.conf в UniFi. Сохраните исходный файл перед заменой.")
            if _ask("Для замены введите REIMPORT, Enter оставит прежний файл > ") != "reimport":
                print("Файл оставлен без изменений.")
                return False
        else:
            print("Файл rail.conf уже существует.")
            choice = _ask("[Enter] Использовать существующий файл  [G] Новые ключи  [Q] Выйти > ")
            if choice == "g":
                return _prepare(base, True)
            if choice:
                return False
    rail.prepare(base, replace_stamp=stamp if regenerate else None)
    log.report()
    print("\nКонфигурация WireGuard подготовлена")
    print("Файл", base / "rail.conf")
    print(HELP)
    return True


def _table(rows):
    print("\nПрофили WireGuard в UniFi")
    print(f"{'N':>3}  {'Интерфейс':15} {'IP-адрес':18} {'PBR':7} Состояние")
    for number, row in enumerate(rows, 1):
        print(f"{number:>3}  {row.name:15} {row.address or '-':18} {row.pbr_state:7} {LABELS[row.code]}")


def _details(row, existing, extra=False):
    print("\nПроверка конфигурации UniFi")
    print("[ OK ] Файл rail.conf найден" if existing else "[ -- ] Локального rail.conf нет")
    if row.code == "RAIL_NOT_FOUND":
        print("[ !! ] WireGuard VPN Client не найден")
    else:
        print("[ OK ] WireGuard VPN Client обнаружен" if row.signature or row.code == "PBR_NOT_FOUND"
              else "[ -- ] Проверяем интерфейс VPN Client")
    print("       Интерфейс", row.name)
    print("       Адрес", row.address or "ещё не назначен")
    if row.ready:
        print("[ OK ] Правило Policy-Based Route найдено")
        print("[ OK ] Профиль выделен для маршрутизации и свободен")
        if extra:
            print("       Таблица {table}, fwmark {mark}, WAN {wan}".format(**row.route))
    else:
        _line("[ !! ] " + ERRORS[row.code])
        if row.hint:
            _line(row.hint)
        if extra:
            print("       Код", row.code)
    print("[ -- ] Kill Switch. Требуется ручная проверка в UniFi.")


def _state(rows):
    ready = [item for item in rows if item.ready]
    if len(ready) == 1:
        return ready[0].name, None
    if len(ready) > 1:
        return None, "RAIL_AMBIGUOUS"
    for code in ("PBR_NOT_FOUND", "PBR_INVALID", "WAN_NOT_FOUND", "UNIFI_PENDING",
                 "RAIL_CONFIG_MISMATCH", "RAIL_UNVERIFIED", "RAIL_ALREADY_USED", "RAIL_NOT_DEDICATED"):
        for item in rows:
            if item.code == code:
                return item.name, code
    return (rows[0].name, rows[0].code) if len(rows) == 1 else (None, "RAIL_NOT_FOUND")


def _discover(base, primary):
    log.stage("rail_selection")
    rows = rail.scan(base, primary=primary)
    name, code = _state(rows)
    log.stage("rail_selection", name)
    log.report(code)
    return rows


def _wait(base, rows, primary):
    """Canonical terminal mode works over SSH/tmux; no raw input or polling stdin."""
    if not interactive() or any(x.ready for x in rows):
        return rows, False
    deadline = time.monotonic() + WAIT
    print("\nОжидание настройки UniFi. Проверка каждые 5 секунд до 120 секунд.")
    print("[Enter] Проверить сейчас  [M] Выбрать вручную  [Q] Выйти")
    print("[C] Показать конфигурацию с ключом  [H] Инструкция")
    previous = None
    while not any(x.ready for x in rows):
        status = _state(rows)
        if status != previous:
            previous = status
            name, code = status
            if code == "PBR_NOT_FOUND":
                print("[ OK ] WireGuard VPN Client обнаружен", name)
                print("[ .. ] Ожидание правила Policy-Based Route")
            else:
                print("[ .. ]", ERRORS[code])
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            readable = select.select([sys.stdin], [], [], min(INTERVAL, remaining))[0]
        except (OSError, ValueError):
            print("Автоматическая проверка недоступна. Используйте меню.")
            return rows, False
        if readable:
            answer = _ask("")
            if answer == "m":
                return rows, True
            if answer == "h":
                _help(base)
            elif answer == "c":
                _show(base)
            elif answer:
                print("Нажмите Enter, M, C, H или Q.")
            else:
                return _discover(base, primary), False
        elif time.monotonic() < deadline:
            rows = _discover(base, primary)
    if not any(x.ready for x in rows):
        print("Автоожидание завершено. Проверку можно повторить в меню.")
    return rows, False


def _can_create(rows):
    # A verified technical interface with an incomplete rule needs UniFi, not new keys.
    return not rows or not all(row.code in {"PBR_NOT_FOUND", "PBR_INVALID", "WAN_NOT_FOUND"}
                               for row in rows)


def _menu(rows, existing, manual):
    ready = [row for row in rows if row.ready]
    if len(rows) > 1 or manual:
        _table(rows)
    if len(ready) == 1 and not manual:
        row = ready[0]
        _details(row, existing)
        print("\nОбнаружен подходящий профиль", row.name)
        print("[Enter] Использовать", row.name, "и продолжить установку")
        print("[R] Проверить снова  [M] Выбрать другой  [D] Диагностика  [Q] Выйти")
        return _ask("Выберите действие [Enter] > ") or row.name
    if not rows and not existing and not manual:
        print("\nПодходящий профиль WireGuard пока не найден.")
        print("Нужен выделенный WireGuard VPN Client с правилом маршрутизации UniFi.")
        print("[1] Создать конфигурацию WireGuard")
        print("[2] Проверить повторно")
        print("[3] Показать подробную инструкцию")
        print("[Q] Выйти из установки")
        return _ask("Выберите действие [1] > ") or "1"
    if not manual and len(rows) <= 1:
        if rows:
            _details(rows[0], existing)
        elif existing:
            print("\nФайл rail.conf уже существует. Импортируйте его в UniFi.")
        if existing:
            print("[C] Показать конфигурацию с ключом  [A] Автопроверка")
            if not rows or rows[0].code in ("RAIL_CONFIG_MISMATCH", "RAIL_NOT_DEDICATED"):
                print("[G] Заменить ключи с подтверждением")
        elif _can_create(rows):
            print("[C] Подготовить отдельный профиль")
        print("[Enter] Проверить повторно  [H] Инструкция  [D] Диагностика  [Q] Выйти")
        return _ask("Выберите действие [Enter] > ") or "r"
    print("[R] Обновить список  [C] Создать новый профиль  [Q] Выйти"
          if _can_create(rows) else "[R] Обновить список  [Q] Выйти")
    print("[D] Диагностика  [H] Инструкция")
    return _ask("Введите номер или имя профиля [Enter обновит список] > ") or "r"


def choose(base, name=None, *, primary=False):
    if name:
        log.stage("rail_selection", name)
        return rail.selected(rail.scan(base, primary=primary), name)
    if not interactive():
        raise Problem("INPUT_REQUIRED", "Для автоматизации используйте --answers.")
    print("\nШаг 1. Настройка маршрутизации UniFi")
    manual = False
    first = True
    pending = None
    while True:
        rows = None
        try:
            rows, pending = (_discover(base, primary) if pending is None else pending), None
            existing = (base / "rail.conf").exists()
            if first and existing and not rows:
                print("Уже есть", base / "rail.conf")
                print(HELP)
                rows, manual = _wait(base, rows, primary)
            first = False
            single_default = not manual and sum(row.ready for row in rows) == 1
            multiple = (len(rows) > 1 or manual) and not single_default
            initial = not manual and not rows and not existing
            reply = _menu(rows, existing, manual)
            if reply == "r" or (initial and reply == "2"):
                manual = False
                continue
            if reply == "m":
                manual = True
                continue
            if reply == "h" or (initial and reply == "3"):
                _help(base)
                continue
            if reply == "d":
                for row in rows:
                    _details(row, existing, True)
                if not rows:
                    print(ERRORS["RAIL_NOT_FOUND"])
                continue
            if reply == "c" and existing and not multiple and not single_default:
                _show(base)
                continue
            waiting = reply == "a" and existing and not single_default
            if ((reply == "1" and initial)
                    or (reply == "c" and not initial and not single_default and _can_create(rows))
                    or (reply == "g" and existing and not multiple and not single_default
                        and (not rows or rows[0].code in ("RAIL_CONFIG_MISMATCH", "RAIL_NOT_DEDICATED")))):
                waiting = _prepare(base, reply == "g")
                if not waiting:
                    continue
            if waiting:
                pending, manual = _wait(base, _discover(base, primary), primary)
                # Return to a visible menu. A discovery result never commits a choice.
                continue
            if reply.isascii() and reply.isdigit() and len(reply) <= 4 and 1 <= int(reply) <= len(rows):
                reply = rows[int(reply) - 1].name
            if not pbr.RAIL.fullmatch(reply):
                print("Нет такого пункта. Выберите действие из меню.")
                continue
            log.stage("rail_selection", reply)
            row = rail.selected(rows, reply)
            rail.confirm(base, row, primary=primary)
            return row
        except Problem as exc:
            if exc.code in ("USER_CANCELLED", "INPUT_REQUIRED"):
                raise
            log.report(exc.code)
            _line(str(exc))
            if rows is None or exc.code in ("RAIL_CONFIG_INVALID", "RAIL_UNVERIFIED"):
                print("[Enter] Проверить повторно  [H] Инструкция  [Q] Выйти")
                if _ask("Выберите действие [Enter] > ") == "h":
                    _help(base)
