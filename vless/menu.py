"""Interactive rerun menu. Each operation acquires its own normal CLI locks."""
import json
from pathlib import Path
import subprocess
import sys

BASE = Path("/data/udr-vless")
READ = {
    "1": ("Состояние и выбор канала", ("dashboard",)),
    "2": ("Службы и предупреждения", ("dashboard", "--page", "services")),
    "3": ("Проверить маршруты и каналы", ("selftest", "--explain")),
    "4": ("Найти причину сбоя", ("diagnose",)),
    "5": ("Сверить файлы и привязки", ("drift",)),
    "6": ("События", ("events",)),
    "7": ("Статистика за неделю", ("stats",)),
}
OPTIONS = {"8": "Изменить ссылки VLESS", "9": "Восстановить службы", "10": "Проверить обновление через VLESS",
           "11": "Настроить экран при входе по SSH", "12": "Фоновые модули",
           "13": "Версии компонентов", "14": "Журнал обновления", "0": "Выход"}


def _command(cli, *args):
    return subprocess.run([cli, *args]).returncode


def _json(cli, *args):
    job = subprocess.run([cli, *args], stdout=subprocess.PIPE)
    if job.returncode:
        raise ValueError("Операция не завершена.")
    data = json.loads(job.stdout)
    if not isinstance(data, dict):
        raise ValueError("Неверный ответ установленной команды.")
    return data


def _update(cli):
    item = _json(cli, "update", "check", "--via", "tunnel")["release"]
    print("UDR-VLESS", item["version"], "·", item.get("branch") or item["channel"], "· CI", item["ci"])
    print("Git", item["commit"])
    print("SHA-256", item["sha256"])
    if not item["newer"] or item["ci"] != "success":
        print("Нет более новой сборки с успешной проверкой.")
        return
    if input("Проверить комплект и настройки? [y/N] ").strip().lower() not in ("y", "д"):
        return
    choice = ["--channel", item["channel"], "--version", item["version"], "--sha256", item["sha256"], "--via", "tunnel"]
    if item["channel"] == "branch":
        choice += ["--branch", item["branch"]]
    if item["channel"] in ("branch", "beta"):
        choice += ["--commit", item["commit"]]
    review = _json(cli, "update", "verify", *choice)
    if not review.get("validated") or review.get("release") != item:
        raise ValueError("Сведения о выпуске изменились. Повторите проверку.")
    if input("Сверьте SHA-256. Службы будут перезапущены. Для установки введите UPDATE   ") == "UPDATE":
        if not _command(cli, "update", "apply", *choice):
            print("Запустите меню заново для работы с новой версией.")
            return True


def _modules(cli):
    from vless import modules
    if _command(cli, "modules", "status"):
        return
    name = input("Модуль (" + ", ".join(modules.NAMES) + ") или Enter для выхода   ").strip()
    if name not in modules.NAMES:
        return
    action = input("Действие (pause, resume, restart) или Enter для выхода   ").strip()
    if action in modules.OPS and input(f"Подтвердить {action} {name}? [y/N] ").lower() in ("y", "д"):
        _command(cli, "modules", action, name)


def _login(cli):
    if _command(cli, "ssh-login", "status"):
        return
    mode = input("При входе по SSH (summary, dashboard, off) или Enter для выхода   ").strip()
    if mode not in ("summary", "dashboard", "off"):
        return
    args = ["ssh-login", mode]
    if mode != "off" and input("Скрыть MOTD и время последнего входа для root через .hushlogin? [y/N] ").lower() in ("y", "д"):
        args.append("--quiet")
    if input("Применить для последующих входов? [y/N] ").lower() in ("y", "д"):
        _command(cli, *args)


def run(base=BASE):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Для меню нужен интерактивный терминал SSH.")
    cli = str(base / "udr-vless")
    while True:
        try:
            print("\nUDR-VLESS · управление установленным комплектом")
            for number, name in {**{k:v[0] for k,v in READ.items()}, **OPTIONS}.items():
                print(f"{number:>2}  {name}")
            key = input("Выбор [0]   ").strip().lower()
            if key in ("", "q", "0"):
                return
            if key in READ:
                _command(cli, *READ[key][1])
            elif key in ("8", "9"):
                detail = "изменить ссылки" if key == "8" else "восстановить и перезапустить службы"
                if input(f"Возможен перерыв связи. Подтвердите действие «{detail}» [y/N] ").lower() in ("y", "д"):
                    _command(cli, "configure" if key == "8" else "restore")
            elif key == "10":
                if _update(cli):
                    return
            elif key == "11":
                _login(cli)
            elif key == "12":
                _modules(cli)
            elif key in ("13", "14"):
                _command(cli, *(("versions",) if key == "13" else ("update", "log")))
            else:
                print("Укажите номер пункта.")
        except (KeyboardInterrupt, EOFError):
            print()
            return
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            print("Не удалось завершить действие. Проверьте состояние командой udr-vless diagnose.")
