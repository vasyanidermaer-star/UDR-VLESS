"""First-install handoff. Runs from the verified kit under install.lock."""
import os
from pathlib import Path
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, core_release, package, pbr, rail, rail_wizard, remote, setup_log as log


def pinned(path):
    machine = "aarch64" if core_release.architecture() == "arm64" else "x86_64"
    try:
        info = path.lstat()
        return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                and info.st_size <= core_release.LIMIT and not info.st_mode & 0o022
                and core_release.digest(path) == remote.BUILDS[machine][2])
    except (OSError, ValueError):
        return False


def _check_targets(base):
    if (base / "config.json").exists() or (base / "config.json").is_symlink():
        raise ValueError("Обнаружена конфигурация UDR-VLESS. Используйте --update.")
    for name in ("app", "xray", "udr-vless"):
        path = base / name
        if path.is_symlink() or (path.exists() and not (path.is_dir() if name == "app" else path.is_file())):
            raise ValueError("Небезопасный путь установки " + name)
    if (base / "xray-selected.json").exists() or (base / "xray-selected.json").is_symlink():
        raise ValueError("Сохранена отдельно выбранная версия Xray. Проверьте резервную копию.")


def resume(base, args):
    _check_targets(base)
    if not any((base / f).exists() for f in ("app", "xray", "udr-vless")):
        return
    log.stage("resume")
    log.report()
    if args.rail or not rail_wizard.interactive():
        return
    while True:
        print("\nОбнаружена незавершённая установка UDR-VLESS")
        try:
            current = Path(__file__).resolve().parents[1]
            package.verify(base / "app", installer_hash=package.digest(package.read(current / "install.sh")))
            print("[ OK ] Файлы приложения проверены")
        except (OSError, ValueError, UnicodeError):
            print("[ -- ] Приложение будет восстановлено из проверенного комплекта")
        if pinned(base / "xray"):
            print("[ OK ] Xray проверен для этой архитектуры")
        else:
            print("[ -- ] Будет установлен Xray из проверенного архива")
        try:
            exists = rail.identity(*rail.read_file(base))
            print("[ OK ] Файл rail.conf проверен" if exists else "[ -- ] Файл rail.conf отсутствует")
            rows = rail.scan(base)
            if any(row.ready for row in rows):
                print("[ OK ] Подходящий профиль обнаружен")
            else:
                print("[ -- ] Профиль ещё не готов. Продолжите настройку в мастере.")
        except log.Problem as exc:
            print("[ !! ]", exc)
        print("[ -- ] Основная конфигурация отсутствует")
        if args.web:
            print("[ -- ] Веб-панель ещё не проверена")
        choice = rail_wizard._ask("[Enter] Продолжить установку  [R] Проверить снова  [Q] Выйти > ")
        if not choice:
            return
        if choice != "r":
            print("Выберите Enter, R или Q.")


def stage_core(base, tmp):
    src, dest = base / "xray", tmp / "xray"
    if not pinned(src):
        return False
    shutil.copyfile(src, dest)
    dest.chmod(0o700)
    if not pinned(dest):
        raise ValueError("Локальный Xray изменился. Повторите установку.")
    print("Используется проверенный локальный Xray.")
    return True


def _same(old, new):
    # Preserve unknown files too. Never import or execute the interrupted installation.
    if old.is_symlink():
        return False
    if new.is_dir():
        return (old.is_dir() and {f.name for f in old.iterdir()} == {f.name for f in new.iterdir()}
                and all(_same(old / f.name, f) for f in new.iterdir()))
    return (old.is_file() and old.stat().st_size == new.stat().st_size
            and core_release.digest(old) == core_release.digest(new))


def publish(base, tmp):
    _check_targets(base)
    backup = None
    changes = []
    try:
        for name in ("app", "xray", "udr-vless"):
            src, dest = tmp / name, base / name
            previous = None
            if dest.exists():
                if _same(dest, src):
                    previous = tmp / ("old-" + name)
                else:
                    if backup is None:
                        backup = Path(tempfile.mkdtemp(dir=base, prefix=".pre-resume-"))
                        print("Предыдущие файлы сохранены в", backup)
                    previous = backup / name
                os.replace(dest, previous)
            changes.append((src, dest, previous))
            os.replace(src, dest)
    except BaseException:
        for src, dest, previous in reversed(changes):
            if not src.exists() and dest.exists():
                os.replace(dest, src)
            if previous is not None:
                os.replace(previous, dest)
        raise


def _https_ready(base, panel):
    # Match the actual TLS listener to the certificate just published by the wizard.
    cert = ssl.PEM_cert_to_DER_cert((base / "web.crt").read_text("ascii").split(
        "-----END CERTIFICATE-----", 1)[0] + "-----END CERTIFICATE-----")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # exact leaf pin below, including self-signed certs
    deadline = time.monotonic() + 12
    address = panel["bind"], panel["port"]
    while True:
        try:
            with socket.create_connection(address, timeout=2) as sock:
                with context.wrap_socket(sock) as tls:
                    if tls.getpeercert(binary_form=True) != cert:
                        raise ssl.SSLError("Сертификат открытого порта не совпадает с web.crt.")
                    return
        except ssl.SSLError:
            raise
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.5)


def finish(base, failed=False, expect_web=False):
    name = None
    code = "SERVICE_START_FAILED"
    try:
        cfg = config.read(base / "config.json", {})
        pbr._validate(cfg)
        name = cfg["rail"]
        if failed:
            raise ValueError("Не удалось зарегистрировать службы.")
        panel = None
        if expect_web or (base / "web.json").exists():
            panel = config.read(base / "web.json")
            if not isinstance(panel, dict) or not isinstance(panel.get("bind"), str):
                raise ValueError("Отсутствует адрес панели.")
            config.integer(panel.get("port"), 1024, 65535, "Порт HTTPS")
        services = ("udr-vless", "udr-vless-web") if panel else ("udr-vless",)
        if panel:
            try:
                _https_ready(base, panel)
            except (ssl.SSLError, ValueError, FileNotFoundError):
                code = "TLS_FAILED"
                raise
        for service in services:
            for check in ("is-enabled", "is-active"):
                subprocess.run(["systemctl", check, "--quiet", service], timeout=10, check=True)
    except (RuntimeError, ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
        log.write(base, "services", name, code)
        raise ValueError(log.ERRORS[code] + " Проверьте journalctl -u udr-vless -u udr-vless-web -n 30."
                         " После исправления выполните bash install.sh --restore.") from None
    log.write(base, "complete", name)
    print("\nУстановка UDR-VLESS завершена")
    if panel:
        print("Веб-панель https://{bind}:{port}/".format(**panel))
        print("Пользователь admin")
    print("Профиль", name)
    if panel and not config.configured(cfg):
        print("Следующий шаг. Откройте панель и добавьте VLESS или другой туннель.")
    else:
        print("Проверьте состояние командой udr-vless status.")


if __name__ == "__main__":
    root, action = Path(sys.argv[1]), sys.argv[2]
    try:
        if action == "reuse":
            sys.exit(0 if stage_core(root, Path(sys.argv[3])) else 1)
        elif action == "publish":
            publish(root, Path(sys.argv[3]))
        elif action in ("finish", "failed"):
            finish(root, failed=action == "failed", expect_web=sys.argv[3:] == ["web"])
        else:
            raise ValueError("Неизвестный этап установки.")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        sys.exit("Ошибка. " + str(error))
