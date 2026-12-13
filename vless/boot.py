"""Firmware recovery for our own files. Never edit UniFi's policy or a third-party boot handler."""
import json
import os
from pathlib import Path
import stat
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, core, core_release, package, remote, selftest, upgrade

HOOK = Path("/data/on_boot.d/95-udr-vless.sh")
LINK = Path("/usr/local/bin/udr-vless")
UNITS = Path("/etc/systemd/system")
SCRIPT = b"""#!/bin/sh
# UDR-VLESS managed firmware recovery
set -eu
[ -x /data/udr-vless/udr-vless ] || exit 0
exec /bin/bash /data/udr-vless/app/install.sh --boot-restore
"""


def trusted(folder):
    try:
        meta = folder.lstat()
    except OSError:
        return False
    return (stat.S_ISDIR(meta.st_mode) and meta.st_uid == os.geteuid()
            and not meta.st_mode & 0o022)


def _hook(path):
    if not trusted(path.parent):
        return "unavailable"
    if not path.exists() and not path.is_symlink():
        return "off"
    try:
        info = path.lstat()
        if (info.st_uid == os.geteuid() and info.st_nlink == 1 and not info.st_mode & 0o022
                and package.read(path, 4096) == SCRIPT):
            return "enabled" if info.st_mode & 0o100 else "inactive"
    except (OSError, ValueError):
        pass
    return "foreign"


def _link(base, link):
    if link.is_symlink():
        return "installed" if os.readlink(link) == str(base / "udr-vless") else "foreign"
    return "foreign" if link.exists() else "missing"


def status(base=config.BASE, hook=HOOK, link=LINK):
    return dict(hook=_hook(hook), cli=_link(base, link), handler_required=True)


def cli(base, link=LINK, remove=False):
    # Test installations may live elsewhere and must never touch a real host.
    if link == LINK and base != Path("/data/udr-vless"):
        return
    if not trusted(link.parent):
        return
    item = _link(base, link)
    if remove and item == "installed":
        link.unlink()
    elif not remove and item == "missing" and (base / "udr-vless").is_file():
        try:
            link.symlink_to(base / "udr-vless")
        except OSError:
            print("Не удалось добавить команду в PATH. Используйте /data/udr-vless/udr-vless.", file=sys.stderr)


def configure(enable, base=config.BASE, hook=HOOK):
    state = _hook(hook)
    if state == "foreign":
        raise ValueError("Файл загрузки изменён или принадлежит другой программе.")
    if not enable:
        if state in ("enabled", "inactive"):
            hook.unlink()
            upgrade._sync_dir(hook.parent)
        return
    if state == "unavailable":
        raise ValueError("Нет защищённого каталога /data/on_boot.d. Нужен отдельный обработчик загрузки.")
    if state == "enabled":
        return
    if state == "inactive":
        hook.chmod(0o700)
    else:
        with hook.open("xb") as out:
            out.write(SCRIPT)
            out.flush()
            os.fchmod(out.fileno(), 0o700)
            os.fsync(out.fileno())
    upgrade._sync_dir(hook.parent)


def validate_binary(base):
    if core._read(base, core.PENDING) is not None:
        raise ValueError("Сначала выполните udr-vless xray recover.")
    if core._read(base, core.SELECTED) is None:
        machine = "aarch64" if core_release.architecture() == "arm64" else "x86_64"
        if core_release.digest(base / "xray") != remote.BUILDS[machine][2]:
            raise ValueError("Xray отличается от версии из комплекта.")
    return core.current(base)


def validate_install(base):
    verified = package.verify(base / "app")
    script = package.read(base / "app/install.sh")
    wrapper = script.split(b"<<'CMD'\n", 1)[-1].split(b"\nCMD\n", 1)[0] + b"\n"
    if package.read(base / "udr-vless") != wrapper or not os.access(base / "udr-vless", os.X_OK):
        raise ValueError("Проверьте установленную команду udr-vless.")
    validate_binary(base)
    return verified


def unit_state(base, units, name):
    wanted = package.read(base / "app/systemd" / (name + ".service"))
    target = units / (name + ".service")
    try:
        value = package.read(target)
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError):
        return "foreign"
    if value == wanted:
        return "match"
    # Preserve user-provided files, including systemd masks.
    runner = "panel" if name.endswith("-web") else "run"
    owned = "ExecStart=/usr/bin/python3 -IB /data/udr-vless/app/ctl.py " + runner
    return "changed" if owned.encode() in value.splitlines() else "foreign"


def require_units(base, units, states=None):
    """Check all targets before a new installation or stopping for upgrade."""
    if not trusted(units) or units.resolve() != units:
        raise ValueError("Проверьте владельца и права каталога systemd.")
    for name in upgrade.SERVICES:
        path = units / (name + ".service")
        if states is None:
            if path.exists() or path.is_symlink() or upgrade.service_state(name) != "missing":
                raise ValueError("Имя службы уже занято. Проверьте " + name + ".service.")
        else:
            expected = "missing" if states[name] == "missing" else "match"
            if unit_state(base, units, name) != expected:
                raise ValueError("Файл службы изменён. Проверьте " + name + ".service перед обновлением.")
            if expected == "match":
                meta = path.lstat()
                if meta.st_uid != os.geteuid() or meta.st_nlink != 1 or meta.st_mode & 0o022:
                    raise ValueError("Небезопасные права файла службы " + name + ".service.")


def _enabled(name):
    result = upgrade.service("is-enabled", name, check=False)
    return result.returncode == 0 and result.stdout.strip() == b"enabled"


def _required(base):
    return [n for n in upgrade.SERVICES if n == "udr-vless" or (base / "web.json").is_file()]


def restore(base=config.BASE, units=UNITS, mode="manual", link=LINK, *, preflight=None):
    if mode not in ("manual", "boot", "repair"):
        raise ValueError("Неизвестный режим восстановления.")
    validate_install(base)
    if not trusted(units):
        raise ValueError("Проверьте владельца и права каталога systemd.")
    with core._lock(base / ".config.lock"):
        if preflight is not None:
            preflight()
        upgrade.validate(base, base)
        desired = _required(base)
        files = {name: unit_state(base, units, name) for name in upgrade.SERVICES}
        if "foreign" in files.values():
            raise ValueError("Файл службы заменён или замаскирован. Проверьте каталог systemd.")
        changed = [name for name, state in files.items() if state != "match"]
        for name in changed:
            filename = name + ".service"
            upgrade._copy_unit(base / "app/systemd" / filename, units / filename)
            (units / filename).chmod(0o644)
        if changed:
            upgrade._sync_dir(units)
        cli(base, link)
        if changed or mode != "boot":
            upgrade.service("daemon-reload")
        started = []
        for name in desired:
            # At boot, keep an existing administrative disable or stop.
            if mode == "boot" and files[name] != "missing" and not _enabled(name):
                continue
            if not _enabled(name):
                upgrade.service("enable", name)
            if mode == "boot" and name not in changed:
                continue
            upgrade.service("restart" if mode != "boot" else "start", name)
            started.append(name)
        if started:
            time.sleep(2)
            for name in started:
                if upgrade.service_state(name) != "active":
                    raise RuntimeError("Не удалось восстановить службу " + name)
        return dict(files=changed, services=started)


def drift(base=config.BASE, runtime=config.RUN, units=UNITS, link=LINK, hook=HOOK):
    result = dict(boot=status(base, hook, link), services={}, unifi=[], application=[])
    try:
        validate_install(base)
    except (OSError, ValueError, RuntimeError, RecursionError):
        result["application"].append("installation")
        result["ok"] = False
        return result
    for name in _required(base):
        state = unit_state(base, units, name)
        try:
            active, enabled = upgrade.service_state(name), _enabled(name)
        except RuntimeError:
            active, enabled = "unknown", None
        result["services"][name] = dict(file=state, state=active, enabled=enabled)
        if active != "active" or not enabled or state != "match":
            result["application"].append(name)
    if result["boot"]["cli"] != "installed":
        result["application"].append("cli")
    inspection = selftest.report(base, runtime)
    for slot, profile in inspection["profiles"].items():
        for issue in profile["issues"]:
            target = "unifi" if issue in ("binding", "effective_route") else "application"
            result[target].append(slot + "." + issue)
    result["ok"] = not result["unifi"] and not result["application"]
    return result


def main():
    base, units = Path(sys.argv[1]), Path(sys.argv[2])
    mode = sys.argv[3]
    if mode == "vacant":
        require_units(base, units)
    elif mode == "link":
        cli(base)
    elif mode == "unlink":
        if base == config.BASE and _hook(HOOK) in ("enabled", "inactive"):
            configure(False, base)
        cli(base, remove=True)
    else:
        if mode == "boot" and _hook(HOOK) != "enabled":
            raise ValueError("Автоматическое восстановление не подключено.")
        result = restore(base, units, mode)
        print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError) as error:
        sys.exit("Ошибка восстановления UDR-VLESS. " + str(error))
