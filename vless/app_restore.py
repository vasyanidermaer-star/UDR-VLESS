"""A verified application-only rollback kit, separate from the settings snapshot."""
import re
import shutil

from . import config, package, profiles

POINTER = "app-previous.json"
FOLDER = re.compile(r"pre-update-[0-9]{8}-[0-9]{6}-[a-zA-Z0-9_-]{6,12}")
MINIMUM = "1.6.0-rc.29"


def previous(base):
    path = base / POINTER
    if not path.exists():
        return None
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 4096:
        raise ValueError("Проверьте запись о предыдущем выпуске.")
    item = config.read(path)
    if (not isinstance(item, dict) or set(item) != {"folder", "version", "sha256"}
            or not all(isinstance(s, str) for s in item.values()) or not FOLDER.fullmatch(item["folder"])
            or not package.SHA.fullmatch(item["sha256"])
            or package.number(item["version"]) < package.number(MINIMUM)):
        raise ValueError("Не удалось прочитать данные о предыдущей версии приложения.")
    return item


def copy(source, target, info):
    package.verify(source, info["version"], info["sha256"])
    entries = package.entries(package.read(source / "SHA256SUMS"), info["manifest"])
    target.mkdir(mode=0o700)
    for name in ("SHA256SUMS", "install.sh", *entries):
        path = target / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with (source / name).open("rb") as src, path.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    return package.verify(target, info["version"], info["sha256"])


def remember(base, release, backup):
    """Offer only a deliberately supported version for interactive reinstall."""
    if not FOLDER.fullmatch(backup.name):
        raise ValueError("Нет каталога для копии.")
    info = package.verify(release / "app")
    if (package.number(info["version"]) < package.number(MINIMUM)
            or info["version"] == package.read(base / "app/VERSION").decode("ascii").strip()):
        return
    copy(release / "app", backup / "kit", info)
    config.save(base / POINTER, dict(folder=backup.name, version=info["version"], sha256=info["sha256"]))


def compatible(base, version):
    """An older worker must not silently drop a configured channel."""
    from . import wan_policy
    if package.number(version) < package.number("1.6.0-rc.50") and (base / wan_policy.FILE).exists():
        raise ValueError("Этот выпуск не поддерживает защиту WAN. Перед откатом выключите её по SSH.")
    entries = [config.read(base / "config.json", {}), *profiles.read_registry(base).values()]
    if (package.number(version) < package.number("1.6.0-rc.57")
            and "@" in (entries[0].get("routing") or {}).get("extra_subnets", "")):
        raise ValueError("Этот выпуск не поддерживает привязки VPN-подсетей к интерфейсам. Перед откатом проверьте маршруты и уберите привязки @ в настройках маршрутизации.")
    if package.number(version) < package.number("1.6.0-rc.35") and any(cfg.get("single") for cfg in entries):
        raise ValueError("Этот выпуск требует резервный канал в каждом профиле. Сначала добавьте резерв.")
    if package.number(version) < package.number("1.6.0-rc.34") and any(cfg.get("standbys") for cfg in entries):
        raise ValueError("Этот выпуск не поддерживает дополнительные резервы. Сначала сохраните и удалите их.")


def stage(base, kit, checksum):
    old = previous(base)
    if not old or old["sha256"] != checksum:
        raise ValueError("Обновите сведения о локальном выпуске для отката.")
    folder = base / "backups" / old["folder"]
    if folder.is_symlink() or folder.parent.is_symlink():
        raise ValueError("Небезопасный путь к локальному выпуску.")
    source = folder / "kit"
    info = package.verify(source, old["version"], old["sha256"])
    compatible(base, info["version"])
    return copy(source, kit, info)
