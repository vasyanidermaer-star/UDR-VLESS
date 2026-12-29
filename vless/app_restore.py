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
            or info["sha256"] == package.digest(package.read(base / "app/install.sh"))):
        return
    copy(release / "app", backup / "kit", info)
    config.save(base / POINTER, dict(folder=backup.name, version=info["version"], sha256=info["sha256"]))


class IncompatibleRelease(ValueError):
    """Fixed compatibility advice that can be shown to the panel administrator."""


def check_nexus(base):
    from . import nexus, chain
    for entry in (config.read(base / "config.json", {}), *profiles.read_registry(base).values()):
        if (any(nexus.is_link(entry.get(key)) for key in config.ROLES)
                or any(nexus.is_link(row["link"]) for row in chain.items(entry))):
            raise IncompatibleRelease("Сначала замените каналы Nexus. Выбранный выпуск их не поддерживает.")


def compatible(base, version):
    """An older worker must not silently drop a configured channel."""
    from . import wan_policy
    if (base / "tunnel-trial.json").exists():
        raise IncompatibleRelease("Сначала завершите проверку новых ролей туннелей.")
    if package.number(version) < package.number("1.6.0-rc.94"):
        from . import tunnel_link
        if any(tunnel_link.references(row) for row in (config.read(base / "config.json", {}),
                                                         *profiles.read_registry(base).values())):
            raise IncompatibleRelease("Перед откатом смените активные туннели на совместимые с этим выпуском.")
    if (base / "connections.json").exists() and package.number(version) < package.number("1.6.0-rc.93"):
        from . import connections
        store = connections.get(base)
        if store["trial"] or any(row["enabled"] for row in store["groups"].values()):
            raise IncompatibleRelease("Сначала остановите группы подключений и подтвердите изменения.")
    if package.number(version) < package.number("1.6.0-rc.50") and (base / wan_policy.FILE).exists():
        raise IncompatibleRelease("Этот выпуск не поддерживает защиту WAN. Перед откатом выключите её по SSH.")
    entries = [config.read(base / "config.json", {}), *profiles.read_registry(base).values()]
    if package.number(version) < package.number("1.6.0-rc.92"):
        check_nexus(base)
    if package.number(version) < package.number("1.6.0-rc.91") and "doh_backoff" in (entries[0].get("dns") or {}):
        raise IncompatibleRelease("Перед откатом выключите временный переход на резервный DoH в настройках DNS.")
    if package.number(version) < package.number("1.6.0-rc.81"):
        from . import subscriptions
        sources = subscriptions._read(base)
        if any(not isinstance(row, dict) or row.get("compat") or row.get("refresh_on_failure")
               or row.get("path") == "direct-first" for row in sources.values()):
            raise IncompatibleRelease("Перед откатом сохраните подписки со стандартной загрузкой без совместимости и проверки при отказе.")
    if package.number(version) < package.number("1.6.0-rc.80"):
        from . import routeconfig
        routing = entries[0].get("routing") or {}
        if routeconfig.vpn_targets(routing) or any(
                iface and not routeconfig.VPN_SERVER.fullmatch(iface)
                for iface in routeconfig.vpn_sources(routing.get("extra_subnets", "")).values()):
            raise IncompatibleRelease("Перед откатом снимите назначения выходов для VPN и привязки новых типов туннелей.")
    if package.number(version) < package.number("1.6.0-rc.78"):
        if (entries[0].get("routing") or {}).get("assignments"):
            raise IncompatibleRelease("Перед откатом снимите назначения выходов для доменов, списков и стран.")
        if any(cfg.get("tun_order") for cfg in entries):
            raise IncompatibleRelease("Перед откатом верните исходный порядок интерфейсов VLESS.")
    if (package.number("1.6.0-rc.74") <= package.number(version) < package.number("1.6.0-rc.90")
            and "keybox" in config.read(base / config.BACKUP_SCHEDULE, {})):
        from . import backup_password
        support = backup_password.capabilities()
        if support["aes256_gcm"] != "python3-cryptography" or support["x25519_hkdf"] != "python3-cryptography":
            raise IncompatibleRelease("В этом выпуске расписание .udrbak требует python3-cryptography. Сохраните архивы отдельно и выключите расписание перед откатом.")
    if package.number(version) < package.number("1.6.0-rc.74"):
        from . import guard_policy, integrations, notify, wan
        if guard_policy.records(base):
            raise IncompatibleRelease("Перед откатом верните строгую защиту трафика во всех профилях.")
        if "keybox" in config.read(base / config.BACKUP_SCHEDULE, {}):
            raise IncompatibleRelease("Перед откатом выключите расписание копий с паролем и сохраните файлы .udrbak отдельно.")
        if any(row.get("extended") for row in integrations.records(base).values()):
            raise IncompatibleRelease("Перед откатом отзовите токены расширенного REST.")
        if any("compat_targets" in cfg for cfg in entries):
            raise IncompatibleRelease("Перед откатом сбросьте собственные адреса проверки HTTPS.")
        if any(cfg.get("check_target", 0) > 3 for cfg in entries):
            raise IncompatibleRelease("Перед откатом выберите цели проверок без Quad9.")
        if any("lan_http" in row or "lan_spki" in row for row in notify.settings(base).values()):
            raise IncompatibleRelease("Перед откатом верните обычный HTTPS для уведомлений в LAN или отключите получателя.")
        if any("shared" in cfg and slot in wan.records(base) for slot, cfg in profiles.read_registry(base).items()):
            raise IncompatibleRelease("Перед откатом отключите аварийный WAN у профилей с общими каналами.")
        from . import mqtt
        broker = mqtt.settings(base)
        if broker and not broker["tls"] and not broker["address"].replace(".", "").isdigit():
            raise IncompatibleRelease("Перед откатом укажите IPv4 локального брокера MQTT или включите TLS.")
    if package.number(version) < package.number("1.6.0-rc.73"):
        if any(cfg.get("same_ip") for cfg in entries):
            raise IncompatibleRelease("Перед откатом укажите разные IPv4 основного и резервного серверов.")
        dns = entries[0].get("dns") or {}
        if "mac_exempt" in dns or dns.get("cloud") and not dns.get("router"):
            raise IncompatibleRelease("Перед откатом отключите отдельный DNS облака и исключения DNS по MAC, затем сохраните настройки DNS.")
        from . import access, web_network, web_sessions, modules
        if set(web_sessions.policy(base)) != set(web_sessions.DEFAULT):
            raise IncompatibleRelease("Перед откатом верните срок сеанса до суток и лимиты запросов 1200 и 240.")
        if (base / "ssh-login.json").exists():
            raise IncompatibleRelease("Перед откатом отключите экран SSH командой ssh-login off.")
        if config.read(base / "update-channel.json", {}).get("channel") in ("beta", "branch"):
            raise IncompatibleRelease("Для отката сначала сохраните канал stable или candidate.")
        from . import bot, notify
        if any("lan_ip" in row or ("url" in row and notify.notification_target.endpoint(row["url"])[1] != 443)
               for row in notify.settings(base).values()):
            raise IncompatibleRelease("Проверьте уведомления. Предыдущий выпуск требует публичный HTTPS на порту 443.")
        from . import mqtt
        from . import exporter, integrations
        from . import fleet
        if any("build" in row for row in fleet.records(base).values()):
            raise IncompatibleRelease("Предыдущий выпуск не поддерживает установленную версию серверного Xray.")
        if any("via" in row for row in fleet.records(base).values()):
            raise IncompatibleRelease("Предыдущий выпуск не поддерживает выбор канала VLESS для SSH. Проверьте маршруты VPS.")
        if exporter.settings(base) != exporter.DEFAULT:
            raise IncompatibleRelease("Перед откатом верните обычный режим метрик командой metrics-export file.")
        if any(row.get("compat") or row.get("permanent") for row in integrations.records(base).values()):
            raise IncompatibleRelease("Перед откатом отзовите бессрочные токены и токены совместимости.")
        if not mqtt.legacy_compatible(base):
            raise IncompatibleRelease("Перед откатом сохраните IPv4 брокера MQTT, префикс homeassistant и интервал 15 секунд или отключите MQTT.")
        if (any("at" in target or "recipients" in target for target in notify.settings(base).values())
                or "admins" in config.read(base / bot.FILE, {})):
            raise IncompatibleRelease("Проверьте уведомления. Предыдущий выпуск не поддерживает новые расписания и права Telegram.")
        rules = (wan_policy.settings(base) or {}).get("policy")
        if rules and "hours" not in rules:
            raise IncompatibleRelease("Проверьте защиту WAN. Предыдущий выпуск не поддерживает отдельные сроки блокировки.")
        if any(not row["enabled"] for row in modules.read(base).values()):
            raise IncompatibleRelease("Предыдущий выпуск возобновит остановленные модули. Проверьте их перед откатом.")
        if (web_network.read(base) != web_network.DEFAULT
                or any(row.get("role") == "admin" for row in access.records(base).values())):
            raise IncompatibleRelease("Предыдущий выпуск не поддерживает ограничения сети панели и дополнительных администраторов. Проверьте доступ перед откатом.")
    if package.number(version) < package.number("1.6.0-rc.73") and any("shared" in cfg for cfg in entries):
        raise IncompatibleRelease("Перед откатом на этот выпуск удалите маршруты с общими каналами VLESS.")
    if (package.number(version) < package.number("1.6.0-rc.57")
            and "@" in (entries[0].get("routing") or {}).get("extra_subnets", "")):
        raise IncompatibleRelease("Этот выпуск не поддерживает привязки VPN-подсетей к интерфейсам. Перед откатом проверьте маршруты и уберите привязки @ в настройках маршрутизации.")
    if package.number(version) < package.number("1.6.0-rc.35") and any(cfg.get("single") for cfg in entries):
        raise IncompatibleRelease("Этот выпуск требует резервный канал в каждом профиле. Сначала добавьте резерв.")
    if package.number(version) < package.number("1.6.0-rc.34") and any(cfg.get("standbys") for cfg in entries):
        raise IncompatibleRelease("Этот выпуск не поддерживает дополнительные резервы. Сначала сохраните и удалите их.")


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
