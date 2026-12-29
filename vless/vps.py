"""Provision one or both endpoints over SSH and commit a verified VLESS pair."""
import re
import secrets
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlencode

from . import config, links, monitor, ssh

LABEL = {"main": "Основной", "backup": "Резервный"}
DEFAULT_SNI = "www.microsoft.com"
ERRORS = {
    "APT": "Не удалось проверить пакеты или настройки APT на VPS.",
    "APT_PLAN": "APT не подтвердил установку без удаления и обновления других пакетов. Проверьте индекс пакетов и состояние dpkg на VPS.",
    "APT_INSTALL": "Установка пакетов прервана. Часть пакетов могла установиться. Проверьте dpkg и повторите проверку защиты.",
    "PROTECT_CONFLICT": "На VPS найдены пользовательские или небезопасные файлы настройки. Проверьте APT и Fail2ban вручную.",
    "PROTECT_CHANGED": "Состояние защиты VPS изменилось. Повторите проверку.",
    "PROTECT_REBOOT": "В APT включена автоматическая перезагрузка. Проверьте политику VPS перед настройкой обновлений.",
    "PROTECT_FIREWALL": "Для нового фильтра Fail2ban на VPS нужен iptables или nft. Проверьте межсетевой экран сервера.",
    "PROTECT_PORT": "Порт SSH на сервере отличается от порта подключения. Проверьте настройки VPS.",
    "SSH_UNSUPPORTED": "Нужна стандартная настройка ssh.service с Include, без Match, дополнительных параметров и многофакторного входа.",
    "SSH_CONFLICT": "Файл настройки SSH уже занят. Дождитесь автоматического возврата или проверьте его из консоли VPS.",
    "SSH_CHANGED": "Настройки SSH изменились или время подтверждения истекло. Повторите проверку.",
    "SSH_POLICY": "Не удалось проверить режим входа SSH. Проверьте настройки из консоли VPS.",
    "PROTECTION": "Не удалось подтвердить защиту VPS. Пакеты и службы могли измениться. Проверьте APT и Fail2ban на сервере.",
    "CURRENT": "На VPS уже установлена закреплённая версия Xray.",
    "BINDING": "Параметры VPS изменились. Проверьте привязки через аудит.",
    "EXCHANGE": "Файловая система VPS не поддерживает атомарную замену каталогов.",
    "WATCHDOG": "VPS не подтвердил запуск таймера автоматического возврата.",
    "STALE": "Пробный запуск на VPS истёк. Проверьте состояние каналов.",
    "ROOT": "Требуются root или sudo без запроса пароля.",
    "SYSTEM": "Нужны Debian или Ubuntu с Python 3.9+ и systemd 247+.",
    "ARCH": "Для сервера поддерживаются amd64 и arm64.",
    "ARGUMENTS": "Проверьте TCP-порт и домен REALITY.",
    "BUSY": "На этом VPS уже выполняется установка.",
    "CONFLICT": "Найдена другая конфигурация. Для повторного подключения введите прежние TCP-порт и SNI.",
    "PORT": "TCP-порт занят. Выберите свободный порт VLESS.",
    "DOWNLOAD": "VPS не смог скачать Xray. Проверьте доступ VPS к GitHub и сертификаты CA.",
    "CHECKSUM": "Хеш Xray не совпал с ожидаемым.",
    "XRAY": "Xray не принял конфигурацию на VPS.",
    "SERVICE": "Служба VPS не запустилась. Проверьте журнал udr-vless-server.",
    "FIREWALL": "Не удалось проверить или настроить UFW.",
    "BBR": "BBR недоступен для службы Xray на этом VPS. Выберите системный алгоритм TCP.",
    "INSTALL": "Не удалось установить сервер. Проверьте систему и свободное место на VPS.",
}


def port_number(value):
    if not isinstance(value, (str, int)) or not re.fullmatch("[0-9]{1,5}", str(value)):
        raise ValueError("Порт должен быть целым числом от 1 до 65535.")
    if not 1 <= int(value) <= 65535:
        raise ValueError("Недопустимый номер порта.")
    return int(value)


def endpoint(host):
    if not isinstance(host, str) or not host.strip() or len(host) > 254:
        raise ValueError("Укажите IPv4 или домен VPS.")
    host = links._host(host.strip())
    return host, config.resolve(host)


def scan(host, ssh_port, directory=config.BASE, *, via=None):
    _, ip = endpoint(host)
    result = ssh.scan(ip, port_number(ssh_port), directory, **({"selected": ssh.via(via)} if via is not None else {}))
    return {"ip": ip, "fingerprint": result["fingerprint"], "known": result["known"]}


def normalize(data):
    host, ip = endpoint(data.get("host"))
    if data.get("ip") != ip:
        raise ValueError("Адрес VPS изменился. Проверьте SSH ещё раз.")
    ssh_port = port_number(data.get("ssh_port", 22))
    port = port_number(data.get("port", 443))
    if port == ssh_port:
        raise ValueError("Порты SSH и VLESS должны отличаться.")
    user = data.get("user", "root")
    if not isinstance(user, str) or not re.fullmatch("[a-z_][a-z0-9_-]{0,31}", user):
        raise ValueError("Укажите корректного пользователя SSH.")
    password = data.get("password", "")
    if (not isinstance(password, str) or re.search(r"[\x00-\x1f\x7f\ud800-\udfff]", password)
            or len(password.encode("utf-8")) > 1024):
        raise ValueError("Проверьте формат пароля SSH.")
    fp = data.get("fingerprint")
    if not isinstance(fp, str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", fp):
        raise ValueError("Проверьте отпечаток SSH-сервера.")
    sni = data.get("sni", DEFAULT_SNI)
    if not isinstance(sni, str) or len(sni) > 254:
        raise ValueError("Укажите домен REALITY.")
    sni = links._host(sni.strip())
    if "." not in sni or sni.rsplit(".", 1)[1].isdigit() or sni == host:
        raise ValueError("SNI должен указывать на отдельный сайт с TLS 1.3.")
    logs, bbr = data.get("logs", False), data.get("bbr", False)
    if type(logs) is not bool or type(bbr) is not bool:
        raise ValueError("Проверьте параметры логов и алгоритма TCP.")
    return dict(host=host, ip=ip, ssh_port=ssh_port, user=user, password=password,
                fingerprint=fp, port=port, sni=sni, logs=logs, bbr=bbr)


def make_link(spec, reply):
    """The remote endpoint may return credentials, never a URL or routing instructions."""
    if isinstance(reply, dict) and isinstance(reply.get("error"), str):
        raise ValueError(ERRORS.get(reply["error"], ERRORS["INSTALL"]))
    try:
        uid = str(uuid.UUID(reply["uuid"]))
        key, sid = reply["public_key"], reply["short_id"]
        if not re.fullmatch("[A-Za-z0-9_-]{43}", key) or not re.fullmatch("[a-f0-9]{16}", sid):
            raise ValueError
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValueError("VPS вернул некорректные параметры VLESS.") from None
    params = dict(type="tcp", security="reality", encryption="none", flow="xtls-rprx-vision",
                  fp="chrome", sni=spec["sni"], pbk=key, sid=sid, spx="/")
    # Pin the data-plane endpoint to the exact address verified by SSH.
    return "vless://%s@%s:%d?%s" % (uid, spec["ip"], spec["port"], urlencode(params))


class LinkUnreachable(ValueError):
    """Xray started, but neither fixed HTTPS target could be reached."""


def verify_link(directory, link, wan, *, address=None):
    """Test VLESS from the router with a short-lived private SOCKS listener.

    No TUN or routing changes. A successful TCP connect to the VPS or a working
    REALITY target alone does not prove the UUID and the keys are correct.
    """
    srv = links.parse_vless(link)
    cfg = links.xray_conf("probe", srv, address or srv["host"], 1400, wan)
    token = secrets.token_hex(24)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cfg["inbounds"] = [{"tag": "probe", "listen": "127.0.0.1", "port": port,
                        "protocol": "socks", "settings": {"auth": "password", "udp": False,
                        "accounts": [{"user": "check", "pass": token}]}}]
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / "probe.json"
        config.save(path, cfg)
        with subprocess.Popen([str(directory / "xray"), "run", "-c", str(path)],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as child:
            try:
                for _ in range(60):
                    if child.poll() is not None:
                        raise ValueError("Не удалось запустить проверку Xray на UDR.")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=.25):
                            break
                    except OSError:
                        time.sleep(.1)
                else:
                    raise ValueError("Проверка Xray на UDR не запустилась вовремя.")
                # Include the time lost on an unreachable first HTTPS destination.
                start = time.monotonic()
                for url in monitor.TARGETS:
                    try:
                        result = subprocess.run(
                            ["curl", "-q", "--noproxy", "", "--proxy", "socks5h://127.0.0.1:%d" % port,
                             "--config", "-", "-4", "-s", "--max-time", "8", "--output", "/dev/null",
                             "-w", "%{http_code}", url],
                            input=('proxy-user = "check:%s"\n' % token).encode(), capture_output=True, timeout=10)
                        if not result.returncode and result.stdout[:1] in (b"2", b"3", b"4"):
                            return max(1, round(1000 * (time.monotonic() - start)))
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                child.terminate()
                try:
                    child.wait(3)
                except subprocess.TimeoutExpired:
                    child.kill()
    raise LinkUnreachable("VPS настроен, но HTTPS через VLESS не прошёл. Проверьте внешний TCP-порт, "
                     "файрвол хостинга, доступность SNI и выход в интернет с VPS.")


def plan(data, old, directory=None, *, verify_nexus=None):
    """Check the full pair before sending any credentials or modifying a VPS."""
    from . import nexus
    if not old.get("rail") or not old.get("wan"):
        raise ValueError("Сначала выберите профиль PBR в установщике.")
    single = data.get("single", False)
    if type(single) is not bool or (single and (data.get("backup") or old.get("backup"))):
        raise ValueError("Для одиночного режима нужен профиль без резервного канала.")
    roles = config.ROLES[:1] if single or (old.get("single") and not data.get("backup")) else config.ROLES
    prepared, ips, manual = {}, [], {}
    for role, name in zip(roles, config.NAMES):
        item = data.get(role, "")
        try:
            if isinstance(item, dict) and item.get("protocol") == "nexus":
                item = nexus.encode(item)
            if isinstance(item, dict):
                item = normalize(item)
                ip = item["ip"]
            elif isinstance(item, str):
                item = item.strip() or old.get(role, "")
                server = links.parse_channel(item)
                ip = config.link_ip(role, item, server["host"], old)
                manual[name] = links.worker_conf(name, server, ip, config.mtu_for(old, role), old["wan"])
            else:
                raise ValueError("Нужны данные SSH или ссылка vless://.")
        except ValueError as exc:
            raise ValueError("%s сервер. %s" % (LABEL[role], exc)) from None
        prepared[role] = item
        ips.append(ip)
    if old.get("standbys"):
        from . import chain
        chain.validate_endpoints(old, ips)
    if len(ips) == 2 and ips[0] == ips[1]:
        raise ValueError("Укажите два разных IPv4 для основного и резервного серверов.")
    if not any(isinstance(x, dict) for x in prepared.values()):
        raise ValueError("Выберите хотя бы один VPS.")
    # The CLI also calls plan before asking for confirmation. Always run the
    # local Xray preflight on the final plan inside the provisioning lock.
    if directory is not None and manual:
        config.check(directory, manual)
        for role, ip in zip(roles, ips):
            if nexus.is_link(prepared[role]) and prepared[role] != old.get(role):
                (verify_nexus or nexus.probe)(directory, prepared[role], old["wan"], ip)
    return prepared, ips


def provision(data, directory=config.BASE, progress=lambda message: None, *, verify=None, verify_nexus=None):
    from . import fleet, maintenance
    with fleet.locked(directory):
        if maintenance.pending(directory):
            raise ValueError(maintenance.PENDING)
        old = config.read(directory / "config.json", {})
        items, ips = plan(data, old, directory, verify_nexus=verify_nexus)
        managed = fleet.records(directory)
        for spec in items.values():
            if isinstance(spec, dict):
                identifier = fleet.add(managed, spec)
                for field in ("build", "via"):
                    if field in managed[identifier]:
                        spec[field] = managed[identifier][field]
        script = Path(__file__).with_name("remote.py").read_bytes()
        done = []
        for role, spec in items.items():
            if isinstance(spec, str):
                continue
            label = LABEL[role]
            try:
                progress(label + " сервер. Подключение по SSH и запуск Xray на VPS…")
                reply = ssh.deploy(spec, directory, script)
                link = make_link(spec, reply)
                progress(label + " сервер. Проверяю HTTPS через новый туннель…")
                (verify or verify_link)(directory, link, old["wan"])
                items[role] = link
                done.append(label)
            except ValueError as exc:
                note = (done[0] + " VPS уже настроен. ") if done else ""
                raise ValueError("%s%s сервер. %s Конфигурация UDR не изменена." % (note, label, exc)) from None
            finally:
                spec["password"] = ""
        progress("Сохраняю проверенные каналы на роутере…")
        config.update(items["main"], items.get("backup", ""), directory=directory, single=len(items) == 1,
                      expected=old, planned_ips=ips)
        if done:
            try:
                config.save(directory / fleet.FILE, managed)
            except OSError:
                raise ValueError("Каналы настроены. Не удалось записать реестр VPS. Добавьте сервер вручную.") from None
