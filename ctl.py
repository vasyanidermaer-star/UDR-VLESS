#!/usr/bin/python3 -I
"""Entry point for the installer, controller, and optional LAN panel."""
import argparse
import base64
import fcntl
import getpass
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
from contextlib import contextmanager, nullcontext
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vless import config, events, profiles
from vless.config import BASE, read, save


def _service_args(argv):
    """Recognize exact service and manual recovery invocations. All other calls
    (including help, invalid IDs and extra arguments) use the full parser.
    """
    if argv == ["boot", "recover"]:
        return argparse.Namespace(cmd="boot", action="recover")
    if argv in (["run"], ["panel"]):
        return argparse.Namespace(cmd=argv[0])
    if len(argv) == 2 and argv[0] == "run-profile" and argv[1] in profiles.IDS:
        return argparse.Namespace(cmd="run-profile", id=argv[1])
    return None


# A cold boot can start eight extra interpreters. Keep the same root check,
# event filtering, worker lock and dispatch without building the entire CLI.
_SERVICE = _service_args(sys.argv[1:]) if __name__ == "__main__" else None
if _SERVICE is None:
    from vless import chain, bench, pbr, vps, dns, routing, routecheck, profile_control, subscriptions, selftest
    from vless import metrics, wantrace, versions, clients, dashboard, accounting, access, certificates
    from vless import integrations, mqtt, reports, notify, bot
    from vless import backup, backup_remote, backup_schedule, bulkcheck, wizard, ipv6, guard_policy, wan as emergency
if _SERVICE is None or _SERVICE.cmd == "panel":
    from vless import web
if _SERVICE is None or _SERVICE.cmd in ("run", "run-profile"):
    from vless import monitor


def service(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=70)


def secret(prompt):
    if not sys.stdin.isatty():
        raise ValueError("Откройте SSH с терминалом для скрытого ввода.")
    return getpass.getpass(prompt)


def rail_file():
    path = BASE / "rail.conf"
    if path.exists():
        original = path.read_text(encoding="utf-8")
        lines = original.splitlines()
        # UniFi requires an IPv4 DNS in imported WireGuard profiles. Repair
        # only our legacy profile when the DNS field is absent. Keep keys.
        try:
            first = next(i for i, line in enumerate(lines) if line.strip() == "[Interface]")
            last = next((i for i in range(first + 1, len(lines))
                         if lines[i].strip().startswith("[")), len(lines))
            address = next(i for i in range(first + 1, last)
                           if lines[i].partition("=")[0].strip().lower() == "address")
        except StopIteration:
            raise ValueError("Invalid rail.conf: missing [Interface] or Address.") from None
        if not any(lines[i].partition("=")[0].strip().lower() == "dns"
                   for i in range(first + 1, last)):
            lines.insert(address + 1, "DNS = 1.1.1.1")
            contents = "\n".join(lines) + "\n"
        else:
            contents = original
    else:
        original = None
        # Disposable keys for a disconnected profile. Only UniFi uses this file.
        def key(public):
            der = subprocess.check_output(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"])
            if public:
                der = subprocess.check_output(["openssl", "pkey", "-inform", "DER", "-pubout",
                                               "-outform", "DER"], input=der)
            return base64.b64encode(der[-32:]).decode()
        contents = ("[Interface]\nPrivateKey = %s\nAddress = 10.255.254.2/32\n"
                    "DNS = 1.1.1.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n"
                    "Endpoint = 192.0.2.1:51820\n" % (key(False), key(True)))
    if contents != original:
        fd, tmp = tempfile.mkstemp(prefix=".rail-", dir=BASE)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(contents)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)
    # ASCII onboarding works even in older SSH clients with broken Cyrillic.
    print("Import /data/udr-vless/rail.conf in UniFi as a WireGuard VPN Client.")
    print("This is a dedicated UDR-VLESS routing profile. It will stay disconnected.")
    print("Create a Policy-Based Route for ONE test device via this profile, with Kill Switch ON.")
    print("Copy the configuration below to rail.conf or download it via SCP.\n")
    print(contents)

def choose_rail(name):
    if name:
        return pbr.require_dedicated(pbr.detect(name))
    while True:
        options = pbr.rails()
        if options:
            print("UniFi PBR profiles:", ", ".join(options))
        else:
            print("No UniFi PBR rule found yet.")
        reply = input("Dedicated profile (wgcltN), Enter to create rail.conf, q to quit > ").strip()
        if reply == "q":
            raise SystemExit(1)
        if not reply:
            rail_file()
            input("After creating the UniFi PBR rule, press Enter > ")
            continue
        try:
            return pbr.require_dedicated(pbr.detect(reply))
        except (RuntimeError, ValueError) as exc:
            print(exc)


def change_links(single=False, same_ip=False):
    if read(BASE / "config.json", {}).get("main"):
        print("Оставьте поле пустым, чтобы сохранить прежний сервер.")
    main = secret("Основной vless://   ")
    backup = "" if single else secret("Резервный vless://  ")
    config.update(main, backup, single=single, **({"same_ip": True} if same_ip else {}))
    print("Конфигурация проверена Xray и сохранена.")


def server_questions():
    host = input("IPv4 или домен VPS > ").strip()
    ssh_port = vps.port_number(input("Порт SSH [22] > ").strip() or 22)
    result = vps.scan(host, ssh_port)
    print("Ключ SSH для %s  %s" % (result["ip"], result["fingerprint"]))
    if result["known"]:
        print("Совпадает с сохранённым ключом VPS.")
    else:
        print("Сверьте отпечаток в консоли хостинга перед вводом пароля.")
    if input("Отпечаток верен? [y/N] ").strip().lower() not in ("y", "yes", "д", "да"):
        raise ValueError("Ключ SSH не подтверждён. Установка отменена.")
    user = input("Пользователь с правами root или sudo без пароля [root] > ").strip() or "root"
    port = vps.port_number(input("Порт VLESS TCP [443] > ").strip() or 443)
    domain = input("Домен REALITY [%s] > " % vps.DEFAULT_SNI).strip() or vps.DEFAULT_SNI
    logs = input("Писать предупреждения и ошибки Xray в журнал VPS? [y/N] ").strip().lower() in ("y", "yes", "д", "да")
    bbr = input("Использовать BBR для TCP Xray (нужна поддержка ядра VPS)? [y/N] ").strip().lower() in ("y", "yes", "д", "да")
    pwd = secret("Пароль SSH (Enter для ключа ssh/id_ed25519)   ")
    return vps.normalize(dict(host=host, ssh_port=ssh_port, user=user, password=pwd, port=port,
                              sni=domain, ip=result["ip"], fingerprint=result["fingerprint"], logs=logs, bbr=bbr))


def setup_vps(only=None, *, single=False):
    current = read(BASE / "config.json", {})
    if single and (only == "backup" or current.get("backup")):
        raise ValueError("Резервный канал уже настроен или выбран.")
    single = single or bool(current.get("single") and only != "backup")
    data = {"single": True} if single else {}
    if not current.get("rail"):
        raise ValueError("Сначала выберите профиль PBR в установщике.")
    for role in (config.ROLES[:1] if single else config.ROLES):
        if only and role != only and current.get(role):
            continue
        print("\n%s канал" % vps.LABEL[role])
        if only == role:
            method = "1"
        else:
            keep = " / 3 сохранить текущий [3]" if current.get(role) else " [1]"
            method = input("1 настроить VPS / 2 вставить vless://" + keep + " > ").strip()
            method = method or ("3" if current.get(role) else "1")
        if method == "1":
            data[role] = server_questions()
        elif method == "2":
            data[role] = secret("Ссылка vless://   ")
        elif method != "3" or not current.get(role):
            raise ValueError("Проверьте выбор канала.")
    if not any(isinstance(item, dict) for item in data.values()):
        if data:
            config.update(**data)
        return
    vps.plan(data, current)
    for role, item in data.items():
        if isinstance(item, dict):
            print("%s VPS  %s  TCP %d  REALITY %s" % (vps.LABEL[role], item["ip"], item["port"], item["sni"]))
            print("  Логи Xray — %s. Алгоритм TCP — %s." % (
                "предупреждения и ошибки" if item["logs"] else "выкл",
                "BBR" if item["bbr"] else "системный"))
    print("Мастер установит службу Xray и при активном UFW разрешит выбранный TCP-порт.")
    print("Изменение логов или алгоритма TCP перезапустит Xray на выбранном VPS.")
    if input("Установить и подключить? [y/N] ").strip().lower() not in ("y", "yes", "д", "да"):
        raise ValueError("Установка отменена.")
    vps.provision(data, progress=lambda msg: print(msg, flush=True))
    print("Проверка VLESS прошла. Настройки сохранены.")


def password(directory=None):
    first = secret("Новый пароль admin (12–256 символов)   ")
    if first != secret("Повторите пароль   "):
        raise ValueError("Пароли не совпадают.")
    web.set_password(BASE if directory is None else directory, first)


def _web_fingerprint(directory):
    ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(
        str(directory / "web.crt"), str(directory / "web.key"), password=b"")
    return subprocess.check_output(["openssl", "x509", "-noout", "-fingerprint", "-sha256",
                                    "-in", str(directory / "web.crt")], text=True)


def _prepare_web(stage, bind, port, wan, *, fresh=False, admin_password=None):
    if not web._local(bind) or not 1024 <= port <= 65535:
        raise ValueError("Нужен частный IPv4-адрес на роутере и порт от 1024 до 65535.")
    wan_ips = subprocess.check_output(["ip", "-o", "-4", "addr", "show", "dev", wan], text=True)
    if any(line.split()[3].split("/")[0] == bind for line in wan_ips.splitlines() if len(line.split()) >= 4):
        raise ValueError("Для панели укажите адрес LAN. IP внешнего интерфейса WAN запрещён.")
    selected = {"bind": bind, "port": port}
    old = read(BASE / "web.json", {})
    if fresh or old != selected or not (BASE / "web.auth").exists():
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind, port))
    if not (BASE / "web.auth").exists():
        if admin_password is not None:
            web.set_password(stage, admin_password)
        else:
            password(stage)
    else:
        if admin_password is not None:
            raise ValueError("Уже есть пароль панели. Замена через файл ответов запрещена.")
        from vless import web_sessions
        # A preflight has no live TLS origin and must never open the session store.
        access.identities(BASE)
        web_sessions.policy(BASE)
    if (old.get("bind") != bind or not (BASE / "web.crt").exists() or not (BASE / "web.key").exists()
            or subprocess.call(["openssl", "x509", "-noout", "-in", str(BASE / "web.crt"),
                                "-checkend", "86400"], stdout=subprocess.DEVNULL) != 0):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                        "-subj", "/CN=UDR-VLESS", "-addext", "subjectAltName=IP:" + bind,
                        "-keyout", str(stage / "web.key"), "-out", str(stage / "web.crt")],
                       check=True, stderr=subprocess.DEVNULL)
        fingerprint = _web_fingerprint(stage)
    else:
        fingerprint = _web_fingerprint(BASE)
    save(stage / "web.json", selected)
    return selected, fingerprint


def _publish_web(stage):
    """Keep the original files until the listener settings are in place."""
    changes = []
    try:
        for name in ("web.auth", "web.key", "web.crt", "web.json"):
            src, dst, previous = stage / name, BASE / name, stage / ("old-" + name)
            if not src.exists():
                continue
            changes.append((dst, previous, src.stat()))
            if name != "web.auth" and dst.exists():
                os.link(dst, previous, follow_symlinks=False)
                os.replace(src, dst)
            else:
                # Create without replacing a password set while the VPS wizard ran.
                try:
                    os.link(src, dst)
                except FileExistsError:
                    raise ValueError(f"{name} появился во время настройки. Повторите настройку панели.") from None
    except BaseException:
        for dst, previous, installed in reversed(changes):
            try:
                # Do not revert a subsequent password change by another writer.
                if dst.exists() and os.path.samestat(dst.lstat(), installed):
                    if previous.exists():
                        os.replace(previous, dst)
                    else:
                        dst.unlink()
            except OSError:
                print("Не удалось восстановить " + dst.name + ". Проверьте настройки панели.", file=sys.stderr)
        raise


@contextmanager
def _web_transaction(bind, port, wan, *, fresh=False, admin_password=None):
    with tempfile.TemporaryDirectory(prefix=".web-", dir=BASE) as tmp:
        stage = Path(tmp)
        selected, fingerprint = _prepare_web(stage, bind, port, wan, fresh=fresh, admin_password=admin_password)
        yield
        _publish_web(stage)
    print("Вход admin по https://{bind}:{port}/  Сверьте отпечаток самоподписанного сертификата.".format(**selected))
    print(fingerprint.strip())


def web_setup(bind, port):
    with _web_transaction(bind, port, read(BASE / "config.json")["wan"]):
        pass


def _install_route(route, old, changing):
    if changing:
        service("stop", "udr-vless")
    try:
        if changing:
            routing.cleanup()
            dns.cleanup()
            if (BASE / emergency.FILE).exists():
                emergency.cleanup(old)
            ipv6.cleanup(BASE, "primary", old)
            pbr.cleanup(old, chain.names("primary", old))
            guard_policy.cleanup(BASE, old)
        return config.update(route=route, expected=old)
    except (Exception, KeyboardInterrupt):
        if changing:
            service("start", "udr-vless")
        raise


def setup(args):
    if args.cmd != "setup":
        return _setup(args)
    wizard.apply(args)
    if getattr(args, "quiet_login", False) and not getattr(args, "ssh_login", None):
        raise ValueError("Для --quiet-login выберите --ssh-login summary или dashboard.")
    if getattr(args, "dry_run", False):
        report = wizard.inspect(args, BASE)
        print(json.dumps(report, indent=2))
        if not report["ok"]:
            raise ValueError("Проверьте результаты предварительной проверки.")
        return
    if getattr(args, "validate_only", False):
        return
    with wizard.recording(args, BASE):
        result = _setup(args)
    if getattr(args, "ssh_login", None):
        from vless import login_screen
        try:
            login_screen.configure(args.ssh_login, args.quiet_login, BASE)
        except (OSError, ValueError):
            print("Экран SSH не настроен. Проверьте udr-vless ssh-login status.", file=sys.stderr)
    return result


def _setup(args):
    target = BASE / "config.json"
    try:
        old = read(target)
        fresh = False
    except FileNotFoundError:
        old, fresh = {}, True
    route = choose_rail(args.rail or old.get("rail"))
    args.rail = route["rail"]
    profiles.require_available(route, profiles.read_registry(BASE))
    changing = bool(old and any(old.get(k) != v for k, v in route.items()))
    if changing and args.cmd != "rebind":
        raise ValueError("Профиль PBR или WAN изменился. Используйте команду rebind --rail wgcltN.")
    # Validate the listener, password and TLS before creating the first
    # config.json (the installer's reinstall guard) or provisioning a VPS.
    panel = nullcontext()
    if args.cmd == "setup" and args.web:
        panel = _web_transaction(args.web, args.port, route["wan"], fresh=fresh,
                                 admin_password=args.supplied.get("admin_password"))
    initial = None
    try:
        with panel:
            initial = _install_route(route, old, changing)
            print("Профиль {rail}, таблица {table}, метка {mark}, WAN {wan}.".format(**route))
            if args.cmd == "rebind":
                service("restart", "udr-vless")
                return
            _setup_channels(args, old)
    except (Exception, KeyboardInterrupt):
        # Both provisioning paths need an initial PBR config. Remove only
        # our unchanged draft, never a saved pair or a concurrent edit.
        if fresh and initial and not initial.get("main") and not initial.get("backup"):
            with (BASE / ".config.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                if not target.is_symlink() and read(target, {}) == initial:
                    target.unlink()
        raise


def _setup_channels(args, old):
    mode = {"single": True} if getattr(args, "single", False) else {}
    if args.vps:
        args.method = "vps"
        setup_vps(**mode)
    elif args.method == "links" or mode:
        if args.supplied:
            config.update(args.supplied["main"], args.supplied.get("backup", ""), **mode)
        else:
            args.method = "links"
            change_links(**mode)
    elif args.web:
        args.method = "panel"
    elif not old.get("main"):
        while True:
            try:
                if input("1 вставить две ссылки / 2 настроить VPS по SSH [1] > ").strip() == "2":
                    args.method = "vps"
                    setup_vps()
                else:
                    args.method = "links"
                    change_links()
                break
            except ValueError as exc:
                print(exc)
                if not sys.stdin.isatty() or input("Повторить ввод? [Y/n] ").lower() == "n":
                    raise


def check_options(parser):
    parser.add_argument("--recover", type=int, help="Стабильная работа до возврата на приоритетный канал, с")
    parser.add_argument("--min-dwell", type=int, help="Минимальный интервал между сменами по качеству, с (0–3600)")
    parser.add_argument("--check-rx-min", type=int, help="Пропуск HTTPS при приёме от 16384 байт за цикл, 0 выключает")
    parser.add_argument("--check-max-age", type=int, help="Предельный возраст проверки при приёме трафика, 10–3600 с")
    parser.add_argument("--quality-preset", choices=("classic", "compat"), help="Набор параметров контроля каналов")
    for key, (lo, hi, _, _) in config.ADVANCED_CHECKS.items():
        help_text = ("Цели HTTPS. 0 и 1 — два адреса в разном порядке, 2 — 1.1.1.1, "
                     "3 — 8.8.8.8, 4 — настраиваемая группа, 5 — 9.9.9.9") if key == "check_target" else None
        parser.add_argument("--" + key.replace("_", "-"), type=int, metavar=f"{lo}..{hi}", help=help_text)


def check_arguments(args):
    values = {}
    if args.quality_preset:
        values.update(config.COMPAT_CHECKS if args.quality_preset == "compat" else config.CHECK_DEFAULTS)
        values.update(latency_limit_ms=0, loss_limit_pct=0)
    for key in (*config.CHECK_BOUNDS, "latency_limit_ms", "loss_limit_pct"):
        if getattr(args, key) is not None:
            values[key] = getattr(args, key)
    return values


def swap_options(parser):
    parser.add_argument("first", nargs="?", choices=chain.ROLES, help="Первая роль, например backup")
    parser.add_argument("second", nargs="?", choices=chain.ROLES, help="Вторая роль, например extra1")
    parser.add_argument("--current", help="Проверить ревизию из swap --list перед изменением")
    parser.add_argument("--list", action="store_true", help="Показать роли и ревизию без изменения порядка")


def swap_channels(args, slot):
    from vless import roles

    if args.list:
        if args.first or args.second or args.current is not None:
            raise ValueError("Для просмотра списка не указывайте каналы и ревизию.")
        row = chain.catalog(BASE).get(slot)
        if not row:
            raise ValueError("Сначала настройте и включите профиль VLESS.")
        print(json.dumps(row, indent=2))
        return
    if bool(args.first) != bool(args.second):
        raise ValueError("Укажите обе роли, например backup extra1.")
    if not args.first and args.current is None:
        if slot == "primary":
            config.swap_roles()
        else:
            profiles.swap_roles(slot)
    else:
        entry, current = roles.snapshot(BASE, slot)
        expected = args.current if args.current is not None else current
        pair = (args.first, args.second) if args.first else (("main", "backup") if "shared" in entry else None)
        roles.swap(slot, expected, BASE, config.RUN, assignment=pair, rail=entry["rail"], offline=True)
    print("Каналы поменялись ролями.")


def argument_parser():
    """Build the CLI grammar without reading the router or performing actions."""
    from vless import display
    parser = argparse.ArgumentParser(description="UDR-VLESS")
    sub = parser.add_subparsers(dest="cmd", required=True)
    from vless import connection_api
    connection_api.parser(sub)
    sub.add_parser("menu", help="Меню управления установленным комплектом")
    login = sub.add_parser("ssh-login", help="Экран root при интерактивном входе по SSH", allow_abbrev=False)
    login.add_argument("action", choices=("status", "off", "summary", "dashboard", "show"), default="status", nargs="?")
    login.add_argument("--quiet", action="store_true", help="Скрыть MOTD и время входа для root через .hushlogin")
    for name in ("run", "panel", "rollback", "status", "rail", "cleanup", "web-off"):
        sub.add_parser(name)
    swap = sub.add_parser("swap", help="Поменять две роли VLESS", allow_abbrev=False)
    swap.add_argument("--profile", type=display.resolve, choices=chain.SLOTS, default="primary")
    swap_options(swap)
    traffic = sub.add_parser("traffic-mode", help="Прямой выход всех профилей до возврата в VPN", allow_abbrev=False)
    traffic.add_argument("action", choices=("status", "direct", "vpn"), default="status", nargs="?")
    traffic.add_argument("--confirm-direct", action="store_true", help="Разрешить прямой выход без VPN и защиты DNS")
    mode = sub.add_parser("configure", allow_abbrev=False).add_mutually_exclusive_group()
    mode.add_argument("--single", action="store_true")
    mode.add_argument("--same-ip", action="store_true", help="Два порта одного IPv4, без защиты от отказа сервера")
    check = sub.add_parser("selftest", help="Проверить службу, каналы, маршруты и kill switch")
    check.add_argument("--explain", action="store_true", help="Показать причины по профилям и каналам")
    check.add_argument("--full", action="store_true", help="Свежие сетевые пробы и проверка прав, MTU и служб")
    diagnosis = sub.add_parser("diagnose", help="Найти первую проблему и подсказать следующую команду")
    diagnosis.add_argument("--full", action="store_true", help="Добавить сетевые и системные проверки")
    diagnosis.add_argument("--json", action="store_true", help="Вернуть обезличенный JSON")
    failover = sub.add_parser("failover-test", help="Проверить готовность к переключению на резерв", allow_abbrev=False)
    failover.add_argument("--profile", type=display.resolve, choices=chain.SLOTS, default="primary")
    failover.add_argument("--switch", action="store_true", help="Перевести трафик на резерв. Соединения могут прерваться")
    stats = sub.add_parser("stats", help="Сводка работы каналов за период")
    scope = stats.add_mutually_exclusive_group()
    scope.add_argument("period", type=int, nargs="?", choices=range(1, 31), metavar="N", help="Дни, по умолчанию 7")
    scope.add_argument("--days", type=int, choices=range(1, 31), metavar="N", help="Период от 1 до 30 дней")
    stats.add_argument("--channels", action="store_true", help="По каналам, по умолчанию за 24 часа")
    stats.add_argument("--csv", action="store_true", help="Выгрузить историю по каналам в CSV (UTC)")
    for name, help_text in (("ip", "Внешний IPv4 через VLESS, по умолчанию скрыта вторая половина"),
                            ("probe", "Проверить HTTPS, UDP DNS, DoH, MTU и наличие внешнего IPv4"),
                            ("ping", "HTTPS через VLESS или ICMP с резервом TCP через WAN"),
                            ("translate", "Время загрузки HTML translate.google.com через VLESS"),
                            ("mtu", "Текущий MTU или пробный подбор на неактивном канале")):
        command = sub.add_parser(name, help=help_text, allow_abbrev=False)
        command.add_argument("role", nargs="?", default="active",
                             choices=("active", *chain.ROLES) + (("wan",) if name == "ping" else ("wan", "all") if name == "ip" else ()))
        command.add_argument("--profile", type=display.resolve, choices=chain.SLOTS, default="primary")
        if name in ("ping", "translate"):
            command.add_argument("--count", type=int, default=3 if name == "ping" else None)
        if name == "translate":
            command.add_argument("--compare", choices=chain.ROLES,
                                 help="Сравнить с другим каналом профиля на том же IPv4 без смены маршрута")
        if name == "ip":
            command.add_argument("--show-address", action="store_true", help="Показать полный адрес")
            command.add_argument("--include-wan", action="store_true", help="Добавить прямой WAN при выборе all")
        if name == "ping":
            command.add_argument("--target", help="Одно публичное DNS-имя или IPv4")
            command.add_argument("--method", choices=("auto", "icmp", "tcp"), help="Для VLESS TCP проверяется по TLS")
        if name == "mtu":
            command.add_argument("--test", action="store_true",
                                 help="Разрешить временные перезапуски и загрузку до 48 МиБ")
    chains = sub.add_parser("chain", help="Очередь резервных каналов VLESS")
    actions = chains.add_subparsers(dest="action", required=True)
    actions.add_parser("status")
    for mode in chain.ACTIONS:
        change = actions.add_parser(mode, allow_abbrev=False)
        change.add_argument("--profile", type=display.resolve, choices=chain.SLOTS, required=True)
        if mode != "append":
            change.add_argument("role", choices=("backup", *chain.EXTRAS) if mode == "remove" else chain.EXTRAS)
        if mode in ("append", "replace"):
            change.add_argument("--mtu", type=int)
    v6 = sub.add_parser("ipv6", help="Проверить IPv6, выбрать маршрут через VLESS или блокировку")
    v6cmd = v6.add_subparsers(dest="action", required=True)
    v6cmd.add_parser("status")
    for mode in ("route", "block"):
        v6cmd.add_parser(mode).add_argument("--profile", type=display.resolve, choices=("primary", *profiles.IDS), required=True)
    group = sub.add_parser("targets", help="Адреса HTTPS для режима 4. Смена активной группы сбрасывает разрешения WAN")
    targetcmd = group.add_subparsers(dest="action", required=True)
    for mode in ("status", "set", "reset"):
        change = targetcmd.add_parser(mode, allow_abbrev=False)
        change.add_argument("--profile", type=display.resolve, choices=("primary", *profiles.IDS), required=True)
        if mode == "set":
            source = change.add_mutually_exclusive_group(required=True)
            source.add_argument("--ip", action="append", help="Публичный IPv4 с проверяемым HTTPS. До трёх адресов")
            source.add_argument("--from-env", action="store_true", help="Прочитать список IPv4 из переменной TARGETS")
    guard = sub.add_parser("guard", help="Защита от прямого выхода через WAN по профилям")
    guardcmd = guard.add_subparsers(dest="action", required=True)
    guardcmd.add_parser("status")
    for mode in guard_policy.MODES:
        change = guardcmd.add_parser(mode, allow_abbrev=False)
        change.add_argument("--profile", type=display.resolve, choices=("primary", *profiles.IDS), required=True)
        if mode != "strict":
            change.add_argument("--allow-direct", required=True, action="store_true",
                                help="Допустить прямой выход через WAN по правилам UniFi")
    failopen = sub.add_parser("wan-fallback", help="Явно разрешить или запретить аварийный прямой выход")
    fallback = failopen.add_subparsers(dest="action", required=True)
    fallback.add_parser("status")
    for mode in ("on", "off"):
        change = fallback.add_parser(mode, allow_abbrev=False)
        change.add_argument("--profile", type=display.resolve, choices=("primary", *profiles.IDS), required=True)
        if mode == "on":
            change.add_argument("--allow-direct", required=True, action="store_true",
                                help="Разрешить открытый выход IPv4 при недоступности VLESS")
    boot = sub.add_parser("boot", help="Восстановление после обновления прошивки")
    boot.add_argument("action", choices=("status", "enable", "disable", "recover"), default="status", nargs="?")
    from vless import modules
    module = sub.add_parser("modules", help="Управление фоновыми модулями")
    module.add_argument("action", choices=("status", *modules.OPS), default="status", nargs="?")
    module.add_argument("module", choices=modules.NAMES, nargs="?")
    drift = sub.add_parser("drift", help="Сверить файлы, службы и привязки UniFi")
    drift.add_argument("action", choices=("status", "save", "show", "repair"), default="status", nargs="?")
    sub.add_parser("dedup", help="Сверить и исправить собственные правила активных мониторов")
    summary = sub.add_parser("report", help="Вывести обезличенный отчёт о работе")
    summary.add_argument("--days", type=int, choices=reports.PERIODS, help="Сводка работы профилей за период")
    sub.add_parser("versions", help="Версии компонентов UDR-VLESS и системы")
    app = sub.add_parser("update", help="Каналы обновления и проверка выпусков UDR-VLESS")
    actions = app.add_subparsers(dest="action", required=True)
    actions.add_parser("status")
    actions.add_parser("log", help="Журнал обновления UDR-VLESS и Xray")
    channel_cmd = actions.add_parser("channel")
    channel_cmd.add_argument("channel", choices=("stable", "candidate", "beta", "branch"))
    channel_cmd.add_argument("--branch", help="Имя ветки проекта для канала branch")
    for name in ("check", "verify", "apply", "rollback"):
        task = actions.add_parser(name, allow_abbrev=False)
        if name != "rollback":
            task.add_argument("--channel", choices=("stable", "candidate", "beta", "branch"))
            task.add_argument("--branch", help="Имя ветки проекта для канала branch")
            task.add_argument("--commit", help="Проверенный идентификатор коммита, 40 знаков")
            task.add_argument("--version")
            task.add_argument("--via", choices=("auto", "tunnel", "direct"), default="auto")
        if name != "check":
            task.add_argument("--sha256", required=name != "verify")
    xray = sub.add_parser("xray", help="Проверка, обновление и откат Xray")
    operations = xray.add_subparsers(dest="action", required=True)
    for action in ("status", "version", "latest", "check", "update", "rollback", "pinned", "recover"):
        task = operations.add_parser(action)
        if action in ("check", "update", "pinned", "latest"):
            task.add_argument("--via", choices=("auto", "tunnel", "direct"), default="auto")
        if action in ("check", "update", "pinned"):
            task.add_argument("--archive", type=Path)
        if action in ("check", "update"):
            task.add_argument("--version")
    sub.add_parser("router", help="Ресурсы, службы и диагностика UDR")
    security = sub.add_parser("security", help="Проверить правила WAN, журналы SSH и состояние защиты UniFi")
    from vless import wan_guard
    wan_guard.add_commands(security)
    audit = sub.add_parser("audit", help="Проверить программу, процессы, TUN, защиту и права файлов")
    audit.add_argument("--json", action="store_true", help="Вывести результат в JSON")
    audit.add_argument("--history-stdin", action="store_true", help="Проверить переданную историю на ссылки VLESS")
    sub.add_parser("support", help="Диагностика для обращения в поддержку в JSON без адресов и текстов событий")
    watch = sub.add_parser("dashboard", help="Интерактивная SSH-панель состояния")
    watch.add_argument("--page", choices=(*dashboard.PAGES, "all"), help="Открыть выбранный экран")
    watch.add_argument("--once", action="store_true", help="Показать один снимок и завершить")
    log = sub.add_parser("events", help="События панели, CLI и переключений")
    log.add_argument("--limit", type=int, default=None)
    log.add_argument("--system", action="store_true", help="Включить события служб и статистику")
    log.add_argument("--kind", choices=events.KINDS, help="Службы, установка, обновления, аудит или события")
    log.add_argument("--text", action="store_true", help="Выгрузить коды событий текстом с отметками UTC")
    log.add_argument("--source", choices=(*events.ORIGINS, "controller", "web", "updates", "core"))
    log.add_argument("--level", choices=("ok", "warning", "error", "info"))
    log.add_argument("--profile", type=display.resolve, choices=chain.SLOTS)
    log.add_argument("--hours", type=int, choices=(1, 24, 168))
    lan = sub.add_parser("clients", help="Устройства LAN и исключения по MAC")
    client_actions = lan.add_subparsers(dest="action", required=True)
    client_actions.add_parser("list").add_argument("--search", default="")
    client_actions.add_parser("active", help="Устройства LAN с текущими соединениями IPv4 через VLESS")
    client_actions.add_parser("accounting").add_argument("state", choices=("on", "off"))
    client_actions.add_parser("traffic").add_argument("--days", type=int, choices=accounting.PERIODS, default=7)
    label = client_actions.add_parser("label", help="Задать или снять локальную подпись MAC")
    label.add_argument("mac")
    group = label.add_mutually_exclusive_group(required=True)
    group.add_argument("--name", help="Локальное имя устройства")
    group.add_argument("--clear", action="store_true")
    local = client_actions.add_parser("controller", help="Имена устройств из API UniFi на этом UDR")
    api_actions = local.add_subparsers(dest="controller_action", required=True)
    api_actions.add_parser("enable").add_argument("--site", default="", help="UUID площадки UniFi")
    for action in ("status", "refresh", "off"):
        api_actions.add_parser(action)
    device_edit = client_actions.add_parser("set")
    device_edit.add_argument("mode", choices=("vpn", "direct", "auto"))
    device_edit.add_argument("mac", nargs="+")
    history = sub.add_parser("history", help="Версии настроек пары VLESS")
    revisions = history.add_subparsers(dest="action", required=True)
    revisions.add_parser("list").add_argument("--role", choices=chain.ROLES, help="Показать историю одного канала")
    for action in ("restore", "export"):
        revision = revisions.add_parser(action)
        revision.add_argument("version", help="Идентификатор из history list")
        revision.add_argument("--profile", type=display.resolve, choices=("primary", *profiles.IDS), default="primary")
        if action == "export":
            revision.add_argument("destination", type=Path, help="Новый файл с секретными ссылками VLESS")
        else:
            revision.add_argument("--current", required=True, help="Версия, которую нужно заменить")
            revision.add_argument("--role", choices=chain.ROLES, help="Восстановить только ссылку и MTU указанного канала")
    backups = sub.add_parser("backup", help="Зашифрованные резервные копии настроек")
    actions_backup = backups.add_subparsers(dest="backup_action", required=True)

    actions_backup.add_parser("capabilities", help="Проверить поддержку ручных копий и расписания с паролем")

    def protection_options(command):
        protection = command.add_mutually_exclusive_group(required=True)
        protection.add_argument("--recipient", type=Path)
        protection.add_argument("--password", dest="archive_password", action="store_true",
                                help="Копия с отдельным паролем, ввод в терминале")

    def decryption_options(command):
        command.add_argument("--key", type=Path)
        command.add_argument("--ask-key-passphrase", action="store_true")

    for action in ("export", "inspect", "unpack", "restore"):
        command = actions_backup.add_parser(action, allow_abbrev=False)
        command.add_argument("archive", type=Path)
        protection_options(command)
        if action != "export":
            decryption_options(command)
        if action == "unpack":
            command.add_argument("destination", type=Path)
    scheduled = actions_backup.add_parser("schedule", help="Локальные копии по расписанию")
    schedule_actions = scheduled.add_subparsers(dest="schedule_action", required=True)
    schedule_set = schedule_actions.add_parser("set")
    protection_options(schedule_set)
    schedule_set.add_argument("--hours", type=int, default=24)
    schedule_set.add_argument("--keep", type=int, default=7)
    schedule_edit = schedule_actions.add_parser("retime", help="Изменить срок и число копий без смены ключа")
    schedule_edit.add_argument("--hours", type=int, required=True)
    schedule_edit.add_argument("--keep", type=int, required=True)
    for action in ("status", "run", "check", "off"):
        schedule_actions.add_parser(action)
    telegram = actions_backup.add_parser("telegram", help="Отправка новых копий в личный чат владельца через VLESS")
    telegram_actions = telegram.add_subparsers(dest="telegram_action", required=True)
    telegram_enable = telegram_actions.add_parser("enable")
    telegram_enable.add_argument("--confirm", action="store_true", required=True)
    telegram_enable.add_argument("--include-admins", action="store_true",
                                 help="Также подтвердить личные ID всех дополнительных администраторов бота")
    for action in ("status", "sync", "off"):
        telegram_actions.add_parser(action)
    remote = actions_backup.add_parser("remote", help="Отправка и восстановление копий по SFTP")
    remote_actions = remote.add_subparsers(dest="remote_action", required=True)
    remote_set = remote_actions.add_parser("set")
    remote_set.add_argument("--ip", required=True)
    remote_set.add_argument("--port", type=int, default=22)
    remote_set.add_argument("--user", required=True)
    remote_set.add_argument("--directory", required=True)
    remote_set.add_argument("--fingerprint", required=True)
    for action in ("key", "status", "sync", "off", "list"):
        remote_actions.add_parser(action)
    rotation = remote_actions.add_parser("rotation", help="Хранить на VPS последние N новых копий. 0 отключает ротацию")
    rotation.add_argument("--keep", type=int, required=True)
    rotation.add_argument("--confirm", action="store_true", help="Разрешить удаление собственных копий сверх лимита")
    remote_restore = remote_actions.add_parser("restore")
    remote_restore.add_argument("archive")
    protection_options(remote_restore)
    decryption_options(remote_restore)
    manual = sub.add_parser("switch", help="Выбрать канал до отмены, отказа или перезагрузки UDR")
    manual.add_argument("role", choices=chain.ROLES)
    automatic = sub.add_parser("auto", help="Вернуть автоматический выбор канала")
    automatic.set_defaults(role="auto")
    for choice in (manual, automatic):
        choice.add_argument("--profile", type=display.resolve, choices=profiles.IDS, help="ID дополнительного профиля")
        choice.set_defaults(seconds=0)
    temporary = sub.add_parser("priority", help="Временный приоритет канала")
    temporary.add_argument("role", choices=(*chain.ROLES, "auto"))
    temporary.add_argument("--seconds", type=int, help="Срок действия от 60 до 3600 секунд")
    temporary.add_argument("--profile", type=display.resolve, choices=profiles.IDS, help="ID дополнительного профиля")
    export = sub.add_parser("metrics", help="Вывести метрики работоспособности")
    export.add_argument("--format", choices=("prometheus", "json"), default="prometheus")
    exporter_args = sub.add_parser("metrics-export", help="Фоновый файл Prometheus и отдельный порт в локальной сети")
    endpoint = exporter_args.add_subparsers(dest="action", required=True)
    endpoint.add_parser("status", help="Проверить обновление файла и работу порта")
    file_mode = endpoint.add_parser("file", help="Оставить только фоновый файл, выключить отдельный порт")
    http_mode = endpoint.add_parser("http", help="Открыть только GET /metrics на частном IPv4")
    for mode in (file_mode, http_mode):
        mode.add_argument("--compat", action="store_true", help="Дополнительно выводить совместимые имена awg_*")
    http_mode.add_argument("--bind", required=True, help="Адрес LAN или 127.0.0.1")
    http_mode.add_argument("--port", type=int, required=True, help="Порт 1024–65535")
    http_mode.add_argument("--allow", action="append", required=True, help="Частная подсеть или адрес клиента")
    metric_token = sub.add_parser("metrics-token", help="Выпустить или отозвать токен HTTPS-метрик")
    metric_token.add_argument("--revoke", action="store_true")
    alerts = sub.add_parser("notify", help="Уведомления Telegram, ntfy и HTTPS-вебхуки")
    alert_actions = alerts.add_subparsers(dest="action", required=True)
    alert_actions.add_parser("status")
    chat_commands = alert_actions.add_parser("bot", help="Команды в личном чате Telegram")
    chat_commands.add_argument("mode", choices=("off", *bot.MODES))
    chat_commands.add_argument("--viewers", action="store_true", help="Запросить ID дополнительных читателей")
    chat_commands.add_argument("--admins", action="store_true", help="Запросить личные ID дополнительных администраторов")
    chat_commands.add_argument("--group-read", action="store_true", help="Разрешить общую сводку в группах получателей")
    chat_commands.add_argument("--extended", action="store_true", help="Расширенная диагностика и управление службами в личных чатах")
    pause = alert_actions.add_parser("mute", help="Пауза обычных уведомлений в минутах. 0 для отмены")
    pause.add_argument("minutes", type=int)
    pause.add_argument("--chat-index", type=int, choices=range(1,11), help="Номер получателя Telegram из notify status")
    for name in ("set", "off", "test", "schedule"):
        target = alert_actions.add_parser(name)
        target.add_argument("kind", choices=notify.KINDS)
        if name == "set":
            target.add_argument("--allow-wan", action="store_true", help="Разрешить запасную доставку через WAN")
            target.add_argument("--recipients", action="store_true", help="Запросить дополнительные чаты Telegram")
            target.add_argument("--lan-ip", help="Закрепить адрес локального получателя, без WAN и VLESS")
            mode = target.add_mutually_exclusive_group()
            mode.add_argument("--allow-lan-http", action="store_true", help="Разрешить открытый HTTP только для адреса LAN, без секретов")
            mode.add_argument("--lan-spki", action="store_true", help="Запросить SHA-256 открытого ключа HTTPS в LAN, Base64")
        if name in ("set","schedule"):
            target.add_argument("--at", default="09:00", help="Время отчёта ЧЧ:ММ")
            target.add_argument("--clock", choices=("router","utc"), default="router")
            target.add_argument("--daily", action="store_true", help="Суточная сводка")
            target.add_argument("--weekly", action="store_true", help="Недельная сводка")
    home = sub.add_parser("mqtt", help="Интеграция Home Assistant через MQTT")
    mqtt_actions = home.add_subparsers(dest="action", required=True)
    mqtt_actions.add_parser("status")
    mqtt_actions.add_parser("test",help="Проверить вход с сохранёнными параметрами без публикации")
    mqtt_actions.add_parser("off")
    mqtt_set = mqtt_actions.add_parser("set")
    mqtt_set.add_argument("address", help="IPv4 брокера или DNS-имя для TLS")
    mqtt_set.add_argument("--prefix",default="homeassistant",help="Префикс MQTT Discovery")
    mqtt_set.add_argument("--interval",type=int,default=15,help="Интервал публикации, 10–600 с")
    mqtt_set.add_argument("--port", type=int)
    mqtt_set.add_argument("--node", default="udrvless")
    mqtt_set.add_argument("--hostname", default="", help="Имя брокера в сертификате")
    mqtt_set.add_argument("--fingerprint", default="", help="Проверенный SHA-256 сертификата брокера")
    mqtt_set.add_argument("--username", default="", help="Пароль будет запрошен отдельно")
    mqtt_set.add_argument("--plain", action="store_true", help="Без TLS только анонимная телеметрия LAN")
    mqtt_set.add_argument("--control", action="store_true", help="Разрешить приоритет и перезапуск каналов")
    mqtt_set.add_argument("--allow-reboot", action="store_true", help="Разрешить отдельную команду перезагрузки UDR")
    api_tokens = sub.add_parser("tokens", help="Именованные токены REST API")
    token_actions = api_tokens.add_subparsers(dest="action", required=True)
    token_actions.add_parser("list")
    token_actions.add_parser("revoke").add_argument("name")
    token_issue = token_actions.add_parser("issue")
    token_issue.add_argument("name")
    token_issue.add_argument("--scope", choices=integrations.SCOPES, default="read")
    lifetime = token_issue.add_mutually_exclusive_group()
    lifetime.add_argument("--days", type=int, default=90)
    lifetime.add_argument("--no-expiry", action="store_true",help="Без срока действия, с отдельным подтверждением")
    token_issue.add_argument("--compat", action="store_true",help="Открыть совместимые маршруты UDR-Amnezia")
    token_issue.add_argument("--extended", action="store_true", help="Расширенный REST вместе с --compat")
    restart_parser = sub.add_parser("restart-channel", help="Перезапустить один канал VLESS")
    restart_parser.add_argument("--allow-pause", action="store_true", help="Разрешить перерыв с блокировкой трафика без резерва")
    restart_parser.add_argument("role", choices=chain.ROLES)
    restart_parser.add_argument("--profile", type=display.resolve, choices=("primary", *profiles.IDS), default="primary")
    worker = sub.add_parser("run-profile", help=argparse.SUPPRESS)
    worker.add_argument("id", choices=profiles.IDS)
    profile = sub.add_parser("profiles", help="Дополнительные профили UniFi PBR")
    actions = profile.add_subparsers(dest="action", required=True)
    actions.add_parser("status")
    actions.add_parser("names", help="Показать ID и подписи профилей и каналов")
    edit = actions.add_parser("label", help="Изменить подписи без замены ссылки VLESS")
    edit.add_argument("id", type=display.resolve, choices=chain.SLOTS)
    edit.add_argument("--alias", help="Уникальный текстовый ID для команд")
    edit.add_argument("--label", help="Подпись маршрута")
    edit.add_argument("--channel", choices=chain.ROLES)
    edit.add_argument("--name", help="Новое имя выбранного канала")
    add = actions.add_parser("set")
    add.add_argument("id", type=display.resolve, choices=profiles.IDS)
    add.add_argument("--rail", required=True)
    mode = add.add_mutually_exclusive_group()
    mode.add_argument("--single", action="store_true", help="Только основной канал")
    mode.add_argument("--same-ip", action="store_true", help="Два порта одного IPv4, без защиты от отказа сервера")
    share = actions.add_parser("share", help="Использовать существующие каналы основного профиля")
    share.add_argument("id", type=display.resolve, choices=profiles.IDS)
    share.add_argument("--rail", required=True)
    share.add_argument("--channels", nargs="+", required=True, choices=chain.ROLES)
    share.add_argument("--only", action=argparse.BooleanOptionalAction,
                       help="Исключить выбранные резервы из основного маршрута. --no-only снимает ограничение этого профиля")
    for action in ("disable", "remove", "swap"):
        command = actions.add_parser(action, allow_abbrev=False)
        command.add_argument("id", type=display.resolve, choices=profiles.IDS)
        if action == "swap":
            swap_options(command)
    quality = actions.add_parser("quality", help="Задать пороги качества HTTPS для профиля")
    quality.add_argument("id", type=display.resolve, choices=profiles.IDS)
    check_options(quality)
    quality.add_argument("--latency-limit-ms", type=int, help="0 отключает порог")
    quality.add_argument("--loss-limit-pct", type=int, help="Доля неудачных проб HTTPS в процентах, 0 отключает")
    feeds = sub.add_parser("subscriptions", help="Подписки и выбор узлов VLESS")
    feed_actions = feeds.add_subparsers(dest="action", required=True)
    feed_set = feed_actions.add_parser("set")
    feed_set.add_argument("name")
    feed_set.add_argument("--path", choices=subscriptions.PATHS, default="auto")
    feed_set.add_argument("--compat", choices=(subscriptions.COMPAT,),
                          help="Совместимость v2rayN, HTTPS-порты и до трёх проверенных перенаправлений")
    feed_set.add_argument("--refresh-on-failure", action="store_true",
                          help="Обновлять подписку при подтверждённом отказе отслеживаемого канала с рабочим резервом")
    feed_list = feed_actions.add_parser("list")
    feed_list.add_argument("name", nargs="?")
    feed_list.add_argument("--country", metavar="CC", type=str.upper)
    for action in ("refresh", "remove"):
        feed_actions.add_parser(action).add_argument("name")
    node_check = feed_actions.add_parser("check", help="Проверить TCP до выбранного узла и HTTPS через VLESS")
    node_check.add_argument("node", metavar="NAME/ID")
    node_check.add_argument("--profile", choices=profiles.IDS)
    compare = feed_actions.add_parser("compare", help="Сравнить узлы подписки без изменения маршрутов")
    compare.add_argument("name")
    compare.add_argument("--country", metavar="CC", type=str.upper, default="")
    compare.add_argument("--profile", choices=("primary", *profiles.IDS), default="primary")
    compare.add_argument("--channel", choices=(*chain.ROLES, "append"), help="Исключить IPv4 остальных каналов")
    compare.add_argument("--tcp-only", action="store_true", help="Не проверять HTTPS через три лучших узла")
    compare.add_argument("--assign-best", action="store_true",
                         help="Повторно проверить через VLESS и назначить лучший узел в --channel")
    compare.add_argument("--follow", action="store_true", help="С --assign-best заменять исчезнувший узел")
    assign = feed_actions.add_parser("assign", help="Проверить и назначить узел одному каналу VLESS")
    assign.add_argument("node", metavar="NAME/ID")
    assign.add_argument("--channel", choices=(*chain.ROLES, "append"), required=True)
    assign.add_argument("--profile", choices=("primary", *profiles.IDS), default="primary")
    assign.add_argument("--follow", action="store_true", help="Заменять исчезнувший узел после проверки")
    feed_apply = feed_actions.add_parser("apply")
    feed_apply.add_argument("--verify", action="store_true", help="Проверить HTTPS через каждый выбранный узел до записи")
    feed_apply.add_argument("--main", required=True, metavar="NAME/ID")
    source_mode = feed_apply.add_mutually_exclusive_group(required=True)
    source_mode.add_argument("--backup", metavar="NAME/ID", default="")
    source_mode.add_argument("--single", action="store_true")
    feed_apply.add_argument("--profile", choices=profiles.IDS)
    feed_apply.add_argument("--follow", action="store_true", help="Заменять исчезнувшие узлы проверенными узлами той же страны")
    feed_stop = feed_actions.add_parser("unfollow")
    feed_stop.add_argument("--profile", choices=profiles.IDS)
    cert = sub.add_parser("certificate", help="Проверка и выбор TLS-сертификата панели")
    cert.add_argument("mode", choices=("status", "local", *certificates.SOURCES))
    cert.add_argument("--hostname", default="")
    cert.add_argument("--check", action="store_true", help="Проверить без изменения настроек")
    sessions = sub.add_parser("sessions", help="Сроки сеансов панели и отзыв всех входов")
    choices = sessions.add_subparsers(dest="action", required=True)
    choices.add_parser("status")
    choices.add_parser("revoke-all")
    timeout = choices.add_parser("set")
    timeout.add_argument("--idle-minutes", type=int, required=True)
    timeout.add_argument("--lifetime-minutes", type=int, required=True)
    timeout.add_argument("--extended", action="store_true", help="Подтверждаю срок сеанса более суток, до 30 дней")
    timeout.add_argument("--requests-per-minute", type=int, help="Лимит запросов с IP, 60–6000")
    timeout.add_argument("--posts-per-minute", type=int, help="Лимит POST с IP, 10–1200")
    local_users = sub.add_parser("users", help="Доступ к панели и второй фактор")
    user_actions = local_users.add_subparsers(dest="action", required=True)
    user_actions.add_parser("list")
    user_actions.add_parser("network-reset", help="Вернуть стандартные сети и Host панели, отозвать сеансы")
    for action in ("set", "remove", "totp", "totp-off"):
        operation = user_actions.add_parser(action)
        operation.add_argument("name")
        if action == "set":
            operation.add_argument("--role", choices=access.ROLES, required=True)
    p = sub.add_parser("passwd", help="Сменить или проверить пароль admin")
    p.add_argument("--check", action="store_true", help="Проверить пароль без изменения web.auth")
    p = sub.add_parser("vps", help="Автонастройка основного или резервного VPS по SSH")
    p.add_argument("--single", action="store_true")
    vps_actions = p.add_subparsers(dest="action")
    for role in ("main", "backup"):
        vps_actions.add_parser(role).add_argument("--single", action="store_true", default=argparse.SUPPRESS)
    vps_actions.add_parser("list", help="Управляемые VPS и привязки")
    vps_actions.add_parser("key", help="Показать открытый ключ UDR или создать локальную пару Ed25519")
    addkey = vps_actions.add_parser("addkey", help="Показать план установки ключа UDR для своего VPS", allow_abbrev=False)
    addkey.add_argument("id", help="Идентификатор из vps list")
    addkey.add_argument("--apply", metavar="SHA256", help="Подтвердить план из поля expected предыдущей проверки")
    addkey.add_argument("--confirm", action="store_true", help="Добавить открытый ключ в authorized_keys выбранного пользователя")
    register = vps_actions.add_parser("register", help="Проверить и добавить ранее установленный сервер")
    register.add_argument("--profile", type=display.resolve, choices=chain.SLOTS, default="primary")
    register.add_argument("--role", choices=chain.ROLES, required=True)
    register.add_argument("--user", default="root")
    register.add_argument("--ssh-port", default=22, type=int)
    register.add_argument("--fingerprint", required=True, help="Сверенный SHA256 ключа SSH на VPS")
    register.add_argument("--name", default="")
    register.add_argument("--version", help="Для повторной регистрации обновлённого Xray укажите версию, архитектуру и хеш")
    register.add_argument("--arch", choices=("amd64", "arm64"), help="Архитектура Xray на VPS")
    register.add_argument("--sha256", help="Проверенный SHA-256 архива Xray для этой версии и архитектуры")
    register.add_argument("--password", action="store_true", help="Запросить одноразовый ввод пароля SSH")
    register.add_argument("--via", help="Канал SSH в формате профиль/роль, например primary/backup")
    via = vps_actions.add_parser("route", allow_abbrev=False, help="Сохранить маршрут SSH для выбранного VPS")
    via.add_argument("id", help="Идентификатор из vps list")
    via.add_argument("--via", required=True, help="Профиль/роль, например primary/backup, или system")
    via.add_argument("--confirm", action="store_true", required=True, help="Подтверждаю выбор маршрута SSH")
    protect = vps_actions.add_parser("protect", help="Проверить защиту своего VPS через ключ UDR", allow_abbrev=False)
    protect.add_argument("id", help="Идентификатор из vps list")
    protect.add_argument("--apply", metavar="SHA256", help="Подтвердить план из поля expected предыдущей проверки")
    protect.add_argument("--confirm", action="store_true", help="Разрешить установку пакетов и настройку Fail2ban и APT")
    keys_only = vps_actions.add_parser("key-only", help="Проверить или включить вход на VPS только по ключам", allow_abbrev=False)
    keys_only.add_argument("id", help="Идентификатор из vps list")
    keys_only.add_argument("--apply", metavar="SHA256", help="План из поля expected предыдущей проверки режима SSH")
    keys_only.add_argument("--console", action="store_true", help="Проверил независимый доступ к консоли провайдера")
    keys_only.add_argument("--confirm", action="store_true", help="Отключить вход по паролю SSH для всех пользователей VPS")
    for action in ("audit", "rename", "forget", "rotate", "update", "recover", "versions"):
        command = vps_actions.add_parser(action)
        command.add_argument("id", help="Идентификатор из vps list")
        if action in ("rotate", "update", "recover"):
            command.add_argument("--confirm", required=True, action="store_true",
                                 help="Подтверждаю обслуживание своего VPS и возможный перерыв VLESS")
        if action in ("audit", "rotate", "update", "recover", "versions"):
            command.add_argument("--password", action="store_true", help="Ввести пароль SSH вместо ключа")
        if action in ("versions", "update"):
            command.add_argument("--version", help="Стабильный выпуск Xray для архитектуры VPS")
        if action == "versions":
            command.add_argument("--verify", action="store_true", help="Сверить архив и архитектуру Xray без установки")
        if action == "update":
            command.add_argument("--sha256", help="Хеш архива, полученный при проверке версии")
        if action == "rename":
            command.add_argument("--name", required=True)
    p = sub.add_parser("bench", help="Сравнить скорость загрузки с Cloudflare в одно и несколько соединений")
    p.add_argument("role", choices=(*chain.ROLES, "wan", "all"))
    p.add_argument("--include-wan", action="store_true", help="Добавить прямой WAN при выборе all")
    p.add_argument("--streams", type=int, choices=bench.STREAMS, default=4, help="Параллельных соединений (4)")
    p.add_argument("--mib", type=int, choices=bench.SIZES, default=16, help="МиБ для каждого из двух замеров (16)")
    p.add_argument("--profile", type=display.resolve, choices=profiles.IDS)
    p = sub.add_parser("trace", help="Трассировка TCP через WAN до сервера VLESS")
    p.add_argument("role", choices=(*chain.ROLES, "wan"))
    p.add_argument("--target", help="Трассировать до выбранного публичного IPv4 или домена через заданный выход")
    p.add_argument("--profile", type=display.resolve, choices=("primary", *profiles.IDS), default="primary")
    p.add_argument("--max-hops", type=int, default=16)
    p.add_argument("--show-addresses", action="store_true", help="Показать IP-адреса в отчёте")
    p = sub.add_parser("bulk-check", help="Проверить полную загрузку через каналы VLESS")
    p.add_argument("--profile", type=display.resolve, choices=("all", "primary", *profiles.IDS), default="all")
    p.add_argument("--mib", choices=bulkcheck.SIZES, type=int, default=3)
    p.add_argument("--samples", type=int, default=2)
    p.add_argument("--timeout", type=int, default=12)
    for name in ("setup", "rebind"):
        p = sub.add_parser(name, allow_abbrev=False)
        p.add_argument("--rail")
        if name == "setup":
            p.add_argument("--vps", action="store_true")
            p.add_argument("--single", action="store_true", help="Настроить один канал без резерва")
            p.add_argument("--web", metavar="LAN_IP")
            p.add_argument("--ssh-login", choices=("summary", "dashboard"), help="Показывать состояние при входе по SSH")
            p.add_argument("--quiet-login", action="store_true", help="Вместе с --ssh-login скрыть MOTD для root")
            p.add_argument("--port", type=int)
            p.add_argument("--record", type=Path, help="Сохранить ответы без секретов")
            p.add_argument("--answers", type=Path, help="Повторить ответы из JSON")
            p.add_argument("--secrets", type=Path, help="Отдельный файл секретов 0600 для panel или links")
            p.add_argument("--dry-run", action="store_true", help="Проверить условия установки")
            p.add_argument("--validate-only", action="store_true", help=argparse.SUPPRESS)
    p = sub.add_parser("web")
    p.add_argument("bind", metavar="LAN_IP")
    p.add_argument("--port", type=int, default=4443)
    p = sub.add_parser("domain", help="Inspect IPv4 route for a domain and PBR client")
    p.add_argument("domain")
    p.add_argument("--compare-wan", action="store_true", help="Открыть HTTPS-сайт и через VLESS, и напрямую по WAN")
    p.add_argument("--mac", default="")
    p.add_argument("--source", default="")
    p = sub.add_parser("routing", help="Routing settings, list refresh, emergency disable")
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--off", action="store_true")
    modes.add_argument("--config", type=Path, metavar="JSON_FILE")
    modes.add_argument("--refresh", action="store_true")
    modes.add_argument("--discover-vpn", action="store_true")
    modes.add_argument("--router-preview", action="store_true", help="Проверить явные назначения UniFi без изменений")
    modes.add_argument("--router-pbr", choices=("off", "primary", "all"))
    modes.add_argument("--router-reconnect", action="store_true", help="Проверить старые исходящие соединения UDR без изменений")
    modes.add_argument("--router-confirm", metavar="CODE", help="Освободить только соединения из предварительной проверки")
    p = sub.add_parser("dns", help="Настройки DNS, проверка DoH и аварийное отключение")
    modes = p.add_mutually_exclusive_group()
    modes.add_argument("--off", action="store_true")
    modes.add_argument("--config", type=Path, metavar="JSON_FILE")
    modes.add_argument("--test-doh", action="store_true", help="Проверить основной и резервный DoH по трём сериям запросов к translate.google.com")
    p.add_argument("--profile", choices=chain.SLOTS, help="Профиль для --test-doh вместе с --role")
    p.add_argument("--role", choices=chain.ROLES, help="Канал профиля для проверки без переключения")
    p = sub.add_parser("set")
    check_options(p)
    p.add_argument("--mtu", type=int)
    p.add_argument("--mtu-main", type=int)
    p.add_argument("--mtu-backup", type=int)
    p.add_argument("--preferred", choices=("auto", "main", "backup"))
    p.add_argument("--loss-limit-pct", type=int, help="Доля неудачных проб HTTPS в процентах, 0 отключает")
    p.add_argument("--latency-limit-ms", type=int, help="Порог задержки HTTPS; 0 отключает")
    return parser


def main():
    # UniFi SSH environments may advertise a non-UTF-8 locale. The client
    # terminal should be configured to decode UTF-8.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    os.umask(0o077)
    args = _SERVICE or argument_parser().parse_args()
    if os.geteuid() != 0:
        raise ValueError("Запустите от root на UDR.")
    operation = events.cli_action(args)
    ok = False
    try:
        dispatch(args)
        ok = True
    finally:
        if operation:
            events.record("cli", operation, ok, directory=BASE)


def dispatch(args):
    if args.cmd == "connections":
        from vless import connection_api
        connection_api.cli(args, BASE)
    elif args.cmd == "menu":
        from vless import menu
        menu.run(BASE)
    elif args.cmd == "ssh-login":
        from vless import login_screen
        if args.quiet and args.action not in ("summary", "dashboard"):
            raise ValueError("Для --quiet выберите summary или dashboard.")
        if args.action == "show":
            mode = login_screen.settings(BASE)["mode"]
            if mode != "off" and sys.stdin.isatty() and sys.stdout.isatty():
                dashboard.run(once=mode == "summary" or os.environ.get("TERM", "") in ("", "dumb"))
        elif args.action == "status":
            print(json.dumps(login_screen.status(BASE), indent=2))
        else:
            print(json.dumps(login_screen.configure(args.action, args.quiet, BASE), indent=2))
    elif args.cmd == "dashboard":
        dashboard.run(args.once, args.page)
    elif args.cmd == "security":
        from vless import wan_guard
        wan_guard.cli(args, BASE, config.RUN)
    elif args.cmd == "audit":
        from vless import host_audit
        if args.history_stdin and sys.stdin.isatty():
            raise ValueError("Передайте данные через стандартный ввод, например history | udr-vless audit --history-stdin.")
        result = host_audit.inspect(history_input=sys.stdin.buffer if args.history_stdin else None)
        print(json.dumps(result, ensure_ascii=False, indent=2) if args.json else "\n".join(host_audit.lines(result)))
        if not result["ok"]:
            raise SystemExit(1)
    elif args.cmd == "support":
        from vless import support
        print(json.dumps(support.report(BASE, config.RUN), indent=2, allow_nan=False))
    elif args.cmd == "events":
        if args.system or args.source or args.level or args.profile or args.hours or args.kind or args.text:
            from vless import support
            view = support.select(support.feed(BASE, support.journal()), source=args.source, level=args.level,
                                  profile=args.profile, hours=args.hours, kind=args.kind)
            if args.limit is not None:
                config.integer(args.limit, 1, 200, "Число событий")
                view["limited"] |= len(view["events"]) > args.limit
                view["events"] = view["events"][:args.limit]
        else:
            view = events.recent(50 if args.limit is None else args.limit, BASE)
        if args.text:
            print(support.log_text(view["events"]), end="")
        else:
            print(json.dumps(view, indent=2, ensure_ascii=False))
    elif args.cmd in ("setup", "rebind"):
        setup(args)
    elif args.cmd == "rail":
        rail_file()
    elif args.cmd == "run":
        monitor.run()
    elif args.cmd == "traffic-mode":
        if args.confirm_direct != (args.action == "direct"):
            raise ValueError("Только для прямого выхода укажите traffic-mode direct --confirm-direct.")
        if args.action == "status":
            from vless import traffic_mode
            result = traffic_mode.status(config.RUN)
            if result is None:
                result = {"phase": "vpn" if config.status()["running"] else "offline"}
        else:
            plan = profile_control.request("traffic-mode", {}, timeout=15)
            if (plan["mode"] == "vpn") != (args.action == "direct"):
                raise ValueError("Режим уже выбран. Проверьте traffic-mode status.")
            fields = dict(mode=args.action, expected=plan["expected"])
            if args.confirm_direct:
                fields["confirm_direct"] = True
            result = profile_control.request("traffic-mode", fields, timeout=20)
        print(json.dumps(result, ensure_ascii=False))
    elif args.cmd == "chain":
        if args.action != "status":
            entry = versions.current(BASE, args.profile)
            fields = dict(profile=args.profile, action=args.action, current=chain.revision(entry))
            if args.action != "append":
                fields["role"] = args.role
            if args.action in ("append", "replace"):
                mtu = args.mtu
                if mtu is None:
                    mtu = entry.get("mtu", 1400) if args.action == "append" else chain.mtu_for(entry, args.role)
                fields.update(mtu=mtu, link=secret("Ссылка vless:// для дополнительного канала: "))
            chain.edit(fields, BASE)
        print(json.dumps(chain.listing(BASE, config.RUN), indent=2))
    elif args.cmd == "ipv6":
        if args.action != "status":
            entry = versions.current(BASE, args.profile)
            ipv6.configure(dict(profile=args.profile, current=ipv6.revision(entry), mode=args.action))
        print(json.dumps(ipv6.inspect(), indent=2))
    elif args.cmd == "targets":
        from vless import quality
        values = os.environ.get("TARGETS", "").split() if getattr(args, "from_env", False) else getattr(args, "ip", None)
        print(json.dumps(quality.target_group(BASE, args.profile, args.action, values), indent=2))
    elif args.cmd == "guard":
        if args.action != "status":
            listing = emergency.listing(BASE, config.RUN)
            if args.profile not in listing:
                raise ValueError("Сначала настройте VLESS в выбранном профиле.")
            guard_policy.configure(dict(profile=args.profile, current=listing[args.profile]["guard"]["current"],
                                        mode=args.action, confirm_native=getattr(args, "allow_direct", False)), BASE)
        print(json.dumps({key: row["guard"] for key, row in emergency.listing(BASE, config.RUN).items()}, indent=2))
    elif args.cmd == "wan-fallback":
        if args.action != "status":
            emergency.configure(dict(profile=args.profile, current=emergency.current(args.profile, BASE),
                                     allowed=args.action == "on", confirm_direct=getattr(args, "allow_direct", False)))
        print(json.dumps(emergency.listing(), indent=2))
    elif args.cmd == "modules":
        from vless import modules
        if (args.action == "status") != (args.module is None):
            raise ValueError("Укажите модуль только для pause, resume или restart.")
        if args.action != "status":
            modules.change(dict(action=args.action + "." + args.module,
                                expected=modules.view(BASE)["expected"]), BASE, "cli")
        try:
            result = profile_control.request("modules", {}, timeout=5)
        except (ValueError, OSError):
            result = modules.view(BASE)
        print(json.dumps(result, indent=2))
    elif args.cmd in ("boot", "drift"):
        from vless import boot, core
        if args.cmd == "boot":
            if args.action == "recover":
                from vless import firmware
                result = firmware.recover()
                print(json.dumps(result, indent=2))
                if result["phase"] != "ready":
                    raise SystemExit(1)
                return
            if args.action != "status":
                if args.action == "enable":
                    boot.validate_install(BASE)
                boot.configure(args.action == "enable")
            value = boot.status()
        else:
            if args.action == "repair":
                value = boot.repair()
            elif args.action == "save":
                with core._lock(BASE / "install.lock"), core._lock(BASE / ".config.lock"):
                    value = boot.drift(save=True)
            else:
                value = boot.drift(show=args.action == "show")
        print(json.dumps(value, indent=2))
        if not value.get("ok", True):
            raise SystemExit(1)
    elif args.cmd == "versions":
        from vless import system_info
        print(json.dumps(system_info.summary(BASE), indent=2))
    elif args.cmd == "update" and args.action == "log":
        from vless import update_log
        print(update_log.text(BASE), end="")
    elif args.cmd == "update":
        from vless import core, updates
        core.protect()
        value = updates.run(args.action, selected=getattr(args, "channel", None),
                            version=getattr(args, "version", None), sha256=getattr(args, "sha256", None),
                            branch=getattr(args, "branch", None), commit=getattr(args, "commit", None),
                            via=getattr(args, "via", "auto"))
        print(json.dumps(value, indent=2))
    elif args.cmd == "xray":
        from vless import core
        core.protect()
        value = core.run(args.action, version=getattr(args, "version", None),
                         archive=getattr(args, "archive", None), via=getattr(args, "via", "auto"))
        print(value["current"]["version"] if args.action == "version" else json.dumps(value, indent=2))
    elif args.cmd == "backup":
        if args.backup_action == "capabilities":
            from vless import backup_password
            print(json.dumps(backup_password.capabilities(), ensure_ascii=False))
            return
        from_remote = args.backup_action == "remote" and args.remote_action == "restore"
        passphrase = None
        if getattr(args, "archive_password", False):
            if getattr(args, "key", None) is not None or getattr(args, "ask_key_passphrase", False):
                raise ValueError("Укажите пароль архива или сертификат и ключ получателя.")
            from vless import backup_password
            backup_password._crypto()
            if args.backup_action == "schedule":
                backup_password._exchange()
            passphrase = secret("Отдельный пароль архива  ")
            if args.backup_action in ("export", "schedule") and passphrase != secret("Повторите пароль архива  "):
                raise ValueError("Пароли архива не совпадают.")
        elif args.backup_action in ("inspect", "unpack", "restore") or from_remote:
            if args.key is None:
                raise ValueError("Для архива CMS укажите сертификат --recipient и закрытый ключ --key.")
            if args.ask_key_passphrase:
                passphrase = secret("Пароль закрытого ключа  ")
        if args.backup_action == "restore" or from_remote:

            def interrupt(*_):
                raise KeyboardInterrupt

            for sig in (signal.SIGHUP, signal.SIGTERM):
                signal.signal(sig, interrupt)
            restore = backup_remote.restore if from_remote else backup.restore
            original = restore(args.archive, args.recipient, args.key, passphrase)
            print("Настройки восстановлены. Прежняя конфигурация сохранена в " + str(original))
        elif args.backup_action == "export":
            backup.export(args.archive, args.recipient, password=passphrase)
            print("Зашифрованная копия сохранена.")
        elif args.backup_action == "schedule":
            if args.schedule_action == "set":
                if args.archive_password:
                    backup_schedule.configure_password(passphrase, args.hours, args.keep)
                else:
                    backup_schedule.configure(args.recipient, args.hours, args.keep)
                print("Расписание резервного копирования сохранено.")
            elif args.schedule_action == "retime":
                backup_schedule.retime(args.hours, args.keep)
                print("Расписание изменено без замены ключа.")
            elif args.schedule_action == "status":
                print(json.dumps(backup_schedule.status(), ensure_ascii=False))
            elif args.schedule_action == "check":
                print(json.dumps(backup_schedule.verify(), ensure_ascii=False))
            elif args.schedule_action == "run":
                print("Зашифрованная копия сохранена в " + str(backup_schedule.run_now()))
            else:
                backup_schedule.disable()
                print("Расписание отключено.")
        elif args.backup_action == "telegram":
            from vless import backup_telegram
            if args.telegram_action == "enable":
                chat = secret("ID личного чата владельца из уведомлений Telegram  ")
                admins = secret("ID всех дополнительных администраторов бота через запятую  ") if args.include_admins else ""
                if args.include_admins:
                    backup_telegram.admin_ids(admins)
                backup_telegram.enable(chat, args.confirm, admins=admins)
            elif args.telegram_action == "sync":
                backup_telegram.sync()
            elif args.telegram_action == "off":
                backup_telegram.disable()
            print(json.dumps(backup_telegram.status()))
        elif args.backup_action == "remote":
            if args.remote_action == "key":
                print(backup_remote.public_key())
            elif args.remote_action == "set":
                backup_remote.configure(args.ip, args.port, args.user, args.directory, args.fingerprint)
                print("Внешнее хранилище SFTP настроено.")
            elif args.remote_action == "status":
                print(json.dumps(backup_remote.status(), ensure_ascii=False))
            elif args.remote_action == "sync":
                sent = backup_remote.sync()
                print("Копия отправлена: " + sent if sent else "Очередь отправки пуста.")
            elif args.remote_action == "rotation":
                from vless import backup_rotation
                backup_rotation.configure(args.keep, args.confirm)
                print(json.dumps(backup_remote.status().get("rotation", {"enabled": False})))
            elif args.remote_action == "list":
                print(json.dumps(backup_remote.list_archives()))
            else:
                backup_remote.disable()
                print("Отправка на VPS отключена.")
        else:
            if args.backup_action == "inspect":
                from vless import archives
                print(json.dumps(archives.inspect(args.archive, args.recipient, args.key, passphrase)))
            else:
                backup.unpack(args.archive, args.destination, args.recipient, args.key, passphrase)
                print("Настройки распакованы в отдельный каталог.")
    elif args.cmd in ("priority", "switch", "auto"):
        entry = (profiles.read_registry().get(args.profile, {}) if args.profile
                 else read(BASE / "config.json", {}))
        if not entry.get("rail"):
            raise ValueError("Сначала настройте профиль.")
        duration = args.seconds if args.seconds is not None else (0 if args.role == "auto" else 300)
        profile_control.request("priority", {"id": args.profile or "primary", "rail": entry["rail"],
                                             "role": args.role, "seconds": duration,
                                             **({"until_failure": True} if args.cmd == "switch" else {})})
        print("Временный приоритет отменён." if args.role == "auto" else "Команда принята. Дождитесь следующей пробы.")
    elif args.cmd == "metrics":
        data = metrics.snapshot()
        if args.format == "json":
            print(json.dumps(data, ensure_ascii=False))
        else:
            print(metrics.prometheus(data), end="")
    elif args.cmd == "metrics-export":
        from vless import exporter
        if args.action == "http":
            policy = exporter.normalize(dict(bind=args.bind, port=args.port, allow=args.allow, compat=args.compat))
            print("Разрешённые клиенты смогут читать метрики без шифрования и токена.")
            print(json.dumps(policy, ensure_ascii=False))
            exporter.configure(policy, confirm=input("Для запуска введите HTTP   "))
        elif args.action == "file":
            exporter.configure(dict(compat=args.compat))
        print(json.dumps(exporter.status(), ensure_ascii=False, indent=2))
    elif args.cmd == "notify":
        if args.action == "status":
            print(json.dumps(dict(notify.status(), bot=bot.public()), indent=2))
        elif args.action == "bot":
            viewers = secret("ID личных чатов для просмотра через пробел   ") if args.viewers else ""
            admins = secret("Личные ID администраторов через пробел   ") if args.admins else ""
            bot.configure(args.mode, viewers, admins=admins,group_read=args.group_read,extended=args.extended)
            print("Настройки команд Telegram сохранены.")
        elif args.action == "schedule":
            notify.schedule(args.kind,at=args.at,clock=args.clock,daily=args.daily,weekly=args.weekly)
            print("Расписание уведомлений сохранено.")
        elif args.action == "set":
            fields = dict(wan=args.allow_wan, daily=args.daily, weekly=args.weekly, **notify.timing(args.at,args.clock))
            if args.recipients and args.kind != "telegram":
                raise ValueError("Дополнительные чаты доступны только для Telegram.")
            if (args.lan_spki or args.allow_lan_http) and not args.lan_ip:
                raise ValueError("Сначала укажите локальный IPv4 получателя через --lan-ip.")
            if args.lan_ip is not None:
                if args.kind == "telegram" or args.allow_wan:
                    raise ValueError("Локальная доставка доступна для ntfy и вебхука без резерва WAN.")
                fields["lan_ip"] = args.lan_ip
                if args.lan_spki:
                    fields["lan_spki"] = secret("SHA-256 открытого ключа сервера в Base64   ")
                if args.allow_lan_http:
                    fields["lan_http"] = True
                    print("Сообщения и путь будут видны в LAN. Не указывайте секреты в адресе.")
            if args.kind == "telegram":
                fields.update(token=secret("Токен Telegram   "), chat=secret("Числовой ID чата   "))
                if args.recipients:
                    fields["recipients"] = secret("Дополнительные ID чатов через пробел   ").replace(","," ").split()
            elif args.kind == "ntfy":
                fields.update(url=secret("Адрес темы ntfy   "), token="" if args.allow_lan_http else secret("Токен, если нужен   "))
            else:
                fields["url"] = secret("Адрес вебхука   ")
                fields["header"] = "" if args.allow_lan_http else secret("Authorization или X-…, если нужен   ")
                fields["value"] = secret("Значение заголовка   ") if fields["header"] else ""
            notify.configure(args.kind, fields)
            print("Получатель уведомлений сохранён.")
        elif args.action == "mute":
            notify.mute(args.minutes * 60, index=args.chat_index)
            print("Режим уведомлений изменён.")
        elif args.action == "test":
            if not notify.enqueue("info", "test", "Проверка уведомлений", target=args.kind):
                raise ValueError("Получатель выключен или действует пауза.")
            print("Проверка поставлена в очередь.")
        else:
            notify.configure(args.kind, None)
            print("Получатель отключён, его очередь очищена.")
    elif args.cmd == "mqtt":
        if args.action == "status":
            print(json.dumps(mqtt.public(), indent=2))
        elif args.action == "test":
            print(json.dumps(mqtt.test(mqtt.settings()),indent=2))
        elif args.action == "off":
            mqtt.configure(None)
            print("MQTT выключен.")
        else:
            port = args.port if args.port is not None else (1883 if args.plain else 8883)
            password_value = secret("Пароль MQTT   ") if args.username else ""
            if args.allow_reboot and input("Для разрешения перезагрузки UDR через MQTT введите REBOOT   ") != "REBOOT":
                raise ValueError("Разрешение не подтверждено. Настройки не изменены.")
            mqtt.configure(dict(address=args.address, port=port, node=args.node, tls=not args.plain,
                                prefix=args.prefix, interval=args.interval,
                                hostname=args.hostname, fingerprint=args.fingerprint, username=args.username,
                                password=password_value, control=args.control, reboot=args.allow_reboot))
            print("Настройки сохранены. Проверьте подключение командой mqtt status.")
    elif args.cmd == "tokens":
        if args.action == "list":
            print(json.dumps(integrations.listing(), indent=2))
        elif args.action == "issue":
            if args.no_expiry and input("Чтобы выдать токен без срока действия, введите PERMANENT   ") != "PERMANENT":
                raise ValueError("Подтверждение не получено.")
            print(integrations.issue(args.name, args.scope, None if args.no_expiry else args.days,
                                     compat=args.compat, extended=args.extended, permanent=args.no_expiry))
        else:
            integrations.revoke(args.name)
            print("Токен отозван.")
    elif args.cmd == "restart-channel":
        entry = integrations.snapshot()["profiles"].get(args.profile, {})
        profile_control.request("restart-pause" if args.allow_pause else "restart",
                                {"id": args.profile, "rail": entry.get("rail"), "role": args.role})
        print("Запрос принят. Итог перезапуска появится в журнале.")
    elif args.cmd == "metrics-token":
        if args.revoke:
            metrics.revoke_token()
        else:
            print(metrics.issue_token())
    elif args.cmd == "run-profile":
        with profiles.worker_lock(args.id):
            monitor.run(args.id)
    elif args.cmd == "profiles":
        from vless import display
        if args.action == "status":
            print(json.dumps(profiles.status(), indent=2, ensure_ascii=False))
        elif args.action in ("label", "names"):
            if args.action == "label":
                if (args.name is None) != (args.channel is None):
                    raise ValueError("Для канала укажите --channel и --name.")
                fields = {k:v for k,v in (("alias",args.alias), ("label",args.label)) if v is not None}
                if args.channel:
                    fields["channels"] = {args.channel:args.name}
                view = display.update(BASE, args.id, fields)
            else:
                view = display.view(BASE)
            print(json.dumps({slot: view["names"].get(slot, {}) for slot in view["roles"]}, indent=2, ensure_ascii=False))
        elif args.action == "set":
            route = choose_rail(args.rail)
            main_link = secret("Основная ссылка VLESS ")
            backup_link = "" if args.single else secret("Резервная ссылка VLESS ")
            profiles.set_profile(args.id, route, main_link, backup_link, single=args.single,
                                 **({"same_ip": True} if args.same_ip else {}))
        elif args.action == "share":
            profiles.set_shared(args.id, choose_rail(args.rail), args.channels, only=args.only)
            print("Профиль использует общие каналы VLESS.")
        elif args.action == "disable":
            profiles.disable(args.id)
        elif args.action == "remove":
            profiles.remove(args.id)
        elif args.action == "swap":
            swap_channels(args, args.id)
        elif args.action == "quality":
            profiles.set_quality(args.id, **check_arguments(args))
            print("Пороги качества сохранены.")
    elif args.cmd == "subscriptions":
        if args.action == "set":
            result = subscriptions.set_source(args.name, secret("HTTPS URL подписки "), args.path,
                                              compat=args.compat, refresh_on_failure=args.refresh_on_failure)
        elif args.action == "refresh":
            result = subscriptions.refresh(args.name)
        elif args.action == "list":
            result = subscriptions.list_nodes(args.name, args.country)
        elif args.action == "check":
            result = subscriptions.measure(args.node, args.profile or "primary")
        elif args.action == "compare":
            from vless import subscription_tools
            choose = getattr(args, "assign_best", False)
            if getattr(args, "follow", False) and not choose:
                raise ValueError("Для автозамены при сравнении нужен --assign-best.")
            result = subscription_tools.compare(args.name, args.profile, args.country,
                                                tcp_only=args.tcp_only, channel=args.channel,
                                                **(dict(assign_best=True, follow=args.follow) if choose else {}))
        elif args.action == "assign":
            from vless import subscription_tools
            result = subscription_tools.assign(args.node, args.channel, args.profile, follow=args.follow)
        elif args.action == "remove":
            subscriptions.remove(args.name)
            result = {"removed": args.name}
        elif args.action == "unfollow":
            subscriptions.stop_following(args.profile or "primary")
            result = {"profile": args.profile or "primary", "following": False}
        elif args.verify:
            from vless import subscription_tools
            result = subscription_tools.assign_pair(args.main, args.backup, args.profile or "primary",
                                                    follow=args.follow, single=args.single)
        else:
            subscriptions.apply(args.main, args.backup, args.profile or "primary", args.follow, single=args.single)
            result = {"profile": args.profile or "primary", "updated": True, "following": args.follow}
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if args.action == "check" and result["status"] != "ok":
            raise SystemExit(1)
        if args.action == "compare" and not (result["recommended"] or
                args.tcp_only and any(row["tcp_ms"] is not None for row in result["rows"])):
            raise SystemExit(1)
    elif args.cmd == "configure":
        change_links(args.single, **({"same_ip": True} if args.same_ip else {}))
    elif args.cmd == "vps":
        from vless import fleet
        if args.action in (None, "main", "backup"):
            setup_vps(args.action, single=args.single)
            return
        if args.single:
            raise ValueError("Режим --single применяется только для установки.")
        fields = {"operation": args.action}
        if args.action == "addkey":
            if bool(args.apply) != args.confirm or args.confirm and not fleet.valid_digest(args.apply):
                raise ValueError("Укажите вместе --apply SHA256 и --confirm либо выполните проверку без этих флагов.")
            fields = dict(operation="key-preview", id=args.id)
            if args.confirm:
                fields.update(operation="addkey", confirm=True, expected=args.apply,
                              ssh_password=secret("Одноразовый ввод пароля SSH   "))
        if args.action in ("protect", "key-only"):
            if bool(args.apply) != args.confirm or args.confirm and not fleet.valid_digest(args.apply):
                raise ValueError("Укажите вместе --apply SHA256 и --confirm либо выполните проверку без этих флагов.")
            if args.action == "key-only" and args.console != args.confirm:
                raise ValueError("При смене режима SSH подтвердите доступ к консоли VPS флагом --console.")
            fields = dict(operation=args.action + "-check", id=args.id)
            if args.confirm:
                fields.update(operation=args.action, confirm=True, expected=args.apply)
                if args.action == "key-only":
                    fields["console"] = True
        if args.action == "register":
            target, _ = fleet.endpoint(versions.current(BASE, args.profile), args.role)
            fields.update(ip=target["ip"], profile=args.profile, role=args.role, name=args.name,
                          user=args.user, ssh_port=args.ssh_port, fingerprint=args.fingerprint)
            if any(item is not None for item in (args.version, args.arch, args.sha256)):
                if not all((args.version, args.arch, args.sha256)):
                    raise ValueError("Укажите вместе --version, --arch и --sha256 для обновлённого Xray.")
                fields.update(version=args.version, arch=args.arch, sha256=args.sha256)
            if args.via:
                fields["via"] = args.via
        if args.action == "route":
            rows = fleet.records(BASE)
            current = fleet._get(rows, args.id)
            fields.update(id=args.id, via=args.via, expected=fleet._route_revision(rows, current), confirm=args.confirm)
        if args.action in ("rotate", "update", "recover"):
            fields["confirm"] = args.confirm
        if args.action in ("audit", "forget", "rename", "rotate", "update", "recover", "versions"):
            fields["id"] = args.id
        if args.action == "update" and (args.sha256 is not None or args.version is not None):
            if not args.version or not fleet.valid_digest(args.sha256):
                raise ValueError("Укажите --version и --sha256 вместе по результатам проверки версии.")
            fields.update(version=args.version, sha256=args.sha256)
        if args.action == "versions" and args.version:
            fields["version"] = args.version
        if args.action == "versions" and args.verify:
            fields["verify"] = True
        if args.action in ("register", "audit", "rotate", "update", "recover", "versions"):
            fields["ssh_password"] = secret("Пароль SSH: ") if args.password else ""
        if args.action == "rename":
            fields["name"] = args.name
        report = fleet.run(fields, progress=lambda message: print(message, file=sys.stderr, flush=True))
        print(json.dumps(report, indent=2, ensure_ascii=False))
    elif args.cmd in ("ip", "bench") and (args.role in ("wan", "all") or args.include_wan):
        from vless import path_tools
        if args.include_wan and args.role != "all":
            raise ValueError("Укажите all для сравнения с WAN.")
        data = dict(role=args.role, profile=args.profile or "primary", direct=args.role == "wan" or args.include_wan)
        if args.cmd == "bench":
            data.update(mib=args.mib, streams=args.streams)
        result = path_tools.run("path-ip" if args.cmd == "ip" else "path-speed", data,
                                show=getattr(args, "show_address", False))
        print(json.dumps(result, indent=2, allow_nan=False))
        if not result["ok"]:
            raise SystemExit(1)
    elif args.cmd == "bench":
        measured = bench.run(args.role, args.streams, args.mib, profile=args.profile)
        reports.record_speed(args.profile or "primary", args.role, measured)
    elif args.cmd == "trace":
        if args.target is not None or args.role == "wan":
            from vless import path_tools
            data = dict(role=args.role, profile=args.profile, direct=args.role == "wan",
                        target=args.target, hops=args.max_hops)
            result = path_tools.run("path-trace", data, show=args.show_addresses)
            print(json.dumps(result, indent=2))
            if not result["ok"]:
                raise SystemExit(1)
            return
        result = wantrace.trace(args.role, args.profile, args.max_hops, args.show_addresses)
        print(json.dumps(result, indent=2))
        if not result["reached"]:
            raise SystemExit(1)
    elif args.cmd == "bulk-check":
        result = bulkcheck.run(args.profile, args.mib, args.samples, args.timeout)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if not result["ok"]:
            raise SystemExit(1)
    elif args.cmd == "rollback":
        config.update(rollback=True)
        print("Восстановлена предыдущая пара серверов.")
    elif args.cmd == "swap":
        swap_channels(args, args.profile)
    elif args.cmd == "set":
        print(config.apply_tuning(mtu=args.mtu, mtu_main=args.mtu_main,
                                  mtu_backup=args.mtu_backup, preferred=args.preferred,
                                  **check_arguments(args)))
    elif args.cmd == "domain":
        if args.compare_wan:
            from vless import sitecheck
            if args.mac or args.source:
                raise ValueError("Для сравнения сайта укажите только домен и --compare-wan.")
            answer = sitecheck.compare(args.domain, direct=True)
        else:
            answer = routecheck.check(args.domain, args.mac, args.source)
        print(json.dumps(answer, indent=2, ensure_ascii=False))
    elif args.cmd == "routing":
        if args.off:
            config.update_routing({})
            if subprocess.run(["systemctl", "is-active", "--quiet", "udr-vless"], timeout=8).returncode:
                routing.cleanup()
            print("Routing overrides disabled; native UniFi PBR remains.")
        elif args.config:
            config.update_routing(read(args.config))
            print("Routing settings saved.")
        elif args.refresh:
            config.refresh_lists()
            print("List refresh requested. Check routing status.")
        elif args.router_reconnect or args.router_confirm is not None:
            from vless import router_reconnect
            fields = {"code": args.router_confirm, "confirm": True} if args.router_confirm is not None else None
            print(json.dumps(router_reconnect.run(BASE, config.RUN, fields=fields), indent=2))
        elif args.router_preview:
            from vless import router_policy
            print(json.dumps(router_policy.preview(), indent=2, ensure_ascii=False))
        elif args.router_pbr:
            cfg = read(BASE / "config.json")
            config.update_routing(dict(cfg.get("routing") or {}, router_pbr=args.router_pbr),
                                  expected=config.policy_etag(cfg))
            print("Политика трафика роутера сохранена.")
        elif args.discover_vpn:
            print(json.dumps({"subnets": routing.discover_vpn_subnets(BASE)}, indent=2, ensure_ascii=False))
        else:
            view = config.status()
            print(json.dumps({"routing": view["routing"], "routing_status": view["routing_status"]},
                             indent=2, ensure_ascii=False))
    elif args.cmd == "dns":
        fields = {}
        if args.profile or args.role:
            if not (args.test_doh and args.profile and args.role):
                raise ValueError("Для проверки канала укажите --test-doh, --profile и --role вместе.")
            fields = dict(profile=args.profile, role=args.role)
        if args.test_doh:
            from vless import tool_control
            result = tool_control.request("dns-test-channel" if fields else "dns-test", fields)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            if not result["ok"]:
                raise SystemExit(1)
        elif args.off:
            d = config.status()["dns"]
            d.update(intercept=False, router=False, block_dot=False, cloud=False, encrypted_ips="")
            config.update_dns(d)
            if subprocess.run(["systemctl", "is-active", "--quiet", "udr-vless"], timeout=8).returncode:
                dns.cleanup()
            print("DNS override disabled; wait for the next monitor pass.")
        elif args.config:
            config.update_dns(read(args.config))
            print("DNS settings saved; check status after the next monitor pass.")
        else:
            view = config.status()
            print(json.dumps({"dns": view["dns"], "dns_status": view["dns_status"]}, indent=2, ensure_ascii=False))
    elif args.cmd == "status":
        print(json.dumps(config.status(), indent=2, ensure_ascii=False))
    elif args.cmd == "clients":
        if args.action == "list":
            result = clients.snapshot(routecheck.devices(), args.search)
            if result["controller"].get("error"):
                print(result["controller"]["error"], file=sys.stderr)
            print(json.dumps(result["devices"], indent=2, ensure_ascii=False))
        elif args.action == "active":
            from vless import active_clients
            result = active_clients.report(active_clients.snapshot(BASE, config.RUN), BASE)
            print(json.dumps(result, indent=2, ensure_ascii=False))
        elif args.action == "label":
            clients.rename(args.mac, "" if args.clear else args.name)
            print("Локальная подпись устройства обновлена.")
        elif args.action == "controller":
            from vless import controller
            fields = {"operation": args.controller_action}
            if args.controller_action == "enable":
                fields.update(site=args.site, key=secret("Ключ API UniFi Network: "))
            print(json.dumps(controller.control(fields), indent=2, ensure_ascii=False))
        elif args.action == "accounting":
            accounting.configure(args.state == "on")
            print("Учёт клиентского трафика изменится в течение 30 секунд.")
        elif args.action == "traffic":
            print(json.dumps(accounting.report(args.days), indent=2))
        else:
            clients.edit(args.mac, args.mode)
            print("Политика устройств сохранена.")
    elif args.cmd == "history":
        if args.action == "list":
            print(json.dumps(versions.listing(role=args.role), indent=2, ensure_ascii=False))
        elif args.action == "export":
            versions.export(args.profile, args.version, args.destination)
            print("Секретные ссылки записаны в новый файл с правами 0600.")
        else:
            versions.restore(args.profile, args.version, args.current, role=args.role)
            print("Настройки VLESS восстановлены. Проверьте каналы командой selftest --explain.")
    elif args.cmd == "dedup":
        result = selftest.dedup()
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if not result["ok"]:
            raise SystemExit(1)
    elif args.cmd == "diagnose" or args.cmd == "selftest" and args.full:
        from vless import inspection
        result = inspection.inspect(args.full)
        human = not args.json if args.cmd == "diagnose" else args.explain
        print(inspection.explain(result) if human else json.dumps(result, indent=2, ensure_ascii=False))
        if not result["ok"]:
            raise SystemExit(1)
    elif args.cmd == "failover-test":
        from vless import switch_trial
        result = switch_trial.preview(args.profile)
        ticket = result.pop("ticket")
        if args.switch:
            result = switch_trial.run(args.profile, ticket, lambda line: print(line, file=sys.stderr, flush=True))
        print(json.dumps(dict(result, profile=args.profile, ok=True), indent=2))
    elif args.cmd in ("ip", "ping", "translate", "mtu", "probe"):
        from vless import probes, diagnostics as channel_tools
        if args.cmd == "ip":
            result = probes.ip(args.role, args.profile, args.show_address)
        elif args.cmd == "probe":
            role, _ = probes.selected(args.role, args.profile)
            result = channel_tools.diagnose(role, args.profile)
            result.update(profile=args.profile, role=role, external_ip=bool(result["external_ip"]))
            result["ok"] = channel_tools.probe_ok(result)
        elif args.cmd == "ping" and (args.target is not None or args.method):
            from vless import path_tools
            role = args.role if args.role != "active" else probes.selected("active", args.profile)[0]
            result = path_tools.run("path-ping", dict(role=role, profile=args.profile, direct=role == "wan",
                                    target=args.target if args.target is not None else "1.1.1.1",
                                    method=args.method or "auto", count=args.count))
        elif args.cmd == "ping":
            result = probes.ping(args.role, args.profile, args.count)
        elif args.cmd == "translate":
            if args.compare:
                result = probes.compare_translate(args.role, args.compare, args.profile,
                                                  4 if args.count is None else args.count)
            else:
                result = probes.translate(args.role, args.profile, 3 if args.count is None else args.count)
        else:
            role, name = probes.selected(args.role, args.profile)
            if args.test:
                result = channel_tools.tune(role, lambda line: print(line, file=sys.stderr, flush=True),
                                            profile=args.profile)
            else:
                from vless import shared
                ref = shared.probe_ref(args.profile, role)
                physical, slot = (ref.owner_role, "primary") if ref else (role, args.profile)
                entry, state, _, _ = channel_tools.channel(physical, slot)
                saved, actual = chain.mtu_for(entry, physical), state.get("mtu_actual", {}).get(name)
                if ref:
                    ref.check()
                result = dict(profile=args.profile, role=role, saved=saved, actual=actual,
                              active=name == state.get("active"), ok=saved == actual)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        if result.get("ok") is False:
            raise SystemExit(1)
    elif args.cmd == "stats":
        days = args.days or args.period
        if args.channels or args.csv:
            data = reports.channels(BASE, config.RUN, days=days or 1)
            if args.csv:
                print(reports.channel_csv(data), end="")
            else:
                print(json.dumps(data, indent=2, allow_nan=False))
        else:
            print(json.dumps(reports.report(days or 7, BASE, config.RUN, rolling=True), indent=2, allow_nan=False))
    elif args.cmd == "report" and args.days:
        print(json.dumps(reports.report(args.days), indent=2))
    elif args.cmd == "router":
        print(json.dumps(dict(reports.report(1), processes=reports.processes()), indent=2))
    elif args.cmd in ("selftest", "report"):
        diagnostics = selftest.report()
        if args.cmd == "selftest" and args.explain:
            print(selftest.explain(diagnostics))
        else:
            print(json.dumps(diagnostics, indent=2, ensure_ascii=False))
        if args.cmd == "selftest" and not diagnostics["ok"]:
            raise SystemExit(1)
    elif args.cmd == "cleanup":
        from vless import direct_rules, wan_guard
        direct_rules.recover()
        wan_guard.cleanup(BASE, config.RUN, preserve=True)
        from vless import web_sessions
        web_sessions.invalidate(BASE)
        from vless import priority
        priority.clear(BASE)
        traffic = accounting.settings()
        if traffic:
            accounting.cleanup(traffic["key"])
        routing.cleanup()
        dns.cleanup()
        if (BASE / "config.json").exists():
            cfg = read(BASE / "config.json")
            if (BASE / emergency.FILE).exists():
                emergency.cleanup(cfg)
            ipv6.cleanup(BASE, "primary", cfg)
            pbr.cleanup(cfg, chain.names("primary", cfg))
            guard_policy.cleanup(BASE, cfg)
        for profile_id, entry in profiles.read_registry(BASE).items():
            if (BASE / emergency.FILE).exists():
                emergency.cleanup(entry)
            ipv6.cleanup(BASE, profile_id, entry)
            pbr.cleanup(entry, chain.names(profile_id, entry))
            guard_policy.cleanup(BASE, entry)
    elif args.cmd == "certificate":
        selected = certificates.read() if args.mode == "status" else certificates.choice(args.mode, args.hostname)
        if args.check or args.mode == "status":
            certificates.context(BASE, selected)
            print(json.dumps(selected))
        else:
            panel = read(BASE / "web.json", {})
            if not panel:
                raise ValueError("Сначала включите панель командой web.")
            _, host = certificates.activate(BASE, panel["bind"], panel["port"], selected)
            service("try-restart", "udr-vless-web")
            print("Адрес панели https://" + host + "/")
    elif args.cmd == "sessions":
        from vless import web_sessions
        if args.action == "status":
            settings = web_sessions.policy()
            print(json.dumps(dict(web_sessions.public(settings), **web_sessions.limits(settings))))
        else:
            fields = None if args.action == "revoke-all" else dict(
                idle_minutes=args.idle_minutes, lifetime_minutes=args.lifetime_minutes, extended=args.extended)
            if fields is not None:
                fields.update({key: getattr(args, key) for key in web_sessions.RATES if getattr(args, key) is not None})
            with access._lock(config.BASE):
                limits = web_sessions.change(config.BASE, fields)
                limits.update(web_sessions.limits(web_sessions.policy()))
            print(json.dumps(dict(limits, revoked=True)))
    elif args.cmd == "users":
        if args.action == "list":
            print(json.dumps(access.public(access.identities()), indent=2))
        elif args.action == "network-reset":
            from vless import web_network
            web_network.reset(BASE)
            print("Стандартные сети сохранены. Для применения выполните systemctl restart udr-vless-web.")
        elif args.action == "set":
            first = secret("Новый пароль пользователя   ")
            if first != secret("Повторите пароль   "):
                raise ValueError("Пароли не совпадают.")
            access.set_user(args.name, args.role, first)
            print("Пользователь сохранён.")
        elif args.action == "remove":
            access.remove_user(args.name)
            print("Дополнительный пользователь удалён.")
        elif args.action == "totp-off":
            access.factor(args.name, None, recovery=True)
            print("TOTP отключён для выбранной учётной записи.")
        else:
            if not sys.stdout.isatty():
                raise ValueError("Для подключения TOTP нужен интерактивный терминал.")
            user = access.identities().get(args.name)
            if not user or "totp" in user:
                raise ValueError("Нужна учётная запись без включённого TOTP.")
            key = access.new_secret()
            print("Ключ TOTP для приложения-аутентификатора. Храните в секрете.")
            print(key)
            access.factor(args.name, key, secret("Шестизначный код   "), expected=user)
            print("TOTP подключён. Для входа дождитесь следующего кода.")
    elif args.cmd == "passwd":
        if args.check:
            if not web.verify_password(BASE, secret("Текущий пароль admin   ")):
                raise ValueError("Пароль не совпадает с сохранённым web.auth.")
            print("Пароль совпадает. Настройки не изменены.")
        else:
            password()
    elif args.cmd == "web":
        web_setup(args.bind, args.port)
        service("enable", "udr-vless-web")
        service("restart", "udr-vless-web")
    elif args.cmd == "web-off":
        from vless import web_sessions
        service("disable", "--now", "udr-vless-web")
        web_sessions.invalidate(BASE)
        (BASE / "web.json").unlink(missing_ok=True)
    elif args.cmd == "panel":
        web.serve(directory=BASE, status=config.status, configure=config.update,
                  tune=config.apply_tuning, **read(BASE / "web.json"))


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nВвод отменён.")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit("Ошибка. " + str(error))
