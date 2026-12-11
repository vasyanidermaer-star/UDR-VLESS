#!/usr/bin/python3 -I
"""Entry point for the installer, controller, and optional LAN panel."""
import argparse
import base64
import getpass
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from vless import config, monitor, pbr, web
from vless.config import BASE, read, save


def service(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=70)


def secret(prompt):
    if not sys.stdin.isatty():
        raise ValueError("Откройте SSH с терминалом для скрытого ввода.")
    return getpass.getpass(prompt)


def rail_file():
    path = BASE / "rail.conf"
    if not path.exists():
        # Disposable keys for a disconnected profile. Only UniFi uses this file.
        def key(public):
            der = subprocess.check_output(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"])
            if public:
                der = subprocess.check_output(["openssl", "pkey", "-inform", "DER", "-pubout",
                                               "-outform", "DER"], input=der)
            return base64.b64encode(der[-32:]).decode()
        path.write_text("[Interface]\nPrivateKey = %s\nAddress = 10.255.254.2/32\n\n"
                        "[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\n"
                        "Endpoint = 192.0.2.1:51820\n" % (key(False), key(True)))
    print("В UniFi импортируйте файл /data/udr-vless/rail.conf как VPN Client WireGuard.")
    print("Это отдельный служебный профиль UDR-VLESS. Он останется без соединения.")
    print("Создайте Policy-Based Route для тестового устройства через него с Kill Switch On.")
    print("Конфиг можно скопировать в rail.conf на компьютере или скачать по SCP.\n")
    print(path.read_text())


def dedicated(route):
    root = Path("/data/awg")
    for file in [root / "awg.env", *(root / "route.d").glob("*.env")]:
        if not file.exists():
            continue
        entries = {}
        for line in file.read_text(errors="replace").splitlines():
            key, _, value = line.strip().partition("=")
            entries[key] = value.strip(" '\"")
        if (entries.get("TABLE") == str(route["table"]) or entries.get("RAIL_IF") == route["rail"]
                or entries.get("MARK") == route["mark"]):
            raise ValueError("Профиль уже указан в %s. Создайте отдельный wgcltN для VLESS." % file)
    return route


def choose_rail(name):
    if name:
        return dedicated(pbr.detect(name))
    while True:
        rules = subprocess.check_output(["ip", "-4", "rule", "show"], text=True)
        options = sorted({m[3] for row in rules.splitlines() if (m := pbr.RULE.match(row))})
        if options:
            print("Профили UniFi с PBR", ", ".join(options))
        else:
            print("UniFi пока не создал правило PBR.")
        reply = input("Имя выделенного профиля (wgcltN), Enter для создания профиля или q для выхода > ").strip()
        if reply == "q":
            raise SystemExit(1)
        if not reply:
            rail_file()
            input("После создания правила в UniFi нажмите Enter > ")
            continue
        try:
            return dedicated(pbr.detect(reply))
        except (RuntimeError, ValueError) as exc:
            print(exc)


def change_links():
    if read(BASE / "config.json", {}).get("main"):
        print("Оставьте поле пустым, чтобы сохранить прежний сервер.")
    main = secret("Основной vless://   ")
    backup = secret("Резервный vless://  ")
    config.update(main, backup)
    print("Обе конфигурации проверены Xray и сохранены.")


def password():
    first = secret("Новый пароль admin (12–256 символов)   ")
    if first != secret("Повторите пароль   "):
        raise ValueError("Пароли не совпадают.")
    web.set_password(BASE, first)


def web_setup(bind, port):
    if not web._local(bind) or not 1024 <= port <= 65535:
        raise ValueError("Нужен частный IPv4-адрес на роутере и порт от 1024 до 65535.")
    wan = read(BASE / "config.json")["wan"]
    wan_ips = subprocess.check_output(["ip", "-o", "-4", "addr", "show", "dev", wan], text=True)
    if any(line.split()[3].split("/")[0] == bind for line in wan_ips.splitlines() if len(line.split()) >= 4):
        raise ValueError("Для панели укажите адрес LAN. IP внешнего интерфейса WAN запрещён.")
    selected = {"bind": bind, "port": port}
    old = read(BASE / "web.json", {})
    if old != selected or not (BASE / "web.auth").exists():
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind, port))
    if not (BASE / "web.auth").exists():
        password()
    if (old.get("bind") != bind or not (BASE / "web.crt").exists() or not (BASE / "web.key").exists()
            or subprocess.call(["openssl", "x509", "-noout", "-in", str(BASE / "web.crt"),
                                "-checkend", "86400"], stdout=subprocess.DEVNULL) != 0):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                        "-subj", "/CN=UDR-VLESS", "-addext", "subjectAltName=IP:" + bind,
                        "-keyout", str(BASE / "web.key"), "-out", str(BASE / "web.crt")],
                       check=True, stderr=subprocess.DEVNULL)
    save(BASE / "web.json", selected)
    print("Вход admin по https://%s:%d/  Сверьте отпечаток самоподписанного сертификата." % (bind, port))
    subprocess.run(["openssl", "x509", "-noout", "-fingerprint", "-sha256",
                    "-in", str(BASE / "web.crt")], check=True)


def setup(args):
    old = read(BASE / "config.json", {})
    route = choose_rail(args.rail or old.get("rail"))
    changing = bool(old and any(old.get(k) != v for k, v in route.items()))
    if changing and args.cmd != "rebind":
        raise ValueError("Профиль PBR или WAN изменился. Используйте команду rebind --rail wgcltN.")
    if changing:
        service("stop", "udr-vless")
    try:
        if changing:
            pbr.cleanup(old)
        config.update(route=route)
    except Exception:
        if changing:
            service("start", "udr-vless")
        raise
    print("Профиль {rail}, таблица {table}, метка {mark}, WAN {wan}.".format(**route))
    if args.cmd == "rebind":
        service("restart", "udr-vless")
        return
    if not old.get("main") and not args.web:
        while True:
            try:
                change_links()
                break
            except ValueError as exc:
                print(exc)
                if not sys.stdin.isatty() or input("Повторить ввод? [Y/n] ").lower() == "n":
                    raise
    if args.web:
        web_setup(args.web, args.port)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="UDR-VLESS")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("run", "panel", "configure", "rollback", "status", "rail", "cleanup", "passwd", "web-off"):
        sub.add_parser(name)
    for name in ("setup", "rebind"):
        p = sub.add_parser(name)
        p.add_argument("--rail")
        if name == "setup":
            p.add_argument("--web", metavar="LAN_IP")
            p.add_argument("--port", type=int, default=4443)
    p = sub.add_parser("web")
    p.add_argument("bind", metavar="LAN_IP")
    p.add_argument("--port", type=int, default=4443)
    p = sub.add_parser("set")
    p.add_argument("--recover", type=int)
    p.add_argument("--mtu", type=int)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError("Запустите от root на UDR.")
    if args.cmd in ("setup", "rebind"):
        setup(args)
    elif args.cmd == "rail":
        rail_file()
    elif args.cmd == "run":
        monitor.run()
    elif args.cmd == "configure":
        change_links()
    elif args.cmd == "rollback":
        config.update(rollback=True)
        print("Восстановлена предыдущая пара серверов.")
    elif args.cmd == "set":
        config.update(recover=args.recover, mtu=args.mtu)
    elif args.cmd == "status":
        print(json.dumps(config.status(), indent=2, ensure_ascii=False))
    elif args.cmd == "cleanup":
        if (BASE / "config.json").exists():
            pbr.cleanup(read(BASE / "config.json"))
    elif args.cmd == "passwd":
        password()
    elif args.cmd == "web":
        web_setup(args.bind, args.port)
        service("enable", "udr-vless-web")
        service("restart", "udr-vless-web")
    elif args.cmd == "web-off":
        service("disable", "--now", "udr-vless-web")
        (BASE / "web.json").unlink(missing_ok=True)
    elif args.cmd == "panel":
        web.serve(directory=BASE, status=config.status, configure=config.update, **read(BASE / "web.json"))


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nВвод отменён.")
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
        sys.exit("Ошибка. " + str(error))
