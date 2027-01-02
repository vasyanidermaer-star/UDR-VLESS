"""Replay a public setup plan, with optional secrets supplied in a separate file."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess

from . import access, config, links, pbr, rail, setup_log, web

METHODS = ("panel", "links", "vps")
REQUIRED = ("curl", "openssl", "sha256sum", "tar", "ip", "iptables", "ip6tables",
            "iptables-restore", "ip6tables-restore",
            "sysctl", "systemctl", "install", "flock")


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError
    return result


def _read(path, private=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            meta = os.fstat(stream.fileno())
            if (not stat.S_ISREG(meta.st_mode) or not 1 <= meta.st_size <= 65536
                    or meta.st_uid != os.geteuid() or meta.st_nlink != 1
                    or meta.st_mode & (0o077 if private else 0o022)):
                raise ValueError
            data = stream.read(65537)
        if len(data) != meta.st_size:
            raise ValueError
        value = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_unique)
        if not isinstance(value, dict):
            raise ValueError
        return value
    except (OSError, ValueError, RecursionError):
        raise ValueError("Проверьте JSON, владельца и права доступа к файлу мастера. Для секретов нужны права 0600.") from None


def normalize(data):
    if (not isinstance(data, dict) or set(data) - {"single"} != {"format", "rail", "web", "port", "method"}
            or type(data.get("single", False)) is not bool or (data.get("single") and data["method"] == "panel")
            or data["format"] != "udr-vless-1" or not isinstance(data["rail"], str)
            or not pbr.RAIL.fullmatch(data["rail"]) or data["method"] not in METHODS):
        raise ValueError("Проверьте формат ответов, выбранный профиль и режим мастера.")
    setup_log.stage("web_bind")
    config.integer(data["port"], 1024, 65535, "Порт HTTPS")
    if data["web"] is not None:
        try:
            if not isinstance(data["web"], str) or not web._local(data["web"]):
                raise ValueError
        except ValueError:
            raise ValueError("Укажите частный IPv4 для панели.") from None
    elif data["method"] == "panel":
        raise ValueError("Нужен LAN-адрес веб-панели.")
    setup_log.stage("validation")
    return data


def apply(args):
    args.supplied, args.method = {}, None
    args.single = getattr(args, "single", False)
    path = getattr(args, "answers", None)
    private = getattr(args, "secrets", None)
    if path:
        if args.web is not None or args.rail is not None or args.vps or args.single or args.port is not None:
            raise ValueError("Передайте настройки мастера в одном файле --answers.")
        plan = normalize(_read(path))
        args.rail, args.web, args.port, args.method = (plan[k] for k in ("rail", "web", "port", "method"))
        args.vps = args.method == "vps"
        args.single = plan.get("single", False)
    elif args.port is None:
        args.port = 4443
    if private:
        if not path or args.vps:
            raise ValueError("--secrets поддерживается с --answers для links или panel.")
        data = _read(private, private=True)
        allowed = set(config.ROLES[:1] if args.single else config.ROLES) if args.method == "links" else set()
        if args.web:
            allowed.add("admin_password")
        if set(data) != allowed or not all(isinstance(s, str) and s.strip() for s in data.values()):
            raise ValueError("Неверные поля в файле секретов.")
        if args.web:
            setup_log.stage("web_password")
            access.valid_password(data["admin_password"])
            setup_log.stage("validation")
        if args.method == "links":
            try:
                if args.single:
                    links.parse_vless(data["main"])
                else:
                    links.parse_pair(data["main"], data["backup"])
            except (TypeError, ValueError):
                raise ValueError("Проверьте ссылки в файле секретов.") from None
        args.supplied = data
    if args.rail is not None and not pbr.RAIL.fullmatch(args.rail):
        raise setup_log.Problem("RAIL_NOT_FOUND", "Проверьте имя профиля UniFi.")
    setup_log.stage("web_bind")
    if args.web is not None and not web._local(args.web):
        raise ValueError("Укажите частный IPv4 для панели.")
    config.integer(args.port, 1024, 65535, "Порт HTTPS")
    setup_log.stage("validation")


@contextmanager
def recording(args, base):
    path = getattr(args, "record", None)
    if not path:
        yield
        return
    if path.resolve().is_relative_to(base.resolve()):
        raise ValueError("Храните файл ответов отдельно от каталога приложения.")
    with path.open("xb") as out:
        os.fchmod(out.fileno(), 0o600)
        inode = os.fstat(out.fileno())
        try:
            yield
            plan = normalize(dict(format="udr-vless-1", rail=args.rail, method=args.method,
                                  web=args.web, port=args.port, **({"single": True} if getattr(args, "single", False) else {})))
            out.write(json.dumps(plan, indent=2).encode("utf-8") + b"\n")
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            try:
                if os.path.samestat(inode, path.lstat()):
                    path.unlink()
            except FileNotFoundError:
                pass
            raise


def inspect(args, base=config.BASE):
    """Report blockers without probing credentials, touching firewall or writing /data."""
    missing = [exe for exe in REQUIRED if shutil.which(exe) is None]
    space = shutil.disk_usage(base if base.exists() else base.parent).free // 2**20 if base.parent.is_dir() else 0
    cpu = platform.machine().lower()
    checks = dict(architecture=cpu in ("arm64", "aarch64", "amd64", "x86_64"),
                  tools=not missing, tun=Path("/dev/net/tun").is_char_device(),
                  systemd=Path("/run/systemd/system").is_dir(), disk=space >= 85,
                  storage=base.parent.is_dir() and not base.is_symlink(),
                  transaction=not (base / "xray-pending.json").exists())
    installed = (base / "config.json").is_file()
    target = args.rail or (config.read(base / "config.json").get("rail") if installed else None)
    panel = args.web or (config.read(base / "web.json", {}).get("bind") if installed else None)
    if installed:
        checks["complete"] = all((base / name).is_file() and not (base / name).is_symlink()
                                 for name in ("app/VERSION", "udr-vless", "xray", "config.json"))
    try:
        rails = pbr.rails()
    except (OSError, RuntimeError):
        rails = []
    if target:
        try:
            route = rail.selected(rail.scan(base), target).route
            if installed:
                checks["binding"] = pbr._validate(config.read(base / "config.json")) == route
            if panel:
                info = subprocess.check_output(["ip", "-o", "-4", "addr", "show", "dev", route["wan"]],
                                               timeout=5, text=True)
                checks["panel"] = web._local(panel) and not any(line.split()[3].partition("/")[0] == panel
                                          for line in info.splitlines() if len(line.split()) >= 4)
            checks["route"] = True
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            checks["route"] = False
    if args.vps:
        checks["ssh"] = bool(shutil.which("ssh"))
    return dict(ok=all(checks.values()), installed=installed, checks=checks, missing=missing, cpu=cpu,
                available_mib=space, rails=rails, selected=target, web=bool(panel),
                method=args.method or ("vps" if args.vps else "panel" if args.web else "installed" if installed else "interactive"))
