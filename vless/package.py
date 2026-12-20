"""Verify the exact application files listed in a release manifest, without executing the kit."""
import hashlib
from pathlib import Path
import re
import stat

SEMVER = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?:-rc\.([1-9][0-9]{0,5}))?")
SHA = re.compile("[0-9a-f]{64}")
ENTRY = re.compile(r"(VERSION|ctl\.py|systemd/udr-vless(?:-web)?\.service|vless/[a-z_][a-z0-9_]*\.py|vless/static/[a-z0-9_-]+\.(?:js|html|css|svg))")
REQUIRED = {"VERSION", "ctl.py", "systemd/udr-vless.service", "systemd/udr-vless-web.service",
            "vless/__init__.py", "vless/upgrade.py", "vless/config.py", "vless/monitor.py", "vless/web.py"}


def number(version):
    parsed = SEMVER.fullmatch(version) if isinstance(version, str) else None
    if not parsed:
        raise ValueError("Некорректная версия UDR-VLESS.")
    major, minor, patch, candidate = parsed.groups()
    return int(major), int(minor), int(patch), candidate is None, int(candidate or 0)


def read(path, limit=2**20):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or not 0 <= info.st_size <= limit:
        raise ValueError("Небезопасный файл комплекта UDR-VLESS.")
    return path.read_bytes()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def header(script):
    try:
        version, = re.findall(rb"^VERSION=(\S+)$", script, re.M)
        manifest, = re.findall(rb"^MANIFEST=([a-f0-9]{64})$", script, re.M)
        version = version.decode("ascii")
        number(version)
        return version, manifest.decode("ascii")
    except (ValueError, UnicodeError):
        raise ValueError("Нет однозначной версии или контрольной суммы манифеста.") from None


def entries(raw, expected):
    if digest(raw) != expected:
        raise ValueError("Не совпала сумма манифеста UDR-VLESS.")
    result = {}
    for line in raw.decode("ascii").splitlines():
        checksum, _, name = line.partition("  ")
        if name in result or not SHA.fullmatch(checksum) or not ENTRY.fullmatch(name):
            raise ValueError("Недопустимый путь или повтор файла в манифесте.")
        result[name] = checksum
    if not result.keys() >= REQUIRED:
        raise ValueError("Неполный комплект UDR-VLESS.")
    return result


def verify(root, expected=None, installer_hash=None):
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Нужен каталог с файлами UDR-VLESS.")
    script = read(root / "install.sh")
    if installer_hash and digest(script) != installer_hash:
        raise ValueError("Не совпала сумма установщика UDR-VLESS.")
    version, manifest = header(script)
    if expected is not None and version != expected:
        raise ValueError("Версия комплекта отличается от запрошенной.")
    files = entries(read(root / "SHA256SUMS"), manifest)
    for folder in ("systemd", "vless", "vless/static"):
        directory = root / folder
        if directory.is_symlink() or not directory.is_dir():
            raise ValueError("Не найден каталог комплекта.")
    for name, checksum in files.items():
        if digest(read(root / name, limit=8 * 2**20)) != checksum:
            raise ValueError("Изменён файл комплекта " + name)
    if read(root / "VERSION", 80).decode("ascii").strip() != version:
        raise ValueError("Не совпала версия из манифеста.")
    return dict(version=version, manifest=manifest, sha256=digest(script), count=len(files))
