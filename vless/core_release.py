"""Verify stable XTLS GitHub release assets before extracting the one client binary."""
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import zipfile

from . import chain, integrations, storage

API = "https://api.github.com/repos/XTLS/Xray-core/releases/"
DOWNLOAD = "https://github.com/XTLS/Xray-core/releases/download/"
PIN = "26.11.9"
FILES = {"arm64": "Xray-linux-arm64-v8a.zip", "amd64": "Xray-linux-64.zip"}
PINNED = {
    PIN: {
        "arm64": "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
        "amd64": "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
    },
    "26.10.31": {
        "arm64": "1811c8f1da0c3b6dc707ebaf1c8390e987ba39859a8f0a7aadd8526157f2ec8d",
        "amd64": "e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214",
    },
}
LIMIT = 64 * 2**20
VERSION = re.compile(r"[1-9][0-9]{0,3}\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})")
SHA = re.compile("[0-9a-f]{64}")


def architecture():
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        return "arm64"
    if machine in ("x86_64", "amd64"):
        return "amd64"
    raise ValueError("Для этой платформы нет закреплённой сборки Xray.")


def number(version):
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise ValueError("Нужна стабильная версия Xray в формате 26.11.9.")
    return tuple(map(int, version.split(".")))


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Нужен обычный файл Xray.")
    result = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            result.update(chunk)
    return result.hexdigest()


def read_version(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Не найден установленный Xray.")
    try:
        job = subprocess.run([str(path), "version"], capture_output=True, timeout=10, check=True)
        version = job.stdout.splitlines()[0].split()
        if version[0] == b"Xray":
            value = version[1].decode("ascii")
            number(value)
            return value
    except (OSError, subprocess.SubprocessError, IndexError, UnicodeError):
        pass
    raise ValueError("Не удалось проверить версию Xray.")


def interfaces(via, base, runtime):
    if via == "direct":
        return [None]
    if via not in ("auto", "tunnel"):
        raise ValueError("Выберите способ загрузки.")
    profile = integrations.snapshot(base, runtime)["profiles"]["primary"]
    devices = [chain.live_device("primary", profile["active"], base)] if profile["active"] else []
    if via == "auto":
        devices.append(None)
    if not devices:
        raise ValueError("Нет активного основного профиля для загрузки через VLESS.")
    return devices


def _fetch(url, dest, limit, devices):
    return download(url, dest, limit, devices, (API, DOWNLOAD), "Xray")


class MissingRelease(ValueError):
    """GitHub reported that the repository has no latest published release."""


def download(url, dest, limit, devices, origins, project):
    if not url.startswith(origins):
        raise ValueError("Недопустимый источник обновления.")
    for device in devices:
        args = ["curl", "-q", "--silent", "--fail", "--location", "--max-redirs", "4", "-4",
                "--proto", "=https", "--proto-redir", "=https", "--noproxy", "*",
                "--connect-timeout", "10", "--max-time", "180", "--max-filesize", str(limit),
                "--user-agent", "UDR-VLESS-release", "--output", str(dest), "--write-out", "%{http_code}"]
        if device is not None:
            if not chain.primary(device):
                raise ValueError("Выберите активный VLESS.")
            args.extend(["--interface", "if!" + device])
        try:
            job = subprocess.run([*args, url], capture_output=True, timeout=185)
        except (OSError, subprocess.SubprocessError) as exc:
            if storage.message(exc):
                raise storage.LocalError(storage.message(exc)) from None
            continue
        if job.returncode == 23:
            # curl cannot write to the destination. A different route cannot fix it.
            raise storage.LocalError(storage.WRITE)
        if (job.returncode == 22 and job.stdout == b"404" and url.endswith("/releases/latest")
                and url.startswith("https://api.github.com/repos/")):
            raise MissingRelease("У проекта нет опубликованного выпуска.")
        if job.returncode == 0 and job.stdout == b"200":
            try:
                if 0 < dest.stat().st_size <= limit:
                    return
            except OSError:
                raise storage.LocalError(storage.WRITE) from None
    raise ValueError("Официальный релиз " + project + " недоступен. Проверьте сеть и лимит GitHub.")


def parse_digest(data, filename):
    line = re.compile(r"SHA(?:2-)?256(?:\s*\(" + re.escape(filename) + r"\))?\s*=\s*([0-9a-fA-F]{64})", re.I)
    hits = [m[1].lower() for row in data.splitlines() if (m := line.fullmatch(row.strip()))]
    if len(hits) != 1:
        raise ValueError("Неоднозначный SHA-256 в файле .dgst.")
    return hits[0]


def describe(root, version, devices, *, arch=None):
    if arch is not None and arch not in FILES:
        raise ValueError("Для этой платформы нет закреплённой сборки Xray.")
    selector = "latest"
    if version is not None:
        number(version)
        selector = "tags/v" + version
    metadata = root / "release.json"
    _fetch(API + selector, metadata, 4 * 2**20, devices)
    try:
        release = json.loads(metadata.read_bytes())
        tag = release["tag_name"]
        if (release["draft"] is not False or release["prerelease"] is not False
                or not isinstance(tag, str) or not tag.startswith("v")
                or (version is not None and tag != "v" + version)):
            raise ValueError
        version = tag[1:]
        number(version)
        arch = arch or architecture()
        filename = FILES[arch]
        prefix = DOWNLOAD + tag + "/"
        hashes = {}
        for name in (filename, filename + ".dgst"):
            asset, = [a for a in release["assets"] if a["name"] == name]
            if (asset["browser_download_url"] != prefix + name or asset["state"] != "uploaded"
                    or not 1 <= asset["size"] <= (LIMIT if name == filename else 4096)):
                raise ValueError
            value = asset["digest"]
            if not isinstance(value, str) or not re.fullmatch("sha256:[0-9a-f]{64}", value):
                raise ValueError
            hashes[name] = value[7:]
    except (IndexError, ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("Метаданные стабильного релиза Xray не прошли проверку.") from None
    sums = root / "archive.dgst"
    _fetch(prefix + filename + ".dgst", sums, 4096, devices)
    if digest(sums) != hashes[filename + ".dgst"]:
        raise ValueError("Контрольная сумма файла .dgst не совпала.")
    expected = parse_digest(sums.read_text(encoding="ascii"), filename)
    if expected != hashes[filename] or expected != PINNED.get(version, {}).get(arch, expected):
        raise ValueError("SHA-256 архива в .dgst и источнике релиза не совпадают.")
    return {"version": version, "arch": arch, "sha256": expected, "file": filename}


def extract(archive, target, info):
    if not 0 < archive.stat().st_size <= LIMIT or digest(archive) != info["sha256"]:
        raise ValueError("SHA-256 архива Xray не совпал.")
    try:
        with zipfile.ZipFile(archive) as source:
            entry, = [item for item in source.infolist() if item.filename == "xray"]
            if (not 0 < entry.file_size <= 2 * LIMIT or entry.flag_bits & 1
                    or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError
            with source.open(entry) as stream, target.open("xb") as out:
                shutil.copyfileobj(stream, out, length=1024 * 1024)
                out.flush()
                os.fsync(out.fileno())
            if target.stat().st_size != entry.file_size:
                raise ValueError
    except (zipfile.BadZipFile, ValueError, RuntimeError, EOFError):
        raise ValueError("Неверное содержимое архива Xray.") from None
    target.chmod(0o700)
    if read_version(target) != info["version"]:
        raise ValueError("Версия внутри архива отличается от заявленной.")
    return {"version": info["version"], "sha256": digest(target)}


def stage(root, version, archive, via, base, runtime):
    if version is not None:
        number(version)
    if archive is not None:
        # Keep a private copy. Hash and unpack the same, unchangeable-by-the-caller file.
        fd = os.open(archive, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as source:
            meta = os.fstat(source.fileno())
            if not stat.S_ISREG(meta.st_mode) or not 0 < meta.st_size <= LIMIT:
                raise ValueError("Укажите обычный ZIP-архив до 64 МиБ.")
            archive = root / "archive.zip"
            with archive.open("xb") as out:
                remaining = meta.st_size
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("Архив изменился во время чтения.")
                    remaining -= len(chunk)
                    out.write(chunk)
    if archive is not None and version in PINNED:
        arch = architecture()
        info = {"version": version, "arch": arch, "file": FILES[arch], "sha256": PINNED[version][arch]}
    else:
        devices = interfaces(via, base, runtime)
        info = describe(root, version, devices)
        if archive is None:
            archive = root / "archive.zip"
            _fetch(DOWNLOAD + "v" + info["version"] + "/" + info["file"], archive, LIMIT, devices)
    return extract(archive, root / "xray", info)
