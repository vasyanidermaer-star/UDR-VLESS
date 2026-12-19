"""One owned dnsmasq include for selective UniFi Cloud DNS.

Only a dedicated, verified systemd unit may be restarted automatically. A
firmware-managed process can pick the file up on its next native restart.
"""
import hashlib
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from . import config, dnswire

RUN = Path("/run")
PROC = Path("/proc")
LEDGER = "udr-vless-cloud.json"
NAME = "zz-udr-vless-cloud.conf"
PENDING = "Ожидается перезапуск dnsmasq для применения доменов UniFi."
_UNSAFE = "Не удалось безопасно определить конфигурацию dnsmasq UniFi."
_OTHER = "Файл DNS облака изменён другой службой. Проверьте конфигурацию dnsmasq."


def render(domains):
    names = sorted({dnswire.hostname(d) for d in dnswire.words(domains, 16)})
    if not names:
        raise ValueError("Укажите домены облака UniFi.")
    body = "".join(f"server=/{d}/127.0.0.1#{dnswire.PORT}\n" for d in names)
    return ("# Managed by UDR-VLESS. UniFi Cloud only.\n" + body).encode("ascii")


def _directory(value):
    directory = Path(value)
    if (directory.parent != RUN or not re.fullmatch(r"dnsmasq[.a-zA-Z0-9_-]{1,72}", directory.name)
            or directory.is_symlink()):
        raise ValueError(_UNSAFE)
    meta = directory.stat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise ValueError(_UNSAFE)
    return directory


def _process(pid):
    process = PROC / str(pid)
    exe = (process / "exe").resolve(strict=True)
    if str(exe) not in ("/usr/sbin/dnsmasq", "/sbin/dnsmasq", "/usr/bin/dnsmasq", "/bin/dnsmasq"):
        raise ValueError(_UNSAFE)
    argv = (process / "cmdline").read_bytes().decode().split("\0")
    dirs = []
    for arg in argv:
        if not arg.startswith("--conf-dir="):
            continue
        folder, *filters = arg.partition("=")[2].split(",")
        includes = [x[1:] for x in filters if x.startswith("*")]
        if (includes and not any(NAME.endswith(x) for x in includes)
                or any(x and NAME.endswith(x) for x in filters if not x.startswith("*"))):
            continue
        # The command line may use /var/run, which resolves to /run.
        folder = folder.replace("/var/run/", "/run/", 1) if folder.startswith("/var/run/") else folder
        try:
            dirs.append(_directory(folder))
        except (ValueError, OSError):
            continue
    if not dirs:
        raise ValueError(_UNSAFE)
    ticks = int((process / "stat").read_text().rsplit(")", 1)[1].split()[19])
    return pid, ticks, dirs[0], exe


def find():
    try:
        pid = int((RUN / "dnsmasq-main.pid").read_text())
        if pid > 1:
            return _process(pid)
    except (OSError, ValueError, IndexError):
        pass
    candidates = []
    for item in PROC.iterdir():
        if not item.name.isdigit():
            continue
        try:
            if (item / "comm").read_text().strip() == "dnsmasq":
                candidates.append(_process(int(item.name)))
        except (OSError, ValueError, IndexError):
            continue
    if len(candidates) != 1:
        raise ValueError(_UNSAFE)
    return candidates[0]


def _restart(instance):
    pid, _, _, _ = instance
    try:
        group = (PROC / str(pid) / "cgroup").read_text()
        match = re.search(r"/(dnsmasq(?:-main|@main)?\.service)$", group, re.M)
        if not match:
            return
        unit = match[1]
        result = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", unit],
                                timeout=2, capture_output=True, check=True)
        if result.stdout.strip() == str(pid).encode() and _process(pid) == instance:
            subprocess.run(["systemctl", "--no-block", "try-restart", unit],
                           timeout=2, capture_output=True, check=True)
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        # The visible pending state remains until a new daemon is observed.
        return


def _read(path):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
            or st.st_mode & 0o022 or st.st_size > 8192):
        raise ValueError(_OTHER)
    return path.read_bytes()


def _write(path, data, exe, old):
    fd, temp = tempfile.mkstemp(prefix=".udr-vless.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(fd, 0o644)
        try:
            subprocess.run([str(exe), "--test", "--conf-file=" + temp],
                           capture_output=True, timeout=3, check=True)
        except subprocess.SubprocessError:
            raise ValueError("dnsmasq отклонил правило доменов UniFi.") from None
        if _read(path) != old:
            raise ValueError(_OTHER)
        if old is None:
            os.link(temp, path)
        else:
            os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def sync(domains=""):
    """Update an exact owned file. No writes for installations without a rule."""
    path = RUN / LEDGER
    saved = config.read(path, {})
    if not saved and not domains:
        return None
    entry = find()
    pid, ticks, directory, exe = entry
    generation = [pid, ticks]
    if saved and saved.get("directory") != str(directory):
        raise ValueError(_UNSAFE)
    output = directory / NAME
    contents = render(domains) if domains else None
    old = _read(output)
    if old is not None and hashlib.sha256(old).hexdigest() not in (saved.get("sha"), saved.get("before")):
        raise ValueError(_OTHER)
    if old != contents:
        # Journal the exact previous and desired bytes before replacing either.
        saved = dict(directory=str(directory), generation=generation,
                     before=hashlib.sha256(old).hexdigest() if old else None,
                     sha=hashlib.sha256(contents).hexdigest() if contents else None)
        config.save(path, saved)
        if contents:
            _write(output, contents, exe, old)
        elif _read(output) == old:
            output.unlink()
        else:
            raise ValueError(_OTHER)
        _restart(entry)
        return PENDING
    if saved.get("generation") == generation:
        return PENDING
    if not domains:
        path.unlink(missing_ok=True)
    elif "before" in saved:
        saved.pop("before")
        config.save(path, saved)
    return None
