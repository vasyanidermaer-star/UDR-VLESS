"""Portable authenticated backup of the project-owned persistent state."""

import fcntl
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from . import wan_policy, web_sessions, bot, config, controller, integrations, maintenance, mqtt, notify, pbr, profiles, selftest, upgrade, wan

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_MEMBERS = 256
MAGIC_NAME = "UDR-VLESS-BACKUP"
MAGIC = b"UDR-VLESS backup 1\n"
AUTH_ENVELOPED = bytes.fromhex("060b2a864886f70d0109100117")
# The device's listener keys and imported pool must not travel via scheduled external delivery.
PORTABLE_STATE = tuple(name for name in upgrade.STATE if name not in (config.BACKUP_REMOTE, controller.FILE, maintenance.FILE, integrations.FILE, mqtt.FILE, notify.FILE, bot.FILE, wan.FILE, wan.GUARDS, wan_policy.FILE, "modules.json", "exporter.json", "update-channel.json", "ssh-login.json","connections.json","web-ipv4"))


def _lock(path, mode):
    lock = path.open("a")
    try:
        fcntl.flock(lock, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        raise ValueError("Настройки заняты другой операцией. Повторите попытку.") from None
    return lock


def _auth_cms(data):
    if len(data) < 20 or data[0] != 0x30:
        return False
    if data[1] < 128:
        start, length = 2, data[1]
    else:
        size = data[1] & 127
        if not 1 <= size <= 4 or data[2] == 0:
            return False
        start = 2 + size
        length = int.from_bytes(data[2:start], "big")
        if length < 128:
            return False
    return start + length == len(data) and data.startswith(AUTH_ENVELOPED, start)


def _openssl(args, data, passphrase=None, *, extra_fds=()):
    fd = None
    try:
        if passphrase is not None:
            value = passphrase.encode("utf-8")
            if not 1 <= len(value) <= 1024 or any(c in value for c in (b"\x00", b"\r", b"\n")):
                raise ValueError("Проверьте длину и формат пароля закрытого ключа.")
            fd, writer = os.pipe()
            with os.fdopen(writer, "wb") as stream:
                stream.write(value + b"\n")
            args = [*args, "-passin", "fd:" + str(fd)]
        result = subprocess.run(["openssl", "cms", *args], input=data, capture_output=True,
                                pass_fds=extra_fds + ((fd,) if fd is not None else ()), timeout=90)
        if result.returncode:
            raise ValueError("OpenSSL не обработал архив. Проверьте сертификат, ключ и его пароль.")
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Не удалось выполнить OpenSSL CMS.") from None
    finally:
        if fd is not None:
            os.close(fd)


def _member_name(name, directory):
    parts = name.split("/")
    if any(part in (".", "..") or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", part) for part in parts):
        return False
    return ((parts[0] == "ssh" and (len(parts) > 1 or directory))
            or (len(parts) == 1 and name != "ssh" and name in PORTABLE_STATE and not directory))


def _tar(base):
    with _lock(base / ".config.lock", fcntl.LOCK_SH):
        before = upgrade.signature(base, PORTABLE_STATE)
        if "config.json" not in before or len(before) >= MAX_MEMBERS:
            raise ValueError("Нет конфигурации или слишком много файлов для резервной копии.")
        actual = {}
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            marker = tarfile.TarInfo(MAGIC_NAME)
            marker.mode, marker.size = 0o600, len(MAGIC)
            archive.addfile(marker, io.BytesIO(MAGIC))
            for path, directory in upgrade._entries(base, PORTABLE_STATE):
                name = path.relative_to(base).as_posix()
                if not _member_name(name, directory):
                    raise ValueError("Недопустимый путь в настройках резервной копии.")
                member = tarfile.TarInfo(name)
                if directory:
                    member.mode, member.type = 0o700, tarfile.DIRTYPE
                    archive.addfile(member)
                    actual[name] = ("dir",)
                else:
                    size = path.stat().st_size
                    if output.tell() + size + 20480 > MAX_ARCHIVE:
                        raise ValueError("Настройки превышают предельный размер архива.")
                    with path.open("rb") as stream:
                        data = stream.read(size + 1)
                    if len(data) != size:
                        raise ValueError("Настройки изменились во время резервного копирования.")
                    member.mode, member.size = 0o600, size
                    archive.addfile(member, io.BytesIO(data))
                    actual[name] = ("file", hashlib.sha256(data).hexdigest())
        if actual != before or upgrade.signature(base, PORTABLE_STATE) != before:
            raise ValueError("Настройки изменились во время резервного копирования.")
        if output.tell() > MAX_ARCHIVE:
            raise ValueError("Настройки превышают предельный размер архива.")
        return output.getvalue()


def export(destination, recipient, base=config.BASE, *, verify=False, password=None, keybox=None, previous_ns=None):
    from . import backup_check
    if (sum(x is not None for x in (recipient, password, keybox)) != 1
            or verify and password is not None or not verify and keybox is not None):
        raise ValueError("Выберите сертификат или отдельный пароль для ручного экспорта.")

    fd, temp = tempfile.mkstemp(prefix=".udr-backup-", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            if keybox is not None:
                backup_check.seal_password(stream, Path(temp), destination, keybox, _tar(base), previous_ns)
            elif verify:
                backup_check.seal(stream, Path(temp), destination, recipient, _tar(base), previous_ns)
            else:
                if password is None:
                    cipher = _openssl(["-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER", "-recip", str(recipient)],
                                      _tar(base))
                    if not _auth_cms(cipher):
                        raise ValueError("OpenSSL не сформировал аутентифицированный архив.")
                else:
                    from . import backup_password
                    cipher = backup_password.seal(_tar(base), password)
                stream.write(cipher)
                stream.flush()
                os.fsync(stream.fileno())
        try:
            os.link(temp, destination)
        except OSError as exc:
            if verify:
                backup_check.receipt(destination).unlink(missing_ok=True)
            if isinstance(exc, FileExistsError):
                raise ValueError("Файл резервной копии уже существует.") from None
            raise
        upgrade._sync_dir(destination.parent)
    finally:
        Path(temp).unlink(missing_ok=True)


def _decrypt(source, recipient, key, passphrase):
    fd = os.open(source, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Для восстановления нужен обычный файл архива.")
        cipher = stream.read(MAX_ARCHIVE + 16385)
    if recipient is None and key is None:
        from . import backup_password
        if not backup_password.bounded(cipher, MAX_ARCHIVE):
            raise ValueError(backup_password.INVALID)
        return backup_password.unseal(cipher, passphrase)
    if recipient is None or key is None or len(cipher) > MAX_ARCHIVE + 16384 or not _auth_cms(cipher):
        raise ValueError("Нужен аутентифицированный архив UDR-VLESS.")
    args = ["-decrypt", "-binary", "-inform", "DER", "-recip", str(recipient), "-inkey", str(key)]
    if passphrase is None:
        args += ["-passin", "pass:"]
    return _openssl(args, cipher, passphrase)


def _extract(blob, root):
    if len(blob) > MAX_ARCHIVE:
        raise ValueError("Архив превышает допустимый размер.")
    paths = {}
    marker = False
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:") as archive:
            for i, member in enumerate(archive):
                if i >= MAX_MEMBERS:
                    raise ValueError("Слишком много файлов в архиве.")
                regular = member.type == tarfile.REGTYPE and not member.sparse
                directory = member.type == tarfile.DIRTYPE
                if i == 0 and regular and member.name == MAGIC_NAME and member.size == len(MAGIC):
                    marker = archive.extractfile(member).read() == MAGIC
                    continue
                if (not marker or not (regular or directory) or member.name in paths or
                        not 0 <= member.size <= MAX_ARCHIVE or not _member_name(member.name, directory)):
                    raise ValueError("Недопустимая структура архива UDR-VLESS.")
                dest = root / member.name
                if dest.parent != root and paths.get(dest.parent.relative_to(root).as_posix()) is not True:
                    raise ValueError("В архиве отсутствует родительский каталог.")
                paths[member.name] = directory
                if directory:
                    dest.mkdir(mode=0o700)
                else:
                    with archive.extractfile(member) as src, dest.open("xb") as out:
                        for chunk in iter(lambda: src.read(1024 * 1024), b""):
                            out.write(chunk)
                        out.flush()
                        os.fsync(out.fileno())
                    dest.chmod(0o600)
        if not marker or "config.json" not in paths:
            raise ValueError("В архиве отсутствует конфигурация UDR-VLESS.")
        for name, directory in reversed(paths.items()):
            if directory:
                upgrade._sync_dir(root / name)
        upgrade._sync_dir(root)
    except (tarfile.TarError, EOFError):
        raise ValueError("Повреждён архив настроек.") from None
    return {"files": sum(not directory for directory in paths.values()),
            "profiles": len(profiles.read_registry(root)), "panel": "web.json" in paths}


def _check_contents(blob, root, base):
    try:
        summary = _extract(blob, root)
        upgrade.validate(root, base)
    except (KeyError, TypeError, AttributeError, RecursionError):
        raise ValueError("Архив содержит некорректную конфигурацию UDR-VLESS.") from None
    return summary


def _validated(source, recipient, key, passphrase, root, base):
    return _check_contents(_decrypt(source, recipient, key, passphrase), root, base)


def inspect_password(data, passphrase, base):
    """Validate exactly the bytes whose digest was checked by the catalogue."""
    from . import backup_password
    if not backup_password.bounded(data, MAX_ARCHIVE):
        raise ValueError(backup_password.INVALID)
    with tempfile.TemporaryDirectory(prefix="udr-backup-check-", dir=config.RUN if config.RUN.exists() else None) as temp:
        return _check_contents(backup_password.unseal(data, passphrase), Path(temp), base)


def download_type(data):
    """Both the web server and the local socket reject oversized or plaintext replies."""
    from . import backup_password
    if isinstance(data, bytes) and len(data) <= MAX_ARCHIVE + 16384:
        if _auth_cms(data):
            return "application/pkcs7-mime"
        if backup_password.bounded(data, MAX_ARCHIVE):
            return "application/octet-stream"
    return None


def inspect(source, recipient, key, passphrase=None, base=config.BASE):
    with tempfile.TemporaryDirectory(prefix="udr-backup-check-", dir=config.RUN if config.RUN.exists() else None) as temp:
        return _validated(source, recipient, key, passphrase, Path(temp), base)


def unpack(source, destination, recipient, key, passphrase=None, base=config.BASE):
    destination = destination.resolve()
    if destination == base.resolve() or base.resolve() in destination.parents:
        raise ValueError("Для распаковки выберите новый каталог вне действующей установки.")
    with tempfile.TemporaryDirectory(prefix=".udr-backup-", dir=destination.parent) as temp:
        staged = Path(temp) / "state"
        staged.mkdir(mode=0o700)
        summary = _validated(source, recipient, key, passphrase, staged, base)
        try:
            destination.mkdir(mode=0o700)
        except FileExistsError:
            raise ValueError("Каталог назначения уже существует.") from None
        try:
            os.replace(staged, destination)
        except OSError:
            destination.rmdir()
            raise
        upgrade._sync_dir(destination.parent)
    return summary


def _bindings(root):
    checked = {"primary": pbr._validate(config.read(root / "config.json"))}
    checked.update({slot: pbr._validate(entry) for slot, entry in profiles.read_registry(root).items()})
    return checked


def _check_destination(base, incoming):
    from . import guard_policy
    if guard_policy.records(base):
        raise ValueError("Перед восстановлением верните строгую защиту трафика во всех профилях.")
    current = _bindings(base)
    if current != _bindings(incoming):
        raise ValueError("Привязки PBR отличаются. Распакуйте копию отдельно и проверьте настройки UniFi.")
    if config.read(base / "web.json", {}) != config.read(incoming / "web.json", {}):
        raise ValueError("Адрес или порт панели отличаются. Распакуйте копию отдельно.")
    from . import web_network
    if web_network.read(base) != web_network.read(incoming):
        raise ValueError("Доступ к панели отличается. Распакуйте копию отдельно и проверьте разрешённые сети.")
    enabled = {"primary"} | {slot for slot, entry in profiles.read_registry(incoming).items()
                             if entry.get("enabled")}
    for slot, route in current.items():
        if (slot in enabled or pbr.rail_in_use(route)) and pbr.detect(route["rail"]) != route:
            raise ValueError("Правила PBR UniFi изменились. Проверьте конфигурацию.")


def _wait_restored(base, active, timeout=40):
    deadline = time.monotonic() + timeout
    while True:
        try:
            ready = all(upgrade.service_state(name) == "active" for name in active)
        except RuntimeError:
            ready = False
        if ready and ("udr-vless" not in active or selftest.report(base)["ok"]):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("После восстановления не подтвердились службы или маршруты.")
        time.sleep(1)


def _restore_state(base, staged):
    _check_destination(base, staged)
    active = [name for name in upgrade.SERVICES if upgrade.service_state(name) == "active"]
    backup = upgrade.backup_dir(base)
    original = backup / "state"
    retired = staged.parent / "retired"
    retired.mkdir(mode=0o700)
    moved, deployed, stopped, started = [], [], [], []
    try:
        for name in reversed(active):
            stopped.append(name)
            upgrade.service("stop", name)
        from . import priority
        web_sessions.invalidate(base)
        priority.clear(base)
        before = upgrade.snapshot(base, backup)
        expected = upgrade.signature(staged)
        for name in PORTABLE_STATE:
            if (base / name).exists():
                os.replace(base / name, retired / name)
                moved.append(name)
            if (staged / name).exists():
                os.replace(staged / name, base / name)
                deployed.append(name)
        previous = {name: digest for name, digest in before.items() if name.split("/")[0] in PORTABLE_STATE}
        if (upgrade.signature(retired, PORTABLE_STATE) != previous
                or upgrade.signature(base, PORTABLE_STATE) != expected):
            raise RuntimeError("Содержимое настроек изменилось во время восстановления.")
        for path in (retired, staged, base):
            upgrade._sync_dir(path)
        for name in active:
            started.append(name)
            upgrade.service("start", name)
        _wait_restored(base, active)
        if previous.get(config.BACKUP_SCHEDULE) != expected.get(config.BACKUP_SCHEDULE):
            from . import backup_schedule, backup_targets
            backup_targets.reset(backup_schedule._directory(base))
    except BaseException:
        try:
            for name in reversed(started):
                upgrade.service("stop", name)
            for name in reversed(deployed):
                os.replace(base / name, staged / name)
            for name in reversed(moved):
                os.replace(retired / name, base / name)
            upgrade._sync_dir(base)
            for name in active:
                if name in stopped:
                    upgrade.service("start", name)
        except BaseException:
            print("Автооткат не завершился. Проверьте исходные файлы в " + str(original), file=sys.stderr)
        raise
    return original


def _preserve_sftp_key(base, staged):
    # The destination settings are local and are excluded from portable archives.
    # Keep the private key for those settings even when restoring an older archive.
    source = base / "ssh" / config.BACKUP_SFTP_KEY
    if not (base / config.BACKUP_REMOTE).is_file() or not source.exists():
        return
    if source.parent.is_symlink() or source.is_symlink() or not source.is_file():
        raise ValueError("Некорректен действующий ключ SFTP.")
    target = staged / "ssh" / config.BACKUP_SFTP_KEY
    target.parent.mkdir(mode=0o700, exist_ok=True)
    with source.open("rb") as src, target.open("wb") as out:
        os.fchmod(out.fileno(), 0o600)
        shutil.copyfileobj(src, out)
        out.flush()
        os.fsync(out.fileno())
    upgrade._sync_dir(target.parent)
    upgrade._sync_dir(staged)


def restore(source, recipient, key, passphrase=None, base=config.BASE):
    with _lock(base / "install.lock", fcntl.LOCK_EX):
        with tempfile.TemporaryDirectory(prefix=".udr-backup-", dir=base) as temp:
            staged = Path(temp) / "incoming"
            staged.mkdir(mode=0o700)
            _validated(source, recipient, key, passphrase, staged, base)
            with _lock(base / ".config.lock", fcntl.LOCK_EX):
                _preserve_sftp_key(base, staged)
                return _restore_state(base, staged)
