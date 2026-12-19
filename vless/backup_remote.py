"""Send and retrieve encrypted archives over pinned, key-only SFTP."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import tempfile
import time

from . import backup, backup_check, backup_targets as targets, config, events, ssh, upgrade

PLAN = config.BACKUP_REMOTE
KEY = config.BACKUP_SFTP_KEY
RECEIPTS = ".offsite.json"
ERROR = "backup-remote-error.json"
INTERVAL = 60
MAX_LISTING = 4 * 1024 * 1024
ARCHIVE = re.compile(r"udr-[0-9a-f]{64}-\d{8}T\d{6}Z-[0-9a-f]{12}\.(?:cms|udrbak)")
REMOTE_ARCHIVE = re.compile(r"udr-([0-9a-f]{64})\.(?:cms|udrbak)")


def _target(data):
    if not isinstance(data, dict) or set(data) != {"ip", "port", "user", "directory", "fingerprint", "record"}:
        raise ValueError("Некорректны настройки внешнего хранилища.")
    ssh._endpoint(data["ip"], data["port"])
    if not isinstance(data["user"], str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}", data["user"]):
        raise ValueError("Проверьте имя пользователя SFTP.")
    path = data["directory"]
    if (not isinstance(path, str) or len(path) > 256 or not re.fullmatch(r"(?:/[a-zA-Z0-9_.-]+)+", path)
            or any(part in (".", "..") for part in path.split("/"))):
        raise ValueError("Укажите отдельный абсолютный каталог SFTP.")
    fp = data["fingerprint"]
    if not isinstance(fp, str) or not re.fullmatch(r"SHA256:[a-zA-Z0-9+/]{43}", fp):
        raise ValueError("Укажите проверенный отпечаток ключа VPS в формате SHA256.")
    return data


def settings(base=config.BASE):
    plan = config.read(base / PLAN, {})
    if plan == {}:
        return None
    _target(plan)
    if not isinstance(plan["record"], str):
        raise ValueError("Сохранённый ключ VPS повреждён.")
    actual, _ = ssh._key_record(plan["ip"], plan["port"], plan["record"].encode("ascii"))
    if actual != plan["fingerprint"]:
        raise ValueError("Отпечаток ключа VPS отличается от сохранённого.")
    identity = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
    return dict(plan, identity=identity)


def _lock(base):
    return backup._lock(base / ".backup-remote.lock", fcntl.LOCK_EX)


def _identity(base):
    path = ssh._folder(base) / KEY
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Сначала создайте отдельный SSH-ключ командой backup remote key.")
    return path


def public_key(base=config.BASE):
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), _lock(base):
        folder = ssh._folder(base)
        path = folder / KEY
        if not path.exists() and not path.is_symlink():
            with tempfile.TemporaryDirectory(prefix=".backup-key-", dir=folder) as temp:
                work = Path(temp)
                result, _ = ssh._execute(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C",
                                          "udr-vless-backup", "-f", str(work / KEY)], work, timeout=15)
                if result:
                    raise ValueError("Не удалось создать SSH-ключ резервного копирования.")
                os.link(work / KEY, path)
                upgrade._sync_dir(folder)
        rc, public = ssh._execute(["ssh-keygen", "-y", "-P", "", "-f", str(_identity(base))], folder, timeout=15)
        if rc or not public.startswith(b"ssh-ed25519 "):
            raise ValueError("Не удалось прочитать публичную часть ключа.")
        return public.decode("ascii").strip()


def unchanged(base, expected):
    if expected is not None and (settings(base) or {}).get("identity", "off") != expected:
        raise ValueError("Цель SFTP изменилась. Обновите список копий.")


def configure(ip, port, user, directory, fingerprint, *, base=config.BASE, expected=None):
    from . import backup_schedule

    plan = _target(dict(ip=ip, port=port, user=user, directory=directory, fingerprint=fingerprint, record=""))
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), backup_schedule._schedule_lock(base), _lock(base):
        unchanged(base, expected)
        identity = _identity(base)
        with tempfile.TemporaryDirectory(prefix="udr-backup-sftp-") as temp:
            work = Path(temp)
            actual, record = ssh._discover(ip, port, work)
            if not secrets.compare_digest(actual, fingerprint):
                raise ValueError("Отпечаток ключа VPS отличается от указанного.")
            plan["record"] = record.decode("ascii")
            cmd = _command(plan, identity, work)
            rc, _ = _batch(cmd, work, ["cd " + directory], timeout=25)
            if rc:
                raise ValueError("Не удалось открыть каталог SFTP с новым ключом.")
        with backup._lock(base / ".config.lock", fcntl.LOCK_EX):
            targets.revoke(_directory(base), targets.SFTP)
            config.save(base / PLAN, plan)
            upgrade._sync_dir(base)


def disable(*, base=config.BASE, runtime=config.RUN, expected=None):
    from . import backup_schedule

    with backup._lock(base / "install.lock", fcntl.LOCK_SH), backup_schedule._schedule_lock(base), _lock(base):
        unchanged(base, expected)
        with backup._lock(base / ".config.lock", fcntl.LOCK_EX):
            targets.revoke(_directory(base), targets.SFTP)
            (base / PLAN).unlink(missing_ok=True)
            upgrade._sync_dir(base)
        (runtime / ERROR).unlink(missing_ok=True)


def _command(plan, key, work):
    pinned = work / "known_hosts"
    pinned.write_text(plan["record"] + "\n", encoding="ascii")
    return ["sftp", "-F", "/dev/null", "-4", "-q", "-f", "-P", str(plan["port"]), "-b", "-",
            *ssh._options(pinned), "-oStrictHostKeyChecking=yes", "-oBatchMode=yes",
            "-oPreferredAuthentications=publickey", "-oPasswordAuthentication=no",
            "-oHostbasedAuthentication=no", "-oGSSAPIAuthentication=no", "-i", str(key),
            plan["user"] + "@" + plan["ip"]]


def _batch(command, work, lines, timeout=90, **kwargs):
    return ssh._execute(command, work, data=("\n".join(lines) + "\n").encode("ascii"), timeout=timeout, **kwargs)


def _sftp_quote(path):
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def _read_remote(base, work, lines, *, limit=None, expected=None, **options):
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), _lock(base):
        unchanged(base, expected)
        plan = settings(base)
        if not plan:
            raise ValueError("Сначала настройте внешний VPS.")
        command = _command(plan, _identity(base), work)
        if limit is not None:
            command = ["prlimit", f"--fsize={limit}:{limit}", "--", *command]
        rc, output = _batch(command, work, ["cd " + plan["directory"], *lines], **options)
    if rc == 255:
        raise ValueError("Не удалось подключиться к SFTP с сохранённым отпечатком.")
    if rc:
        raise ValueError("Не удалось прочитать данные по SFTP. Проверьте каталог, имя и размер архива.")
    return output


def list_archives(*, base=config.BASE, expected=None):
    with tempfile.TemporaryDirectory(prefix="udr-backup-sftp-") as temp:
        output = _read_remote(base, Path(temp), ["ls -1"], max_output=MAX_LISTING, expected=expected)
    return sorted({name for name in output.decode("ascii", errors="replace").split("\n")
                   if REMOTE_ARCHIVE.fullmatch(name)})


def restore(archive, recipient, key, passphrase=None, *, base=config.BASE):
    match = REMOTE_ARCHIVE.fullmatch(archive)
    if not match:
        raise ValueError("Укажите имя архива из команды backup remote list.")
    if archive.endswith(".udrbak") != (recipient is None and key is None):
        raise ValueError("Для .udrbak укажите --password, для CMS укажите сертификат и ключ.")
    with tempfile.TemporaryDirectory(prefix="udr-backup-sftp-") as temp:
        work = Path(temp)
        downloaded = work / ("incoming.udrbak" if archive.endswith(".udrbak") else "incoming.cms")
        _read_remote(base, work, [f"get {archive} {_sftp_quote(downloaded)}"], limit=backup.MAX_ARCHIVE + 16384)
        if not downloaded.is_file() or upgrade._hash(downloaded) != match[1]:
            raise ValueError("SHA-256 скачанной копии не совпадает с именем файла.")
        # The transfer locks must be released before restore takes install.lock exclusively.
        return backup.restore(downloaded, recipient, key, passphrase, base)


def _send(source, plan, identity, *, on_create=None):
    data, digest = backup_check.checked_data(source, require_receipt=False)
    final = "udr-" + digest + (".udrbak" if source.suffix == ".udrbak" else ".cms")
    partial = "." + final + "-" + secrets.token_hex(8) + ".part"
    with tempfile.TemporaryDirectory(prefix="udr-backup-sftp-") as tmp:
        work = Path(tmp)
        payload = work / "payload.cms"
        payload.write_bytes(data)
        payload.chmod(0o600)
        del data
        size = payload.stat().st_size
        cmd = _command(plan, identity, work)
        cd = "cd " + plan["directory"]
        check = work / "received.cms"
        limited = ["prlimit", f"--fsize={size}:{size}", "--", *cmd]
        # Verify bytes returned by the server before publishing the digest name.
        rc, _ = _batch(limited, work, [cd, f"put {_sftp_quote(payload)} {partial}",
                                      "chmod 600 " + partial, f"get {partial} {_sftp_quote(check)}"])
        if rc == 255:
            raise ValueError("Не удалось подключиться к SFTP с сохранённым отпечатком.")
        if rc or not check.is_file() or check.stat().st_size != size or upgrade._hash(check) != digest:
            _batch(cmd, work, [cd, "-rm " + partial])
            raise ValueError("SFTP не подтвердил SHA-256 копии. Проверьте права на чтение и запись.")
        rc, _ = _batch(cmd, work, [cd, f"ln {partial} {final}", "-rm " + partial])
        if rc == 0:
            if on_create:
                on_create(final)
            return final
        # A previous attempt can have published the file before its reply was lost.
        existing = work / "existing.cms"
        rc, _ = _batch(limited, work, [cd, "-rm " + partial, f"get {final} {_sftp_quote(existing)}"])
        if rc == 0 and existing.is_file() and existing.stat().st_size == size and upgrade._hash(existing) == digest:
            return final
        raise ValueError("SFTP не подтвердил запись архива. Проверьте права и поддержку hardlink OpenSSH.")


def _directory(base):
    from . import backup_schedule

    return backup_schedule._directory(base)


def _receipts(directory, identity):
    record = config.read(directory / RECEIPTS, {})
    if not isinstance(record, dict) or record.get("target") != identity:
        return set()
    files = record.get("files")
    if not isinstance(files, list):
        return set()
    return {name for name in files if isinstance(name, str) and ARCHIVE.fullmatch(name)}


def pending_names(base, directory):
    plan = settings(base)
    if not plan:
        return set()
    items = _archives(directory)
    return {path.name for _, path in items} - _receipts(directory, plan["identity"])


def _archives(directory):
    try:
        candidates = list(directory.iterdir())
    except FileNotFoundError:
        return []
    items = []
    for path in candidates:
        if ARCHIVE.fullmatch(path.name):
            try:
                mode = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(mode.st_mode):
                items.append((mode.st_mtime_ns, path))
    return sorted(items)


def status(*, base=config.BASE, runtime=config.RUN):
    from . import backup_rotation

    plan = settings(base)
    if not plan:
        return {"enabled": False}
    directory = _directory(base)
    names = {path.name for _, path in _archives(directory)}
    delivered = names & _receipts(directory, plan["identity"])
    return {"enabled": True, "ip": plan["ip"], "port": plan["port"], "user": plan["user"],
            "directory": plan["directory"], "pending": len(names - delivered), "delivered": len(delivered),
            "last_error": config.read(runtime / ERROR, {}) or None,
            "rotation": backup_rotation.info(directory, plan)}


def sync(*, base=config.BASE, runtime=config.RUN, background=False, expected=None):
    from . import backup_rotation as rotation

    with backup._lock(base / "install.lock", fcntl.LOCK_SH), _lock(base):
        unchanged(base, expected)
        plan = settings(base)
        if not plan:
            if background:
                return None
            raise ValueError("Сначала настройте внешний VPS.")
        directory = _directory(base)
        receipts = _receipts(directory, plan["identity"])
        # Read the directory only after the scheduler has marked the new archive.
        with backup._lock(base / ".backup-schedule.lock", fcntl.LOCK_SH):
            items = _archives(directory)
            pending = next((path for _, path in items if path.name not in receipts), None)
        result = None
        try:
            auth = rotation.current(directory, plan)
            if auth and len(rotation._files(directory, auth)) > auth["keep"]:
                remaining = rotation.prune(directory, plan, _identity(base), auth)
                if not remaining:
                    (runtime / ERROR).unlink(missing_ok=True)
                return None  # Limit cleanup to one remote archive per pass.
            if pending is None:
                (runtime / ERROR).unlink(missing_ok=True)
                return None
            expected = targets.selected(pending, targets.SFTP, auth)
            if expected:
                def published(name):
                    if name != "udr-" + expected + pending.suffix or rotation.current(directory, plan) != auth:
                        raise ValueError(rotation.INVALID)
                    rotation.added(directory, auth, name)

                if backup_check.expected(pending) != expected:
                    raise ValueError(backup_check.MISMATCH)
                result = _send(pending, plan, _identity(base), on_create=published)
            else:
                result = _send(pending, plan, _identity(base))
            receipts.add(pending.name)
            config.save(directory / RECEIPTS,
                        {"target": plan["identity"], "files": sorted(receipts & {path.name for _, path in items})})
            upgrade._sync_dir(directory)
            if expected:
                rotation.prune(directory, plan, _identity(base), auth)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
            message = str(error) if isinstance(error, ValueError) else "Не удалось завершить отправку по SFTP."
            if not (runtime / ERROR).exists():
                events.record("monitor", "backup.sftp", False, directory=base)
            if runtime.is_dir():
                config.save(runtime / ERROR, {"time": int(time.time()), "message": message})
            raise ValueError(message) from None
        (runtime / ERROR).unlink(missing_ok=True)
        events.record("monitor", "backup.sftp", True, directory=base)
        return result


def run_scheduled(stop, base=config.BASE, runtime=config.RUN):
    last_error = None
    while not stop.is_set():
        if (base / PLAN).is_file():
            try:
                sync(base=base, runtime=runtime, background=True)
                last_error = None
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                if str(error) != last_error:
                    last_error = str(error)
                    print("Offsite backup:", last_error, flush=True)
        stop.wait(INTERVAL)
