"""Local scheduled copies, scoped by the recipient certificate."""

import fcntl
import hashlib
import os
import re
import secrets
import ssl
import stat
import subprocess
import tempfile
import time
from pathlib import Path

from . import backup, backup_check, backup_remote, backup_targets as targets, config, events, upgrade

SCHEDULE = config.BACKUP_SCHEDULE
ERROR = "backup-schedule-error.json"
INTEGRITY = "backup-integrity-error.json"
CERT_LIMIT = 16384
INTERVAL = 60


def _fingerprint(pem):
    try:
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
    except (TypeError, ValueError):
        raise ValueError("Некорректен сертификат резервного копирования.") from None


def settings(base=config.BASE):
    data = config.read(base / SCHEDULE, {})
    if data == {}:
        return None
    if not isinstance(data, dict) or set(data) not in ({"hours", "keep", "recipient"}, {"hours", "keep", "keybox", "fingerprint"}):
        raise ValueError("Некорректно расписание резервного копирования.")
    config.integer(data["hours"], 1, 720, "Интервал, ч")
    config.integer(data["keep"], 1, 90, "Количество копий")
    if "keybox" in data:
        from . import backup_password
        backup_password.decode_box(data)
        return data
    pem = data["recipient"]
    if not isinstance(pem, str) or len(pem) > CERT_LIMIT or not pem.startswith("-----BEGIN CERTIFICATE-----\n"):
        raise ValueError("Некорректен сертификат резервного копирования.")
    return dict(data, fingerprint=_fingerprint(pem))


def _recipient(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Для расписания нужен обычный файл сертификата.")
        data = stream.read(CERT_LIMIT + 1)
    if len(data) > CERT_LIMIT:
        raise ValueError("Слишком большой сертификат.")
    try:
        result = subprocess.run(["openssl", "x509", "-outform", "PEM"], input=data,
                                capture_output=True, timeout=15, check=True)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Не удалось прочитать публичный сертификат.") from None
    pem = result.stdout.decode("ascii")
    with tempfile.TemporaryDirectory(prefix="udr-backup-recipient-") as work:
        cert = Path(work) / "recipient.pem"
        cert.write_text(pem, encoding="ascii")
        # Reject certificates whose key cannot be used with the archive format.
        sealed = backup._openssl(["-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
                                  "-recip", str(cert)], b"UDR-VLESS backup recipient check")
        if not backup._auth_cms(sealed):
            raise ValueError("Сертификат не поддерживает формат резервной копии.")
    return pem


def _schedule_lock(base):
    return backup._lock(base / ".backup-schedule.lock", fcntl.LOCK_EX)


def _clear_error(runtime):
    (runtime / ERROR).unlink(missing_ok=True)
    (runtime / INTEGRITY).unlink(missing_ok=True)


def _record_error(base, runtime, error):
    if not (runtime / ERROR).exists():
        events.record("monitor", "backup.local", False, directory=base)
    if runtime.is_dir():
        config.save(runtime / ERROR, {"time": int(time.time()), "message": str(error)})


def revision(plan):
    if not plan:
        return "off"
    return hashlib.sha256(f"{plan['fingerprint']}:{plan['hours']}:{plan['keep']}".encode("ascii")).hexdigest()


def _unchanged(base, expected):
    if expected is not None and revision(settings(base)) != expected:
        raise ValueError("Расписание изменилось. Обновите сведения о копиях.")


def configure(recipient, hours, keep, *, base=config.BASE, runtime=config.RUN, expected=None, fingerprint=None):
    data = {"hours": config.integer(hours, 1, 720, "Интервал, ч"),
            "keep": config.integer(keep, 1, 90, "Количество копий"), "recipient": _recipient(recipient)}
    if fingerprint is not None and _fingerprint(data["recipient"]) != fingerprint:
        raise ValueError("Отпечаток сертификата изменился. Повторите проверку.")
    _save(base, runtime, expected, data, _fingerprint(data["recipient"]))


def configure_password(passphrase, hours, keep, *, base=config.BASE, runtime=config.RUN, expected=None):
    from . import backup_password
    data = dict(hours=config.integer(hours, 1, 720, "Интервал, ч"),
                keep=config.integer(keep, 1, 90, "Количество копий"))
    data.update(backup_password.recipient(passphrase))
    _save(base, runtime, expected, data, data["fingerprint"])


def _save(base, runtime, expected, data, fingerprint):
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), _schedule_lock(base):
        with backup._lock(base / ".config.lock", fcntl.LOCK_EX):
            _unchanged(base, expected)
            old = settings(base)
            if not old or old["fingerprint"] != fingerprint:
                with backup_remote._lock(base):
                    targets.reset(_directory(base))
            config.save(base / SCHEDULE, data)
            upgrade._sync_dir(base)
        _clear_error(runtime)


def retime(hours, keep, *, base=config.BASE, runtime=config.RUN, expected=None):
    """Keep the original encryption identity and its delivery authorizations."""
    plan = settings(base)
    if not plan:
        raise ValueError("Сначала настройте расписание резервного копирования.")
    if expected is not None and revision(plan) != expected:
        raise ValueError("Расписание изменилось. Обновите сведения о копиях.")
    data = dict(plan, hours=config.integer(hours, 1, 720, "Интервал, ч"),
                keep=config.integer(keep, 1, 90, "Количество копий"))
    if "keybox" not in data:
        data.pop("fingerprint")
    _save(base, runtime, revision(plan), data, plan["fingerprint"])


def disable(*, base=config.BASE, runtime=config.RUN, expected=None):
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), _schedule_lock(base):
        with backup._lock(base / ".config.lock", fcntl.LOCK_EX):
            _unchanged(base, expected)
            with backup_remote._lock(base):
                targets.reset(_directory(base))
            (base / SCHEDULE).unlink(missing_ok=True)
            upgrade._sync_dir(base)
        _clear_error(runtime)


def _directory(base, create=False):
    root = base / "backups"
    directory = root / "scheduled"
    for path in (root, directory):
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            if not create:
                continue
            path.mkdir(mode=0o700, exist_ok=True)
            mode = path.lstat().st_mode
        if not stat.S_ISDIR(mode):
            raise ValueError("Каталог резервных копий должен быть обычным каталогом.")
        if create:
            path.chmod(0o700)
    return directory


def _archives(directory, fingerprint):
    pattern = re.compile(r"udr-" + re.escape(fingerprint) + r"-\d{8}T\d{6}Z-[0-9a-f]{12}\.(?:cms|udrbak)")
    items = []
    try:
        candidates = list(directory.iterdir())
    except FileNotFoundError:
        return items
    for path in candidates:
        if pattern.fullmatch(path.name):
            try:
                item = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISREG(item.st_mode) and item.st_nlink == 1:
                items.append((item.st_mtime_ns, path))
    return sorted(items, reverse=True)


def _planned(directory, plan):
    suffix = ".udrbak" if "keybox" in plan else ".cms"
    return [(stamp, path) for stamp, path in _archives(directory, plan["fingerprint"]) if path.suffix == suffix]


def status(*, base=config.BASE, runtime=config.RUN):
    plan = settings(base)
    if not plan:
        return {"enabled": False}
    directory = _directory(base)
    archives = _planned(directory, plan)
    last = archives[0][0] / 1e9 if archives else None
    try:
        checked = bool(archives and backup_check.expected(archives[0][1]))
    except (OSError, ValueError):
        checked = False
    return {"enabled": True, "hours": plan["hours"], "keep": plan["keep"],
            "password_format": "keybox" in plan,
            "revision": revision(plan), "verified_at_creation": checked,
            "recipient_sha256": plan["fingerprint"], "directory": str(directory),
            "copies": len(archives), "latest": int(last) if last is not None else None,
            "next_due": int(last) + plan["hours"] * 3600 if last is not None else int(time.time()),
            "last_error": config.read(runtime / INTEGRITY, {}) or config.read(runtime / ERROR, {}) or None}


def _create(base, directory, plan, previous_ns=None):
    date = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    stem = f"udr-{plan['fingerprint']}-{date}-{secrets.token_hex(6)}"
    if "keybox" in plan:
        from . import backup_password
        destination = directory / (stem + ".udrbak")
        backup.export(destination, None, base, verify=True, keybox=backup_password.decode_box(plan),
                      previous_ns=previous_ns)
        return destination
    destination = directory / (stem + ".cms")
    with tempfile.TemporaryDirectory(prefix="udr-backup-recipient-") as work:
        cert = Path(work) / "recipient.pem"
        cert.write_text(plan["recipient"], encoding="ascii")
        backup.export(destination, cert, base, verify=True, previous_ns=previous_ns)
    return destination


def _pending(base, directory):
    from . import backup_telegram
    return backup_remote.pending_names(base, directory), backup_telegram.pending_names(base, directory)


def _rotate(base, directory, plan, newest):
    from . import archives
    older = [path for _, path in _planned(directory, plan) if path != newest]
    pending = set.union(*_pending(base, directory))
    for path in older[plan["keep"] - 1:]:
        if path.name not in pending:
            # Never age out foreign data, unverified legacy files or tampered copies.
            try:
                members = archives.managed_members(path)
            except (OSError, ValueError, RecursionError):
                continue
            for member, sig in members.items():
                if archives.identity(member) != sig:
                    raise ValueError(archives.STALE)
                member.unlink()
    upgrade._sync_dir(directory)


def run_now(*, base=config.BASE, runtime=config.RUN, force=True, expected=None):
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), _schedule_lock(base):
        _unchanged(base, expected)
        plan = settings(base)
        if not plan:
            if force:
                raise ValueError("Сначала настройте расписание резервного копирования.")
            return None
        try:
            directory = _directory(base)
            archives = _planned(directory, plan)
            if not force:
                if archives and time.time() < archives[0][0] / 1e9 + plan["hours"] * 3600:
                    return None
            pending, chat = _pending(base, directory)
            if sum(path.name in chat for _, path in archives) >= plan["keep"]:
                raise ValueError("Очередь Telegram достигла лимита копий. Проверьте отправку или отключите её.")
            if sum(path.name in pending for _, path in archives) >= plan["keep"]:
                raise ValueError("Очередь SFTP достигла числа хранимых копий. Сначала завершите отправку.")
            combined = pending | chat
            if sum(path.name in combined for _, path in archives) >= plan["keep"]:
                raise ValueError("Очереди доставки достигли лимита копий. Сначала завершите отправку.")
            destination = _create(base, _directory(base, create=True), plan, archives[0][0] if archives else None)
        except OSError:
            error = RuntimeError("Не удалось записать копию. Проверьте свободное место и права каталога.")
            _record_error(base, runtime, error)
            raise error from None
        except ValueError as error:
            _record_error(base, runtime, error)
            raise
        try:
            targets.enroll(destination, plan["fingerprint"])
            _rotate(base, directory, plan, destination)
        except (OSError, ValueError):
            _record_error(base, runtime, RuntimeError("Копия сохранена. Не удалось завершить ротацию."))
        else:
            _clear_error(runtime)
            events.record("monitor", "backup.local", True, directory=base)
        return destination


def verify(*, base=config.BASE, runtime=config.RUN, expected=None):
    with _schedule_lock(base):
        _unchanged(base, expected)
        plan = settings(base)
        archives = _planned(_directory(base), plan) if plan else []
        if not archives:
            raise ValueError("Сначала создайте резервную копию.")
        timestamp, archive = archives[0]
        record = backup_check.receipt(archive)
        if not record.is_symlink() and not record.exists():
            raise ValueError(backup_check.MISSING)
        try:
            blob, digest = backup_check.checked_data(archive)
        except (OSError, ValueError):
            if not (runtime / INTEGRITY).exists():
                events.record("monitor", "backup.integrity", False, directory=base)
            if runtime.is_dir():
                config.save(runtime / INTEGRITY, {"time": int(time.time()), "message": backup_check.MISMATCH})
            raise
        (runtime / INTEGRITY).unlink(missing_ok=True)
        return {"sha256": digest, "bytes": len(blob), "created": timestamp // 1_000_000_000}


def run_scheduled(stop, base=config.BASE, runtime=config.RUN):
    last_error = None
    while not stop.is_set():
        if (base / SCHEDULE).is_file():
            try:
                run_now(base=base, runtime=runtime, force=False)
                last_error = None
            except (OSError, ValueError, RuntimeError) as error:
                if str(error) != last_error:
                    last_error = str(error)
                    print("Scheduled backup:", last_error, flush=True)
        stop.wait(INTERVAL)
