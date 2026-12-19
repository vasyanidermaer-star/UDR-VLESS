"""Bounded browser catalogue. Only the privileged worker accesses the backups tree."""
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
import time
from pathlib import Path

from . import backup, backup_check, backup_remote as remote, backup_schedule as schedule
from . import backup_password, backup_targets as targets, config, upgrade

PAGE = 20
STALE = "Список копий изменился. Обновите его и выберите архив заново."
BUSY = "Нельзя удалить копию из очереди доставки."
HASH = re.compile("[0-9a-f]{64}")
PASSWORD_NAME = re.compile(r"udr-manual-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.udrbak")
PASSWORD_REQUIRED = "Выберите архив с паролем в формате .udrbak."
ACTIONS = ("catalog", "once", "verify-file", "download", "delete-file", "sftp-key",
           "once-password", "inspect-password",
           "sftp-set", "sftp-test", "sftp-sync", "sftp-rotation", "sftp-off")
READ = ("catalog", "verify-file")


def _manual(base, create=False):
    root = schedule._directory(base, create=create).parent / "manual"
    if create:
        root.mkdir(mode=0o700, exist_ok=True)
    if root.is_symlink() or root.exists() and not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError(STALE)
    return root


def _token(path, info, digest):
    signature = [path.parent.name, path.name, info.st_dev, info.st_ino, info.st_size,
                 info.st_mtime_ns, info.st_ctime_ns, digest]
    return hashlib.sha256(json.dumps(signature).encode()).hexdigest()


def _rows(base):
    items = []
    for folder in (schedule._directory(base), _manual(base)):
        candidates = remote._archives(folder)
        if folder.name == "manual" and folder.is_dir():
            # Only manual exports stay out of automatic delivery and rotation.
            for path in folder.glob("udr-manual-*.udrbak"):
                if PASSWORD_NAME.fullmatch(path.name):
                    try:
                        candidates.append((path.lstat().st_mtime_ns, path))
                    except FileNotFoundError:
                        continue
        for stamp, path in candidates:
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    continue
                try:
                    digest = backup_check.expected(path)
                except (ValueError, OSError):
                    digest = None
                row = dict(id=_token(path, info, digest), name=path.name, manual=folder.name == "manual",
                           time=stamp // 10**9, bytes=info.st_size, sha256=digest)
                if path.suffix == ".udrbak":
                    row["password_format"] = True
                items.append((stamp, path, row))
            except FileNotFoundError:
                continue
    return sorted(items, reverse=True)


def _seen(path):
    return path.with_name("." + path.name + ".inspected")


def identity(path):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ValueError(STALE)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def managed_members(path):
    """Return only a hash-checked archive and the matching private metadata written by this app."""
    manual = path.parent.name == "manual"
    password = manual and PASSWORD_NAME.fullmatch(path.name)
    if (path.parent.name not in ("manual", "scheduled") or not password and
            (not remote.ARCHIVE.fullmatch(path.name) or manual and path.suffix != ".cms")):
        raise ValueError(STALE)
    receipt = backup_check.receipt(path)
    members = {path: identity(path), receipt: identity(receipt)}
    for extra in (_seen(path), targets.marker(path)):
        if extra.exists() or extra.is_symlink():
            members[extra] = identity(extra)
    data, digest = backup_check.checked_data(path, password_format=True if password else None)
    if password and not data.startswith(backup_password.MAGIC):
        raise ValueError(STALE)
    if _seen(path) in members:
        note = json.loads(backup_check._read(_seen(path), 512))
        if (not isinstance(note, dict) or set(note) != {"id", "sha256", "time", "files", "profiles"}
                or note["id"] != _token(path, path.lstat(), digest) or note["sha256"] != digest
                or any(type(note[key]) is not int for key in ("time", "files", "profiles"))):
            raise ValueError(STALE)
    if targets.marker(path) in members:
        record = targets._read(targets.marker(path))
        if (manual or not record or record.get("sha256") != digest
                or not set(record) - {"sha256"} or set(record) - {"sha256", targets.SFTP, targets.CHAT}
                or any(not isinstance(key, str) or not HASH.fullmatch(key) for key in record.values())):
            raise ValueError(STALE)
    if any(identity(member) != sig for member, sig in members.items()):
        raise ValueError(STALE)
    return members


def _previous(path, row):
    try:
        note = json.loads(backup_check._read(_seen(path), 512))
        if (note["id"] == row["id"] and note["sha256"] == row["sha256"]
                and all(type(note[k]) is int for k in ("time","files","profiles"))):
            return {k: note[k] for k in ("time","files","profiles")}
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        pass
    return None


def _record_inspection(path, item, digest, result):
    if _token(path, path.lstat(), digest) != item:
        raise ValueError(STALE)
    note = dict(time=int(time.time()), files=result["files"], profiles=result["profiles"])
    config.save(_seen(path), dict(note, id=item, sha256=digest))
    return note


def _password_once(base, passphrase):
    folder = _manual(base, create=True)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    destination = folder / f"udr-manual-{stamp}-{secrets.token_hex(6)}.udrbak"
    with tempfile.TemporaryDirectory(prefix=".check-", dir=folder) as temp:
        source = Path(temp) / destination.name
        backup.export(source, None, base, password=passphrase)
        data, digest = backup_check.checked_data(source, require_receipt=False, password_format=True)
        result = backup.inspect_password(data, passphrase, base)
        backup_check.record(destination, digest)
        try:
            os.link(source, destination)
        except OSError:
            backup_check.receipt(destination).unlink(missing_ok=True)
            raise
    upgrade._sync_dir(folder)
    item = _token(destination, destination.lstat(), digest)
    note = _record_inspection(destination, item, digest, result)
    return dict(name=destination.name, sha256=digest, inspected=note)


def inspect(path, recipient, key, passphrase=None, base=config.BASE):
    """Keep the private key in the operator's SSH workflow. Record only the verified result."""
    path = Path(path).absolute()
    if (path.parent not in (base / "backups" / "scheduled", base / "backups" / "manual")
            or not (remote.ARCHIVE.fullmatch(path.name) or PASSWORD_NAME.fullmatch(path.name))):
        return backup.inspect(path, recipient, key, passphrase, base)
    with schedule._schedule_lock(base):
        row = next((r for _, p, r in _rows(base) if p == path), None)
        if not row or not row["sha256"]:
            return backup.inspect(path, recipient, key, passphrase, base)
        _, digest = backup_check.checked_data(path, password_format=bool(row.get("password_format")))
        result = backup.inspect(path, recipient, key, passphrase, base)
        if row["sha256"] != digest:
            raise ValueError(STALE)
        _record_inspection(path, row["id"], digest, result)
        return result


def _catalog(base, page):
    rows = _rows(base)
    folder = schedule._directory(base)
    pending = set.union(*schedule._pending(base, folder))
    page = min(page, max(0, (len(rows) - 1) // PAGE))
    items = [dict(row, waiting=not row["manual"] and path.name in pending, inspected=_previous(path, row))
             for _, path, row in rows[page * PAGE:(page + 1) * PAGE]]
    target = remote.settings(base)
    current = {key: target[key] for key in ("ip", "port", "user", "directory", "fingerprint")} if target else None
    return dict(items=items, page=page, total=len(rows), more=(page+1)*PAGE < len(rows),
                password_available=backup_password.available(),
                target=current, remote_revision=target["identity"] if target else "off")


def _selected(base, item, action, passphrase=None):
    for _, path, row in _rows(base):
        if not secrets.compare_digest(row["id"], item):
            continue
        password_format = bool(row.get("password_format"))
        if action == "inspect-password" and not password_format:
            raise ValueError(PASSWORD_REQUIRED)
        data, actual = backup_check.checked_data(path, require_receipt=action != "verify-file",
                                                 password_format=password_format)
        if _token(path, path.lstat(), row["sha256"]) != item:
            break
        if action == "verify-file":
            return dict(sha256=actual, verified=bool(row["sha256"]), inspected=_previous(path, row))
        if row["sha256"] != actual:
            raise ValueError(backup_check.MISMATCH)
        if action == "inspect-password":
            result = backup.inspect_password(data, passphrase, base)
            note = _record_inspection(path, item, actual, result)
            return dict(sha256=actual, inspected=note)
        if action == "download":
            return data
        if action != "delete-file":
            raise ValueError(STALE)
        if not row["manual"] and path.name in set.union(*schedule._pending(base, path.parent)):
            raise ValueError(BUSY)
        if _token(path, path.lstat(), actual) != item:
            break
        path.unlink()
        for other in (backup_check.receipt(path), targets.marker(path), _seen(path)):
            other.unlink(missing_ok=True)
        upgrade._sync_dir(path.parent)
        return {"deleted": True}
    raise ValueError(STALE)


def _sftp(fields, base, runtime):
    from . import backup_rotation
    action = fields["action"]
    target = fields["target"]
    remote.unchanged(base, target)
    if action == "sftp-key":
        return {"public": remote.public_key(base)}
    if action == "sftp-set":
        remote.configure(*(fields[k] for k in ("ip","port","user","directory","fingerprint")),
                         base=base, expected=target)
    elif action == "sftp-off":
        remote.disable(base=base, runtime=runtime, expected=target)
    elif action == "sftp-test":
        names = remote.list_archives(base=base, expected=target)
        return {"count":len(names), "names":names[:50]}
    elif action == "sftp-sync":
        return {"sent":remote.sync(base=base, runtime=runtime, expected=target)}
    elif action == "sftp-rotation":
        backup_rotation.configure(fields["keep"], True, base=base, expected=target, revision=fields["expected"])
    return {"ok":True}


def apply(fields, base, runtime):
    action = fields["action"]
    if action.startswith("sftp-"):
        schedule._unchanged(base, fields["expected"])
        return _sftp(fields, base, runtime)
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), schedule._schedule_lock(base):
        schedule._unchanged(base, fields["expected"])
        if action == "catalog":
            return _catalog(base, fields["page"])
        if action == "once-password":
            return _password_once(base, fields["passphrase"])
        if action == "once":
            with tempfile.TemporaryDirectory(prefix="udr-recipient-") as work:
                pem = Path(work) / "recipient.pem"
                pem.write_text(fields["recipient"], encoding="ascii")
                certificate = schedule._recipient(pem)
            if schedule._fingerprint(certificate) != fields["fingerprint"]:
                raise ValueError(STALE)
            plan = dict(recipient=certificate, fingerprint=fields["fingerprint"])
            path = schedule._create(base, _manual(base, create=True), plan)
            return {"name":path.name, "sha256":backup_check.expected(path)}
        return _selected(base, fields["id"], action, fields.get("passphrase"))
