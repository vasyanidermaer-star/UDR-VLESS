"""SFTP retention for newly created, read-back-verified hard links only."""
import fcntl
import json
from pathlib import Path
import tempfile

from . import backup, backup_check, backup_remote as remote, backup_schedule as schedule, backup_targets as targets, config, upgrade

LEDGER = ".rotation-files.json"
INVALID = "Не удалось подтвердить список собственных файлов для ротации SFTP."
DAMAGED = "Содержимое удалённого файла изменилось. Ротация SFTP остановлена."


def configure(keep, confirm, base=config.BASE, *, expected=None, revision=None):
    config.integer(keep, 0, 90, "Количество копий")
    if keep and confirm is not True:
        raise ValueError("Для удаления старых копий на VPS требуется --confirm.")
    with backup._lock(base / "install.lock", fcntl.LOCK_SH), schedule._schedule_lock(base), remote._lock(base):
        remote.unchanged(base, expected)
        schedule._unchanged(base, revision)
        if not keep:
            targets.revoke(schedule._directory(base), targets.SFTP)
            return
        target, plan = remote.settings(base), schedule.settings(base)
        if not target or not plan:
            raise ValueError("Для ротации настройте расписание и внешний VPS.")
        directory = schedule._directory(base, create=True)
        auth = targets.grant(directory, targets.SFTP)
        if auth and auth["owner"] == target["identity"] and auth["certificate"] == plan["fingerprint"]:
            if keep == auth["keep"]:
                return
            # Changing the limit keeps the existing scope of managed files.
            config.save(directory / targets.SFTP, dict(auth, keep=keep))
            upgrade._sync_dir(directory)
        else:
            targets.allow(directory, targets.SFTP, target["identity"], plan["fingerprint"], keep)


def current(directory, plan):
    auth = targets.grant(directory, targets.SFTP)
    return auth if auth and auth["owner"] == plan["identity"] else None


def _files(directory, auth):
    try:
        data = json.loads(backup_check._read(directory / LEDGER, 16384))
    except FileNotFoundError:
        return []
    except (OSError, ValueError, RecursionError):
        raise ValueError(INVALID) from None
    if not isinstance(data, dict):
        raise ValueError(INVALID)
    if data.get("grant") != auth["id"]:
        return []
    names = data.get("files")
    if (not isinstance(names, list) or len(names) > 91
            or not all(isinstance(x, str) and remote.REMOTE_ARCHIVE.fullmatch(x) for x in names)
            or len(names) != len(set(names))):
        raise ValueError(INVALID)
    return names


def _write(directory, auth, names):
    config.save(directory / LEDGER, dict(grant=auth["id"], files=names))
    upgrade._sync_dir(directory)


def info(directory, plan):
    auth = current(directory, plan)
    if not auth:
        return {"enabled": False}
    return {"enabled": True, "keep": auth["keep"], "managed": len(_files(directory, auth))}


def added(directory, auth, filename):
    names = _files(directory, auth)
    if not remote.REMOTE_ARCHIVE.fullmatch(filename) or len(names) >= 91 or filename in names:
        raise ValueError(INVALID)
    _write(directory, auth, [*names, filename])


def prune(directory, plan, identity, auth):
    """Retry a pending cleanup, but never scan a remote directory for victims."""
    names = _files(directory, auth)
    if len(names) <= auth["keep"]:
        return
    with tempfile.TemporaryDirectory(prefix="udr-backup-rotation-") as tmp:
        work = Path(tmp)
        cmd = remote._command(plan, identity, work)
        cd = "cd " + plan["directory"]
        rc, output = remote._batch(cmd, work, [cd, "ls -1"], max_output=remote.MAX_LISTING)
        if rc:
            raise ValueError(INVALID)
        present = set(output.decode("ascii", errors="replace").splitlines())
        names = [name for name in names if name in present]
        # Never delete a missing or unverified file. A lost acknowledgement
        # can leave a stale ledger entry which the listing resolves here.
        _write(directory, auth, names)
        if len(names) > auth["keep"]:
            name = names[0]
            limit = backup.MAX_ARCHIVE + 16384
            limited = ["prlimit", f"--fsize={limit}:{limit}", "--", *cmd]
            # Ensure at least the newest retained archive is still intact.
            for candidate in (names[-1], name):
                match = remote.REMOTE_ARCHIVE.fullmatch(candidate)
                if not match:
                    raise ValueError(INVALID)
                copy = work / candidate
                rc, _ = remote._batch(limited, work, [cd, f"get {candidate} {remote._sftp_quote(copy)}"])
                if rc or not copy.is_file() or upgrade._hash(copy) != match[1]:
                    raise ValueError(DAMAGED)
            if current(directory, plan) != auth:
                raise ValueError(INVALID)
            rc, _ = remote._batch(cmd, work, [cd, "rm " + name])
            if rc:
                raise ValueError("Не удалось выполнить ротацию SFTP. Проверьте права на VPS.")
            names.pop(0)
            _write(directory, auth, names)
        return len(names) > auth["keep"]
