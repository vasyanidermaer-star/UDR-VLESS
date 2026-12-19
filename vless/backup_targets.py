"""Local, opt-in grants for new scheduled archives only. No account secrets."""
import json
import re
import secrets

from . import backup_check, config, upgrade

SFTP = ".rotation-grant.json"
CHAT = ".telegram-grant.json"
INVALID = "Повреждены настройки доставки копий. Отключите её и настройте заново."
HEX = re.compile("[0-9a-f]{64}")


def _read(path):
    try:
        data = json.loads(backup_check._read(path, 1024))
    except FileNotFoundError:
        return None
    except (OSError, ValueError, RecursionError):
        raise ValueError(INVALID) from None
    if not isinstance(data, dict):
        raise ValueError(INVALID)
    return data


def grant(directory, kind):
    item = _read(directory / kind)
    if item is None:
        return None
    if (set(item) != {"id", "owner", "certificate", "keep"} or
            not all(isinstance(item[k], str) and HEX.fullmatch(item[k]) for k in ("id", "owner", "certificate"))
            or type(item["keep"]) is not int or not (1 <= item["keep"] <= 90 if kind == SFTP else item["keep"] == 0)):
        raise ValueError(INVALID)
    return item


def allow(directory, kind, owner, certificate, keep=0):
    data = dict(id=secrets.token_hex(32), owner=owner, certificate=certificate, keep=keep)
    config.save(directory / kind, data)
    upgrade._sync_dir(directory)


def revoke(directory, kind):
    try:
        (directory / kind).unlink()
    except FileNotFoundError:
        return
    upgrade._sync_dir(directory)


def reset(directory):
    revoke(directory, CHAT)
    revoke(directory, SFTP)


def marker(archive):
    return archive.with_name("." + archive.name + ".delivery")


def enroll(archive, certificate):
    # The scheduler still has its exclusive lock. Old archives, including
    # those with a later mtime, cannot be adopted when a new grant is issued.
    bindings = {}
    for kind in (SFTP, CHAT):
        grant_data = grant(archive.parent, kind)
        if grant_data and grant_data["certificate"] == certificate:
            bindings[kind] = grant_data["id"]
    if bindings:
        digest = backup_check.expected(archive)
        if not digest:
            raise ValueError(backup_check.MISSING)
        config.save(marker(archive), dict(bindings, sha256=digest))
        upgrade._sync_dir(archive.parent)


def selected(archive, kind, auth):
    if not auth or not archive.name.startswith("udr-" + auth["certificate"] + "-"):
        return None
    data = _read(marker(archive))
    if not data or data.get(kind) != auth["id"]:
        return None
    if not isinstance(data.get("sha256"), str) or not HEX.fullmatch(data["sha256"]):
        raise ValueError(INVALID)
    return data["sha256"]
