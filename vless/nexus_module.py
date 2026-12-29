"""Offline Ed25519-signed releases of the Nexus client, independent of the app.

Only a local root command can write to the module directory. The profile format
has no executable field. A bundle directory is never used as an execution path.
"""

import contextlib
import functools
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path

from . import config, core

ROOT = "nexus-module"
STATE = "selection.json"
LOCK = ".lock"
VERSION = "udr-nexus/1"
BUNDLED = "kit"
SLOTS = ("a", "b")
HASH = re.compile("[0-9a-f]{64}")
ERROR = "Модуль Nexus не прошёл проверку подписи, версии или целостности."
SIGNER = "Отпечаток ключа издателя Nexus не совпадает."
ROLLBACK = "Нет предыдущего модуля Nexus."
FILES = frozenset(("module.json", "module.sig", "publisher.der", "nexus-amd64", "nexus-arm64"))
DER = bytes.fromhex("302a300506032b6570032100")  # Ed25519 SubjectPublicKeyInfo
LIMIT = 16 * 1024**2


def require(value):
    if not value:
        raise ValueError(ERROR)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def manifest(arch, sequence, raw):
    require(arch in ("amd64", "arm64") and type(sequence) is int and 0 < sequence < 2**53)
    return (
        json.dumps(
            dict(abi=VERSION, arch=arch, sequence=sequence, sha256=digest(raw)),
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    ).encode("ascii")


def _directory(path, create=False):
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    s = path.lstat()
    require(
        stat.S_ISDIR(s.st_mode) and not path.is_symlink() and s.st_uid == os.geteuid() and not s.st_mode & 0o077
    )


def _read(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        info = os.fstat(f.fileno())
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
        raw = f.read(limit + 1)
        require(len(raw) == info.st_size)
        return raw


def _write(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def _sync(directory):
    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _selection(folder):
    default = dict(active=BUNDLED, previous=None, publisher="", highest=0)
    if not folder.exists() and not folder.is_symlink():
        return default
    _directory(folder)
    state = config.read_settings(folder / STATE, limit=1024, default=default, error=ERROR)
    require(
        set(state) == set(default)
        and state["active"] in (*SLOTS, BUNDLED)
        and state["previous"] in (*SLOTS, BUNDLED, None)
        and state["active"] != state["previous"]
        and type(state["highest"]) is int
        and 0 <= state["highest"] < 2**53
        and isinstance(state["publisher"], str)
        and (state == default or HASH.fullmatch(state["publisher"]))
    )
    return state


def _stamp(directory, arch):
    _directory(directory)
    out = []
    for name in ("module.json", "module.sig", "publisher.der", "nexus-" + arch):
        info = (directory / name).lstat()
        require(
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid()
            and info.st_nlink == 1
            and not info.st_mode & 0o077
        )
        out.append((info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size))
    return tuple(out)


@functools.lru_cache(maxsize=8)
def _verified(directory, arch, publisher, stamp):
    key = _read(directory / "publisher.der", 44)
    require(len(key) == 44 and key.startswith(DER))
    if not hmac.compare_digest(digest(key), publisher):
        raise ValueError(SIGNER)
    require(len(_read(directory / "module.sig", 64)) == 64)
    exe = directory / ("nexus-" + arch)
    raw = _read(exe, LIMIT)
    data = _read(directory / "module.json", 512)
    try:
        seq = json.loads(data)["sequence"]
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ValueError(ERROR) from None
    require(hmac.compare_digest(data, manifest(arch, seq, raw)))
    opts = dict(
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=8,
        env={"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": "/nonexistent"},
    )
    try:
        subprocess.run(
            [
                "/usr/bin/openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                "publisher.der",
                "-sigfile",
                "module.sig",
                "-in",
                "module.json",
            ],
            cwd=directory,
            check=True,
            stdout=subprocess.DEVNULL,
            **opts,
        )
        require(stamp == _stamp(directory, arch))
        require(subprocess.check_output([str(exe), "version"], **opts).strip() == VERSION.encode())
    except (OSError, subprocess.SubprocessError):
        raise ValueError(ERROR) from None
    require(stamp == _stamp(directory, arch))
    return seq


def _check(folder, slot, arch, publisher):
    require(slot in SLOTS and arch in ("amd64", "arm64"))
    path = folder / slot
    return _verified(path, arch, publisher, _stamp(path, arch))


def selected(base, arch):
    folder = Path(base) / ROOT
    state = _selection(folder)
    active = state["active"]
    if active == BUNDLED:
        return None
    try:
        _check(folder, active, arch, state["publisher"])
    except OSError:
        raise ValueError(ERROR) from None
    return folder / active / ("nexus-" + arch)


def summary(base, arch):
    folder = Path(base) / ROOT
    state = _selection(folder)
    seq = None
    if state["active"] != BUNDLED:
        seq = _check(folder, state["active"], arch, state["publisher"])
    return dict(
        abi=VERSION,
        source="kit" if seq is None else "signed",
        sequence=seq,
        rollback=state["previous"] is not None,
        arch=arch,
    )


@contextlib.contextmanager
def _edit(base):
    folder = base / ROOT
    _directory(folder, True)
    with core._lock(base / "install.lock", False), core._lock(folder / LOCK):
        yield folder, _selection(folder)


def install(base, source, arch, publisher):
    require(isinstance(publisher, str) and HASH.fullmatch(publisher))
    require(source.is_absolute() and source.is_dir() and not source.is_symlink())
    with _edit(base) as (folder, state):
        if state["publisher"] and not hmac.compare_digest(state["publisher"], publisher):
            raise ValueError(SIGNER)
        slot = "b" if state["active"] == "a" else "a"
        staging = folder / slot
        # All reads use constants. Verify inside the sealed directory before switching selection.
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            candidate = Path(tmp)
            for name, size in (
                ("module.json", 512),
                ("publisher.der", 44),
                ("module.sig", 64),
                ("nexus-" + arch, LIMIT),
            ):
                _write(candidate / name, _read(source / name, size), 0o700 if size == LIMIT else 0o600)
            seq = _verified(candidate, arch, publisher, _stamp(candidate, arch))
            require(seq > state["highest"])
            _directory(staging, True)
            for part in candidate.iterdir():
                os.replace(part, staging / part.name)
        _sync(staging)
        require(seq == _check(folder, slot, arch, publisher))
        config.save(folder / STATE, dict(active=slot, previous=state["active"], highest=seq, publisher=publisher))
        _sync(folder)
    return summary(base, arch)


def rollback(base, arch):
    with _edit(base) as (folder, state):
        old = state["previous"]
        if old is None:
            raise ValueError(ROLLBACK)
        if old != BUNDLED:
            _check(folder, old, arch, state["publisher"])
        else:
            from . import connection_engine

            require(connection_engine.bundled_nexus_ready(base))
        config.save(folder / STATE, dict(state, active=old, previous=None))
        _sync(folder)
    return summary(base, arch)
