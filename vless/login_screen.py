"""Opt-in root SSH dashboard. Only manage files whose contents match our own."""
import os
from pathlib import Path
import stat
import tempfile

from . import boot, core, package

FILE = "ssh-login.json"
PROFILE = Path("/etc/profile.d/udr-vless.sh")
HUSH = Path("/root/.hushlogin")
MODES = ("off", "summary", "dashboard")
MARK = b"UDR-VLESS optional quiet SSH login\n"
SCRIPT = b"""# UDR-VLESS optional interactive root SSH dashboard
case $- in
    *i*)
        if [ -n "${SSH_CONNECTION:-}" ] && [ -n "${SSH_TTY:-}" ] &&
           [ -z "${SSH_ORIGINAL_COMMAND:-}" ] && [ -z "${UDR_VLESS_SHOWN:-}" ] &&
           [ -t 0 ] && [ -t 1 ] && [ "$(id -u)" = 0 ] &&
           [ -x /data/udr-vless/udr-vless ] && [ -f /data/udr-vless/ssh-login.json ]; then
            export UDR_VLESS_SHOWN=1
            /data/udr-vless/udr-vless ssh-login show || :
        fi ;;
esac
"""
BAD = "Проверьте настройки экрана SSH."
CONFLICT = "Проверьте каталог /etc/profile.d и файл udr-vless.sh. Чужие файлы не изменены."


def settings(base):
    state = core._read(base, FILE)
    if state is None:
        return dict(mode="off", quiet=False)
    if (set(state) != {"mode", "quiet"} or state["mode"] not in MODES[1:] or type(state["quiet"]) is not bool):
        raise ValueError(BAD)
    return state


def _state(path, expected):
    if not boot.trusted(path.parent) or path.parent.resolve() != path.parent:
        return "unavailable"
    try:
        info = path.lstat()
        if (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and not info.st_mode & 0o022 and package.read(path, 4096) == expected):
            return "managed"
    except FileNotFoundError:
        return "missing"
    except (OSError, ValueError):
        pass
    return "foreign"


def _owned(path, expected, enabled):
    state = _state(path, expected)
    if enabled and state == "missing":
        fd, tmp = tempfile.mkstemp(prefix=".udr-login-", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(expected)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(tmp, path)
        finally:
            Path(tmp).unlink(missing_ok=True)
    if not enabled and state == "managed":
        path.unlink()


def _isolated(base, profile, hush):
    if base != Path("/data/udr-vless") and (profile == PROFILE or hush == HUSH):
        raise ValueError(BAD)


def status(base, profile=PROFILE, hush=HUSH):
    _isolated(base, profile, hush)
    return dict(**settings(base), profile=_state(profile, SCRIPT), hushlogin=_state(hush, MARK))


def _sync(state, profile, hush):
    enabled = state["mode"] != "off"
    if enabled and _state(profile, SCRIPT) in ("foreign", "unavailable"):
        raise ValueError(CONFLICT)
    if state["quiet"] and _state(hush, MARK) == "unavailable":
        raise ValueError(BAD)
    _owned(profile, SCRIPT, enabled)
    _owned(hush, MARK, enabled and state["quiet"])


def configure(mode, quiet, base, profile=PROFILE, hush=HUSH):
    _isolated(base, profile, hush)
    if mode not in MODES or type(quiet) is not bool or mode == "off" and quiet:
        raise ValueError(BAD)
    state = dict(mode=mode, quiet=quiet)
    with core._lock(base / ".config.lock"):
        old = settings(base)
        try:
            _sync(state, profile, hush)
            core._set(base, FILE, state if mode != "off" else None)
        except (ValueError, OSError):
            _sync(old, profile, hush)
            raise
    return status(base, profile, hush)


def restore(base, profile=PROFILE, hush=HUSH):
    _isolated(base, profile, hush)
    state = settings(base)
    if state["mode"] != "off":
        _sync(state, profile, hush)


def detach(base, profile=PROFILE, hush=HUSH):
    _isolated(base, profile, hush)
    if (base / FILE).exists():
        _sync(dict(mode="off", quiet=False), profile, hush)
