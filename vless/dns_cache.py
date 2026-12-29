"""Request a cache clear from UniFi's main LAN resolver only."""
import os
import re
import signal
import stat
import time

from . import cloud_dns


UNAVAILABLE = "Не удалось безопасно определить основной DNS-сервер UniFi. Кэш не очищен."
FAILED = "Роутер не подтвердил команду очистки кэша DNS. Проверьте службу udr-vless."
WAIT = "Повторить очистку кэша DNS можно через несколько секунд."
_last = None


def _main_pid():
    path = cloud_dns.RUN / "dnsmasq-main.pid"
    # Never follow a link, block on a FIFO or accept an unbounded PID file.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_mode & 0o022 or not 1 <= info.st_size <= 12):
            raise ValueError(UNAVAILABLE)
        value = os.read(fd, 13)
        if not re.fullmatch(rb"[1-9][0-9]{0,8}\n?", value) or int(value) <= 1:
            raise ValueError(UNAVAILABLE)
        return int(value), info.st_uid
    finally:
        os.close(fd)


def _verify(pid, owner):
    # UniFi also runs a WAN instance and a DHCP helper. The latter can have
    # the exact same command line as the main resolver, but runs as root.
    instance = cloud_dns._process(pid)
    proc = cloud_dns.PROC / str(pid)
    args = (proc / "cmdline").read_bytes().split(b"\0")
    status = dict(row.split(":", 1) for row in (proc / "status").read_text().splitlines() if ":" in row)
    uid = int(status["Uid"].split()[1])
    if (uid == 0 or owner not in (0, uid) or not int(status["SigCgt"], 16) & 1
            or b"--pid-file=/run/dnsmasq-main.pid" not in args
            or b"--conf-file=/run/dnsmasq.dns.conf.d/main.conf" not in args):
        raise ValueError(UNAVAILABLE)
    return instance


def flush():
    """Called by the serialized, private profile control socket. No caller-supplied target."""
    global _last
    if _last is not None and time.monotonic() - _last < 5:
        raise ValueError(WAIT)
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise ValueError(UNAVAILABLE)
    try:
        pid, owner = _main_pid()
        fd = os.pidfd_open(pid)
        try:
            # A pidfd pins the recipient even if the numeric PID is reused.
            identity = _verify(pid, owner)
            if _main_pid() != (pid, owner) or _verify(pid, owner) != identity:
                raise ValueError(UNAVAILABLE)
            signal.pidfd_send_signal(fd, signal.SIGHUP)
            _last = time.monotonic()
        finally:
            os.close(fd)
    except (OSError, KeyError, IndexError, ValueError, OverflowError):
        raise ValueError(UNAVAILABLE) from None
    return {"signalled": True}
