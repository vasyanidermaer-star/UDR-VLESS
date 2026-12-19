"""Small local operation journal. No URLs, IPs, user input, or command lines."""
import fcntl
import json
import os
import re
import stat
import time

from . import config

JOURNAL = "events.jsonl"
MAX_BYTES = 192 * 1024
ORIGINS = ("cli", "panel", "monitor", "api", "bot", "mqtt", "installer", "notify")
OPERATION = re.compile(r"[a-z][a-z0-9._-]{0,55}")
WEB = frozenset("""
login logout configure tuning display channels/swap routing routing/refresh dns vps/setup vps/manage
panel/network password
profiles/set profiles/share profiles/priority profiles/quality profiles/swap profiles/disable profiles/remove profiles/restart-pause
subscriptions/apply subscriptions/assign subscriptions/pair subscriptions/unfollow subscriptions/refresh subscriptions/set subscriptions/remove
transfer/export transfer/preview transfer/apply
history/export history/restore router/reboot services/apply routing/router-reconnect tools/start routing/check routing/compare traffic/settings routing/label routing/controller exporter
users/set users/remove totp/begin totp/finish totp/disable session/revoke session/policy session/revoke-all certificate port/check port/confirm port/cancel tokens/issue tokens/revoke profiles/restart mqtt/set mqtt/off
xray update wan-fallback forwarding-guard traffic-mode ipv6 chain security/unban notify/set notify/off notify/test notify/mute notify/bot notify/schedule mqtt/test
""".split())
KINDS = ("service", "install", "update", "audit", "event")


def _valid(item):
    return (isinstance(item, dict) and set(item) == {"time", "origin", "operation", "ok", "profile"}
            and type(item["time"]) is int and 0 <= item["time"] < 2**35
            and item["origin"] in ORIGINS and type(item["ok"]) is bool
            and isinstance(item["operation"], str) and OPERATION.fullmatch(item["operation"])
            and item["profile"] in ("primary", *tuple("12345678"), None))


def _open(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
        os.close(fd)
        raise ValueError("Небезопасный файл журнала.")
    return fd


def record(origin, operation, ok, profile=None, directory=config.BASE):
    item = dict(time=int(time.time()), origin=origin, operation=operation, ok=ok, profile=profile)
    if not _valid(item):
        return False
    try:
        # Keep audit failures from affecting an otherwise healthy data plane.
        with os.fdopen(_open(directory / ".events.lock", os.O_CREAT | os.O_WRONLY), "wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            path = directory / JOURNAL
            if path.exists() and path.lstat().st_size >= MAX_BYTES:
                os.replace(path, directory / (JOURNAL + ".1"))
            with os.fdopen(_open(path, os.O_CREAT | os.O_WRONLY | os.O_APPEND), "ab") as out:
                out.write(json.dumps(item, separators=(",", ":")).encode("ascii") + b"\n")
        if origin == "monitor" or operation in ("swap", "channels.swap", "profiles.swap", "reboot.request", "reboot.failed"):
            try:
                from . import notify
                if (directory / notify.FILE).is_file():
                    notify.on_event(item, directory)
            except (OSError, ValueError, TypeError, RecursionError, KeyError, AttributeError):
                pass
        return True
    except (OSError, ValueError):
        return False


def recent(limit=50, directory=config.BASE):
    config.integer(limit, 1, 200, "Число событий")
    result = []
    for path in (directory / JOURNAL, directory / (JOURNAL + ".1")):
        try:
            with os.fdopen(_open(path, os.O_RDONLY), "rb") as stream:
                lines = stream.read(MAX_BYTES + 1024).splitlines()
        except (OSError, ValueError):
            continue
        for line in reversed(lines):
            try:
                item = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if _valid(item):
                result.append(item)
                if len(result) == limit:
                    return result
    return result


def web_action(path):
    name = path.removeprefix("/api/")
    return name.replace("/", ".") if name in WEB else None


def cli_action(args):
    command = args.cmd
    if command == "ssh-login" and args.action in ("status", "show"):
        return None
    if command == "profiles" and args.action == "names":
        return None
    if command in ("run", "run-profile", "panel", "menu", "versions", "status", "selftest", "report", "metrics",
                   "domain", "trace", "bench", "bulk-check", "dashboard", "audit", "support", "events", "router",
                   "ping", "probe", "ip", "stats", "diagnose", "translate"):
        return None
    if command == "security" and args.action in (None, "status", "preview", "bans"):
        return None
    if command == "clients" and args.action == "active":
        return None
    if command == "failover-test" and not args.switch:
        return None
    if command == "vps" and args.action in ("protect", "key-only") and not args.confirm:
        return None
    if command == "mtu" and not args.test:
        return None
    if command == "subscriptions" and args.action in ("check", "compare"):
        return "subscriptions.assign" if getattr(args, "assign_best", False) else None
    if command in ("swap", "profiles") and getattr(args, "list", False):
        return None
    if command == "update" and args.action in ("check", "verify", "log"):
        return None
    if command == "xray" and args.action in ("version", "latest", "check"):
        return None
    if command == "certificate" and (args.mode == "status" or args.check):
        return None
    if command == "routing" and getattr(args, "router_pbr", None):
        return "routing.router-pbr"
    if command == "routing" and getattr(args, "router_confirm", None):
        return "routing.router-reconnect"
    if command in ("routing", "dns") and not (args.off or args.config):
        return None
    sub = [getattr(args, field, None) for field in ("action", "backup_action", "remote_action", "telegram_action", "schedule_action", "controller_action")]
    if "list" in sub or "status" in sub or "traffic" in sub:
        return None
    return ".".join([command, *(value for value in sub if isinstance(value, str))])
