"""Local control socket for panel operations that need the PBR service."""

import json
import os
import socket
from socketserver import StreamRequestHandler, UnixStreamServer
import stat
import struct
import time

from . import chain, config, pbr, priority, profiles, restart

SOCKET = "profiles.sock"
LIMIT = 32768
ACTIONS = {
    "set": {"id", "rail", "main", "backup", "existing"},
    "share": {"id", "rail", "shared", "existing"},
    "quality": {"id", "rail", "latency_limit_ms", "loss_limit_pct", *config.CHECK_BOUNDS},
    "priority": {"id", "rail", "role", "seconds"},
    "restart": {"id", "rail", "role"},
    "restart-pause": {"id", "rail", "role"},
    "swap": {"id", "rail", "current"},
    "assign": {"id", "rail", "current", "role", "target"},
    "disable": {"id", "rail"},
    "remove": {"id", "rail"},
}


def validate(action, fields):
    if not isinstance(action, str) or not isinstance(fields, dict):
        raise ValueError("Неверные параметры профиля.")
    if action == "traffic-mode":
        from . import traffic_mode
        return traffic_mode.validate(fields)
    if action == "backup":
        from . import backup_panel
        return backup_panel.validate(fields)
    if action == "ipv6":
        from . import ipv6
        return ipv6.validate(fields)
    if action == "wan-fallback":
        from . import wan
        return wan.validate(fields)
    if action == "forwarding-guard":
        from . import guard_policy
        return guard_policy.validate(fields)
    if action == "modules":
        from . import modules
        if fields:
            return modules.validate(fields)
        return
    if action == "services":
        from . import service_jobs
        return service_jobs.validate(fields)
    if action == "app-update":
        from . import app_jobs
        return app_jobs.validate(fields)
    if action == "router-reconnect":
        from . import router_reconnect
        return router_reconnect.validate(fields)
    if action in ("router-connections", "dns-flush") and not fields:
        return
    if action == "security-unban":
        from . import wan_guard
        return wan_guard.validate_unban(fields)
    if action in ("drift", "security", "journal", "active-clients", "router-preview", "ipv6-status", "router-reboot") and fields == {}:
        return
    if action == "xray":
        from . import core_jobs
        return core_jobs.validate(fields)
    if action == "quality":
        if not {"id", "rail"} < set(fields) <= ACTIONS[action]:
            raise ValueError("Укажите пороги качества профиля.")
    elif action == "priority" and "until_failure" in fields:
        if set(fields) != ACTIONS[action] | {"until_failure"}:
            raise ValueError("Проверьте параметры ручного выбора.")
    elif action == "share" and "only" in fields:
        if set(fields) != ACTIONS[action] | {"only"} or type(fields["only"]) is not bool:
            raise ValueError(profiles.INVALID_ONLY)
    elif action == "set" and "single" in fields:
        if set(fields) != ACTIONS[action] | {"single"} or type(fields["single"]) is not bool:
            raise ValueError("Проверьте режим профиля.")
    elif action == "set" and "same_ip" in fields:
        if set(fields) != ACTIONS[action] | {"same_ip"} or fields["same_ip"] is not True:
            raise ValueError("Проверьте режим профиля.")
    elif set(fields) != ACTIONS.get(action):
        raise ValueError("Неверные параметры профиля.")
    allowed = (*profiles.IDS, "primary") if action in ("priority", "restart", "restart-pause", "swap", "assign") else profiles.IDS
    if fields["id"] not in allowed:
        raise ValueError("Выберите ID профиля от 1 до 8.")
    if not isinstance(fields["rail"], str) or not pbr.RAIL.fullmatch(fields["rail"]):
        raise ValueError("Выберите профиль UniFi вида wgcltN.")
    if action == "set":
        if type(fields["existing"]) is not bool:
            raise ValueError("Обновите список профилей.")
        if any(not isinstance(fields[key], str) or len(fields[key]) > 8192 for key in config.ROLES):
            raise ValueError("Проверьте длину ссылок VLESS.")
        if not fields["existing"] and not all(fields[key].strip() for key in config.base_roles(fields)):
            raise ValueError("Вставьте ссылки для всех выбранных каналов VLESS.")
        if fields.get("single") and fields["backup"]:
            raise ValueError("Резервный канал в одиночном режиме не используется.")
    elif action == "share":
        if type(fields["existing"]) is not bool:
            raise ValueError("Обновите список профилей.")
        chain.shared_names(fields["shared"])
    elif action == "quality":
        config.latency_limit(fields)
        config.loss_limit(fields)
        config.checks(fields, partial=True)
    elif action == "priority":
        priority.validate(fields["role"], fields["seconds"], fields.get("until_failure", False))
    elif action in ("swap", "assign"):
        if action == "assign" and (fields["role"] not in chain.ROLES or fields["target"] not in chain.ROLES
                                   or fields["role"] == fields["target"]):
            raise ValueError("Выберите другую роль канала.")
        if not isinstance(fields["current"], str) or not chain.HASH.fullmatch(fields["current"]):
            raise ValueError("Обновите список каналов.")
    elif action in ("restart", "restart-pause") and fields["role"] not in chain.ROLES:
        raise ValueError("Выберите канал.")


def _apply(action, fields):
    validate(action, fields)
    if action == "traffic-mode":
        raise ValueError("Переключение доступно только на основном контроллере.")
    if action == "backup":
        from . import backup_panel
        try:
            return backup_panel.apply(fields, config.BASE, config.RUN)
        except (OSError, RuntimeError):
            raise ValueError("Проверьте резервные копии, свободное место и права по SSH.") from None
    if action in ("ipv6", "ipv6-status"):
        from . import ipv6
        if action == "ipv6":
            ipv6.configure(fields, config.BASE)
        return ipv6.inspect(config.BASE, config.RUN)
    if action == "wan-fallback":
        from . import wan
        return wan.configure(fields, config.BASE)
    if action == "forwarding-guard":
        from . import guard_policy
        return guard_policy.configure(fields, config.BASE)
    if action == "app-update":
        from . import app_jobs
        return app_jobs.launch(fields)
    if action == "router-reboot":
        from . import reboot
        return reboot.schedule("panel", config.BASE)
    if action == "dns-flush":
        from . import dns_cache
        return dns_cache.flush()
    if action in ("router-connections", "router-reconnect"):
        from . import router_reconnect
        return router_reconnect.run(config.BASE, config.RUN, fields=fields or None)
    if action == "router-preview":
        from . import router_policy
        return router_policy.preview(config.BASE, config.RUN)
    if action == "security-unban":
        from . import wan_guard
        try:
            return wan_guard.unban(config.BASE, fields=fields)
        except (OSError, RuntimeError):
            raise ValueError("Не удалось снять блокировку WAN. Проверьте её по SSH.") from None
    if action == "active-clients":
        from . import active_clients
        return active_clients.snapshot()
    if action == "journal":
        from . import support
        return support.cached("journal")
    if action == "security":
        from . import security, wan_guard
        return dict(security.cached(), protection=wan_guard.summary(config.BASE, config.RUN))
    if action == "modules":
        from . import modules
        return modules.change(fields, config.BASE) if fields else modules.view(config.BASE)
    if action in ("drift", "services"):
        from . import service_jobs
        return service_jobs.view() if action == "drift" else service_jobs.launch(fields)
    if action == "xray":
        from . import core_jobs
        return core_jobs.launch(fields)
    slot, rail = fields["id"], fields["rail"]
    if action == "set":
        profiles.set_profile(slot, pbr.detect(rail), fields["main"], fields["backup"],
                             existing=fields["existing"], **{k: True for k in ("single", "same_ip") if fields.get(k)})
    elif action == "share":
        profiles.set_shared(slot, pbr.detect(rail), fields["shared"], existing=fields["existing"],
                            only=fields.get("only"))
    elif action == "quality":
        profiles.set_quality(slot, fields.get("latency_limit_ms"), fields.get("loss_limit_pct"), rail=rail,
                             **{k: fields[k] for k in config.CHECK_BOUNDS if k in fields})
    elif action == "priority":
        priority.set_priority(slot, rail, fields["role"], fields["seconds"],
                              **({"until_failure": True} if fields.get("until_failure") else {}))
    elif action in ("restart", "restart-pause"):
        restart.request(slot, rail, fields["role"], config.BASE, config.RUN, allow_pause=action == "restart-pause")
    elif action == "assign":
        from . import roles
        roles.swap(slot, fields["current"], config.BASE, config.RUN,
                   assignment=(fields["role"], fields["target"]), rail=rail)
    elif action == "swap":
        if slot == "primary":
            config.swap_roles(rail=rail, expected=fields["current"])
        else:
            profiles.swap_roles(slot, rail=rail, expected=fields["current"])
    else:
        methods = {"disable": profiles.disable, "remove": profiles.remove}
        methods[action](slot, rail=rail)


def _line(data):
    return json.dumps(data, ensure_ascii=False).encode("utf-8") + b"\n"


def _read(stream):
    data = stream.readline(LIMIT + 1)
    if not data or len(data) > LIMIT or not data.endswith(b"\n"):
        raise ValueError("Неверный размер команды профиля.")
    return json.loads(data)


def request(action, fields, runtime=config.RUN, timeout=75):
    validate(action, fields)
    data = _line({"action": action, "fields": fields, "created": time.monotonic()})
    if len(data) > LIMIT:
        raise ValueError("Ссылки VLESS слишком длинные.")
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(timeout)
            sock.connect(str(runtime / SOCKET))
            sock.sendall(data)
            with sock.makefile("rb") as stream:
                reply = _read(stream)
                if (action == "backup" and fields.get("action") == "download"
                        and isinstance(reply, dict) and reply.get("ok") is True):
                    from . import backup
                    import hashlib
                    count = config.integer(reply.get("bytes"), 1, backup.MAX_ARCHIVE + 16384, "CMS")
                    payload = stream.read(count)
                    if (len(payload) != count or not backup.download_type(payload)
                            or hashlib.sha256(payload).hexdigest() != reply.get("sha256")):
                        raise ValueError("CMS")
                    return payload
    except (OSError, ValueError, RecursionError):
        raise ConnectionError("Контроллер не подтвердил операцию. Перечитайте список профилей.") from None
    if isinstance(reply, dict) and isinstance(reply.get("error"), str):
        raise ValueError(reply["error"])
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise ConnectionError("Контроллер не подтвердил операцию. Перечитайте список профилей.")
    return reply.get("result")


class _Handler(StreamRequestHandler):
    timeout = 2

    def handle(self):
        peer = struct.Struct("3i")
        _, uid, _ = peer.unpack(self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, peer.size))
        if uid != os.geteuid():
            return
        try:
            job = _read(self.rfile)
            if not isinstance(job, dict) or set(job) != {"action", "fields", "created"}:
                raise ValueError("Неверная команда профиля.")
            if not config.request_current(job["created"], time.monotonic(), 5):
                raise ValueError("Команда устарела. Обновите список и повторите.")
            control = getattr(self.server, "traffic", None)
            if job["action"] == "traffic-mode" and control is not None:
                result = control.request(job["fields"])
            elif control is not None and control.plan is not None:
                from . import traffic_mode
                raise ValueError(traffic_mode.PAUSED)
            else:
                result = _apply(job["action"], job["fields"])
            if (job["action"] == "backup" and job["fields"].get("action") == "download"
                    and isinstance(result, bytes)):
                import hashlib
                self.connection.settimeout(30)
                self.wfile.write(_line(dict(ok=True, bytes=len(result), sha256=hashlib.sha256(result).hexdigest())))
                self.wfile.write(result)
                return
            reply = {"ok": True}
            if result is not None:
                reply["result"] = result
        except BlockingIOError:
            reply = {"error": "Профиль ещё останавливается. Обновите список и повторите."}
        except json.JSONDecodeError:
            reply = {"error": "Неверная команда профиля."}
        except ValueError as exc:
            reply = {"error": str(exc)}
        except (OSError, RuntimeError, TypeError, RecursionError) as exc:
            from . import storage
            reply = {"error": storage.message(exc) or "Сетевые проверки профиля не прошли. Проверьте правило PBR в UniFi."}
        try:
            self.wfile.write(_line(reply))
        except OSError:
            pass


def serve(stop, runtime=config.RUN, control=None):
    serve_local(stop, runtime, SOCKET, _Handler, control=control)


def serve_local(stop, runtime, filename, handler, *, control=None):
    """Single-consumer private socket. Never replace a foreign file or live server."""
    path = runtime / filename
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        pass
    else:
        if not stat.S_ISSOCK(mode):
            raise ValueError("Некорректный путь сокета профилей.")
        with socket.socket(socket.AF_UNIX) as probe:
            probe.settimeout(.2)
            try:
                probe.connect(str(path))
            except ConnectionRefusedError:
                path.unlink()
            else:
                return
    with UnixStreamServer(str(path), handler) as server:
        server.traffic = control
        try:
            path.chmod(0o600)
            server.timeout = .2
            while not stop.is_set():
                server.handle_request()
        finally:
            path.unlink(missing_ok=True)
