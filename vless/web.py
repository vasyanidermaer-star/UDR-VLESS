"""Небольшая локальная HTTPS-панель для управления туннелями UDR-VLESS."""

import hmac
import json
import os
import secrets
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from . import display, path_tools, rest_compat, rest_jobs, system_info, traffic_mode, update_log, web_network

from . import panel_port, transfer, chain, vps, config, diagnostics, bench, tool_control, routecheck, routing, subscriptions, metrics, pbr, profiles, profile_control, versions, clients, events, accounting, access, certificates, integrations, mqtt, reports, notify, bot

_ASSETS = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
           "/en": ("index.html", "text/html"), "/app-en.js": ("app.js", "text/javascript"),
           "/theme.js": ("theme.js", "text/javascript"),
           "/portable.js": ("portable.js", "text/javascript"),
           "/totp.js": ("totp.js", "text/javascript"),
           "/link_editor.js": ("link_editor.js", "text/javascript"),
           "/connections.js": ("connections.js", "text/javascript"),
           "/tunnels.js": ("tunnels.js", "text/javascript"),
           "/routes.js": ("routes.js", "text/javascript"),
           "/app.css": ("app.css", "text/css"), "/icon.svg": ("icon.svg", "image/svg+xml")}
_HISTORY = {"/channels/history": (1, False), **{
    f"/channels/history/{days}{suffix}": (days, bool(suffix))
    for days in (1, 7, 30) for suffix in ("", ".csv")}}
_COOKIE = "__Host-udr-vless"


_local = web_network.local
_digest = access.digest
_Auth = access.Auth


def set_password(directory, password, *, expected=None):
    """Смена пароля атомарно отзывает прежние сеансы, даже без перезапуска."""
    access.valid_password(password)
    salt = secrets.token_bytes(16)
    record = salt + _digest(password, salt)
    fd, name = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
        target = Path(directory) / "web.auth"
        if expected is not None or target.exists():
            with access._lock(Path(directory)):
                if expected is not None and access.identities(Path(directory))["admin"] != expected:
                    raise ValueError("Пользователь изменился. Войдите заново.")
                os.replace(name, target)
        else:
            os.replace(name, target)
    finally:
        Path(name).unlink(missing_ok=True)


def verify_password(directory, password):
    """Read-only CLI password check; do not alter login rate limiting."""
    if not isinstance(password, str) or len(password) > 256:
        return False
    try:
        record = (Path(directory) / "web.auth").read_bytes()
    except OSError:
        raise ValueError("Не удалось прочитать web.auth. Задайте пароль командой passwd.") from None
    if len(record) != 48:
        raise ValueError("Повреждён web.auth. Задайте пароль командой passwd.")
    return hmac.compare_digest(_digest(password, record[:16]), record[16:])


def _public(data):
    # Не выдавать ссылки, UUID и ключи, даже если status() в будущем станет их возвращать.
    result = {k: data.get(k) for k in ("active", "running", "rail", "wan", *config.CHECK_BOUNDS, "preferred", "following", "emergency_wan", "kill_switch", "single", "same_ip",
                                      "latency_limit_ms", "loss_limit_pct", "temporary_priority", "telemetry", "history", "dns", "dns_status",
                                      "routing", "routing_status")}
    # A panel-only update can read a status last written by a pre-95 agent.
    # Translate only its fixed notice, never names, policy fields or targets.
    live = result.get("routing_status")
    legacy = "Нет готовых списков: пока всё выбранное PBR через VLESS."
    if isinstance(live, dict) and isinstance(live.get("warning"), str) and live["warning"].startswith(legacy):
        notice = "Списки ещё не готовы. Весь трафик выбранного PBR пока идёт через туннель."
        result["routing_status"] = dict(live, warning=notice + live["warning"][len(legacy):])
    if type(data.get("custom_target_count")) is int and 1 <= data["custom_target_count"] <= 3:
        result["custom_target_count"] = data["custom_target_count"]
    if data.get("native_mode") in ("ipv4", "ipv6", "both"):
        result["native_mode"] = data["native_mode"]
    mode = data.get("traffic_mode")
    if isinstance(mode, dict) and mode.get("phase") in ("pausing", "direct", "resuming", "failed", "expired"):
        result["traffic_mode"] = dict(phase=mode["phase"], cloud_pending=mode.get("cloud_pending") is True)
        if type(mode.get("count")) is int and 1 <= mode["count"] <= len(chain.SLOTS):
            result["traffic_mode"]["count"] = mode["count"]
    if isinstance(data.get("tun_devices"), dict):
        result["tun_devices"] = {k: v for k, v in data["tun_devices"].items()
                                 if k in chain.ROLES and chain.primary(v)}
    if data.get("route_only"):
        result["route_only"] = [key for key in chain.ROLES[1:] if key in data["route_only"]]
    for role in chain.ROLES:
        if role in chain.EXTRAS and role not in data:
            continue
        item = data.get(role) or {}
        result[role] = {k: item.get(k) for k in ("host", "port", "type", "security", "ok", "ms", "mtu", "mtu_actual", "quality")}
    return result


def _target(row):
    """Expose just enough state for the overview and its channel buttons."""
    result = {k: row[k] for k in ("enabled", "active", "active_ok", "roles", "rail",
                                  "emergency_wan", "kill_switch", "native_mode", "latency_ms",
                                  "temporary_priority", "shared") if k in row}
    quality = row.get("quality")
    if isinstance(quality, dict):
        pending = {key: {"source": sample["source"]} for key, sample in quality.items()
                   if key in chain.ROLES and isinstance(sample, dict) and sample.get("source") in ("queued", "starting")}
        if pending:
            result["quality"] = pending
    return result


class _Handler(BaseHTTPRequestHandler):
    server_version = "UDR-VLESS"
    sys_version = ""
    timeout = 12
    # One controller mailbox per router. Do not share the two SSH scan slots.
    route_slot = threading.Lock()

    def log_message(self, *args):
        pass  # URL или текст ошибки не должны передаваться в журналы.

    def reply(self, code, data, ctype="application/json", cookie=None, etag=None):
        action = getattr(self, "event", None)
        if action and code != 429:
            events.record("panel", action, 200 <= code < 300, getattr(self, "event_profile", None), self.server.directory)
            self.event = None
        if not isinstance(data, bytes):
            if (self.headers.get("X-UDR-Language") == "en" and self.path.startswith("/api/")
                    and not self.path.startswith("/api/v1/")):
                from . import localization
                data = localization.response(data)
            data = json.dumps(data, ensure_ascii=False).encode()
        return code, data, ctype, cookie, etag

    def send_reply(self, code, data, ctype, cookie, etag):
        # Finish the handler (including its finally blocks) before sending
        # any response bytes. An immediate follow-up may need the same lock.
        self.send_response(code)
        binary = ctype in ("application/pkcs7-mime", "application/octet-stream")
        self.send_header("Content-Type", ctype if binary else ctype + "; charset=utf-8")
        if ctype == "application/pkcs7-mime":
            self.send_header("Content-Disposition", 'attachment; filename="udr-vless.cms"')
        elif ctype == "application/octet-stream" and self.path == "/api/backup":
            self.send_header("Content-Disposition", 'attachment; filename="udr-vless.udrbak"')
        elif ctype == "text/csv":
            self.send_header("Content-Disposition", 'attachment; filename="udr-vless-channels.csv"')
        elif ctype == "text/plain" and self.path == "/api/update/log":
            self.send_header("Content-Disposition", 'attachment; filename="udr-vless-update.txt"')
        elif ctype == "text/plain" and self.path.partition("?")[0] == "/api/report/file":
            self.send_header("Content-Disposition", 'attachment; filename="udr-vless-report.txt"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if code == 429:
            self.send_header("Retry-After", "900" if getattr(self, "event", None) == "login" else "60")
        if etag is not None:
            self.send_header("ETag", etag)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'; object-src 'none'; form-action 'none'")
        if cookie is not None:
            self.send_header("Set-Cookie", f"{_COOKIE}={cookie}; Path=/; Secure; HttpOnly; "
                             f"SameSite=Strict; Max-Age={60 * self.server.auth.settings['lifetime_minutes'] if cookie else 0}")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def body(self, limit=None):
        lengths = self.headers.get_all("Content-Length", [])
        if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
            raise ValueError
        length = int(lengths[0])
        if (self.headers.get_content_type() != "application/json" or "Transfer-Encoding" in self.headers
                or length <= 0):
            raise ValueError
        # A full normalized routing form may exceed 32 KiB, including JSON escaping.
        if length > (limit or (131072 if self.path == "/api/routing" else 32768)):
            raise OverflowError
        encoded = self.rfile.read(length)
        if len(encoded) != length:
            raise ValueError
        obj = json.loads(encoded.decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError
        return obj

    def dispatch(self):
        self.send_reply(*self._dispatch())

    def _dispatch(self):
        self.event = self.event_profile = None
        server, ip = self.server, self.client_address[0]
        post = self.command == "POST"
        if not server.auth.rate(ip, post):
            self.close_connection = True
            return self.reply(429, {"error": "Слишком много запросов. Повторите через минуту."})
        try:
            data = self.body() if post and self.path not in transfer.PATHS and self.path not in (
                "/api/connections/preview", "/api/tunnels/preview") else {}
        except OverflowError:
            return self.reply(413, {"error": "Запрос слишком большой. Сократите объём данных."})
        except (ValueError, RecursionError):
            return self.reply(400, {"error": "Неверный запрос."})
        authorities = self.headers.get_all("Host", [])
        policy = server.network_policy
        if (not server.current_listener(self.connection)
                or not web_network.allows(policy, ip) or len(authorities) != 1
                or not server.accepts_host(self.connection, authorities[0], policy)):
            return self.reply(421, {"error": "Используйте настроенный адрес панели."})
        machine = self.path.startswith("/api/v1/") or ("Authorization" in self.headers and rest_compat.handles(self.path))
        if post and (not machine or "Origin" in self.headers) and self.headers.get_all("Origin") != ["https://" + authorities[0]]:
            return self.reply(403, {"error": "Неверный источник запроса."})
        if not post and self.path in _ASSETS:
            filename, mime = _ASSETS[self.path]
            if self.path in ("/en", "/app-en.js"):
                from . import localization
                return self.reply(200, localization.english(filename), mime)
            return self.reply(200, (Path(__file__).parent / "static" / filename).read_bytes(), mime)
        try:
            if machine:
                return self.machine_request(post, data)
            if not post and self.path in ("/metrics", "/api/metrics"):
                headers = self.headers.get_all("Authorization", ())
                if not metrics.authorized(headers, server.directory) and not integrations.scope(headers, server.directory):
                    return self.reply(401, {"error": "Требуется токен метрик."})
                snapshot = metrics.snapshot(server.directory)
                if self.path == "/metrics":
                    return self.reply(200, metrics.prometheus(snapshot).encode("utf-8"),
                                      "text/plain; version=0.0.4")
                return self.reply(200, snapshot)
            if post and self.path == "/api/login":
                self.event = "login"
                with server.auth.lock:
                    if not server.current_listener(self.connection):
                        return self.reply(421, {"error": "Используйте настроенный адрес панели."})
                    code, token = server.auth.login(ip, data.get("user"), data.get("password"), data.get("code"))
                if code == 429:
                    return self.reply(429, {"error": "Слишком много попыток. Повторите через 15 минут."})
                if not token:
                    return self.reply(401, {"error": "Проверьте имя пользователя, пароль и код TOTP."})
                return self.reply(200, {}, cookie=token)
            token = next((part.strip().split("=", 1)[1] for part in self.headers.get("Cookie", "").split(";")
                          if part.strip().startswith(_COOKIE + "=")), "")
            identity = server.auth.get(ip, token)
            if not identity:
                return self.reply(401, {"error": "Войдите в панель."})
            csrf, role = identity["csrf"], identity["role"]
            if not access.permitted(role, post, self.path):
                return self.reply(403, {"error": "Для этой операции нужен другой уровень доступа."})
            if not post and self.path == "/api/connections":
                from . import connection_api
                return self.reply(*connection_api.request("status", {}, server.directory, csrf, None))
            if not post and self.path == "/api/tunnels":
                from . import tunnel_api
                return self.reply(*tunnel_api.request("status", {}, server.directory, csrf, None))
            if not post and self.path == "/api/backup":
                try:
                    return self.reply(200, profile_control.request("backup", {"action": "status"}, timeout=10))
                except (ValueError, ConnectionError):
                    return self.reply(503, {"error": "Не удалось получить состояние резервных копий."})
            if not post and self.path == "/api/status":
                original_status = server.status()
                status = _public(original_status)
                status["panel_version"] = system_info.RUNNING
                if role == "admin" and original_status.get("connection_group"):
                    status["connection_group"] = original_status["connection_group"]
                status["display"] = display.public(server.directory)
                if role == "admin":
                    status["channel_catalog"] = chain.catalog(server.directory)
                    # Keep the recovery guide usable if the controller is down.
                    # Never use the incoming Host header for SSH commands.
                    bind = getattr(server, "bind", None)
                    if isinstance(bind, str) and not bind.startswith("127."):
                        try:
                            if web_network.local(bind):
                                status["panel_ipv4"] = bind
                        except ValueError:
                            pass  # The optional SSH hint must not prevent a status refresh.
                else:
                    for key in ("dns", "routing", "dns_status", "routing_status"):
                        status.pop(key, None)
                    for key in chain.ROLES:
                        if key in status:
                            status[key].update(host=None, port=None)
                return self.reply(200, dict(status, csrf=csrf, user=identity["user"], role=role),
                                  etag=config.policy_etag(status) if role == "admin" else None)
            if not post and self.path[4:] in _HISTORY:
                return self.channel_report(*_HISTORY[self.path[4:]])
            if not post and self.path in ("/api/report/1", "/api/report/7", "/api/report/30"):
                summary = reports.report(int(self.path.rsplit("/", 1)[1]), server.directory)
                return self.reply(200, dict(summary, processes=reports.processes()))
            if not post and self.path == "/api/chain":
                return self.reply(200, {"profiles": chain.listing(server.directory)})
            if not post and self.path == "/api/ipv6":
                try:
                    return self.reply(200, profile_control.request("ipv6-status", {}, timeout=15))
                except (OSError, ValueError):
                    return self.reply(503, {"error": "Проверьте IPv6 в консоли UDR."})
            if not post and self.path == "/api/wan-fallback":
                from . import wan
                return self.reply(200, {"profiles": wan.listing(server.directory)})
            if not post and self.path == "/api/traffic-mode":
                return self.traffic_action(None, ip, identity["user"])
            if not post and self.path == "/api/security":
                try:
                    return self.reply(200, profile_control.request("security", {}, timeout=12))
                except (ValueError, OSError):
                    return self.reply(503, {"error": "Контроллер недоступен. Выполните udr-vless security по SSH."})
            if not post and self.path == "/api/drift":
                try:
                    result = profile_control.request("drift", {}, timeout=10)
                    if not result:
                        raise ValueError
                    return self.reply(200, result)
                except (ValueError, OSError):
                    return self.reply(503, {"error": "Контроллер недоступен. Выполните udr-vless drift по SSH."})
            if not post and self.path in ("/api/system", "/api/update/log"):
                try:
                    if self.path == "/api/system":
                        return self.reply(200, system_info.summary(server.directory))
                    return self.reply(200, update_log.text(server.directory).encode("utf-8"), "text/plain")
                except (ValueError, RuntimeError, OSError):
                    return self.reply(409, {"error": "Проверьте udr-vless update status по SSH."})
            if not post and self.path in ("/api/xray", "/api/update"):
                from . import core_jobs, app_jobs
                jobs = core_jobs if self.path == "/api/xray" else app_jobs
                try:
                    return self.reply(200, jobs.status(server.directory))
                except (ValueError, RuntimeError, OSError):
                    command = "xray" if jobs is core_jobs else "update"
                    return self.reply(409, {"error": "Проверьте udr-vless " + command + " status по SSH."})
            if not post and self.path == "/api/notify":
                return self.reply(200, dict(notify.status(server.directory), bot=bot.public(server.directory)))
            if not post and self.path == "/api/mqtt":
                return self.reply(200, mqtt.public(server.directory))
            if not post and self.path == "/api/exporter":
                from . import exporter
                return self.reply(200, exporter.panel(server.directory))
            if not post and self.path == "/api/access":
                view = server.auth.access(token)
                if role == "admin":
                    with server.auth.lock:
                        view["port"] = server.server_port
                        view["network"] = web_network.view(server, ip)
                        view["certificate"] = server.certificate
                        view["certificate_status"] = dict(state=server.certificate_state, expires=server.tls.udr_expires,
                                                          selected=server.certificate_target)
                    view["tokens"] = integrations.listing(server.directory)
                return self.reply(200, view)
            if role != "admin" and self.path in ("/api/vps/job", "/api/tools/job"):
                return self.reply(200, {"running": False})
            if not post and self.path == "/api/vps":
                from . import fleet
                return self.reply(200, fleet.listing(server.directory))
            if not post and self.path == "/api/vps/job":
                return self.reply(200, server.job.copy())
            if not post and self.path == "/api/routing/router-reconnect":
                try:
                    return self.reply(200, profile_control.request("router-connections", {}, timeout=10))
                except (OSError, ValueError):
                    return self.reply(503, {"error": "Проверьте старые соединения по SSH командой routing --router-reconnect."})
            if not post and self.path == "/api/routing/router-preview":
                try:
                    return self.reply(200, profile_control.request("router-preview", {}, timeout=15))
                except (OSError, ValueError):
                    return self.reply(503, {"error": "Не удалось проверить назначения. Проверьте routing --router-preview по SSH."})
            if not post and self.path == "/api/clients/active":
                from . import active_clients
                try:
                    snapshot = profile_control.request("active-clients", {}, timeout=8)
                    return self.reply(200, active_clients.report(snapshot, server.directory))
                except (ValueError, RuntimeError, OSError):
                    return self.reply(503, {"error": "Снимок недоступен. Повторите проверку или выполните udr-vless clients active по SSH."})
            if not post and self.path == "/api/routing/devices":
                return self.reply(200, clients.snapshot(routecheck.devices(), directory=server.directory))
            if not post and self.path == "/api/routing/controller":
                from . import controller
                return self.reply(200, controller.control({"operation": "status"}, server.directory))
            if not post and self.path == "/api/routing/vpn-subnets":
                return self.reply(200, {"subnets": routing.discover_vpn_subnets(server.directory)})
            if not post and self.path in ("/api/traffic/1", "/api/traffic/7", "/api/traffic/30"):
                return self.reply(200, accounting.report(int(self.path.rsplit("/", 1)[1]), server.directory))
            if not post and self.path == "/api/support":
                try:
                    return self.reply(200, server.network("support", {}))
                except (ValueError, OSError):
                    return self.reply(503, {"error": "Отчёт недоступен. Выполните udr-vless support по SSH."})
            if not post and self.path == "/api/logs":
                from . import support
                try:
                    journal = profile_control.request("journal", {}, timeout=6)
                except (ValueError, OSError):
                    journal = dict(available=False, events=[])
                return self.reply(200, support.feed(server.directory, journal))
            if not post and self.path == "/api/events":
                return self.reply(200, {"events": events.recent(100, server.directory)})
            if not post and self.path == "/api/history":
                return self.reply(200, versions.catalog(server.directory))
            if not post and self.path == "/api/subscriptions":
                from . import subscription_tools
                targets = subscription_tools.targets(server.directory)
                view = {"sources": subscriptions.list_nodes(directory=server.directory)}
                if targets:
                    view["targets"] = targets
                return self.reply(200, view)
            if not post and self.path == "/api/display":
                return self.reply(200, display.view(server.directory))
            if not post and self.path == "/api/profiles":
                current = profiles.status(server.directory)
                if role != "admin":
                    return self.reply(200, {"profiles": current, "rails": []})
                primary_rail = config.read(server.directory / "config.json", {}).get("rail")
                used = {row["rail"] for row in current.values()} | {primary_rail}
                return self.reply(200, {"profiles": current, "rails": [rail for rail in pbr.rails() if rail not in used]})
            if not post and self.path == "/api/tools/job":
                targets = {slot: _target(row) for slot, row in profiles.status(server.directory).items()
                           if row["enabled"]}
                job = dict(server.tool_job, targets=targets)
                ready = server.switch_ready
                if (job.get("kind") == "switch-check" and job.get("ok") and ready
                        and ready["csrf"] == csrf and ready["profile"] == job["profile"]
                        and 0 <= time.monotonic() - ready["time"] < 120):
                    job["confirmation"] = ready["nonce"]
                return self.reply(200, job)
            if post and not hmac.compare_digest(self.headers.get("X-CSRF", "").encode(), csrf.encode()):
                return self.reply(403, {"error": "Обновите страницу и повторите попытку."})
            if post:
                self.event = events.web_action(self.path)
                if self.path == "/api/traffic-mode":
                    return self.traffic_action(data, ip, identity["user"])
                if (self.path not in ("/api/logout", "/api/session/touch", "/api/session/revoke",
                                      "/api/session/revoke-all", "/api/password", "/api/totp/begin",
                                      "/api/totp/finish", "/api/totp/disable") and traffic_mode.paused()):
                    return self.reply(409, {"error": traffic_mode.PAUSED})
                if self.path in transfer.PATHS:
                    return self.transfer_action(csrf, identity["user"])
                if self.path.startswith("/api/tunnels/"):
                    from . import tunnel_api
                    action = self.path.removeprefix("/api/tunnels/")
                    if action == "preview":
                        try:
                            data = self.body(3*1024*1024)
                        except (ValueError, OverflowError, RecursionError):
                            return self.reply(400, {"error": "Проверьте размер и формат архива."})
                    def check_password(secret):
                        code, _ = server.auth.login(ip, identity["user"], secret, check_only=True)
                        return code == 200 and server.auth.get(ip, token) == identity
                    locked = action in ("apply", "probe", "plan", "remove", "rename", "save")
                    if locked and not server.updating.acquire(blocking=False):
                        return self.reply(409, {"error": "Настройки уже применяются."})
                    try:
                        return self.reply(*tunnel_api.request(action, data, server.directory, csrf, check_password,
                                                              network=server.network, verify=server.verify_nexus))
                    finally:
                        if locked:
                            server.updating.release()
                if self.path.startswith("/api/connections/"):
                    from . import connection_api
                    if self.path == "/api/connections/preview":
                        try:
                            data = self.body(3*1024*1024)
                        except (ValueError, OverflowError, RecursionError):
                            return self.reply(400, {"error": "Проверьте размер и формат архива."})
                    def reauth(secret):
                        code, _ = server.auth.login(ip, identity["user"], secret, check_only=True)
                        return code == 200 and server.auth.get(ip, token) == identity
                    return self.reply(*connection_api.request(self.path.removeprefix("/api/connections/"),
                                                              data, server.directory, csrf, reauth))
                slot = data.get("id") if self.path.startswith("/api/profiles/") else data.get("profile")
                if slot in bot.SLOTS:
                    self.event_profile = slot
            if post and self.path == "/api/routing/router-reconnect":
                from . import router_reconnect
                fields = dict(data)
                password = fields.pop("password", None)
                try:
                    router_reconnect.validate(fields)
                    code, _ = server.auth.login(ip, identity["user"], password, check_only=True)
                    if code != 200:
                        return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    if not server.updating.acquire(blocking=False):
                        return self.reply(409, {"error": "Дождитесь завершения операции."})
                    try:
                        return self.reply(200, profile_control.request("router-reconnect", fields, timeout=30))
                    finally:
                        server.updating.release()
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Проверьте старые соединения по SSH командой routing --router-reconnect."})
            if post and self.path == "/api/security/policy":
                fields = dict(data)
                apply = fields.get("action") == "apply"
                if apply:
                    password = fields.pop("password", None)
                    if fields.pop("confirm", None) is not True or not isinstance(password, str):
                        return self.reply(400, {"error":"Подтвердите изменение защиты WAN."})
                try:
                    tool_control.validate("wan-policy", fields)
                except ValueError as exc:
                    return self.reply(400, {"error":str(exc)})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error":"Дождитесь завершения операции."})
                try:
                    if apply:
                        code, _ = server.auth.login(ip, identity["user"], password, check_only=True)
                        if code != 200 or server.auth.get(ip, token) != identity:
                            return self.reply(429 if code == 429 else 403, {"error":"Не удалось подтвердить пароль."})
                        self.event = "security." + fields["operation"]
                    result = tool_control.request("wan-policy", fields)
                    return self.reply(200, result)
                except ValueError as exc:
                    return self.reply(409, {"error":str(exc)})
                except OSError:
                    return self.reply(503, {"error":"Проверьте защиту WAN по SSH."})
                finally:
                    server.updating.release()
            if post and self.path == "/api/security/unban":
                from . import wan_guard
                fields = dict(data)
                password = fields.pop("password", None)
                try:
                    wan_guard.validate_unban(fields)
                    code, _ = server.auth.login(ip, identity["user"], password, check_only=True)
                    if code != 200:
                        return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    return self.reply(200, profile_control.request("security-unban", fields, timeout=12))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Не удалось снять блокировку WAN. Проверьте её по SSH."})
            if post and self.path in ("/api/session/touch", "/api/session/revoke",
                                       "/api/session/policy", "/api/session/revoke-all",
                                       "/api/totp/begin", "/api/totp/finish", "/api/totp/disable",
                                       "/api/users/set", "/api/users/remove", "/api/password"):
                try:
                    result = server.auth.change(token, self.path.removeprefix("/api/"), data)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                return self.reply(200, result, cookie="" if result.get("reauth") else None)
            if post and self.path in ("/api/routing/label", "/api/routing/controller"):
                from . import controller
                fields = dict(data)
                try:
                    if self.path == "/api/routing/label":
                        if set(fields) != {"mac", "name"}:
                            raise ValueError("Укажите устройство и подпись.")
                        clients.rename(fields["mac"], fields["name"], server.directory)
                        return self.reply(200, {"saved": True})
                    if fields.get("operation") in ("enable", "off"):
                        code, _ = server.auth.login(ip, identity["user"], fields.pop("password", None), check_only=True)
                        if code != 200:
                            return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    return self.reply(200, controller.control(fields, server.directory))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Проверьте настройки имён по SSH."})
            if post and self.path == "/api/chain":
                fields = dict(data)
                password = fields.pop("password", None)
                try:
                    chain.validate(fields)
                    code, _ = server.auth.login(ip, identity["user"], password, check_only=True)
                    if code != 200:
                        return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    if not server.updating.acquire(blocking=False):
                        return self.reply(409, {"error": "Дождитесь завершения операции."})
                    try:
                        chain.edit(fields, server.directory)
                        return self.reply(200, {"profiles": chain.listing(server.directory)})
                    finally:
                        server.updating.release()
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Проверьте конфигурацию по SSH."})
            if post and self.path == "/api/backup":
                return self.backup_action(data, ip, identity["user"])
            if post and self.path in ("/api/wan-fallback", "/api/ipv6", "/api/forwarding-guard"):
                from . import guard_policy, ipv6, wan
                is_ipv6 = self.path == "/api/ipv6"
                fields = dict(data)
                password = fields.pop("password", None)
                try:
                    action = self.path.split("/")[-1]
                    {"ipv6":ipv6, "wan-fallback":wan, "forwarding-guard":guard_policy}[action].validate(fields)
                    code, _ = server.auth.login(ip, identity["user"], password, check_only=True)
                    if code != 200:
                        return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    if is_ipv6:
                        return self.reply(200, profile_control.request("ipv6", fields, timeout=20))
                    profile_control.request(action, fields, timeout=20)
                    return self.reply(200, {"profiles": wan.listing(server.directory)})
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Проверьте состояние маршрутов по SSH."})
            if post and self.path == "/api/services/apply":
                from . import modules, service_jobs
                if (set(data) != {"password", "confirm", "action", "expected"} or data["confirm"] is not True
                        or not isinstance(data["password"], str)):
                    return self.reply(400, {"error": "Подтвердите действие со службами."})
                fields = dict(action=data["action"], expected=data["expected"])
                optional = fields["action"] in modules.ACTIONS
                try:
                    (modules if optional else service_jobs).validate(fields)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    code, _ = server.auth.login(ip, identity["user"], data["password"], check_only=True)
                    if code != 200 or server.auth.get(ip, token) != identity:
                        return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    result = profile_control.request("modules" if optional else "services", fields, timeout=30)
                    return self.reply(202, result)
                except ValueError as exc:
                    return self.reply(409, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Нет ответа от службы. Проверьте журнал перед повтором."})
                finally:
                    server.updating.release()
            if post and self.path == "/api/router/reboot":
                if set(data) != {"password", "confirm"} or data["confirm"] is not True:
                    return self.reply(400, {"error": "Подтвердите перезагрузку UDR."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    code, _ = server.auth.login(ip, identity["user"], data["password"], check_only=True)
                    if code != 200 or server.auth.get(ip, token) != identity:
                        return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    result = profile_control.request("router-reboot", {}, timeout=8)
                    return self.reply(202, result)
                except ValueError as exc:
                    return self.reply(409, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Нет ответа от службы. Проверьте журнал перед повтором."})
                finally:
                    server.updating.release()
            if post and self.path in ("/api/xray", "/api/update"):
                from . import core_jobs, app_jobs
                xray = self.path == "/api/xray"
                jobs = core_jobs if xray else app_jobs
                fields = dict(data)
                password = fields.pop("password", None)
                try:
                    jobs.validate(fields)
                    if fields["operation"] not in (("latest", "check") if xray else ("check", "verify")):
                        code, _ = server.auth.login(ip, identity["user"], password, check_only=True)
                        if code != 200:
                            return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    if server.updating.locked():
                        return self.reply(409, {"error": "Дождитесь завершения операции."})
                    profile_control.request("xray" if xray else "app-update", fields, timeout=20)
                    return self.reply(202, {"running": True})
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Не удалось подтвердить запуск. Проверьте состояние обновления."})
            if post and self.path in ("/api/notify/set", "/api/notify/off", "/api/notify/test", "/api/notify/mute",
                                      "/api/notify/bot", "/api/notify/schedule"):
                action = self.path.rsplit("/", 1)[1]
                expected = {"password", "seconds"} if action == "mute" else {"password", "kind"}
                if action == "bot":
                    expected = {"password", "mode", "viewers"}
                    if "admins" in data:
                        expected |= {"admins","extended","group_read"}
                if action == "schedule":
                    expected |= {"at","clock","daily","weekly"}
                if action == "mute" and "index" in data:
                    if type(data["index"]) is not int:
                        return self.reply(400, {"error":"Выберите настроенный чат Telegram."})
                    expected.add("index")
                if action == "set":
                    expected.add("settings")
                if (set(data) != expected or (action not in ("mute", "bot") and data.get("kind") not in notify.KINDS)
                        or (action == "set" and not isinstance(data["settings"], dict))):
                    return self.reply(400, {"error": "Проверьте параметры уведомлений."})
                code, _ = server.auth.login(ip, identity["user"], data["password"], check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                try:
                    if action == "bot":
                        bot.configure(data["mode"], data["viewers"], server.directory,
                                      **{k:data[k] for k in ("admins","extended","group_read") if k in data})
                    elif action == "schedule":
                        notify.schedule(data["kind"],base=server.directory,
                                        **{k:data[k] for k in ("at","clock","daily","weekly")})
                    elif action == "mute":
                        notify.mute(data["seconds"], server.directory, **({"index":data["index"]} if "index" in data else {}))
                    elif action == "test":
                        if not notify.enqueue("info", "test", "Проверка уведомлений", base=server.directory,
                                              target=data["kind"]):
                            raise ValueError("Получатель выключен или действует пауза.")
                    else:
                        notify.configure(data["kind"], data.get("settings"), server.directory)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                return self.reply(200, dict(notify.status(server.directory), bot=bot.public(server.directory)))
            if post and self.path in ("/api/mqtt/set", "/api/mqtt/off", "/api/mqtt/test"):
                expected = {"password"} if self.path.endswith("/off") else {"password", "settings"}
                if self.path.endswith("/set") and "confirm_reboot" in data:
                    expected.add("confirm_reboot")
                    if data["confirm_reboot"] != "REBOOT":
                        return self.reply(400,{"error":"Для разрешения перезагрузки через MQTT введите REBOOT."})
                if set(data) != expected:
                    return self.reply(400, {"error": "Проверьте параметры MQTT."})
                code, _ = server.auth.login(ip, identity["user"], data["password"], check_only=True)
                if code != 200 or server.auth.get(ip,token)!=identity:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                settings = data.get("settings")
                if not self.path.endswith("/off"):
                    if not isinstance(settings, dict) or set(settings) not in (mqtt.KEYS-{"reboot"},mqtt.LEGACY-{"reboot"}):
                        return self.reply(400, {"error": "Проверьте поля настройки MQTT."})
                    settings = dict(settings, reboot="confirm_reboot" in data)
                try:
                    if self.path.endswith("/test"):
                        return self.reply(200, mqtt.test(mqtt.panel_settings(settings, server.directory)))
                    mqtt.configure(settings, server.directory, from_panel=True)
                    return self.reply(200, {"saved": True})
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
            if post and self.path in ("/api/tokens/issue", "/api/tokens/revoke"):
                issue = self.path.endswith("/issue")
                required = {"password", "name", "scope", "days"} if issue else {"password", "name"}
                options = {"compat", "confirm_permanent", "extended"} if issue else set()
                if (not required <= set(data) <= required | options
                        or "confirm_permanent" in data and data["confirm_permanent"] != "PERMANENT"):
                    return self.reply(400, {"error": "Проверьте параметры токена."})
                code, _ = server.auth.login(ip, identity["user"], data["password"], check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                try:
                    if issue:
                        key = integrations.issue(data["name"], data["scope"], data["days"], server.directory,
                                                 compat=data.get("compat", False), extended=data.get("extended", False),
                                                 permanent="confirm_permanent" in data)
                        return self.reply(201, {"token": key})
                    integrations.revoke(data["name"], server.directory)
                    return self.reply(200, {})
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
            if post and self.path == "/api/panel/network":
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error":"Дождитесь завершения операции."})
                try:
                    # The verified socket IP remains reachable independently
                    # of the list of optional DNS aliases.
                    name = server.host if server.extra_address(self.connection) else authorities[0]
                    code, response = web_network.change(server, data, ip, token, identity, name)
                    return self.reply(code, response, cookie="" if response.get("reauth") else None)
                except ValueError as exc:
                    return self.reply(409 if str(exc)==web_network.STALE else 400, {"error":str(exc)})
                finally:
                    server.updating.release()
            if post and self.path in ("/api/port/check", "/api/port/confirm", "/api/port/cancel"):
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    code, response = panel_port.change(server, self.path.rsplit("/", 1)[1], data, ip, token, identity)
                    return self.reply(code, response)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                except OSError:
                    return self.reply(503, {"error": "Не удалось изменить порт панели."})
                finally:
                    server.updating.release()
            if post and self.path == "/api/certificate":
                if set(data) != {"mode", "hostname", "password"}:
                    return self.reply(400, {"error": "Выберите сертификат."})
                code, _ = server.auth.login(ip, identity["user"], data["password"], check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    selected = certificates.choice(data["mode"], data["hostname"])
                    server.change_certificate(selected)
                    return self.reply(200, {"host": server.host})
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.updating.release()
            if post and self.path == "/api/exporter":
                from . import exporter
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    policy = exporter.review(data)
                    code, _ = server.auth.login(ip, identity["user"], data["password"], check_only=True)
                    if code != 200:
                        return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                    exporter.configure(policy, server.directory, confirm=data["confirm"], expected=data["expected"])
                    return self.reply(200, exporter.panel(server.directory))
                except ValueError as exc:
                    return self.reply(409 if str(exc) == exporter.STALE else 400, {"error": str(exc)})
                finally:
                    server.updating.release()
            if post and self.path == "/api/traffic/settings":
                if set(data) != {"enabled"} or type(data["enabled"]) is not bool:
                    return self.reply(400, {"error": "Выберите режим учёта."})
                accounting.configure(data["enabled"], server.directory)
                return self.reply(200, {"enabled": data["enabled"]})
            if post and self.path == "/api/logout":
                server.auth.logout(token)
                return self.reply(200, {}, cookie="")
            if post and self.path in ("/api/history/export", "/api/history/restore"):
                return self.history_action(data, identity["user"])
            if post and self.path == "/api/display":
                if set(data) != {"profile","changes","expected"} or not isinstance(data["expected"], str):
                    return self.reply(400, {"error": display.INVALID})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    return self.reply(200, display.update(server.directory, data["profile"], data["changes"],
                                                          expected=data["expected"]))
                except ValueError as exc:
                    return self.reply(409 if str(exc)==display.STALE else 400, {"error": str(exc)})
                finally:
                    server.updating.release()
            if post and self.path == "/api/profiles/restart-pause":
                fields = dict(data)
                password = fields.pop("password", None)
                if fields.pop("confirm", False) is not True:
                    return self.reply(400, {"error": "Подтвердите временный перерыв связи."})
                code, _ = server.auth.login(ip, identity["user"], password, check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                return self.profile_action("restart-pause", fields)
            if post and self.path.startswith("/api/profiles/"):
                return self.profile_action(self.path.removeprefix("/api/profiles/"), data)
            if post and self.path in ("/api/subscriptions/compare", "/api/subscriptions/confirm",
                                      "/api/subscriptions/assign", "/api/subscriptions/pair"):
                return self.subscription_tools(data, ip, identity["user"])
            if post and self.path in ("/api/subscriptions/set", "/api/subscriptions/refresh", "/api/subscriptions/check",
                                      "/api/subscriptions/remove", "/api/subscriptions/apply", "/api/subscriptions/unfollow"):
                return self.subscription_action(data)
            if post and self.path == "/api/channels/swap":
                if set(data) != {"rail", "current"}:
                    return self.reply(400, {"error": "Обновите список каналов."})
                self.event_profile = "primary"
                return self.profile_action("swap", dict(data, id="primary"))
            if post and self.path == "/api/nexus/probe":
                from . import nexus
                if not server.scanning.acquire(blocking=False):
                    return self.reply(429, {"error": "Дождитесь завершения проверки Nexus."})
                try:
                    link = nexus.encode(data)
                    wan = config.read(server.directory / "config.json", {}).get("wan")
                    if not wan:
                        raise ValueError("Сначала настройте WAN на роутере.")
                    return self.reply(200, server.verify_nexus(server.directory, link, wan))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    data.clear()
                    server.scanning.release()
            if post and self.path == "/api/vps/scan":
                if not server.scanning.acquire(blocking=False):
                    return self.reply(429, {"error": "Дождитесь завершения проверки SSH."})
                try:
                    return self.reply(200, vps.scan(data.get("host"), data.get("ssh_port", 22),
                                                    server.directory, **({"via": data["via"]} if "via" in data else {})))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.scanning.release()
            if post and self.path in ("/api/vps/manage", "/api/vps/setup"):
                return self.vps_action(data, ip, identity["user"])
            if post and self.path == "/api/dns/flush":
                from . import dns_cache
                if data != {}:
                    return self.reply(400, {"error": "Очистка кэша DNS не принимает параметры."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    result = profile_control.request("dns-flush", {}, timeout=6)
                    if not isinstance(result, dict) or result.get("signalled") is not True:
                        return self.reply(503, {"error": dns_cache.FAILED})
                    return self.reply(200, {"signalled": True})
                except ValueError as exc:
                    if str(exc) == dns_cache.WAIT:
                        return self.reply(429, {"error": dns_cache.WAIT})
                    return self.reply(503, {"error": dns_cache.UNAVAILABLE if str(exc) == dns_cache.UNAVAILABLE else dns_cache.FAILED})
                except OSError:
                    return self.reply(503, {"error": dns_cache.FAILED})
                finally:
                    server.updating.release()
            if post and self.path == "/api/dns/test":
                action = "dns-test-channel" if data else "dns-test"
                try:
                    tool_control.validate(action, data)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    return self.reply(200, server.network(action, data))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.updating.release()
            if post and self.path in ("/api/routing", "/api/dns", "/api/routing/refresh"):
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    if self.path.endswith("/refresh"):
                        if data:
                            return self.reply(400, {"error": "Неверные параметры обновления."})
                        config.refresh_lists(directory=server.directory)
                        result = {"message": "Обновление запрошено."}
                    else:
                        etags = self.headers.get_all("If-Match", [])
                        if len(etags) != 1 or not etags[0]:
                            return self.reply(428, {"error": "Нужна актуальная версия настроек. Обновите страницу."})
                        section = self.path.rsplit("/", 1)[1]
                        update = config.update_dns if section == "dns" else config.update_routing
                        result = {section: update(data, directory=server.directory, expected=etags[0])}
                except config.PolicyChanged as exc:
                    return self.reply(412, {"error": str(exc)})
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.updating.release()
                return self.reply(200, result)
            if post and self.path in ("/api/routing/check", "/api/routing/compare"):
                compare = self.path.endswith("/compare")
                if compare and (set(data) != {"domain", "direct"} or data.get("direct") is not True):
                    return self.reply(400, {"error": "Подтвердите прямой запрос через WAN."})
                if not compare and (set(data) - {"domain", "mac", "source"} or not isinstance(data.get("domain"), str)):
                    return self.reply(400, {"error": "Укажите домен, необязательно MAC и IPv4."})
                if not self.route_slot.acquire(blocking=False):
                    return self.reply(429, {"error": "Дождитесь завершения диагностики."})
                try:
                    handler = routecheck.request_compare if compare else routecheck.request_check
                    result = handler(directory=server.directory, **data)
                    if not compare:
                        for item in result.get("rows", []):
                            if isinstance(item.get("reason"), str):
                                item["reason"] = item["reason"].replace(" · VLESS · ", " · Туннель · ")
                    return self.reply(200, result)
                except ValueError as exc:
                    if str(exc) == "Нет подтверждённого активного VLESS или маршрут изменился. Повторите проверку.":
                        from .sitecheck import STALE
                        return self.reply(400, {"error": STALE})
                    return self.reply(400, {"error": str(exc)})
                finally:
                    self.route_slot.release()
            if post and self.path == "/api/tuning":
                bounds = {"mtu_main": (1280, 1500), "mtu_backup": (1280, 1500), **config.CHECK_BOUNDS,
                          "latency_limit_ms": (0, config.MAX_LATENCY_MS), "loss_limit_pct": (0, 100)}
                if not data:
                    return self.reply(400, {"error": "Нет настроек."})
                try:
                    config.checks(data, partial=True)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                for k, v in data.items():
                    if k == "preferred":
                        valid = v in ("auto", "main", "backup")
                    else:
                        valid = k in bounds and type(v) is int and bounds[k][0] <= v <= bounds[k][1]
                    if not valid:
                        return self.reply(400, {"error": "Проверьте MTU, время возврата, пороги качества и приоритет."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    message = server.tune(**data)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.updating.release()
                return self.reply(200, {"message": message if isinstance(message, str) else "Настройки сохранены."})
            if post and self.path == "/api/tools/start":
                kind, role = data.get("kind"), data.get("role")
                profile = data.get("profile", "primary")
                streams, mib, mode = data.get("streams", 4), data.get("mib", 16), data.get("mode", "")
                ticket = None
                extra = None
                if isinstance(kind, str) and (kind in path_tools.FIELDS or kind == "translate-compare"):
                    extra = {key: value for key, value in data.items() if key != "kind"}
                    try:
                        tool_control.validate(kind, extra)
                    except ValueError as exc:
                        return self.reply(400, {"error": str(exc)})
                    valid = True
                elif kind == "switch-check":
                    valid = set(data) == {"kind", "profile"} and profile in chain.SLOTS
                elif kind == "switch-test":
                    valid = (set(data) == {"kind", "profile", "password", "confirm", "confirmation"}
                             and data["confirm"] is True and profile in chain.SLOTS
                             and isinstance(data["password"], str) and isinstance(data["confirmation"], str)
                             and len(data["confirmation"]) == 32)
                    if valid:
                        code, _ = server.auth.login(ip, identity["user"], data.pop("password"), check_only=True)
                        if code != 200:
                            return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                elif kind in ("trace", "translate", "ping"):
                    valid = (set(data) == {"kind", "profile", "role"} and role in chain.ROLES
                             and profile in ("primary", *profiles.IDS))
                elif kind in ("bulk", "selftest", *tool_control.panel_checks.CHECKS):
                    valid = set(data) == {"kind"}
                else:
                    valid = (kind in ("diagnose", "speed", "mtu") and role in chain.ROLES
                             and type(streams) is int and streams in bench.STREAMS
                             and type(mib) is int and mib in bench.SIZES and mode in ("", "bbr", "cubic")
                             and (kind != "mtu" or data.get("confirm") is True)
                             and profile in chain.SLOTS
                             and set(data) <= {"kind", "role", "profile", "streams", "mib", "mode", "confirm"})
                if not valid:
                    return self.reply(400, {"error": "Неверные параметры теста или нет подтверждения."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                if kind == "switch-test":
                    ready = server.switch_ready
                    if (not ready or ready["csrf"] != csrf or ready["profile"] != profile
                            or ready["nonce"] != data["confirmation"] or not 0 <= time.monotonic() - ready["time"] < 120):
                        server.updating.release()
                        return self.reply(409, {"error": "Повторите проверку готовности."})
                    ticket = ready["ticket"]
                server.switch_ready = None
                server.tool_job = dict(running=True, ok=None, kind=kind, role=role, profile=profile, message="Запускаю тест…")
                try:
                    threading.Thread(target=server.run_tool, args=(kind, role, streams, mib, mode, profile, csrf, ticket, extra),
                                     daemon=True).start()
                except RuntimeError:
                    server.updating.release()
                    server.tool_job = dict(running=False, ok=False, message="Не удалось запустить тест.")
                    return self.reply(503, {"error": server.tool_job["message"]})
                return self.reply(202, {"running": True})
            if post and self.path == "/api/links/preview":
                from . import link_review
                try:
                    return self.reply(200, link_review.preview(server.directory, data))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
            if post and self.path == "/api/configure":
                single = data.get("single", False)
                if (set(data) - {"single", "main", "backup", "same_ip"} or type(single) is not bool or single and data.get("backup")
                        or "same_ip" in data and (data["same_ip"] is not True or single)):
                    return self.reply(400, {"error": "Проверьте режим и ссылки VLESS."})
                from . import nexus
                try:
                    links = [nexus.input_link(data.get(role, "")) for role in ("main", "backup")]
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                if not any(links):
                    return self.reply(400, {"error": "Вставьте хотя бы одну ссылку vless://."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Настройки уже применяются."})
                try:
                    options = {k: True for k in ("single", "same_ip") if data.get(k)}
                    if any(nexus.is_link(link) for link in links):
                        options["verify_nexus"] = server.verify_nexus
                    server.configure(*links, **options)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.updating.release()
                return self.reply(200, {})
            return self.reply(404, {"error": "Страница не найдена."})
        except Exception:
            return self.reply(500, {"error": "Не удалось выполнить запрос. Проверьте службу на роутере."})

    def vps_action(self, data, ip, user):
        server = self.server
        # Reserve the slot before password verification. A duplicate request
        # must not turn into a second installation if the first job finishes
        # while another password hash is still being computed.
        if not server.updating.acquire(blocking=False):
            data.clear()
            return self.reply(409, {"error": "Настройки уже применяются."})
        handed_off = False
        try:
            setup = self.path == "/api/vps/setup"
            if setup and not any(isinstance(data.get(key), dict) and data[key].get("protocol") != "nexus"
                                 for key in ("main", "backup")):
                return self.reply(400, {"error": "Выберите хотя бы один VPS."})
            code, _ = server.auth.login(ip, user, data.pop("password", None), check_only=True)
            if code != 200:
                return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
            if setup:
                target = server.setup
                server.job = dict(running=True, ok=None, message="Проверяю параметры серверов…")
                failure = "Не удалось запустить настройку VPS."
            else:
                from . import fleet
                operation = data.get("operation")
                if operation not in ("rotate", "update", "recover", "protect", "addkey", "key-only"):
                    try:
                        return self.reply(200, fleet.run(data, server.directory))
                    except ValueError as exc:
                        return self.reply(400, {"error": str(exc)})
                    except OSError:
                        return self.reply(503, {"error": "Проверьте доступ к VPS и локальному реестру."})
                protect = operation in ("protect", "key-only")
                key_only = operation == "key-only"
                install_key = operation == "addkey"
                extras = {"expected"} if protect else {"ssh_password"}
                if key_only:
                    extras.add("console")
                if install_key:
                    extras.add("expected")
                if operation == "update" and "version" in data:
                    extras.update(("version", "sha256"))
                if (set(data) != {"operation", "id", *extras, "confirm"} or data["confirm"] is not True
                        or (protect or install_key) and not fleet.valid_digest(data["expected"])
                        or key_only and data.get("console") is not True
                        or install_key and not data.get("ssh_password")):
                    return self.reply(400, {"error": "Подтвердите обслуживание выбранного VPS."})
                target = server.maintain
                server.job = dict(running=True, maintenance=True, ok=None, message="Проверяю состояние VPS…")
                failure = "Не удалось начать обслуживание."
            try:
                threading.Thread(target=target, args=(data,), daemon=True).start()
            except RuntimeError:
                server.job = dict(server.job, running=False, ok=False, message=failure)
                return self.reply(503, {"error": failure})
            handed_off = True
            return self.reply(202, {"running": True})
        finally:
            # From a successful start only the worker owns the data and lock.
            if not handed_off:
                data.clear()
                server.updating.release()

    def channel_report(self, days, csv):
        data = reports.channels(self.server.directory, days=days)
        if csv:
            return self.reply(200, reports.channel_csv(data).encode(), "text/csv")
        return self.reply(200, data)

    def traffic_action(self, data, ip, user):
        if "Authorization" in self.headers:
            return self.reply(403, {"error": "Войдите в панель как администратор."})
        try:
            if data is None:
                return self.reply(200, profile_control.request("traffic-mode", {}, timeout=15))
            fields = dict(data)
            direct = fields.get("mode") == "direct"
            password = fields.pop("password", None) if direct else None
            if not fields or direct and (not isinstance(password, str) or not password):
                raise ValueError(traffic_mode.INVALID)
            traffic_mode.validate(fields)
            if direct:
                code, _ = self.server.auth.login(ip, user, password, check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
            if not self.server.updating.acquire(blocking=False):
                return self.reply(409, {"error": traffic_mode.BUSY})
            try:
                if direct and (self.server.job.get("running") or self.server.tool_job.get("running")):
                    return self.reply(409, {"error": traffic_mode.BUSY})
                result = profile_control.request("traffic-mode", fields, timeout=20)
                return self.reply(202, result)
            finally:
                self.server.updating.release()
        except ValueError as exc:
            return self.reply(409 if str(exc) in (traffic_mode.CHANGED, traffic_mode.BUSY) else 400,
                              {"error": str(exc)})
        except OSError:
            return self.reply(503, {"error": "Контроллер недоступен. Перечитайте состояние VPN."})

    def machine_request(self, post, data):
        directory = self.server.directory
        compat = not self.path.startswith("/api/v1/")
        scope = integrations.scope(self.headers.get_all("Authorization", ()), directory, compat=compat,
                                   extended=compat and rest_compat.extended(self.path))
        if not scope or "Cookie" in self.headers:
            return self.reply(401, {"error": "Требуется отдельный токен API без cookie."})
        if post and traffic_mode.paused():
            return self.reply(409, {"error": traffic_mode.PAUSED})
        if compat:
            if post and scope != "control":
                return self.reply(403, {"error": "Требуется право управления."})
            try:
                if rest_compat.extended(self.path):
                    if post and self.path == "/api/tool":
                        job = self.server.compat_jobs.start(self.headers["Authorization"], data)
                        if job is None:
                            return self.reply(409, {"error": "Операция уже выполняется."})
                        return self.reply(200, job)
                    if not post and self.path.partition("?")[0] in ("/api/job", "/api/report/file"):
                        result = self.server.compat_jobs.read(self.headers["Authorization"], self.path)
                        if result is None:
                            return self.reply(404, {"error": "Задача или файл не найдены."})
                        return self.reply(200, result, "text/plain" if isinstance(result, bytes) else "application/json")
                    if post:
                        if not self.server.updating.acquire(blocking=False):
                            return self.reply(409, {"error": "Операция уже выполняется."})
                        try:
                            return self.reply(200, rest_compat.operate(self.path, data, directory))
                        finally:
                            self.server.updating.release()
                    result = rest_compat.read(self.path, directory)
                    if isinstance(result, bytes):
                        mime = "text/csv" if self.path.partition("?")[0] == "/api/history.csv" else "text/plain"
                        return self.reply(200, result, mime)
                    return self.reply(200, result)
                if post:
                    return self.reply(200, rest_compat.operate(self.path, data, directory))
                return self.reply(200, rest_compat.read(self.path, directory))
            except ValueError as exc:
                return self.reply(400, {"error": rest_compat.INVALID if rest_compat.extended(self.path) else str(exc)})
            except (OSError, RuntimeError, TypeError, KeyError, RecursionError):
                return self.reply(503, {"error": "Нет свежих данных контроллера."})
        if not post and self.path == "/api/v1/status":
            return self.reply(200, integrations.snapshot(directory))
        if not post and self.path in ("/api/v1/report/1", "/api/v1/report/7", "/api/v1/report/30"):
            return self.reply(200, reports.report(int(self.path.rsplit("/", 1)[1]), directory))
        if not post and self.path[7:] in _HISTORY:
            return self.channel_report(*_HISTORY[self.path[7:]])
        if not post and self.path == "/api/v1/events":
            return self.reply(200, {"events": events.recent(100, directory)})
        if post and self.path in ("/api/v1/priority", "/api/v1/restart"):
            if scope != "control":
                return self.reply(403, {"error": "Требуется право управления."})
            try:
                result = integrations.operate("api", self.path.split("/")[-1], data, directory)
            except ValueError as exc:
                return self.reply(400, {"error": str(exc)})
            except ConnectionError as exc:
                return self.reply(503, {"error": str(exc)})
            return self.reply(202, result)
        return self.reply(404, {"error": "Операция API не найдена."})

    def backup_action(self, data, ip, user):
        from . import backup_panel

        if not self.server.updating.acquire(blocking=False):
            return self.reply(409, {"error": "Дождитесь завершения операции."})
        try:
            fields = dict(data)
            action = fields.get("action")
            if action not in backup_panel.ACTIONS:
                raise ValueError(backup_panel.INVALID)
            self.event = "backup.schedule." + action
            password = fields.pop("password", None) if action not in backup_panel.READ else None
            backup_panel.validate(fields)
            if action not in backup_panel.READ:
                if not isinstance(password, str):
                    raise ValueError(backup_panel.INVALID)
                code, _ = self.server.auth.login(ip, user, password, check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                if "passphrase" in fields and hmac.compare_digest(fields["passphrase"].strip().encode(), password.strip().encode()):
                    raise ValueError("Пароль архива должен отличаться от пароля панели.")
            result = (profile_control.request("backup", fields, timeout=360) if action.startswith("sftp-")
                      else profile_control.request("backup", fields))
            if action == "download":
                from . import backup
                content_type = backup.download_type(result)
                if not content_type:
                    raise ValueError(backup_panel.INVALID)
                return self.reply(200, result, content_type)
            return self.reply(200, result)
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        except ConnectionError:
            return self.reply(503, {"error": "Не удалось получить состояние резервных копий."})
        finally:
            self.server.updating.release()

    def transfer_action(self, csrf, user):
        # Called only after checking Host, Origin, cookie, role and CSRF.
        action = self.path.rsplit("/", 1)[1]
        server, base = self.server, self.server.directory
        if not server.updating.acquire(blocking=False):
            return self.reply(409, {"error": "Дождитесь завершения операции."})
        try:
            try:
                fields = self.body(limit=transfer.LIMIT)
            except OverflowError:
                return self.reply(413, {"error": "Запрос слишком большой. Сократите объём данных."})
            except (ValueError, RecursionError):
                return self.reply(400, {"error": "Неверный запрос."})
            expected = {"export": {"target", "password"}, "preview": {"target", "bundle"},
                        "apply": {"target", "bundle", "password", "ticket", "confirm"}}
            sources = fields.pop("include_sources", None) if action != "export" and "include_sources" in fields else False
            if type(sources) is not bool or sources and fields.get("target") != "settings":
                raise ValueError(transfer.INVALID)
            if set(fields) != expected[action] or not isinstance(fields.get("target"), str):
                raise ValueError(transfer.INVALID)
            target = fields["target"]
            if target in chain.SLOTS:
                self.event_profile = target
            if action != "preview":
                if not isinstance(fields.get("password"), str):
                    raise ValueError(transfer.INVALID)
                code, _ = server.auth.login(self.client_address[0], user, fields.pop("password"), check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
            if action == "export":
                return self.reply(200, transfer.export(base, target))
            if action == "preview":
                return self.reply(200, server.reviews.preview(base, csrf, target, fields["bundle"], include_sources=sources))
            changed = server.reviews.apply(base, csrf, target, fields["bundle"], fields["ticket"], fields["confirm"],
                                           include_sources=sources)
            return self.reply(200, {"changed": changed})
        except (UnicodeError, RecursionError, TypeError, KeyError, AttributeError):
            return self.reply(400, {"error": transfer.INVALID})
        except ValueError as exc:
            return self.reply(409 if str(exc) == transfer.STALE else 400, {"error": str(exc)})
        finally:
            server.updating.release()

    def history_action(self, data, user):
        export = self.path.endswith("/export")
        fields = {"profile", "version", "password" if export else "current"}
        if not export and "role" in data:
            fields.add("role")
        if set(data) != fields or not all(isinstance(v, str) for v in data.values()):
            return self.reply(400, {"error": "Выберите версию VLESS."})
        server = self.server
        if not server.updating.acquire(blocking=False):
            return self.reply(409, {"error": "Дождитесь завершения операции."})
        try:
            if export:
                code, _ = server.auth.login(self.client_address[0], user, data["password"], check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                _, pair = versions.selection(server.directory, data["profile"], data["version"])
                return self.reply(200, pair)
            versions.restore(data["profile"], data["version"], data["current"], server.directory,
                             **({"role": data["role"]} if "role" in data else {}))
            return self.reply(200, {})
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        finally:
            server.updating.release()

    def profile_action(self, action, data):
        # The controller also has non-profile operations. Each one needs its
        # own HTTP policy, including any required password confirmation.
        if action not in profile_control.ACTIONS:
            return self.reply(400, {"error": "Неизвестная операция профиля."})
        if not self.server.updating.acquire(blocking=False):
            return self.reply(409, {"error": "Дождитесь завершения операции."})
        try:
            profile_control.request(action, data)
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        except ConnectionError as exc:
            return self.reply(503, {"error": str(exc)})
        finally:
            self.server.updating.release()
        return self.reply(200, {})

    def subscription_tools(self, data, ip, user):
        from . import subscription_tools as nodes
        server = self.server
        action = self.path.rsplit("/", 1)[1]
        fields = dict(data)
        try:
            if action in ("assign", "pair"):
                password = fields.pop("password", None)
                if action == "pair":
                    if set(fields) != {"main", "backup", "profile", "single", "follow", "current", "revisions"}:
                        raise ValueError(nodes.INVALID)
                    nodes.pair_fields(**fields)
                else:
                    role = fields.pop("role", None)
                    follow = fields.pop("follow", None)
                    if role not in nodes.ASSIGN or type(follow) is not bool:
                        raise ValueError(nodes.INVALID)
                    tool_control.validate("subscription-confirm", fields)
                code, _ = server.auth.login(ip, user, password, check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
            else:
                tool_control.validate("subscription-" + action, fields)
            if not server.updating.acquire(blocking=False):
                return self.reply(409, {"error": "Дождитесь завершения операции."})
            try:
                if action in ("assign", "pair"):
                    def verify(args):
                        return server.network("subscription-confirm", args)

                    if action == "pair":
                        result = nodes.assign_pair(**fields, directory=server.directory, verify=verify)
                    else:
                        result = nodes.assign(**fields, role=role, follow=follow, directory=server.directory, verify=verify)
                else:
                    result = server.network("subscription-" + action, fields)
                    result.pop("address", None)
                return self.reply(200, result)
            finally:
                server.updating.release()
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        except OSError:
            return self.reply(503, {"error": "Проверьте конфигурацию по SSH."})

    def subscription_action(self, data):
        server = self.server
        directory = server.directory
        action = self.path.rsplit("/", 1)[1]
        fields = {"set": {"name", "url", "path"}, "refresh": {"name"}, "remove": {"name"},
                  "check": {"node", "profile"}, "apply": {"main", "backup"}, "unfollow": {"profile"}}[action]
        params = dict(data)
        if action == "set":
            try:
                for key in subscriptions.source_options(params):
                    params.pop(key)
            except ValueError:
                return self.reply(400, {"error": subscriptions.BAD_FORMAT})
        slot = params.pop("profile", "primary") if action == "apply" else params.get("profile", "primary")
        follow = params.pop("follow", False) if action == "apply" else False
        single = params.pop("single", False) if action == "apply" else False
        if (type(single) is not bool or single and params.get("backup")
                or set(params) != fields or not all(isinstance(value, str) for value in params.values())
                or type(follow) is not bool or slot not in ("primary", *profiles.IDS)):
            return self.reply(400, {"error": "Проверьте параметры подписки."})
        if not server.updating.acquire(blocking=False):
            return self.reply(409, {"error": "Дождитесь завершения операции."})
        try:
            if action == "check":
                return self.reply(200, server.network("subscription-check", data))
            if action in ("set", "refresh"):
                server.network("subscription-" + action, data)
            elif action == "remove":
                subscriptions.remove(data["name"], directory)
            elif action == "unfollow":
                subscriptions.stop_following(slot, directory)
            elif follow or single or slot != "primary":
                subscriptions.apply(data["main"], data["backup"], slot, follow, directory,
                                    **({"single": True} if single else {}))
            else:
                server.configure(*subscriptions.pair(data["main"], data["backup"], directory))
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        finally:
            server.updating.release()
        return self.reply(200, {})


class _Panel(ThreadingHTTPServer):
    def run_tool(self, kind, role, streams, mib, mode, profile, csrf=None, ticket=None, extra=None):
        def progress(message):
            self.tool_job = dict(running=True, ok=None, kind=kind, role=role, profile=profile, message=message)
        def measure(**options):
            fields = {} if kind in ("bulk", "selftest", *tool_control.panel_checks.CHECKS) else dict(role=role, profile=profile, **options)
            return self.network(kind, fields, progress)

        try:
            if kind in path_tools.FIELDS:
                result = self.network(kind, extra, progress)
            elif kind == "switch-check":
                progress("Проверяю маршрут и готовность резерва…")
                result = self.network(kind, {"profile": profile}, progress).copy()
                self.switch_ready = dict(profile=profile, csrf=csrf, ticket=result.pop("ticket"),
                                         time=time.monotonic(), nonce=secrets.token_hex(16))
            elif kind == "switch-test":
                progress("Имитирую отказ активного канала…")
                result = self.network(kind, {"profile": profile, "ticket": ticket}, progress)
            elif kind == "diagnose":
                progress("Проверяю HTTPS, UDP DNS, DoH, внешний IPv4 и MTU…")
                result = measure()
            elif kind == "translate-compare":
                progress("Сравниваю два канала VLESS на одном адресе Google Переводчика…")
                result = self.network(kind, extra, progress)
            elif kind in ("translate", "ping"):
                progress("Трижды загружаю HTML Google Переводчика…" if kind == "translate" else
                         "Трижды проверяю задержку HTTPS…")
                result = measure()
            elif kind in ("selftest", *tool_control.panel_checks.CHECKS):
                progress("Проверяю службы, правила защиты и связь через каждый канал…")
                result = measure()
            elif kind == "bulk":
                progress("Проверяю полную загрузку через каналы всех включённых профилей…")
                result = measure()
            elif kind == "trace":
                progress("Выполняю TCP-трассировку по WAN…")
                result = routecheck.request_trace(profile, role, directory=self.directory)
            elif kind == "speed":
                progress("Замер загрузки и отдачи через выбранный TUN…")
                fingerprint, mtu, generation = diagnostics.speed_context(role, profile)
                result = measure(streams=streams, mib=mib)
                if diagnostics.speed_context(role, profile) != (fingerprint, mtu, generation):
                    raise ValueError("Конфигурация изменилась во время замера.")
                reports.record_speed(profile, role, result, self.directory)
                result["mtu"] = mtu
                result["mode"] = mode
                if mode:
                    # Only compare the same endpoint, MTU, size, number of streams and test IP.
                    key = (profile, role, fingerprint, mtu, streams, mib, result["target_ip"])
                    pair = self.speed_runs.setdefault(key, {})
                    pair[mode] = result.copy()
                    if len(self.speed_runs) > 24:
                        self.speed_runs.pop(next(iter(self.speed_runs)))
                    if "bbr" in pair and "cubic" in pair:
                        result["comparison"] = {m: {"download_mbps": row["samples"][-1]["mbps"],
                                                    "upload_mbps": row["upload_mbps"]}
                                                for m, row in pair.items()}
            else:
                result = measure(confirm=True)
            ok, message = True, "Тест завершён."
            if kind == "diagnose" and not diagnostics.probe_ok(result):
                ok, message = False, "Не все сетевые проверки прошли."
            elif kind in ("selftest", *tool_control.panel_checks.CHECKS) and not result["ok"]:
                ok, message = False, "Самопроверка выявила замечания."
            elif kind in ("bulk", "translate", "translate-compare", "ping", *path_tools.FIELDS) and not result["ok"]:
                ok, message = False, "Не все запросы завершились успешно."
            elif kind == "trace":
                ok = result["reached"]
                if not ok:
                    message = "Трассировка завершилась без подтверждения адреса назначения."
            self.tool_job = dict(running=False, ok=ok, kind=kind, role=role, profile=profile,
                                 message=message, result=result)
        except ValueError as exc:
            self.tool_job = dict(running=False, ok=False, kind=kind, role=role, profile=profile, message=str(exc))
        except Exception:
            self.tool_job = dict(running=False, ok=False, kind=kind, role=role, profile=profile,
                                 message="Ошибка теста. Проверьте доступность TUN и настройки.")
        finally:
            self.updating.release()

    def verify_nexus(self, directory, link, wan, ip=None):
        from . import nexus
        if directory != self.directory:
            raise ValueError("Неверный каталог проверки.")
        address = ip or config.resolve(nexus.parse(link)["host"])
        return self.network("verify-nexus", dict(link=link, wan=wan, ip=address))

    def verify_vps(self, directory, link, wan):
        if directory != self.directory:
            raise ValueError("Неверный каталог проверки.")
        return self.network("verify-vps", dict(link=link, wan=wan))["ms"]

    def maintain(self, data):
        from . import fleet

        def progress(message):
            self.job = dict(running=True, maintenance=True, ok=None, message=message)

        success = False
        message = "Проверьте незавершённое обслуживание VPS."
        operation = data["operation"]
        try:
            result = fleet.run(data, self.directory, progress=progress, verify=self.verify_vps)
            if operation == "addkey":
                if result.get("verified") is not True:
                    raise ValueError("Проверьте вход на VPS по ключу UDR.")
                message = "Ключ UDR добавлен. Вход подтверждён." if result["added"] else "Ключ уже установлен. Вход подтверждён."
            elif operation == "key-only":
                if result["ssh"]["key_only"] is not True:
                    raise ValueError("Повторите проверку режима входа SSH.")
                message = "Вход по ключу UDR подтверждён. На этом VPS разрешены только ключи SSH."
            elif operation == "protect":
                if not result["protection"]["ok"]:
                    raise ValueError("Повторите проверку защиты VPS.")
                message = "Проверены вход по ключу, активный фильтр sshd и настройки автоматических обновлений VPS."
            else:
                message = ("Изменения применены." if result["applied"] else "Восстановлены прежние данные.")
                message += " Затронуто профилей " + str(result["profiles"]) + "."
            success = True
        except ValueError as exc:
            message = str(exc)
        except Exception:
            message = "Не удалось обслужить VPS. Проверьте незавершённые операции в реестре."
        finally:
            data.clear()
            self.job = dict(running=False, maintenance=True, ok=success, message=message)
            self.updating.release()
        events.record("panel", "vps." + operation, success, directory=self.directory)

    def setup(self, data):
        # Only sanitized progress is visible to the browser. A refresh never
        # replays the SSH credentials or starts the installation twice.
        def progress(message):
            self.job = dict(running=True, ok=None, message=message)
        try:
            options = {"verify": self.verify_vps}
            if any(isinstance(data.get(k), dict) and data[k].get("protocol") == "nexus" for k in ("main", "backup")):
                options["verify_nexus"] = self.verify_nexus
            vps.provision(data, self.directory, progress, **options)
        except ValueError as exc:
            self.job = dict(running=False, ok=False, message=str(exc))
        except Exception:
            self.job = dict(running=False, ok=False, message="Ошибка установки. Проверьте SSH, Xray и место на UDR.")
        else:
            self.job = dict(running=False, ok=True, message="VPS настроен, проверка VLESS прошла. Настройки сохранены.")
        finally:
            data.clear()
            self.updating.release()

    def __init__(self, bind, port, directory, status, configure, tune=None):
        if not _local(bind):
            raise ValueError("Укажите частный IPv4-адрес роутера в локальной сети.")
        self.status, self.configure = status, configure
        self.tune = tune if tune is not None else configure
        self.directory = Path(directory)
        self.job = dict(running=False, ok=None, message="")
        self.tool_job = dict(running=False, ok=None, message="")
        self.switch_ready = None
        self.speed_runs = {}
        self.network = tool_control.request
        self.network_policy = web_network.read(self.directory)
        self.scanning = threading.BoundedSemaphore(2)
        self.updating = threading.Lock()
        self.compat_jobs = rest_jobs.Jobs(self.directory, self.updating)
        self.reviews = transfer.Reviews()
        self.workers = threading.BoundedSemaphore(12)
        self.bind = bind
        self.certificate_lock = threading.Lock()
        self.certificate_check = time.monotonic() + certificates.REFRESH_SECONDS
        self.certificate_worker = None
        self.certificate_target = None
        self.closed = False
        self.next_listener = self.port_trial = None
        self.stopping = threading.Event()
        self.stopped = threading.Event()
        self.stopped.set()
        try:
            self.certificate_target = self.certificate = certificates.read(self.directory)
            self.tls = certificates.context(self.directory, self.certificate)
            self.certificate_state = "local" if self.certificate["mode"] == "local" else "active"
        except (ValueError, OSError):
            self.certificate_state = "fallback" if self.certificate_target else "invalid"
            self.certificate = certificates.choice("local")
            self.tls = certificates.context(self.directory, self.certificate)
            print("Сертификат UniFi недоступен. Используется локальная TLS-пара.", flush=True)
        # The LAN identity and the socket bind address are distinct. Only a
        # device-local opt-in for this exact LAN address and port may enable
        # INADDR_ANY. Normal installs and port trials remain LAN-only.
        self.ipv4_tls = None
        self.ipv4_port = port
        extra = self.directory / "web-ipv4"
        try:
            opt = config.read_settings(extra / "listen.json", limit=512, default=None, error="IPv4")
            if (opt == dict(listen="0.0.0.0", bind=bind, port=port)
                    and type(opt["port"]) is int and 1024 <= port <= 65535
                    and not extra.is_symlink() and self.certificate["mode"] == "local"):
                self.ipv4_tls = certificates.context(extra, certificates.choice("local"))
        except (OSError, ValueError):
            print("UDR-VLESS HTTPS: IPv4 listener unavailable, using LAN.", flush=True)
        listen = "0.0.0.0" if self.ipv4_tls else bind
        try:
            super().__init__((listen, port), _Handler)
        except OSError:
            if not self.ipv4_tls:
                raise
            self.ipv4_tls = None
            print("UDR-VLESS HTTPS: IPv4 bind failed, using LAN.", flush=True)
            super().__init__((bind, port), _Handler)
        self.host = certificates.address(bind, self.server_port, self.certificate)
        try:
            self.auth = _Auth(directory, [self.host, self.tls.udr_fingerprint])
        except Exception:
            self.server_close()
            raise

    def extra_address(self, sock):
        address, port = sock.getsockname()
        if (self.ipv4_tls is not None and port == self.ipv4_port == self.server_port
                and address != self.bind and self.certificate["mode"] == "local"):
            return address
        return None

    def connection_tls(self, sock):
        return self.ipv4_tls if self.extra_address(sock) else self.tls

    def current_listener(self, sock):
        return sock.getsockname()[1] == self.server_port and sock.context is self.connection_tls(sock)

    def accepts_host(self, sock, host, policy):
        # Trust a numeric alias only when it is this connection's actual
        # local destination. Never accept arbitrary DNS names or proxy headers.
        address = self.extra_address(sock)
        if address:
            return host == f"{address}:{self.server_port}"
        return host.lower() in web_network.authorities(policy, self.host, self.server_port)

    def _install_certificate(self, selected, tls, host):
        with self.auth.lock:
            if self.port_trial:
                self.port_trial.cancel()
            self.auth.reset_origin([host, tls.udr_fingerprint])
            self.tls, self.host, self.certificate = tls, host, selected
            self.certificate_target = selected
            self.certificate_state = "local" if selected["mode"] == "local" else "active"

    def change_certificate(self, selected):
        with self.certificate_lock:
            tls, host = certificates.activate(self.directory, self.bind, self.server_port, selected)
            self._install_certificate(selected, tls, host)
            self.certificate_check = time.monotonic() + certificates.REFRESH_SECONDS

    def _renew_certificate(self):
        # No auth lock while reading keys or invoking OpenSSL. A manual selection
        # and a renewal serialize, including a CLI update during validation.
        with self.certificate_lock:
            selected = self.certificate_target
            if self.closed or not selected or selected["mode"] == "local":
                return
            try:
                tls = certificates.context(self.directory, selected)
                with certificates.selection_lock(self.directory):
                    if self.closed or certificates.read(self.directory) != selected:
                        return
                    if self.certificate == selected and tls.udr_fingerprint == self.tls.udr_fingerprint:
                        self.certificate_state = "active"
                        return
                    host = certificates.address(self.bind, self.server_port, selected)
                    self._install_certificate(selected, tls, host)
                print("Сертификат UniFi обновлён. Сеансы панели завершены.", flush=True)
            except (OSError, ValueError, RecursionError):
                if self.certificate_state == "active":
                    print("Обновление сертификата UniFi отложено. Сохранена текущая TLS-пара.", flush=True)
                if self.certificate_state != "fallback":
                    self.certificate_state = "retry"

    def serve_forever(self, poll_interval=.25):
        # BaseServer.serve_forever registers a single fd once. Poll the current
        # listener instead so only this thread replaces it between accepts.
        self.stopped.clear()
        self.timeout = poll_interval
        try:
            while not self.stopping.is_set():
                self.handle_request()
                self.service_actions()
        finally:
            self.stopped.set()

    def shutdown(self):
        self.stopping.set()
        self.stopped.wait()

    def service_actions(self):
        if self.next_listener:
            previous, self.socket = self.socket, self.next_listener
            self.server_address = self.socket.getsockname()
            self.next_listener = None
            previous.close()
        # Never stall the accept loop on certificate I/O.
        if (self.closed or not self.certificate_target or self.certificate_target["mode"] == "local"
                or time.monotonic() < self.certificate_check):
            return
        if self.certificate_worker and self.certificate_worker.is_alive():
            return
        self.certificate_check = time.monotonic() + certificates.REFRESH_SECONDS
        self.certificate_worker = threading.Thread(target=self._renew_certificate, daemon=True)
        try:
            self.certificate_worker.start()
        except RuntimeError:
            self.certificate_worker = None

    def server_close(self):
        self.closed = True
        if self.port_trial:
            self.port_trial.cancel()
        if self.next_listener:
            self.next_listener.close()
        super().server_close()

    def verify_request(self, request, client_address):
        return web_network.allows(self.network_policy, client_address[0]) and self.workers.acquire(blocking=False)

    def process_request_thread(self, request, client_address):
        # TLS в отдельном потоке, чтобы медленный клиент не останавливал приём новых.
        try:
            request.settimeout(_Handler.timeout)
            with self.connection_tls(request).wrap_socket(request, server_side=True) as conn:
                self.finish_request(conn, client_address)
                self.shutdown_request(conn)
        except OSError:
            pass
        finally:
            request.close()
            self.workers.release()


def serve(bind, port, directory, status, configure, tune=None):
    with _Panel(bind, port, directory, status, configure, tune=tune) as panel:
        panel.serve_forever()
