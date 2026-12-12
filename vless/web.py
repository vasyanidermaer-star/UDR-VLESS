"""Небольшая локальная HTTPS-панель для двух туннелей UDR-VLESS."""

import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import vps, config, diagnostics, bench, bulkcheck, routecheck, routing, subscriptions, metrics, pbr, profiles, profile_control, versions, clients, events, accounting

_ASSETS = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
           "/app.css": ("app.css", "text/css"), "/icon.svg": ("icon.svg", "image/svg+xml")}
_LOCAL = tuple(ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"))
_COOKIE = "__Host-udr-vless"
_LIFETIME = 1800


def _local(address):
    ip = ipaddress.IPv4Address(address)
    return any(ip in net for net in _LOCAL)


def _digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)


def set_password(directory, password):
    """Смена пароля атомарно отзывает прежние сеансы, даже без перезапуска."""
    if not isinstance(password, str) or not 12 <= len(password) <= 256 or not password.strip():
        raise ValueError("Пароль должен содержать от 12 до 256 символов.")
    salt = secrets.token_bytes(16)
    record = salt + _digest(password, salt)
    fd, name = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(record)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, Path(directory) / "web.auth")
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


class _Auth:
    def __init__(self, directory):
        self.file = Path(directory) / "web.auth"
        self.lock = threading.Lock()
        self.failures = {}
        self.sessions = {}
        self.record = None
        self.refresh()

    def refresh(self):
        record = self.file.read_bytes()
        if len(record) != 48:
            raise ValueError("Повреждён web.auth. Задайте пароль заново.")
        if record != self.record:
            self.sessions.clear()
            self.failures.clear()
            self.record = record

    def login(self, ip, user, password, *, check_only=False):
        with self.lock:
            self.refresh()
            now = time.monotonic()
            self.failures = {k: v for k, v in self.failures.items() if v[1] > now}
            count = self.failures.get(ip, (0, 0))[0]
            if count >= 5 or len(self.failures) >= 128:
                return 429, ""
            valid = isinstance(password, str) and len(password) <= 256 and hmac.compare_digest(
                _digest(password, self.record[:16]), self.record[16:])
            if not valid or user != "admin":
                self.failures[ip] = count + 1, now + 900
                return 401, ""
            self.failures.pop(ip, None)
            if check_only:
                return 200, ""
            if len(self.sessions) >= 16:
                self.sessions.pop(next(iter(self.sessions)))
            token = secrets.token_hex(32)
            self.sessions[token] = ip, secrets.token_hex(32), now + _LIFETIME
            return 200, token

    def session(self, ip, token):
        with self.lock:
            self.refresh()
            owner, csrf, expiry = self.sessions.get(token, (None, "", 0))
            return csrf if owner == ip and expiry > time.monotonic() else ""

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token, None)


def _public(data):
    # Не выдавать ссылки, UUID и ключи, даже если status() в будущем станет их возвращать.
    result = {k: data.get(k) for k in ("active", "running", "rail", "wan", "recover", "preferred", "following",
                                      "latency_limit_ms", "loss_limit_pct", "temporary_priority", "telemetry", "history", "dns", "dns_status",
                                      "routing", "routing_status")}
    for role in ("main", "backup"):
        item = data.get(role) or {}
        result[role] = {k: item.get(k) for k in ("host", "port", "type", "security", "ok", "ms", "mtu", "mtu_actual", "quality")}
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
            events.record("panel", action, 200 <= code < 300, directory=self.server.directory)
            self.event = None
        if not isinstance(data, bytes):
            data = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if etag is not None:
            self.send_header("ETag", etag)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; "
                         "base-uri 'none'; object-src 'none'; form-action 'none'")
        if cookie is not None:
            self.send_header("Set-Cookie", f"{_COOKIE}={cookie}; Path=/; Secure; HttpOnly; "
                             f"SameSite=Strict; Max-Age={_LIFETIME if cookie else 0}")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch()

    def body(self):
        length = int(self.headers.get("Content-Length", "0"))
        if (self.headers.get_content_type() != "application/json" or "Transfer-Encoding" in self.headers
                or length <= 0):
            raise ValueError
        # A full normalized routing form may exceed 32 KiB, including JSON escaping.
        if length > (131072 if self.path == "/api/routing" else 32768):
            raise OverflowError
        obj = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(obj, dict):
            raise ValueError
        return obj

    def dispatch(self):
        self.event = None
        server, ip = self.server, self.client_address[0]
        post = self.command == "POST"
        try:
            data = self.body() if post else {}
        except OverflowError:
            return self.reply(413, {"error": "Запрос слишком большой. Сократите объём данных."})
        except (ValueError, RecursionError):
            return self.reply(400, {"error": "Неверный запрос."})
        if self.headers.get_all("Host") != [server.host]:
            return self.reply(421, {"error": "Откройте панель по IP-адресу роутера."})
        if post and self.headers.get_all("Origin") != ["https://" + server.host]:
            return self.reply(403, {"error": "Неверный источник запроса."})
        if not post and self.path in _ASSETS:
            filename, mime = _ASSETS[self.path]
            return self.reply(200, (Path(__file__).parent / "static" / filename).read_bytes(), mime)
        try:
            if not post and self.path in ("/metrics", "/api/metrics"):
                if not metrics.authorized(self.headers.get_all("Authorization", ()), server.directory):
                    return self.reply(401, {"error": "Требуется токен метрик."})
                snapshot = metrics.snapshot(server.directory)
                if self.path == "/metrics":
                    return self.reply(200, metrics.prometheus(snapshot).encode("utf-8"),
                                      "text/plain; version=0.0.4")
                return self.reply(200, snapshot)
            if post and self.path == "/api/login":
                self.event = "login"
                code, token = server.auth.login(ip, data.get("user"), data.get("password"))
                if code == 429:
                    return self.reply(429, {"error": "Слишком много попыток. Повторите через 15 минут."})
                if not token:
                    return self.reply(401, {"error": "Проверьте имя пользователя и пароль."})
                return self.reply(200, {}, cookie=token)
            token = next((part.strip().split("=", 1)[1] for part in self.headers.get("Cookie", "").split(";")
                          if part.strip().startswith(_COOKIE + "=")), "")
            csrf = server.auth.session(ip, token)
            if not csrf:
                return self.reply(401, {"error": "Войдите в панель."})
            if not post and self.path == "/api/status":
                status = _public(server.status())
                return self.reply(200, dict(status, csrf=csrf), etag=config.policy_etag(status))
            if not post and self.path == "/api/vps/job":
                return self.reply(200, server.job.copy())
            if not post and self.path == "/api/routing/devices":
                rows = clients.inventory(routecheck.devices(), directory=server.directory)
                return self.reply(200, {"devices": rows})
            if not post and self.path == "/api/routing/vpn-subnets":
                return self.reply(200, {"subnets": routing.discover_vpn_subnets(server.directory)})
            if not post and self.path in ("/api/traffic/1", "/api/traffic/7", "/api/traffic/30"):
                return self.reply(200, accounting.report(int(self.path.rsplit("/", 1)[1]), server.directory))
            if not post and self.path == "/api/events":
                return self.reply(200, {"events": events.recent(100, server.directory)})
            if not post and self.path == "/api/history":
                return self.reply(200, {"versions": versions.listing(server.directory)})
            if not post and self.path == "/api/subscriptions":
                return self.reply(200, {"sources": subscriptions.list_nodes(directory=server.directory)})
            if not post and self.path == "/api/profiles":
                current = profiles.status(server.directory)
                primary_rail = config.read(server.directory / "config.json", {}).get("rail")
                used = {row["rail"] for row in current.values()} | {primary_rail}
                return self.reply(200, {"profiles": current, "rails": [rail for rail in pbr.rails() if rail not in used]})
            if not post and self.path == "/api/tools/job":
                return self.reply(200, server.tool_job.copy())
            if post and not hmac.compare_digest(self.headers.get("X-CSRF", "").encode(), csrf.encode()):
                return self.reply(403, {"error": "Обновите страницу и повторите попытку."})
            if post:
                self.event = events.web_action(self.path)
            if post and self.path == "/api/traffic/settings":
                if set(data) != {"enabled"} or type(data["enabled"]) is not bool:
                    return self.reply(400, {"error": "Выберите режим учёта."})
                accounting.configure(data["enabled"], server.directory)
                return self.reply(200, {"enabled": data["enabled"]})
            if post and self.path == "/api/logout":
                server.auth.logout(token)
                return self.reply(200, {}, cookie="")
            if post and self.path in ("/api/history/export", "/api/history/restore"):
                return self.history_action(data)
            if post and self.path.startswith("/api/profiles/"):
                return self.profile_action(self.path.removeprefix("/api/profiles/"), data)
            if post and self.path in ("/api/subscriptions/set", "/api/subscriptions/refresh",
                                      "/api/subscriptions/remove", "/api/subscriptions/apply", "/api/subscriptions/unfollow"):
                return self.subscription_action(data)
            if post and self.path == "/api/channels/swap":
                if data:
                    return self.reply(400, {"error": "Для смены ролей параметры не нужны."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                try:
                    config.swap_roles(server.directory)
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.updating.release()
                return self.reply(200, {})
            if post and self.path == "/api/vps/scan":
                if not server.scanning.acquire(blocking=False):
                    return self.reply(429, {"error": "Дождитесь завершения проверки SSH."})
                try:
                    return self.reply(200, vps.scan(data.get("host"), data.get("ssh_port", 22),
                                                    server.directory))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.scanning.release()
            if post and self.path == "/api/vps/setup":
                if not any(isinstance(data.get(key), dict) for key in ("main", "backup")):
                    return self.reply(400, {"error": "Выберите хотя бы один VPS."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Настройки уже применяются."})
                server.job = dict(running=True, ok=None, message="Проверяю параметры серверов…")
                try:
                    threading.Thread(target=server.setup, args=(data,), daemon=True).start()
                except RuntimeError:
                    server.updating.release()
                    server.job = dict(running=False, ok=False, message="Не удалось запустить настройку VPS.")
                    return self.reply(503, {"error": server.job["message"]})
                return self.reply(202, {"running": True})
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
            if post and self.path == "/api/routing/check":
                if set(data) - {"domain", "mac", "source"} or not isinstance(data.get("domain"), str):
                    return self.reply(400, {"error": "Укажите домен, необязательно MAC и IPv4."})
                if not self.route_slot.acquire(blocking=False):
                    return self.reply(429, {"error": "Дождитесь завершения диагностики."})
                try:
                    return self.reply(200, routecheck.request_check(directory=server.directory, **data))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    self.route_slot.release()
            if post and self.path == "/api/tuning":
                bounds = {"mtu_main": (1280, 1500), "mtu_backup": (1280, 1500), "recover": (0, 86400),
                          "latency_limit_ms": (0, config.MAX_LATENCY_MS), "loss_limit_pct": (0, 100)}
                if not data:
                    return self.reply(400, {"error": "Нет настроек."})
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
                profile = data.get("profile")
                streams, mib, mode = data.get("streams", 4), data.get("mib", 16), data.get("mode", "")
                if kind == "trace":
                    valid = (set(data) == {"kind", "profile", "role"} and role in config.ROLES
                             and profile in ("primary", *profiles.IDS))
                elif kind == "bulk":
                    valid = set(data) == {"kind"}
                else:
                    valid = (kind in ("diagnose", "speed", "mtu") and role in config.ROLES
                             and type(streams) is int and streams in bench.STREAMS
                             and type(mib) is int and mib in bench.SIZES and mode in ("", "bbr", "cubic")
                             and (kind != "mtu" or data.get("confirm") is True)
                             and set(data) <= {"kind", "role", "streams", "mib", "mode", "confirm"})
                if not valid:
                    return self.reply(400, {"error": "Неверные параметры теста или нет подтверждения."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Дождитесь завершения операции."})
                server.tool_job = dict(running=True, ok=None, kind=kind, role=role, message="Запускаю тест…")
                try:
                    threading.Thread(target=server.run_tool, args=(kind, role, streams, mib, mode, profile),
                                     daemon=True).start()
                except RuntimeError:
                    server.updating.release()
                    server.tool_job = dict(running=False, ok=False, message="Не удалось запустить тест.")
                    return self.reply(503, {"error": server.tool_job["message"]})
                return self.reply(202, {"running": True})
            if post and self.path == "/api/configure":
                links = [data.get(role, "") for role in ("main", "backup")]
                if not all(isinstance(x, str) for x in links) or not any(x.strip() for x in links):
                    return self.reply(400, {"error": "Вставьте хотя бы одну ссылку vless://."})
                if not server.updating.acquire(blocking=False):
                    return self.reply(409, {"error": "Настройки уже применяются."})
                try:
                    server.configure(*(link.strip() for link in links))
                except ValueError as exc:
                    return self.reply(400, {"error": str(exc)})
                finally:
                    server.updating.release()
                return self.reply(200, {})
            return self.reply(404, {"error": "Страница не найдена."})
        except Exception:
            return self.reply(500, {"error": "Не удалось выполнить запрос. Проверьте службу на роутере."})

    def history_action(self, data):
        export = self.path.endswith("/export")
        fields = {"profile", "version", "password" if export else "current"}
        if set(data) != fields or not all(isinstance(v, str) for v in data.values()):
            return self.reply(400, {"error": "Выберите версию VLESS."})
        server = self.server
        if not server.updating.acquire(blocking=False):
            return self.reply(409, {"error": "Дождитесь завершения операции."})
        try:
            if export:
                code, _ = server.auth.login(self.client_address[0], "admin", data["password"], check_only=True)
                if code != 200:
                    return self.reply(429 if code == 429 else 403, {"error": "Не удалось подтвердить пароль."})
                _, pair = versions.selection(server.directory, data["profile"], data["version"])
                return self.reply(200, pair)
            versions.restore(data["profile"], data["version"], data["current"], server.directory)
            return self.reply(200, {})
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        finally:
            server.updating.release()

    def profile_action(self, action, data):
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

    def subscription_action(self, data):
        server = self.server
        directory = server.directory
        action = self.path.rsplit("/", 1)[1]
        fields = {"set": {"name", "url", "path"}, "refresh": {"name"}, "remove": {"name"},
                  "apply": {"main", "backup"}, "unfollow": {"profile"}}[action]
        params = dict(data)
        slot = params.pop("profile", "primary") if action == "apply" else params.get("profile", "primary")
        follow = params.pop("follow", False) if action == "apply" else False
        if (set(params) != fields or not all(isinstance(value, str) for value in params.values())
                or type(follow) is not bool or slot not in ("primary", *profiles.IDS)):
            return self.reply(400, {"error": "Проверьте параметры подписки."})
        if not server.updating.acquire(blocking=False):
            return self.reply(409, {"error": "Дождитесь завершения операции."})
        try:
            if action == "set":
                subscriptions.set_source(data["name"], data["url"], data["path"], directory)
            elif action == "refresh":
                subscriptions.refresh(data["name"], directory)
            elif action == "remove":
                subscriptions.remove(data["name"], directory)
            elif action == "unfollow":
                subscriptions.stop_following(slot, directory)
            elif follow or slot != "primary":
                subscriptions.apply(data["main"], data["backup"], slot, follow, directory)
            else:
                server.configure(*subscriptions.pair(data["main"], data["backup"], directory))
        except ValueError as exc:
            return self.reply(400, {"error": str(exc)})
        finally:
            server.updating.release()
        return self.reply(200, {})


class _Panel(ThreadingHTTPServer):
    def run_tool(self, kind, role, streams, mib, mode, profile):
        def progress(message):
            self.tool_job = dict(running=True, ok=None, kind=kind, role=role, message=message)
        try:
            if kind == "diagnose":
                progress("Проверяю HTTPS, DNS через UDP и внешний IPv4…")
                result = diagnostics.diagnose(role)
            elif kind == "bulk":
                progress("Проверяю полную загрузку через каналы всех включённых профилей…")
                result = bulkcheck.run(mib=3, samples=1, timeout=12)
            elif kind == "trace":
                progress("Выполняю TCP-трассировку по WAN…")
                result = routecheck.request_trace(profile, role, directory=self.directory)
            elif kind == "speed":
                progress("Замер загрузки и отдачи через выбранный TUN…")
                cfg = config.read(self.directory / "config.json")
                fingerprint = hashlib.sha256(cfg[role].encode()).hexdigest()
                mtu = config.mtu_for(cfg, role)
                actual = self.status().get(role, {}).get("mtu_actual")
                if actual != mtu:
                    raise ValueError("Дождитесь применения сохранённого MTU перед замером.")
                result = diagnostics.speed(role, streams, mib)
                if self.status().get(role, {}).get("mtu_actual") != mtu:
                    raise ValueError("MTU изменился во время замера.")
                result["mtu"] = mtu
                result["mode"] = mode
                if mode:
                    # Only compare the same endpoint, MTU, size, number of streams and test IP.
                    key = (role, fingerprint, mtu, streams, mib, result["target_ip"])
                    pair = self.speed_runs.setdefault(key, {})
                    pair[mode] = result.copy()
                    if len(self.speed_runs) > 24:
                        self.speed_runs.pop(next(iter(self.speed_runs)))
                    if "bbr" in pair and "cubic" in pair:
                        result["comparison"] = {m: {"download_mbps": row["samples"][-1]["mbps"],
                                                    "upload_mbps": row["upload_mbps"]}
                                                for m, row in pair.items()}
            else:
                result = diagnostics.tune(role, progress)
            ok, message = True, "Тест завершён."
            if kind == "bulk" and not result["ok"]:
                ok, message = False, "Часть загрузок завершилась с ошибкой."
            elif kind == "trace":
                ok = result["reached"]
                if not ok:
                    message = "Трассировка завершилась без подтверждения адреса назначения."
            self.tool_job = dict(running=False, ok=ok, kind=kind, role=role,
                                 message=message, result=result)
        except ValueError as exc:
            self.tool_job = dict(running=False, ok=False, kind=kind, role=role, message=str(exc))
        except Exception:
            self.tool_job = dict(running=False, ok=False, kind=kind, role=role,
                                 message="Ошибка теста. Проверьте доступность TUN и настройки.")
        finally:
            self.updating.release()

    def setup(self, data):
        # Only sanitized progress is visible to the browser. A refresh never
        # replays the SSH credentials or starts the installation twice.
        def progress(message):
            self.job = dict(running=True, ok=None, message=message)
        try:
            vps.provision(data, self.directory, progress)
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
        self.auth = _Auth(directory)
        self.status, self.configure = status, configure
        self.tune = tune if tune is not None else configure
        self.directory = Path(directory)
        self.job = dict(running=False, ok=None, message="")
        self.tool_job = dict(running=False, ok=None, message="")
        self.speed_runs = {}
        self.scanning = threading.BoundedSemaphore(2)
        self.updating = threading.Lock()
        self.workers = threading.BoundedSemaphore(12)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
        self.tls.load_cert_chain(Path(directory) / "web.crt", Path(directory) / "web.key")
        super().__init__((bind, port), _Handler)
        self.host = bind if self.server_port == 443 else f"{bind}:{self.server_port}"

    def verify_request(self, request, client_address):
        return _local(client_address[0]) and self.workers.acquire(blocking=False)

    def process_request_thread(self, request, client_address):
        # TLS в отдельном потоке, чтобы медленный клиент не останавливал приём новых.
        try:
            request.settimeout(_Handler.timeout)
            with self.tls.wrap_socket(request, server_side=True) as conn:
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
