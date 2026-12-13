"""Check a new HTTPS port from the administrator's device before switching listeners."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import hmac
import re
import secrets
import threading
import time

from . import certificates, config

LIFETIME = 120
EXPIRED = "Проверка порта завершилась. Запустите её заново."


class _Code(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path != "/" or self.headers.get_all("Host") != [self.server.host] or not self.server.valid():
            self.send_error(404)
            return
        body = (self.server.pin + "\n").encode("ascii")
        self.send_response(200)
        for key, value in (("Cache-Control", "no-store"), ("X-Frame-Options", "DENY"),
                           ("Content-Type", "text/plain; charset=utf-8"), ("X-Content-Type-Options", "nosniff"),
                           ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", "default-src 'none'"),
                           ("Content-Length", str(len(body)))):
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)
        self.server.visited.set()


class Trial(HTTPServer):
    """Serve only a one-time code over TLS. Never accept a user session on the trial port."""
    timeout = .2

    def __init__(self, panel, ip, session, port):
        if type(port) is not int or not 1024 <= port <= 65535 or port == panel.server_port:
            raise ValueError("Укажите другой порт от 1024 до 65535.")
        self.source = ip
        self.session = session
        self.host = certificates.address(panel.bind, port, panel.certificate)
        self.previous = dict(bind=panel.bind, port=panel.server_port)
        self.tls = panel.tls
        self.pin = f"{secrets.randbelow(1000000):06d}"
        self.attempts = 0
        self.visited = threading.Event()
        self.stop = threading.Event()
        self.deadline = time.monotonic() + LIFETIME
        try:
            super().__init__((panel.bind, port), _Code)
        except OSError:
            raise ValueError("Не удалось открыть порт. Проверьте, свободен ли он.") from None
        self.worker = threading.Thread(target=self.run, daemon=True)
        try:
            self.worker.start()
        except RuntimeError:
            self.server_close()
            raise ValueError("Не удалось запустить проверку порта.") from None

    def verify_request(self, request, client_address):
        return self.valid() and client_address[0] == self.source

    def finish_request(self, request, client_address):
        request.settimeout(2)
        try:
            with self.tls.wrap_socket(request, server_side=True) as conn:
                super().finish_request(conn, client_address)
        except OSError:
            pass

    def valid(self):
        return not self.stop.is_set() and time.monotonic() < self.deadline

    def run(self):
        try:
            while self.valid():
                self.handle_request()
        finally:
            self.stop.set()
            self.server_close()

    def cancel(self):
        self.stop.set()

    def claim(self, panel, ip, session, code):
        if (not self.valid() or session != self.session or ip != self.source or self.tls is not panel.tls
                or self.previous != dict(bind=panel.bind, port=panel.server_port)):
            raise ValueError(EXPIRED)
        if not (self.visited.is_set() and isinstance(code, str) and re.fullmatch("[0-9]{6}", code)
                and hmac.compare_digest(code, self.pin)):
            self.attempts += 1
            if self.attempts >= 3:
                self.cancel()
                raise ValueError(EXPIRED)
            raise ValueError("Откройте проверочную страницу и введите код с неё.")
        # Transfer the already bound socket. There is no unbind/rebind race.
        listener = self.socket.dup()
        self.cancel()
        self.worker.join(3)
        if self.worker.is_alive() or time.monotonic() >= self.deadline:
            listener.close()
            raise ValueError(EXPIRED)
        return listener


def change(panel, action, data, ip, token, identity):
    # The request handler has already checked administrator access, Origin,
    # Host and CSRF. Bind both phases to the original session and LAN address.
    fields = {"check": {"port", "password"}, "confirm": {"code"}, "cancel": set()}
    if action not in fields or set(data) != fields[action]:
        raise ValueError("Проверьте параметры смены порта.")
    if action == "check":
        status, _ = panel.auth.login(ip, identity["user"], data["password"], check_only=True)
        if status != 200:
            return (429 if status == 429 else 403), {"error": "Не удалось подтвердить пароль."}
    with panel.certificate_lock:
        current = panel.auth.get(ip, token)
        if not current or current["role"] != "admin" or current["id"] != identity["id"]:
            raise ValueError(EXPIRED)
        trial = panel.port_trial
        if action == "cancel":
            if trial and trial.session == identity["id"]:
                trial.cancel()
            return 200, {}
        if panel.closed or panel.next_listener:
            raise ValueError("Дождитесь завершения операции.")
        if action == "check":
            if certificates.read(panel.directory) != panel.certificate:
                raise ValueError("Перед сменой порта проверьте сертификат панели.")
            if trial and trial.valid():
                if trial.session != identity["id"]:
                    raise ValueError("Дождитесь завершения операции.")
                trial.cancel()
            if trial and trial.worker.is_alive():
                trial.worker.join(3)
                if trial.worker.is_alive():
                    raise ValueError("Дождитесь завершения операции.")
            trial = Trial(panel, ip, identity["id"], data["port"])
            panel.port_trial = trial
            return 200, dict(host=trial.host, seconds=LIFETIME)
        if not trial:
            raise ValueError(EXPIRED)
        listener = trial.claim(panel, ip, identity["id"], data["code"])
        try:
            from .core import _lock
            with _lock(panel.directory / "install.lock", False), _lock(panel.directory / ".config.lock"), panel.auth.lock:
                target = panel.directory / "web.json"
                if (panel.closed or panel.auth.get(ip, token) != current or config.read(target, {}) != trial.previous
                        or target.is_symlink() or certificates.read(panel.directory) != panel.certificate):
                    raise ValueError(EXPIRED)
                panel.auth.reset_origin([trial.host, panel.tls.udr_fingerprint])
                try:
                    config.save(target, dict(bind=panel.bind, port=trial.server_port))
                except OSError:
                    panel.auth.reset_origin([panel.host, panel.tls.udr_fingerprint])
                    raise
                panel.host, panel.server_port = trial.host, trial.server_port
                panel.port_trial = None
                panel.next_listener = listener
                return 200, dict(host=panel.host)
        except BaseException:
            listener.close()
            raise
