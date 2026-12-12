"""Local accounts, one-time codes, role boundaries and revocable browser sessions."""
import base64
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
from pathlib import Path
import re
import secrets
import struct
import threading
import time

from . import config

USERS = "web-users.json"
STEPS = "web-totp-steps.json"
USERNAME = re.compile(r"[a-z][a-z0-9_-]{0,30}")
SECRET = re.compile(r"[A-Z2-7]{32}")
ROLES = ("viewer", "operator")
LIFETIME = 1800
IDLE = 900
MAX_ACCOUNTS = 16


def digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)


def valid_password(password):
    if (not isinstance(password, str) or not 12 <= len(password) <= 256 or not password.strip()
            or re.search(r"[\ud800-\udfff]", password)):
        raise ValueError("Пароль должен содержать от 12 до 256 символов.")


def _username(name):
    if not isinstance(name, str) or not USERNAME.fullmatch(name):
        raise ValueError("Имя пользователя должно начинаться с латинской буквы и содержать до 31 знака a–z, 0–9, _ и -.")
    return name


@contextmanager
def _lock(directory):
    with (directory / ".web-users.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def records(directory=config.BASE):
    users = config.read(directory / USERS, {})
    if not isinstance(users, dict) or len(users) > MAX_ACCOUNTS + 1:
        raise ValueError("Неверный список пользователей панели.")
    for name, row in users.items():
        _username(name)
        if (not isinstance(row, dict) or not isinstance(row.get("totp", ""), str)
                or ("totp" in row and not SECRET.fullmatch(row["totp"]))):
            raise ValueError("Повреждена запись пользователя.")
        if name == "admin":
            if set(row) - {"totp"}:
                raise ValueError("Неверная запись основного администратора.")
        elif (set(row) - {"role", "record", "totp"} or row.get("role") not in ROLES
              or not isinstance(row.get("record"), str) or not re.fullmatch(r"[a-f0-9]{96}", row["record"])):
            raise ValueError("Неверная роль или запись пароля.")
    return users


def identities(directory=config.BASE):
    data = records(directory)
    existing = (directory / "web.auth").read_bytes()
    if len(existing) != 48:
        raise ValueError("Повреждён web.auth. Задайте пароль заново.")
    data["admin"] = dict(data.get("admin", {}), role="admin", record=existing.hex())
    return data


def public(users):
    return [{"name": name, "role": row["role"], "totp": "totp" in row} for name, row in sorted(users.items())]


def set_user(name, role, password, directory=config.BASE):
    if _username(name) == "admin" or role not in ROLES:
        raise ValueError("Укажите отдельное имя и роль viewer либо operator.")
    valid_password(password)
    salt = secrets.token_bytes(16)
    record = (salt + digest(password, salt)).hex()
    with _lock(directory):
        data = records(directory)
        if name not in data and len(set(data) - {"admin"}) >= MAX_ACCOUNTS:
            raise ValueError("Допускается до 16 дополнительных пользователей.")
        data[name] = dict(data.get(name, {}), record=record, role=role)
        config.save(directory / USERS, data)


def remove_user(name, directory=config.BASE):
    with _lock(directory):
        data = records(directory)
        if _username(name) == "admin" or name not in data:
            raise ValueError("Выберите дополнительного пользователя.")
        del data[name]
        config.save(directory / USERS, data)


def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def totp(secret, step):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = mac[-1] & 15
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7fffffff
    return f"{value % 1000000:06d}"


def _consume(directory, name, key, code):
    """RFC 6238, one step of clock tolerance and persistent replay protection."""
    if not isinstance(code, str) or not re.fullmatch("[0-9]{6}", code):
        return False
    current = int(time.time()) // 30
    steps = config.read(directory / STEPS, {})
    tag = hashlib.sha256(key.encode()).hexdigest()
    prior = steps.get(name, {})
    previous = prior.get("step", -1) if prior.get("tag") == tag else -1
    for step in (current, current - 1, current + 1):
        if step >= 0 and step > previous and hmac.compare_digest(totp(key, step), code):
            steps = {k: v for k, v in steps.items() if v.get("step", 0) >= current - 2}
            steps[name] = {"tag": tag, "step": step}
            config.save(directory / STEPS, steps)
            return True
    return False


def factor(name, key, code=None, directory=config.BASE, *, recovery=False, expected=None):
    with _lock(directory):
        entries = identities(directory)
        if _username(name) not in entries or (expected is not None and entries[name] != expected):
            raise ValueError("Пользователь изменился. Войдите заново.")
        data = records(directory)
        row = data.setdefault(name, {})
        if key is not None:
            if "totp" in row or not SECRET.fullmatch(key) or not _consume(directory, name, key, code):
                raise ValueError("Не удалось подтвердить код. Проверьте часы и повторите.")
            row["totp"] = key
        else:
            if "totp" not in row or (not recovery and not _consume(directory, name, row["totp"], code)):
                raise ValueError("Неверный или использованный код.")
            del row["totp"]
        config.save(directory / USERS, data)


def permitted(role, post, path):
    if role == "admin":
        return True
    if not post:
        return path in ("/api/status", "/api/access", "/api/profiles", "/api/vps/job", "/api/tools/job")
    if path in ("/api/logout", "/api/session/touch", "/api/session/revoke",
                "/api/totp/begin", "/api/totp/finish", "/api/totp/disable"):
        return True
    return role == "operator" and path == "/api/profiles/priority"


class Auth:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.lock = threading.RLock()
        self.failures = {}
        self.sessions = {}
        self.users = {}
        self.rates = {}
        self.refresh()

    def refresh(self):
        users = identities(self.directory)
        now = time.monotonic()
        for token, session in list(self.sessions.items()):
            name = session["user"]
            if (self.users.get(name) != users.get(name) or session["expiry"] <= now
                    or session["touched"] + IDLE <= now):
                del self.sessions[token]
        self.users = users

    def rate(self, ip, post):
        with self.lock:
            minute = int(time.monotonic() // 60)
            self.rates = {k: v for k, v in self.rates.items() if v[0] == minute}
            if ip not in self.rates and len(self.rates) >= 512:
                return False
            bucket = self.rates.setdefault(ip, [minute, 0, 0])
            bucket[1] += 1
            bucket[2] += int(post)
            return bucket[1] <= 1200 and bucket[2] <= 240

    def login(self, ip, user, password, code=None, *, check_only=False):
        with self.lock:
            self.refresh()
            now = time.monotonic()
            self.failures = {k: v for k, v in self.failures.items() if v[1] > now}
            count = self.failures.get(ip, (0, 0))[0]
            if count >= 5 or len(self.failures) >= 128:
                return 429, ""
            account = self.users.get(user) if isinstance(user, str) else None
            record = bytes.fromhex((account or self.users["admin"])["record"])
            valid = (isinstance(password, str) and len(password) <= 256
                     and not re.search(r"[\ud800-\udfff]", password)
                     and hmac.compare_digest(digest(password, record[:16]), record[16:]))
            if valid and account and "totp" in account and not check_only:
                with _lock(self.directory):
                    valid = identities(self.directory).get(user) == account and _consume(
                        self.directory, user, account["totp"], code)
            if not valid or not account:
                self.failures[ip] = count + 1, now + 900
                return 401, ""
            self.failures.pop(ip, None)
            if check_only:
                return 200, ""
            if len(self.sessions) >= 32:
                self.sessions.pop(next(iter(self.sessions)))
            token = secrets.token_hex(32)
            self.sessions[token] = dict(ip=ip, csrf=secrets.token_hex(32), expiry=now + LIFETIME,
                                        touched=now, started=int(time.time()), id=secrets.token_hex(12),
                                        user=user, role=account["role"])
            return 200, token

    def get(self, ip, token):
        with self.lock:
            self.refresh()
            session = self.sessions.get(token)
            if not session or session["ip"] != ip:
                return None
            return {k: session[k] for k in ("user", "role", "csrf", "id")}

    def session(self, ip, token):
        return (self.get(ip, token) or {}).get("csrf", "")

    def access(self, token):
        with self.lock:
            self.refresh()
            if token not in self.sessions:
                raise ValueError("Сеанс завершён.")
            current = self.sessions[token]
            user = current["user"]
            admin = current["role"] == "admin"
            sessions = [{**{k: row[k] for k in ("ip", "id", "user", "started", "role")}, "current": key == token}
                        for key, row in self.sessions.items() if admin or row["user"] == user]
            return {"user": user, "role": current["role"], "totp": "totp" in self.users[user],
                    "users": public(self.users) if admin else [], "sessions": sessions}

    def change(self, token, action, data):
        with self.lock:
            self.refresh()
            session = self.sessions.get(token)
            if not session:
                raise ValueError("Сеанс завершён.")
            user = session["user"]
            session["touched"] = time.monotonic()
            if action == "session/touch":
                return {}
            if action == "session/revoke":
                for other, row in list(self.sessions.items()):
                    if (other != token and (session["role"] == "admin" or row["user"] == user)
                            and row["id"] == data.get("id")):
                        self.sessions.pop(other)
                        return {}
                raise ValueError("Другой сеанс не найден.")
            if action == "totp/finish":
                pending = session.get("pending")
                if not pending or pending[1] < time.monotonic() or pending[2] >= 5:
                    raise ValueError("Начните подключение TOTP заново.")
                pending[2] += 1
                factor(user, pending[0], data.get("code"), self.directory, expected=self.users[user])
                self.refresh()
                return {"reauth": True}
            code, _ = self.login(session["ip"], user, data.get("password"), check_only=True)
            if code != 200 or token not in self.sessions:
                raise ValueError("Не удалось подтвердить пароль.")
            if action == "totp/begin" and "totp" not in self.users[user]:
                key = new_secret()
                session["pending"] = [key, time.monotonic() + 300, 0]
                return {"secret": key}
            if action == "totp/disable":
                if session.get("factor_failures", 0) >= 5:
                    self.sessions.pop(token, None)
                    raise ValueError("Войдите заново.")
                session["factor_failures"] = session.get("factor_failures", 0) + 1
                factor(user, None, data.get("code"), self.directory, expected=self.users[user])
                self.refresh()
                return {"reauth": True}
            if session["role"] != "admin":
                raise ValueError("Требуется роль администратора.")
            if action == "users/set":
                set_user(data.get("name"), data.get("role"), data.get("new_password"), self.directory)
            elif action == "users/remove":
                remove_user(data.get("name"), self.directory)
            else:
                raise ValueError("Проверьте параметры пользователя.")
            self.refresh()
            return {}

    def logout(self, token):
        with self.lock:
            self.sessions.pop(token, None)
