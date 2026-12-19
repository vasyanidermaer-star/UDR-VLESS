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

from . import config, web_sessions

USERS = "web-users.json"
STEPS = "web-totp-steps.json"
USERNAME = re.compile(r"[a-z][a-z0-9_-]{0,30}")
SECRET = re.compile(r"[A-Z2-7]{32}")
ROLES = ("viewer", "operator", "admin")
OWNER_ONLY = "Дополнительными администраторами управляет только основной admin."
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
        elif (set(row) - {"role", "record", "totp", "delegated"} or row.get("role") not in ROLES
              or (row.get("delegated") is not True if row.get("role") == "admin" else "delegated" in row)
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


def _authorize(directory, actor, name, role):
    if actor is None:
        return
    user, expected = actor
    accounts = identities(directory)
    if accounts.get(user) != expected or expected.get("role") != "admin":
        raise ValueError("Пользователь изменился. Войдите заново.")
    if name == user or user != "admin" and ("admin" in (role, accounts.get(name, {}).get("role"))):
        raise ValueError(OWNER_ONLY)


def set_user(name, role, password, directory=config.BASE, *, actor=None):
    if _username(name) == "admin" or role not in ROLES:
        raise ValueError("Укажите отдельное имя и роль viewer, operator или admin.")
    valid_password(password)
    salt = secrets.token_bytes(16)
    record = (salt + digest(password, salt)).hex()
    with _lock(directory):
        _authorize(directory, actor, name, role)
        data = records(directory)
        if name not in data and len(set(data) - {"admin"}) >= MAX_ACCOUNTS:
            raise ValueError("Допускается до 16 дополнительных пользователей.")
        data[name] = dict(data.get(name, {}), record=record, role=role)
        if role == "admin":
            data[name]["delegated"] = True
        else:
            data[name].pop("delegated", None)
        config.save(directory / USERS, data)


def remove_user(name, directory=config.BASE, *, actor=None):
    with _lock(directory):
        data = records(directory)
        if _username(name) == "admin" or name not in data:
            raise ValueError("Выберите дополнительного пользователя.")
        _authorize(directory, actor, name, None)
        del data[name]
        config.save(directory / USERS, data)


def change_password(directory, name, password, expected):
    """Keep the original role, TOTP secret and replay counter. Revoke affected sessions."""
    valid_password(password)
    if name == "admin":
        from .web import set_password
        set_password(directory, password, expected=expected)
        return
    salt = secrets.token_bytes(16)
    record = (salt + digest(password, salt)).hex()
    with _lock(directory):
        data = records(directory)
        if name not in data or data[name] != expected:
            raise ValueError("Пользователь изменился. Войдите заново.")
        data[name]["record"] = record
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
    if path in ("/api/logout", "/api/password", "/api/session/touch", "/api/session/revoke",
                "/api/totp/begin", "/api/totp/finish", "/api/totp/disable"):
        return True
    return role == "operator" and path == "/api/profiles/priority"


class Auth:
    def __init__(self, directory, origin=""):
        self.directory = Path(directory)
        self.store = web_sessions.Store(self.directory, origin)
        self.lock = threading.RLock()
        self.failures = {}
        self.users = identities(self.directory)
        self.settings = web_sessions.policy(self.directory)
        self.rates = {}
        self.sessions = self.store.load(self.users, self.settings, time.monotonic())
        if self.store.file.exists():
            self._save()  # Discard stale records even if a former certificate or account is later restored.

    def _save(self):
        self.store.save(self.sessions, self.users, self.settings)

    def reset_origin(self, origin):
        with self.lock:
            store = web_sessions.Store(self.directory, origin)
            self.sessions.clear()
            self._save()
            self.store = store

    def refresh(self):
        users = identities(self.directory)
        settings = web_sessions.policy(self.directory)
        now = time.monotonic()
        old = len(self.sessions)
        if settings != self.settings or self.users["admin"]["record"] != users["admin"]["record"]:
            self.sessions.clear()
        for digest, session in list(self.sessions.items()):
            name = session["user"]
            pending = session.get("pending")
            if pending and (pending[1] <= now or pending[2] >= 5):
                session.pop("pending", None)
            if self.users.get(name) != users.get(name) or web_sessions.expired(session, settings, now):
                del self.sessions[digest]
        self.users = users
        self.settings = settings
        if old != len(self.sessions):
            self._save()

    def rate(self, ip, post):
        with self.lock:
            minute = int(time.monotonic() // 60)
            self.rates = {k: v for k, v in self.rates.items() if v[0] == minute}
            if ip not in self.rates and len(self.rates) >= 512:
                return False
            bucket = self.rates.setdefault(ip, [minute, 0, 0])
            bucket[1] += 1
            bucket[2] += int(post)
            limits = web_sessions.limits(self.settings)
            return (bucket[1] <= limits["requests_per_minute"]
                    and (not post or bucket[2] <= limits["posts_per_minute"]))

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
            self.sessions[web_sessions.key(token)] = dict(
                ip=ip, created=now, touched=now, started=int(time.time()), id=secrets.token_hex(12),
                user=user, role=account["role"], factor_failures=0)
            self._save()
            return 200, token

    def get(self, ip, token):
        with self.lock:
            self.refresh()
            digest = web_sessions.key(token)
            session = self.sessions.get(digest)
            if not session or session["ip"] != ip:
                return None
            return dict(user=session["user"], role=session["role"], id=session["id"], csrf=web_sessions.csrf(token))

    def session(self, ip, token):
        return (self.get(ip, token) or {}).get("csrf", "")

    def access(self, token):
        with self.lock:
            self.refresh()
            digest = web_sessions.key(token)
            if digest not in self.sessions:
                raise ValueError("Сеанс завершён.")
            current = self.sessions[digest]
            user = current["user"]
            admin = current["role"] == "admin"
            sessions = [{**{k: row[k] for k in ("ip", "id", "user", "started", "role")}, "current": key == digest}
                        for key, row in self.sessions.items() if admin or row["user"] == user]
            return {"user": user, "role": current["role"], "totp": "totp" in self.users[user],
                    "users": public(self.users) if admin else [], "sessions": sessions,
                    "policy": web_sessions.public(self.settings),
                    **({"limits": web_sessions.limits(self.settings)} if admin else {})}

    def change(self, token, action, data):
        with self.lock:
            self.refresh()
            digest = web_sessions.key(token)
            session = self.sessions.get(digest)
            if not session:
                raise ValueError("Сеанс завершён.")
            user = session["user"]
            session["touched"] = time.monotonic()
            if action == "session/touch":
                self._save()
                return {}
            if action == "session/revoke":
                for other, row in list(self.sessions.items()):
                    if (other != digest and (session["role"] == "admin" or row["user"] == user)
                            and row["id"] == data.get("id")):
                        self.sessions.pop(other)
                        self._save()
                        return {}
                raise ValueError("Другой сеанс не найден.")
            if action == "totp/finish":
                pending = session.get("pending")
                if not pending or pending[1] <= time.monotonic() or pending[2] >= 5:
                    raise ValueError("Начните подключение TOTP заново.")
                pending[2] += 1
                factor(user, pending[0], data.get("code"), self.directory, expected=self.users[user])
                self.refresh()
                return {"reauth": True}
            code, _ = self.login(session["ip"], user, data.get("password"), check_only=True)
            if code != 200 or digest not in self.sessions:
                raise ValueError("Не удалось подтвердить пароль.")
            if action == "password":
                if set(data) != {"password","new_password"} or data["new_password"] == data["password"]:
                    raise ValueError("Задайте новый пароль, отличный от текущего.")
                change_password(self.directory, user, data["new_password"], self.users[user])
                self.refresh()
                return {"reauth":True}
            if action == "totp/begin" and "totp" not in self.users[user]:
                key = new_secret()
                session["pending"] = [key, time.monotonic() + 300, 0]
                return {"secret": key, "user": user, "expires_in": 300}
            if action == "totp/disable":
                if session.get("factor_failures", 0) >= 5:
                    self.sessions.pop(digest, None)
                    self._save()
                    raise ValueError("Войдите заново.")
                session["factor_failures"] = session.get("factor_failures", 0) + 1
                self._save()
                factor(user, None, data.get("code"), self.directory, expected=self.users[user])
                self.refresh()
                return {"reauth": True}
            if session["role"] != "admin":
                raise ValueError("Требуется роль администратора.")
            if action in ("session/policy", "session/revoke-all"):
                fields = {k: v for k, v in data.items() if k != "password"}
                if action == "session/revoke-all" and fields:
                    raise ValueError("Для отзыва сеансов нужен только пароль.")
                with _lock(self.directory):
                    web_sessions.change(self.directory, fields if action == "session/policy" else None)
                self.refresh()
                return {"reauth": True}
            if action == "users/set":
                required = {"name","password","role","new_password"}
                if data.get("role") == "admin":
                    if user != "admin" or data.get("grant") is not True:
                        raise ValueError(OWNER_ONLY)
                    required.add("grant")
                if set(data) != required:
                    raise ValueError("Проверьте параметры пользователя.")
                set_user(data["name"], data["role"], data["new_password"], self.directory,
                         actor=(user, self.users[user]))
            elif action == "users/remove":
                remove_user(data.get("name"), self.directory, actor=(user, self.users[user]))
            else:
                raise ValueError("Проверьте параметры пользователя.")
            self.refresh()
            return {}

    def logout(self, token):
        with self.lock:
            self.sessions.pop(web_sessions.key(token), None)
            self._save()
