"""CN domain suffixes. Never execute directives from the upstream file."""
import hashlib
import re
import threading
import time

from . import chain, config, routelists

URL = ("https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/"
       "master/accelerated-domains.china.conf")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def parse(raw):
    if not raw.endswith(b"\n") or len(raw) > 12_000_000:
        raise ValueError("Geo URL CN: неполный или слишком большой файл.")
    names = set()
    for line in raw.decode("ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("/")
        if len(parts) != 3 or parts[0] != "server=" or parts[2] != "114.114.114.114":
            raise ValueError("Geo URL CN: неизвестный формат.")
        name = parts[1].lower()
        if len(name) > 253 or not all(LABEL.fullmatch(s) for s in name.split(".")):
            raise ValueError("Geo URL CN: неверное имя.")
        # Ignore broad suffixes such as .top and .wang.
        if "." in name or name == "cn":
            names.add(name)
    if not 50000 <= len(names) <= 300000 or not {"cn", "jd.com", "baidu.com"} <= names:
        raise ValueError("Geo URL CN: неполный список доменов.")
    return frozenset(names)


class Domains:
    def __init__(self, base):
        self.path = base / "geo-url-cn.json"
        self.request = base / "routes-refresh.json"
        self.names = frozenset()
        self.updated = self.retry = 0
        self.thread = self.error = self.token = None
        self.lock = threading.Lock()

    def matches(self, name):
        names = self.names
        while name:
            if name in names:
                return True
            name = name.partition(".")[2]
        return False

    def prepare(self, active, path):
        try:
            token = config.read(self.request, {}).get("token")
        except (ValueError, OSError, AttributeError, RecursionError):
            token = None
        if not isinstance(token, str) or len(token) != 32:
            token = None
        with self.lock:
            if self.thread and self.thread.is_alive():
                return
            forced = token and token != self.token
            if not forced and (time.monotonic() < self.retry or
                               0 <= time.time() - self.updated < routelists.AGE):
                return
            if self.names and path == "tunnel" and not chain.primary(active):
                return
            self.thread = threading.Thread(target=self._work, args=(active, path, token), daemon=True)
            self.thread.start()

    def _work(self, active, path, token):
        if not self.names:
            try:
                data = config.read(self.path)
                raw = data["content"].encode("ascii")
                if (hashlib.sha256(raw).hexdigest() == data["sha256"]
                        and type(data["updated"]) is int and data["updated"] > 0):
                    names = parse(raw)
                    with self.lock:
                        self.names, self.updated = names, data["updated"]
                        self.token, self.error = data.get("token"), None
                    return
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                pass
        try:
            raw = routelists.fetch(URL, active, path)
            names = parse(raw)
            if len(names) < len(self.names) * 0.8:
                raise ValueError("Geo URL CN: число доменов уменьшилось более чем на 20%.")
            now = int(time.time())
            config.save(self.path, dict(content=raw.decode("ascii"), updated=now,
                                        token=token, sha256=hashlib.sha256(raw).hexdigest()))
        except (ValueError, OSError, RuntimeError) as exc:
            with self.lock:
                self.error, self.token = str(exc)[:160], token
                self.retry = time.monotonic() + routelists.RETRY
            return
        with self.lock:
            self.names, self.updated = names, now
            self.error, self.retry, self.token = None, 0, token

    def status(self):
        with self.lock:
            return dict(count=len(self.names), updated=self.updated, error=self.error,
                        downloading=bool(self.thread and self.thread.is_alive()))
