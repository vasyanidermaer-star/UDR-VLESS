"""Download IPv4 lists away from the failover loop; activate via atomic ipset swap."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlsplit

from . import chain, config, pbr, routeconfig as policy

MAX_NETS = 262144
MAX_BYTES = 20_000_000
AGE = 86400
RETRY = 300
PREFIX = "UVR_L_"
TEMP = "UVR_L_stage"


def key_for(d):
    sources = policy.list_sources(d)
    if not sources:
        return None
    # GeoIP inclusion/exclusion uses the same country data.
    return hashlib.sha256(json.dumps(sources, separators=(",", ":")).encode()).hexdigest()[:20]


def _public_network(net):
    return (policy.public4(net.network_address) and policy.public4(net.broadcast_address)
            and not any(net.overlaps(local) for local in policy.LOCAL4))


def clean(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("Список слишком велик.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError:
        raise ValueError("Список не является текстом.") from None
    out = set()
    for line in text.splitlines():
        value = line.split("#", 1)[0].strip()
        if not value:
            continue
        try:
            net = ipaddress.IPv4Network(value, strict=False)
        except ValueError:
            # Do not silently interpret HTML, arbitrary JSON, scripts or
            # partially corrupt files as a complete list.
            raise ValueError("Список содержит строку, не являющуюся IPv4/CIDR.") from None
        if net.prefixlen < 8 or not _public_network(net):
            continue
        out.add(net)
        if len(out) > MAX_NETS:
            raise ValueError("Превышен лимит сетей.")
    if not out:
        raise ValueError("Список не содержит публичных IPv4-сетей.")
    return out


def resolve_public(host):
    try:
        return str(ipaddress.IPv4Address(host)) if policy.public4(host) else None
    except ValueError:
        pass
    try:
        proc = subprocess.run(["getent", "ahostsv4", host], text=True, capture_output=True,
                              timeout=8, check=True)
        for line in proc.stdout.splitlines():
            ip = line.split()[0]
            if policy.public4(ip):
                return str(ipaddress.IPv4Address(ip))
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        pass
    raise ValueError("Не удалось получить публичный IPv4 источника.")


def fetch(url, active, path):
    policy.source_url(url)
    host = urlsplit(url).hostname
    ip = resolve_public(host)
    if not ip:
        raise ValueError("Источник не имеет публичного IPv4.")
    if path == "tunnel":
        candidates = [active] if chain.primary(active) else []
    elif path == "direct":
        candidates = [None]
    else:
        candidates = ([active] if chain.primary(active) else []) + [None]
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "list"
        for iface in candidates:
            # No redirects to unvalidated destinations. TLS verification,
            # pinned DNS, no inherited proxies or curlrc.
            args = ["curl", "-q", "-4", "-fsS", "--proto", "=https",
                    "--noproxy", "*", "--connect-timeout", "10", "--max-time", "50",
                    "--max-filesize", str(MAX_BYTES), "--resolve", "%s:443:%s" % (host, ip),
                    "--write-out", "%{http_code}", "-o", str(target)]
            if iface:
                args += ["--interface", "if!" + iface]
            try:
                result = subprocess.run(args + [url], capture_output=True, timeout=55)
                if result.returncode == 0 and result.stdout == b"200":
                    return target.read_bytes()
            except (OSError, subprocess.SubprocessError):
                continue
    raise ValueError("Не удалось скачать HTTPS-список по выбранному маршруту.")


def download(d, active, fetcher=fetch):
    networks = set()
    for url in policy.list_sources(d):
        networks.update(clean(fetcher(url, active, d["list_path"])))
        if len(networks) > MAX_NETS:
            raise ValueError("Превышен общий лимит IPv4-сетей.")
    if not networks:
        raise ValueError("Нет готовых списков.")
    if d["mode"] == "blocked" and d["list_urls"] == policy.BLOCKED_URL and len(networks) < 100:
        raise ValueError("Стандартный список подозрительно мал.")
    return [str(n) for n in ipaddress.collapse_addresses(sorted(networks))]


def restore(text, timeout=45):
    try:
        result = subprocess.run(["ipset", "restore"], input=text, text=True,
                                capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Не удалось запустить ipset restore.") from None
    if result.returncode:
        raise RuntimeError("ipset restore: " + result.stderr.strip()[:160])


def swap(name, nets, *, temp=TEMP):
    if not nets or len(nets) > MAX_NETS:
        raise ValueError("Пустой или слишком большой список.")
    # All lines were validated before saving. Validate cached values again
    # before building ipset commands.
    parsed = []
    for value in nets:
        if not isinstance(value, str):
            raise ValueError("Недопустимый IPv4/CIDR в списке.")
        net = ipaddress.IPv4Network(value)
        if not _public_network(net):
            raise ValueError("В списке есть непубличная сеть.")
        parsed.append(str(net))
    if len(set(parsed)) != len(parsed):
        raise ValueError("Повторяющиеся сети в списке.")
    names = pbr._run("ipset", "list", "-n").splitlines()
    if temp in names:
        pbr._run("ipset", "destroy", temp)
    pbr._run("ipset", "create", name, "hash:net", "family", "inet",
             "hashsize", "16384", "maxelem", str(MAX_NETS), "-exist")
    try:
        lines = ["create %s hash:net family inet hashsize 16384 maxelem %d" % (temp, MAX_NETS)]
        lines.extend("add %s %s" % (temp, x) for x in parsed)
        restore("\n".join(lines) + "\n")
        pbr._run("ipset", "swap", temp, name)
    finally:
        if temp in pbr._run("ipset", "list", "-n").splitlines():
            pbr._run("ipset", "destroy", temp)


class Lists:
    def __init__(self, base=config.BASE, runtime=config.RUN):
        self.base, self.runtime = Path(base), Path(runtime)
        self.lock = threading.Lock()
        self.thread = None
        self.key = None
        self.error = None
        self.next_try = 0
        self.last_request = None
        self.cache = None
        self.cache_revision = None
        self.count = 0
        self.updated = None
        self.worker_ready = None

    def reset(self, key=None):
        # A previous download can still be in flight. Never wait for it in
        # the monitor, and never publish its result for a different policy.
        with self.lock:
            self.key, self.next_try, self.error = key, 0, None
            self.count, self.updated, self.worker_ready = 0, None, None

    def busy(self):
        return bool(self.thread and self.thread.is_alive())

    def _work(self, d, active, key, cached=None, token=None):
        invalid_cache = False
        try:
            # All expensive download/parse and bulk ipset loading happens
            # here, not in the health-check loop.
            if cached is None:
                nets = download(d, active)
                record = dict(key=key, timestamp=int(time.time()), nets=nets)
                if token:
                    # Atomically acknowledge the request with its completed
                    # cache. Never consume a newer request made during I/O.
                    record["refresh_token"] = token
            else:
                record = cached
                nets = record["nets"]
            with self.lock:
                if self.key != key:
                    return
            swap(PREFIX + key, nets)
            if cached is None:
                with self.lock:
                    if self.key != key:
                        return
                config.save(self.base / "route-lists.json", record)
            error = None
        except (OSError, ValueError, RuntimeError) as exc:
            error = str(exc)[:180] or type(exc).__name__
            invalid_cache = cached is not None and isinstance(exc, ValueError)
        with self.lock:
            if self.key == key:
                self.error = error
                if cached is None:
                    self.last_request = token
                if invalid_cache:
                    # Keep the file revision so prepare() skips this broken
                    # snapshot until it changes. Retry via download next tick.
                    if self.cache is cached:
                        self.cache = None
                    self.next_try = 0
                    return
                if error is None:
                    self.worker_ready = (key, len(nets), record["timestamp"])
                self.next_try = time.monotonic() + (RETRY if error else
                    max(0, min(AGE, record["timestamp"] + AGE - time.time())))

    def prepare(self, d, active):
        key = key_for(d)
        if key != self.key:
            self.reset(key)
        if key is None:
            return None
        path = self.base / "route-lists.json"
        try:
            info = path.stat()
            revision = (info.st_ino, info.st_mtime_ns, info.st_size)
            if revision != self.cache_revision:
                try:
                    self.cache = config.read(path)
                except (ValueError, RecursionError):
                    self.cache = None
                self.cache_revision = revision
        except OSError:
            self.cache, self.cache_revision = None, None
        with self.lock:
            cache = self.cache if isinstance(self.cache, dict) and self.cache.get("key") == key else None
            completed = self.worker_ready
        name = PREFIX + key
        ready = None
        cache_valid = bool(cache and isinstance(cache.get("nets"), list) and cache["nets"]
                           and type(cache.get("timestamp")) is int and 0 < cache["timestamp"] < 2**63)
        if completed and completed[0] == key and name in pbr._run("ipset", "list", "-n").splitlines():
            _, self.count, self.updated = completed
            ready = name
        else:
            self.count, self.updated = 0, None
            if completed and completed[0] == key:
                self.next_try = min(self.next_try, time.monotonic())
        try:
            req = config.read(self.base / "routes-refresh.json", {})
        except (ValueError, RecursionError):
            req = {}
        token = req.get("token") if isinstance(req, dict) else None
        if not isinstance(token, str) or len(token) != 32:
            token = None
        stale = not self.updated or time.time() - self.updated >= AGE or time.time() < self.updated
        with self.lock:
            forced = bool(token and token != self.last_request and token != (cache or {}).get("refresh_token"))
            if (forced or (stale and time.monotonic() >= self.next_try)) and not self.busy():
                # Restore the last complete cache first, even offline. Fetch
                # afterwards if it is stale or a refresh was requested.
                restore_cache = cache if cache_valid and ready is None and cache is self.cache else None
                if restore_cache is not None or d["list_path"] != "tunnel" or chain.primary(active):
                    self.next_try = time.monotonic() + RETRY
                    self.thread = threading.Thread(target=self._work,
                        args=(dict(d), active, key, restore_cache, token), daemon=True)
                    self.thread.start()
        return ready

    def status(self):
        with self.lock:
            return dict(count=self.count, updated=self.updated,
                        downloading=self.busy(), error=self.error)

    def prune(self, keep=None):
        for name in pbr._run("ipset", "list", "-n").splitlines():
            if name != keep and (name == TEMP or
                                 (name.startswith(PREFIX) and len(name) == len(PREFIX) + 20
                                  and all(c in "0123456789abcdef" for c in name[len(PREFIX):]))):
                pbr._run("ipset", "destroy", name)
