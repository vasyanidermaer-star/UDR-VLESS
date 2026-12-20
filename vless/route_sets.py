"""DNS and IPv4 membership is keyed by destination, independently of its current exit."""
import hashlib
import re
import threading
import time

from . import chain, config, pbr, routeconfig as policy, routelists

OWNED = re.compile(r"UVA_(?:L|D[46])_[0-9a-f]{20}")
TEMP = "UVA_stage"
CACHE = "route-exits.json"


def name(row, family=4):
    key = hashlib.sha256((row["kind"] + "\0" + row["value"]).encode()).hexdigest()[:20]
    if row["kind"] == "vpn":
        return "source_" + key  # status identifier only, never an ipset
    return "UVA_" + ("D" + str(family) if row["kind"] == "domain" else "L") + "_" + key


def source(row):
    return policy.GEO_URL % row["value"] if row["kind"] == "country" else row["value"]


def ensure_domains(rows, existing):
    # A change in the exit must immediately affect addresses still in the
    # client's DNS cache. Only removing a selector retires its learned IPs.
    missing = []
    for row in rows:
        if row["kind"] == "domain":
            for family, addr in ((4, "inet"), (6, "inet6")):
                key = name(row, family)
                if key not in existing:
                    missing.append("create %s hash:ip family %s timeout 3600 hashsize 64 maxelem 4096 -exist" %
                                   (key, addr))
    if missing:
        routelists.restore("\n".join(missing) + "\n")


def prune(existing, rows, busy=False):
    wanted = {name(row) for row in rows} | {name(row, 6) for row in rows if row["kind"] == "domain"}
    remove = [key for key in existing - wanted if OWNED.fullmatch(key) and
              (not busy or not key.startswith("UVA_L_"))]
    if not busy and TEMP in existing:
        remove.append(TEMP)
    if remove:
        routelists.restore("".join("destroy %s\n" % key for key in sorted(remove)))


class Bank:
    """One bounded downloader for all assignments. Never block the failover loop."""
    def __init__(self, base):
        self.base = base
        self.lock = threading.Lock()
        self.thread = None
        self.request = None
        self.wanted = {}
        self.ready = {}
        self.errors = {}
        self.again = {}

    def busy(self):
        return bool(self.thread and self.thread.is_alive())

    def reset(self):
        with self.lock:
            self.wanted = {}
            self.ready.clear()
            self.again.clear()
            self.errors.clear()

    def prepare(self, rows, path, active, existing):
        wanted = {name(row): source(row) for row in rows if row["kind"] in ("list", "country")}
        if not wanted:
            self.reset()
            return {}
        try:
            token = config.read(self.base / "routes-refresh.json", {}).get("token")
            if not isinstance(token, str) or not re.fullmatch("[0-9a-f]{32}", token):
                token = None
        except (ValueError, RecursionError, AttributeError, OSError):
            token = None
        now = time.monotonic()
        with self.lock:
            self.wanted = wanted
            for key in list(self.ready):
                if key not in wanted or key not in existing:
                    self.ready.pop(key)
                    self.again.pop(key, None)
            for record in (self.errors, self.again):
                for key in set(record) - set(wanted):
                    record.pop(key)
            force = bool(token and self.request != token)
            pending = [key for key in wanted if force or now >= self.again.get(key, 0)]
            if pending and not self.busy():
                self.request = token
                self.thread = threading.Thread(target=self._work,
                    args=(wanted, pending, path, active, force, token), daemon=True)
                self.thread.start()
            return dict(self.ready)

    def _active(self, key, work):
        with self.lock:
            return self.wanted.get(key) == work.get(key)

    def _install(self, key, record, work):
        nets = record["nets"]
        stamp = record["timestamp"]
        with self.lock:
            total = sum(n for k, n in self.ready.items() if k != key)
        if (not isinstance(nets, list) or type(stamp) is not int or not 0 < stamp < 2**63
                or len(nets) + total > 2 * routelists.MAX_NETS):
            raise ValueError("Превышен размер набора назначений или повреждён кэш.")
        if not self._active(key, work):
            return
        routelists.swap(key, nets, temp=TEMP)
        with self.lock:
            if self.wanted.get(key) == work.get(key):
                self.ready[key] = len(nets)
                self.errors.pop(key, None)
                age = time.time() - stamp
                self.again[key] = time.monotonic() + (max(0, routelists.AGE - age) if age >= 0 else 0)

    def _work(self, wanted, pending, path, active, force, token):
        try:
            old = config.read(self.base / CACHE, {})
            cache = {key: old[key] for key in wanted if isinstance(old, dict) and isinstance(old.get(key), dict)}
        except (OSError, ValueError, RecursionError):
            cache = {}
        # Restore every complete cache before the first potentially slow HTTPS request.
        for key in pending:
            if key in cache and key not in self.ready:
                try:
                    self._install(key, cache[key], wanted)
                except (KeyError, OSError, TypeError, ValueError, RuntimeError):
                    cache.pop(key, None)
        changed = False
        for key in pending:
            if not self._active(key, wanted):
                continue
            if (not force or cache.get(key, {}).get("token") == token) and self.again.get(key, 0) > time.monotonic():
                continue
            if path == "tunnel" and not chain.primary(active):
                with self.lock:
                    self.errors[key] = "Ожидается канал для загрузки."
                    self.again[key] = time.monotonic() + 5
                continue
            try:
                opts = dict(mode="blocked", list_urls=wanted[key], list_path=path)
                nets = routelists.download(opts, active)
                record = dict(timestamp=int(time.time()), nets=nets, token=token)
                self._install(key, record, wanted)
                cache[key] = record
                changed = True
            except (ValueError, OSError, TypeError, RuntimeError):
                with self.lock:
                    self.errors[key] = "Не удалось обновить список назначения."
                    self.again[key] = time.monotonic() + routelists.RETRY
        if changed:
            with self.lock:
                keep = {key: data for key, data in cache.items() if key in self.wanted}
            if keep:
                try:
                    config.save(self.base / CACHE, keep)
                except OSError:
                    with self.lock:
                        self.errors.update({key: "Не удалось записать кэш назначений." for key in keep})

    def status(self):
        with self.lock:
            return dict(downloading=self.busy(), counts=dict(self.ready),
                        errors={key: {"error": error} for key, error in self.errors.items() if key in self.wanted})
