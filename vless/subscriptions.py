"""Private subscription cache and explicit selection of VLESS servers."""

import base64
import binascii
from contextlib import contextmanager
import fcntl
import hashlib
import json
import re
import subprocess
import time
from urllib.parse import urlsplit

from . import config, links, routeconfig, routelists

REGISTRY = "subscriptions.json"
PATHS = ("auto", "tunnel", "direct")
MAX_BYTES = 2 * 1024 * 1024
MAX_NODES = 512
MAX_SOURCES = 8
INTERVAL = 24 * 60 * 60
RETRY = 30 * 60
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,23}")
NODE = re.compile(r"[0-9a-f]{24}")
FLAG = re.compile(r"[\U0001f1e6-\U0001f1ff]{2}")


def _name(value):
    if not NAME.fullmatch(value):
        raise ValueError("Имя подписки должно содержать до 24 символов a–z, 0–9, «-» или «_».")
    return value


def _read(directory):
    data = config.read(directory / REGISTRY, {})
    if not isinstance(data, dict) or len(data) > MAX_SOURCES:
        raise ValueError("Некорректный реестр подписок.")
    return data


def _lookup(data, name):
    if _name(name) not in data:
        raise ValueError("Подписка не найдена.")
    return data[name]


@contextmanager
def _locked(directory):
    with (directory / ".subscriptions.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield _read(directory)


def _store(directory, name, previous, record):
    with _locked(directory) as data:
        if data.get(name) != previous:
            raise ValueError("Подписка изменилась во время загрузки. Повторите операцию.")
        if name not in data and len(data) >= MAX_SOURCES:
            raise ValueError("Можно сохранить до восьми подписок.")
        data[name] = record
        config.save(directory / REGISTRY, data)


def parse(raw):
    if len(raw) > MAX_BYTES:
        raise ValueError("Размер подписки превышает 2 МиБ.")
    try:
        if b"vless://" not in raw.lower():
            encoded = b"".join(raw.split())
            raw = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        lines = raw.decode("utf-8-sig").splitlines()
    except (UnicodeError, binascii.Error):
        raise ValueError("Подписка должна содержать список ссылок VLESS в UTF-8 или Base64.") from None
    result, skipped = {}, 0
    for row in lines:
        url = row.strip()
        if not url or url.startswith("#"):
            continue
        try:
            values = links.parse_vless(url)
        except ValueError:
            skipped += 1
            continue
        remark = values.pop("remark")
        flag = FLAG.search(remark)
        country = "".join(chr(ord(c) - 0x1f1e6 + 65) for c in flag[0]) if flag else None
        identity = hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()[:24]
        result.setdefault(identity, {"url": url, "host": values["host"], "port": values["port"],
                                     "type": values["type"], "security": values["security"],
                                     "name": remark, "country": country})
        if len(result) > MAX_NODES:
            raise ValueError("В подписке больше 512 разных VLESS-узлов.")
    if not result:
        raise ValueError("Подписка не содержит поддерживаемых VLESS-ссылок.")
    return result, skipped


def _curl(args, url):
    # Pass the URL via stdin. A subscription URL can include an access token.
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            proc.stdin.write(('url = "' + url + '"\n').encode("ascii"))
            proc.stdin.close()
            payload = proc.stdout.read(MAX_BYTES + 5)
            if len(payload) > MAX_BYTES + 4:
                raise ValueError("Размер подписки превышает 2 МиБ.")
            if proc.wait(timeout=3) == 0 and payload.endswith(b"\n200"):
                return payload[:-4]
        finally:
            if proc.poll() is None:
                proc.kill()
    return None


def fetch(url, active, path):
    if not isinstance(url, str) or '"' in url:
        raise ValueError("Нужен корректный HTTPS URL подписки.")
    routeconfig.source_url(url)
    if path not in PATHS:
        raise ValueError("Маршрут подписки: auto, tunnel или direct.")
    host = urlsplit(url).hostname
    ip = routelists.resolve_public(host)
    if not ip:
        raise ValueError("У источника подписки нет публичного IPv4.")
    candidates = []
    if path != "direct" and active in config.NAMES:
        candidates.append(["--interface", "if!" + active])
    if path != "tunnel":
        candidates.append([])
    for binding in candidates:
        args = ["curl", "-q", "-4", "-fsS", "--globoff", "--proto", "=https", "--noproxy", "*",
                "--connect-timeout", "6", "--max-time", "22", "--max-filesize", str(MAX_BYTES),
                "--resolve", "%s:443:%s" % (host, ip), "--write-out", "\n%{http_code}",
                "--config", "-", *binding]
        try:
            raw = _curl(args, url)
        except (OSError, subprocess.SubprocessError):
            continue
        if raw is not None:
            return raw
    raise ValueError("Не удалось скачать подписку по выбранному маршруту.")


def _download(directory, name, previous, url, path):
    active = config.status(directory=directory).get("active")
    nodes, skipped = parse(fetch(url, active, path))
    record = dict(url=url, path=path, nodes=nodes, skipped=skipped, updated=int(time.time()))
    _store(directory, name, previous, record)
    return dict(name=name, nodes=len(nodes), skipped=skipped)


def set_source(name, url, path, directory=config.BASE):
    name = _name(name)
    return _download(directory, name, _read(directory).get(name), url, path)


def refresh(name, directory=config.BASE):
    previous = _lookup(_read(directory), name)
    return _download(directory, name, previous, previous["url"], previous["path"])


def remove(name, directory=config.BASE):
    with _locked(directory) as data:
        _lookup(data, name)
        del data[name]
        config.save(directory / REGISTRY, data)


def list_nodes(name=None, country=None, directory=config.BASE):
    data = _read(directory)
    if name:
        data = {name: _lookup(data, name)}
    return {
        key: {"path": record["path"], "updated": record["updated"], "skipped": record["skipped"],
              "nodes": [{"id": node, **{k: row[k] for k in ("name", "host", "port", "type", "security", "country")}}
                        for node, row in record["nodes"].items() if not country or row["country"] == country]}
        for key, record in sorted(data.items())
    }


def pair(main, backup, directory=config.BASE):
    data = _read(directory)
    selected = []
    for selector in (main, backup):
        name, _, node = selector.partition("/")
        if not NODE.fullmatch(node):
            raise ValueError("Укажите узел в формате имя-подписки/ID.")
        record = _lookup(data, name)
        if node not in record["nodes"]:
            raise ValueError("Узел отсутствует в текущем списке подписки.")
        selected.append(record["nodes"][node]["url"])
    return tuple(selected)


def run_refreshes(stop, directory=config.BASE):
    attempted = {}
    while not stop.is_set():
        try:
            data = _read(directory)
            for name, record in sorted(data.items()):
                if stop.is_set():
                    break
                now = time.monotonic()
                if time.time() - record["updated"] < INTERVAL or now - attempted.get(name, -RETRY) < RETRY:
                    continue
                attempted[name] = now
                try:
                    _download(directory, name, record, record["url"], record["path"])
                except (OSError, ValueError):
                    print("Не удалось обновить подписку " + name, flush=True)
        except (OSError, ValueError, KeyError, TypeError):
            print("Не удалось прочитать реестр подписок.", flush=True)
        stop.wait(60)
