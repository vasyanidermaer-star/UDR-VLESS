"""Private VLESS subscriptions with optional verified, same-country replacement."""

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

from . import chain, config, countries, events, links, profiles, routeconfig, routelists, versions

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


ALIASES = {"usa": "US", "uk": "GB", "великобритания": "GB", "голландия": "NL",
           "турция": "TR", "turkey": "TR", "россия": "RU", "russia": "RU"}
LABELS = {label.casefold(): code for code, labels in countries.NAMES.items() for label in labels}
LABELS.update(ALIASES)
COUNTRY_NAME = re.compile(r"(?<![^\W_])(?:" + "|".join(re.escape(s) for s in sorted(LABELS, key=len, reverse=True))
                          + r")(?![^\W_])")


def country_for(label):
    flag = FLAG.search(label)
    if flag:
        code = "".join(chr(ord(c) - 0x1f1e6 + 65) for c in flag[0])
        return code if code in countries.NAMES else None
    match = COUNTRY_NAME.search(label.casefold())
    if match:
        return LABELS[match[0]]
    code = re.match(r"^[\[( ]*([A-Z]{2})(?=$|[\W_\d])", label)
    return code[1] if code and code[1] in countries.NAMES else None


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
        country = country_for(remark)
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
    if path != "direct" and chain.primary(active):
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


def pair(main, backup, directory=config.BASE, *, single=False):
    data = _read(directory)
    selected = []
    if type(single) is not bool or single and backup:
        raise ValueError("Для одиночного режима выберите только основной узел.")
    for selector in ((main,) if single else (main, backup)):
        name, _, node = selector.partition("/")
        if not NODE.fullmatch(node):
            raise ValueError("Укажите узел в формате имя-подписки/ID.")
        record = _lookup(data, name)
        if node not in record["nodes"]:
            raise ValueError("Узел отсутствует в текущем списке подписки.")
        selected.append(record["nodes"][node]["url"])
    return tuple(selected)


def _source_id(record):
    return hashlib.sha256(record["url"].encode()).hexdigest()


def apply(main, backup, slot="primary", follow=False, directory=config.BASE, *, single=False):
    """Attach the opt-in to a concrete source URL and to the selected node IDs."""
    with _locked(directory) as data:
        links_pair = pair(main, backup, directory, single=single)
        tracking = {}
        if follow:
            for role, selector in zip(config.ROLES, (main, backup)[:len(links_pair)]):
                source, identity = selector.split("/")
                record = data[source]
                row = record["nodes"][identity]
                country = row["country"] or country_for(row["name"])
                if not country or row["security"] not in ("tls", "reality"):
                    raise ValueError("Для автозамены у каждого узла нужны страна и TLS или REALITY.")
                tracking[role] = {"source": source, "feed": _source_id(record), "id": identity,
                                  "country": country}
        if slot == "primary":
            config.update(*links_pair, directory=directory, follow=tracking, single=single)
        else:
            old = versions.current(directory, slot)
            updated = dict(old, **dict(zip(config.ROLES, links_pair)))
            config.select_mode(updated, single)
            versions.replace(directory, slot, old, updated, tracking)


def stop_following(slot, directory=config.BASE):
    old = versions.current(directory, slot)
    if old.get("follow"):
        versions.replace(directory, slot, old, old, ips=old["ips"])


def _replacement(directory, entry, role, rule, source, avoid, offset, stop):
    from . import vps

    before = links.parse_vless(entry[role])
    if before["security"] not in ("tls", "reality") or not rule.get("country"):
        return None
    candidates = [(key, row) for key, row in source["nodes"].items()
                  if (row["country"] or country_for(row["name"])) == rule["country"]
                  and row["security"] == before["security"] and row["type"] == before["type"]]
    if not candidates:
        return None
    start = offset % len(candidates)
    results = []
    # Bound CPU, connection attempts and memory on the router. A later retry
    # rotates through the next part of a large same-country inventory.
    for key, node in (candidates[start:] + candidates[:start])[:4]:
        if stop.is_set():
            return None
        try:
            server = links.parse_vless(node["url"])
            if (server["security"] != before["security"] or server["type"] != before["type"]
                    or server["flow"] != before["flow"] or bool(before["pcs"]) and not server["pcs"]
                    or before["encryption"] != "none" and server["encryption"] == "none"):
                continue
            address = routelists.resolve_public(server["host"])
            if not address or address in avoid or not routeconfig.public4(address):
                continue
            duration = vps.verify_link(directory, node["url"], entry["wan"], address=address)
            results.append((duration, key, node["url"], address))
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
    return min(results) if results else None


def reconcile_followed(directory, stop, attempts):
    data = _read(directory)
    if not data:
        return
    entries = {"primary": config.read(directory / "config.json", {}), **profiles.read_registry(directory)}
    for slot, old in entries.items():
        tracking = old.get("follow")
        if not tracking or not old.get("enabled", True):
            continue
        next_pair, next_tracking, ips = old.copy(), tracking.copy(), list(old["ips"])
        for index, role in enumerate(config.base_roles(old)):
            rule = tracking.get(role)
            source = data.get(rule["source"]) if rule else None
            if (not source or _source_id(source) != rule["feed"] or rule["id"] in source["nodes"]
                    or stop.is_set()):
                continue
            previous_nodes, _ = parse(old[role].encode("utf-8"))
            if rule["id"] not in previous_nodes:
                continue
            last, stamp, offset = attempts.get((slot, role), (-RETRY, None, 0))
            now = time.monotonic()
            if now - last < RETRY and source["updated"] == stamp:
                continue
            attempts[slot, role] = (now, source["updated"], offset + 4)
            avoid = set(ips[:index] + ips[index + 1:]) | {r["ip"] for r in chain.items(old)}
            best = _replacement(directory, old, role, rule, source, avoid, offset, stop)
            if best:
                _, node, next_pair[role], ips[index] = best
                next_tracking[role] = dict(rule, id=node)
        if next_pair == old or stop.is_set():
            continue
        with _locked(directory) as latest:
            if latest != data:
                continue
            if versions.replace(directory, slot, old, next_pair, next_tracking, ips=ips):
                events.record("monitor", "subscriptions.replaced", True, slot, directory)
                print("Узел подписки заменён после проверки VLESS. Профиль", slot, flush=True)


def run_refreshes(stop, directory=config.BASE):
    attempted, replacements = {}, {}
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
            if not stop.is_set():
                reconcile_followed(directory, stop, replacements)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
            print("Не удалось обновить подписки или выбрать проверенную замену.", flush=True)
        stop.wait(60)
