"""Private VLESS subscriptions with optional verified, same-country replacement."""

import base64
import binascii
from contextlib import contextmanager
import fcntl
import hashlib
import json
import re
import socket
import subprocess
import time
from urllib.parse import urlsplit

from . import chain, config, countries, events, links, profiles, routeconfig, routelists, versions
from . import subscription_watch as watch

REGISTRY = "subscriptions.json"
PATHS = ("auto", "tunnel", "direct", "direct-first")
COMPAT = "v2rayn"
USER_AGENT = "v2rayN/7.10.5"
COMPAT_NODES = 500
MAX_REDIRECTS = 3
BAD_URL = "Нужен корректный HTTPS URL подписки."
BAD_REDIRECT = watch.FAULTS["redirect"]
BAD_FORMAT = "Проверьте параметры подписки."
TOO_LARGE = watch.FAULTS["size"]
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


def source_options(data):
    """Keep the original API shape when no optional settings are supplied."""
    options = {}
    if "compat" in data:
        if data["compat"] != COMPAT:
            raise ValueError(BAD_FORMAT)
        options["compat"] = COMPAT
    if "refresh_on_failure" in data:
        if type(data["refresh_on_failure"]) is not bool:
            raise ValueError(BAD_FORMAT)
        options["refresh_on_failure"] = data["refresh_on_failure"]
    return options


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


def _node_id(values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()[:24]


def parse(raw):
    nodes, stats = _inventory(raw)
    return nodes, stats["skipped"]


def _inventory(raw, compat=None):
    if len(raw) > MAX_BYTES:
        raise ValueError(TOO_LARGE)
    try:
        if b"vless://" not in raw.lower():
            encoded = b"".join(raw.split())
            raw = base64.b64decode(encoded + b"=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
        lines = raw.decode("utf-8-sig").splitlines()
    except (UnicodeError, binascii.Error):
        raise ValueError("Подписка должна содержать список ссылок VLESS в UTF-8 или Base64.") from None
    result, skipped, duplicates, overflow = {}, 0, 0, 0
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
        identity = _node_id(values)
        if identity in result:
            duplicates += 1
            continue
        if compat == COMPAT and len(result) >= COMPAT_NODES:
            overflow += 1
            continue
        result[identity] = {"url": url, "host": values["host"], "port": values["port"],
                            "type": values["type"], "security": values["security"],
                            "name": remark, "country": country}
        if len(result) > MAX_NODES:
            raise ValueError("В подписке больше 512 разных VLESS-узлов.")
    if not result:
        raise ValueError(watch.FAULTS["format"])
    return result, dict(skipped=skipped, duplicates=duplicates, overflow=overflow)


def _curl(args, url):
    # Pass the URL via stdin. A subscription URL can include an access token.
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as proc:
        try:
            proc.stdin.write(('url = "' + url + '"\n').encode("ascii"))
            proc.stdin.close()
            # Keep curl's result separate from the body, even if a 30x
            # contains valid-looking VLESS links. Never follow it in curl.
            payload = proc.stdout.read(MAX_BYTES + 1032)
            if len(payload) >= MAX_BYTES + 1032:
                raise ValueError(TOO_LARGE)
            code = proc.wait(timeout=3)
            if code == 63:
                raise ValueError(TOO_LARGE)
            body, separator, trailer = payload.rpartition(b"\n")
            status, tab, target = trailer.partition(b"\t")
            if len(body) > MAX_BYTES:
                raise ValueError(TOO_LARGE)
            # Do not replay a token over another route after an HTTP
            # refusal, certificate failure or TLS handshake error.
            if code in (35, 51, 53, 54, 58, 59, 60, 66, 77, 80, 82, 83, 90, 91):
                raise ValueError(watch.FAULTS["tls"])
            if code == 22 or (separator and tab and status.isdigit() and int(status) >= 400):
                key = "auth" if status in (b"401", b"403", b"407") else "http"
                raise ValueError(watch.FAULTS[key])
            if not separator or not tab or code:
                return None
            if status == b"200":
                return body
            if status in (b"301", b"302", b"303", b"307", b"308"):
                if not target or not target.isascii():
                    raise ValueError(BAD_REDIRECT)
                return target.decode("ascii")
            raise ValueError(watch.FAULTS["http"])
        finally:
            if proc.poll() is None:
                proc.kill()


def _endpoint(url, compat):
    """Validate the authority exactly as passed to curl before resolving it."""
    if (not isinstance(url, str) or len(url) > 1024 or '"' in url or "\\" in url or "#" in url
            or any(not 33 <= ord(c) <= 126 for c in url)):
        raise ValueError(BAD_URL)
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = 443 if parts.port is None else parts.port
        if (not host or parts.scheme != "https" or not port
                or parts.netloc.lower() not in (host, f"{host}:{port}")):
            raise ValueError
        # Reject alternate numeric spellings such as 127.1 and dotted hex.
        if re.fullmatch(r"(?:0x[\da-f]+|\d+)(?:\.(?:0x[\da-f]+|\d+))*", host):
            if not routeconfig.public4(host):
                raise ValueError
        routeconfig.source_url(parts._replace(netloc=host).geturl() if compat == COMPAT else url)
    except ValueError:
        raise ValueError(BAD_URL if compat else
                         "Подписка требует публичного HTTPS на порту 443. Для другого порта включите совместимость.") from None
    address = routelists.resolve_public(host)
    if not address or not routeconfig.public4(address):
        raise ValueError(watch.FAULTS["dns"])
    return f"{host}:{port}:{address}"


def fetch(url, active, path, *, compat=None):
    if compat not in (None, COMPAT) or path not in PATHS:
        raise ValueError(BAD_FORMAT)
    first = _endpoint(url, compat)
    candidates = []
    if path != "direct" and chain.primary(active):
        candidates.append(["--interface", "if!" + active])
    if path != "tunnel":
        candidates.append([])
    if path == "direct-first":
        candidates.reverse()
    if not candidates:
        raise ValueError(watch.FAULTS["inactive"])
    # Bound the entire chain across both routes to the controller's timeout.
    deadline = time.monotonic() + 55
    for binding in candidates:
        current, pinned, seen = url, first, {url}
        for hop in range(MAX_REDIRECTS + 1):
            remaining = int(deadline - time.monotonic())
            if remaining < 1:
                break
            args = ["curl", "-q", "-4", "-fsS", "--globoff", "--proto", "=https", "--noproxy", "*",
                    "--connect-timeout", "6", "--max-time", str(min(remaining, 22)),
                    "--max-filesize", str(MAX_BYTES), "--resolve", pinned,
                    "--write-out", "\n%{http_code}\t%{redirect_url}", "--config", "-", *binding]
            if compat:
                args.extend(["--user-agent", USER_AGENT])
            try:
                raw = _curl(args, current)
            except (OSError, subprocess.SubprocessError):
                break
            if raw is None:
                break
            if isinstance(raw, bytes):
                return raw
            if not compat:
                raise ValueError("Источник перенаправляет запрос. Проверьте URL или включите совместимость.")
            if hop == MAX_REDIRECTS or raw in seen:
                raise ValueError(BAD_REDIRECT)
            try:
                pinned = _endpoint(raw, compat)
            except (ValueError, OSError):
                raise ValueError(BAD_REDIRECT) from None
            current = raw
            seen.add(current)
    raise ValueError(watch.FAULTS["network"])


def _download(directory, name, previous, url, path, *, compat=None, refresh_on_failure=False, trigger=None):
    if compat not in (None, COMPAT) or type(refresh_on_failure) is not bool:
        raise ValueError(BAD_FORMAT)
    options = dict(compat=compat) if compat else {}
    if trigger and not watch.note(directory, name, previous, trigger, "checking"):
        raise ValueError("Подписка изменилась во время загрузки. Повторите операцию.")
    try:
        active = config.status(directory=directory).get("active")
        nodes, counts = _inventory(fetch(url, active, path, **options), compat)
        if refresh_on_failure:
            options["refresh_on_failure"] = True
        record = dict(url=url, path=path, nodes=nodes, updated=int(time.time()), **options, **counts)
        _store(directory, name, previous, record)
    except (OSError, ValueError) as error:
        if trigger:
            watch.note(directory, name, previous, trigger, "failed", error=error)
        raise
    if trigger:
        try:
            watch.note(directory, name, record, trigger, "updated")
        except OSError:
            pass  # A status write cannot undo a saved source.
    return dict(name=name, nodes=len(nodes), **options, **counts)


def set_source(name, url, path, directory=config.BASE, *, compat=None, refresh_on_failure=False):
    name = _name(name)
    return _download(directory, name, _read(directory).get(name), url, path, compat=compat,
                     refresh_on_failure=refresh_on_failure)


def _refresh(directory, name, previous, trigger):
    return _download(directory, name, previous, previous["url"], previous["path"], trigger=trigger,
                     compat=previous.get("compat"), refresh_on_failure=previous.get("refresh_on_failure", False))


def refresh(name, directory=config.BASE):
    return _refresh(directory, name, _lookup(_read(directory), name), "manual")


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
              "revision": chain.revision(record), "compat": record.get("compat"),
              "refresh_on_failure": record.get("refresh_on_failure") is True,
              "last_refresh": watch.public(directory, key, record),
              "duplicates": record.get("duplicates", 0), "overflow": record.get("overflow", 0),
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


def _node(source, node_id):
    if not isinstance(node_id, str) or not NODE.fullmatch(node_id):
        raise ValueError("Укажите узел в формате имя-подписки/ID.")
    node = source["nodes"].get(node_id)
    if not node:
        raise ValueError("Узел отсутствует в текущем списке подписки.")
    values = links.parse_vless(node["url"])
    values.pop("remark")
    if _node_id(values) != node_id or any(node[k] != values[k] for k in ("host", "port", "type", "security")):
        raise ValueError("Данные узла изменились. Обновите список подписки.")
    return node["url"], values


def _profile(slot, directory):
    from . import pbr
    if slot not in chain.SLOTS:
        raise ValueError("Проверьте параметры подписки.")
    profile = (config.read(directory / "config.json", {}) if slot == "primary"
               else profiles.read_registry(directory).get(slot, {}))
    if not profile.get("enabled", True):
        raise ValueError("Профиль выключен.")
    try:
        binding = pbr._validate(profile)
    except RuntimeError:
        raise ValueError("Сначала настройте профиль PBR.") from None
    return profile, binding


def _target(selector, slot, directory):
    """Use a stored identity, never an address, port, URL or interface from the request."""
    if not isinstance(selector, str):
        raise ValueError("Проверьте параметры подписки.")
    name, _, node_id = selector.partition("/")
    source = _lookup(_read(directory), name)
    link, values = _node(source, node_id)
    return link, values, _profile(slot, directory)[1], _source_id(source)


def _connect_ms(wan, address, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, wan.encode("ascii") + b"\0")
        conn.settimeout(4)
        start = time.monotonic()
        try:
            conn.connect((address, port))
        except OSError:
            return None
        return max(1, round(1000 * (time.monotonic() - start)))


@contextmanager
def _checking(directory):
    with (directory / ".node-check.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Дождитесь завершения проверки узла.") from None
        yield


def measure(selector, slot="primary", directory=config.BASE, *, pinned=False, expected=None):
    """One explicit, read-only check. Never install a TUN or switch a profile."""
    from . import vps
    with _checking(directory):
        target = _target(selector, slot, directory)
        link, server, binding, _ = target
        wan = binding["wan"]
        if expected is not None and (link, wan, target[3]) != expected:
            raise ValueError("Профиль или подписка изменились. Повторите проверку.")
        try:
            address = routelists.resolve_public(server["host"])
            if not address or not routeconfig.public4(address):
                raise ValueError("Для проверки узла нужен публичный IPv4.")
        except (ValueError, OSError):
            if expected is None:
                raise
            address = None
        # Pin the same IP in the TCP check and Xray, even for a rotating hostname.
        try:
            tcp = _connect_ms(wan, address, server["port"]) if address else None
        except OSError:
            raise ValueError("Не удалось привязать проверку к WAN профиля.") from None
        https = None
        if not address:
            status = "dns_failed"
        elif tcp is None:
            status = "tcp_failed"
        elif server["security"] == "none" and server["encryption"] == "none":
            status = "unprotected"
        else:
            try:
                https = vps.verify_link(directory, link, wan, address=address)
                status = "ok"
            except vps.LinkUnreachable:
                status = "https_failed"
            except ValueError:
                # A rejected Xray configuration should not hide working alternatives.
                if expected is None:
                    raise
                status = "xray_failed"
        if target != _target(selector, slot, directory):
            raise ValueError("Профиль или подписка изменились. Повторите проверку.")
        result = dict(node=selector, profile=slot, status=status, tcp_ms=tcp, https_ms=https,
                      time=int(time.time()))
        if pinned and status == "ok":
            result["address"] = address
        return result


def _tracking(source, identity, record):
    row = record["nodes"][identity]
    country = row["country"] or country_for(row["name"])
    if not country or row["security"] not in ("tls", "reality"):
        raise ValueError("Для автозамены у каждого узла нужны страна и TLS или REALITY.")
    return {"source": source, "feed": _source_id(record), "id": identity, "country": country}


def apply(main, backup, slot="primary", follow=False, directory=config.BASE, *, single=False):
    """Attach the opt-in to a concrete source URL and to the selected node IDs."""
    with _locked(directory) as data:
        links_pair = pair(main, backup, directory, single=single)
        tracking = {}
        if follow:
            for role, selector in zip(config.ROLES, (main, backup)[:len(links_pair)]):
                source, identity = selector.split("/")
                tracking[role] = _tracking(source, identity, data[source])
        if slot == "primary":
            config.update(*links_pair, directory=directory, follow=tracking, single=single)
        else:
            old = versions.current(directory, slot)
            updated = dict(old, **dict(zip(config.ROLES, links_pair)))
            config.select_mode(updated, single)
            tracking.update({key: rule for key, rule in old.get("follow", {}).items() if key in chain.EXTRAS})
            versions.replace(directory, slot, old, updated, tracking)


def stop_following(slot, directory=config.BASE):
    old = versions.current(directory, slot)
    if old.get("follow"):
        versions.replace(directory, slot, old, old, ips=old["ips"])


def compatible(before, server):
    return (before["security"] in ("tls", "reality") and server["security"] == before["security"]
            and server["type"] == before["type"] and server["flow"] == before["flow"]
            and (not before["pcs"] or bool(server["pcs"]))
            and (before["encryption"] == "none" or server["encryption"] != "none"))


def _replacement(directory, entry, role, rule, source, avoid, offset, stop):
    from . import vps

    before = links.parse_vless(chain.link_at(entry, role))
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
            _, server = _node(source, key)
            if not compatible(before, server):
                continue
            address = routelists.resolve_public(server["host"])
            if not address or address in avoid or not routeconfig.public4(address):
                continue
            duration = vps.verify_link(directory, node["url"], entry["wan"], address=address)
            results.append((duration, key, node["url"], address))
        except (ValueError, OSError, subprocess.SubprocessError):
            continue
    return min(results) if results else None


def reconcile_followed(directory, stop, attempts, runtime=config.RUN, *, data=None):
    from . import roles
    if data is None:
        data = _read(directory)
    if not data:
        return
    entries = {"primary": config.read(directory / "config.json", {}), **profiles.read_registry(directory)}
    for slot, old in entries.items():
        tracking = old.get("follow")
        if not tracking or not old.get("enabled", True):
            continue
        updated, next_tracking = old, tracking.copy()
        for index, role in enumerate(chain.roles(chain.names(slot, old))):
            rule = tracking.get(role)
            source = data.get(rule["source"]) if rule else None
            # A truncated inventory cannot prove that a node was removed.
            if (not source or source.get("overflow") or _source_id(source) != rule["feed"] or rule["id"] in source["nodes"]
                    or stop.is_set()):
                continue
            previous_nodes, _ = parse(chain.link_at(old, role).encode("utf-8"))
            if rule["id"] not in previous_nodes:
                continue
            guarded = source.get("refresh_on_failure") is True
            if guarded and (updated != old or not watch.idle(directory, runtime, slot, old, role)):
                continue
            last, stamp, offset = attempts.get((slot, role), (-RETRY, None, 0))
            now = time.monotonic()
            if now - last < RETRY and source["updated"] == stamp:
                continue
            attempts[slot, role] = (now, source["updated"], offset + 4)
            ips = chain.addresses(updated)
            avoid = set(ips[:index] + ips[index + 1:])
            best = _replacement(directory, old, role, rule, source, avoid, offset, stop)
            if not best and guarded and not stop.is_set():
                events.record("monitor", "subscriptions.rejected", False, slot, directory)
            if best and not stop.is_set():
                _, node, link, address = best
                if guarded:
                    # Only one speculative TUN per profile. Its result has
                    # to be published by the owner before the next change.
                    change = dict(role=role, node=node, address=address, revision=chain.revision(source))
                    try:
                        roles.replace_idle(slot, chain.revision(old), change, directory, runtime, stop)
                    except (ValueError, OSError):
                        events.record("monitor", "subscriptions.rejected", False, slot, directory)
                    else:
                        events.record("monitor", "subscriptions.replaced", True, slot, directory)
                    break
                updated = chain.with_node(updated, role, link, address)
                next_tracking[role] = dict(rule, id=node)
        if updated == old or stop.is_set():
            continue
        with _locked(directory) as latest:
            if latest != data:
                continue
            if versions.replace(directory, slot, old, updated, next_tracking, ips=updated["ips"]):
                events.record("monitor", "subscriptions.replaced", True, slot, directory)
                print("Узел подписки заменён после проверки VLESS. Профиль", slot, flush=True)


def run_refreshes(stop, directory=config.BASE, runtime=config.RUN):
    replacements = {}
    while not stop.is_set():
        data = {}
        try:
            data = _read(directory)
            refreshed = False
            for name, record in sorted(data.items()):
                if stop.is_set():
                    break
                trigger = watch.due(directory, runtime, name, record)
                if trigger:
                    try:
                        _refresh(directory, name, record, trigger)
                    except (OSError, ValueError):
                        events.record("monitor", "subscriptions.refresh", False, None, directory)
                    else:
                        refreshed = True
                        events.record("monitor", "subscriptions.refresh", True, None, directory)
            if not stop.is_set():
                reconcile_followed(directory, stop, replacements, runtime, data=None if refreshed else data)
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError):
            print("Не удалось обновить подписки или выбрать проверенную замену.", flush=True)
        stop.wait(15 if any(isinstance(row, dict) and row.get("refresh_on_failure") for row in data.values()) else 60)
