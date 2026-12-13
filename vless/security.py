"""On-demand, read-only checks on the router. No external address, user or log text in the report."""
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import threading
import time

from . import config, reports, wan_rules

_TTL = 60
_TAIL = 1024 * 1024
_CACHE_LOCK = threading.Lock()
_cache = None
_SSH = re.compile(r"\bsshd(?:-session)?\[[0-9]+\]: Failed (?:password|publickey|keyboard-interactive[^ ]*) "
                  r".{0,512} from ([0-9a-fA-F.:]{2,45}) port [0-9]{1,5}\b")
_MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()


def _read(*args):
    try:
        job = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=1.5, check=True)
        if len(job.stdout) <= 4 * 1024 * 1024:
            return job.stdout.decode(errors="replace")
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _tail(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        try:
            meta = os.fstat(fd)
            if not stat.S_ISREG(meta.st_mode):
                return None
            truncated = meta.st_size > _TAIL
            if truncated:
                os.lseek(fd, meta.st_size - _TAIL, os.SEEK_SET)
            data = os.read(fd, _TAIL)
            if truncated:
                data = data.partition(b"\n")[2]
            return data.decode(errors="replace").splitlines(), truncated
        finally:
            os.close(fd)
    except OSError:
        return None


def _stamp(value, now):
    if not isinstance(value, str):
        raise ValueError
    if value[:3] in _MONTHS:
        parts = value[:15].split()
        if len(parts) != 3:
            raise ValueError
        year = datetime.fromtimestamp(now).year
        stamp = datetime(year, _MONTHS.index(parts[0]) + 1, int(parts[1]), *map(int, parts[2].split(":")))
        if stamp.timestamp() > now + 86400:
            stamp = stamp.replace(year=year - 1)
    else:
        stamp = datetime.fromisoformat(value.split(" ", 1)[0].replace("Z", "+00:00"))
    return stamp.timestamp()


def _public(addr):
    try:
        ip = ipaddress.ip_address(addr)
        return ip.is_global and not ip.is_multicast
    except ValueError:
        return False


def _log(path, now, kind):
    tail = _tail(path)
    if not tail:
        return None
    lines, truncated = tail
    result = dict(count=0, truncated=truncated, unreadable=0)
    if kind == "eve":
        result["high"] = 0
    for line in lines:
        if len(line) > 32768:
            result["unreadable"] += 1
            continue
        try:
            if kind == "auth":
                match = _SSH.search(line)
                if not match or not _public(match[1]):
                    continue
                stamp = _stamp(line, now)
            else:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError
                if record.get("event_type") != "alert":
                    continue
                stamp = _stamp(record.get("timestamp"), now)
            if now - 86400 <= stamp <= now:
                result["count"] += 1
                if kind == "eve" and isinstance(record.get("alert"), dict) and record["alert"].get("severity") == 1:
                    result["high"] += 1
        except (ValueError, KeyError, TypeError, RecursionError, OSError, OverflowError):
            result["unreadable"] += 1
    return result


def _processes(proc):
    names = {"sshd": "ssh", "miniupnpd": "upnp", "suricata": "ips", "honeypot": "honeypot",
             "ubnt-honeypot": "honeypot", "unifi-honeypot": "honeypot"}
    result = {key: None for key in names.values()}
    try:
        for directory in proc.iterdir():
            if not directory.name.isdecimal():
                continue
            try:
                name = (directory / "comm").read_text(errors="replace").strip()
            except OSError:
                continue
            if name in names:
                result[names[name]] = True
    except OSError:
        pass
    return result


def _sshd(data):
    if not data:
        return None
    options = dict(line.split(None, 1) for line in data.splitlines() if len(line.split(None, 1)) == 2)
    root = options.get("permitrootlogin")
    result = {"root": root if root in ("yes", "no", "forced-commands-only", "without-password",
                                        "prohibit-password") else None}
    for key in ("passwordauthentication", "pubkeyauthentication", "kbdinteractiveauthentication"):
        result[key] = {"yes": True, "no": False}.get(options.get(key))
    return result


def _addresses(wan):
    if not wan:
        return ()
    raw = _read("ip", "-j", "-4", "address", "show", "dev", wan)
    if not raw:
        return ()
    try:
        return tuple(str(ipaddress.IPv4Address(item["local"])) for row in json.loads(raw)
                     for item in row["addr_info"] if item.get("family") == "inet")
    except (KeyError, AttributeError, ValueError, TypeError, RecursionError):
        return ()


def _connections(path, addresses):
    if not addresses:
        return None
    result = dict(total=0, public=0, truncated=False)
    try:
        with path.open("rb") as stream:
            data = stream.read(2 * _TAIL + 1)
    except OSError:
        return None
    if len(data) > 2 * _TAIL:
        result["truncated"] = True
        data = data.rsplit(b"\n", 1)[0]
    for line in data.decode(errors="replace").splitlines():
        # Match only the original tuple. The second tuple is the return path.
        match = re.search(r"\bsrc=([0-9.]+) dst=([0-9.]+)\b", line)
        if match and match[2] in addresses:
            result["total"] += 1
            result["public"] += int(_public(match[1]))
    return result


def _evaluate(data):
    findings = []

    def add(level, title, advice):
        findings.append(dict(level=level, message=title, note=advice))

    filters = (data["ipv4"], data["ipv6"])
    if any(item is None for item in filters):
        add("unknown", "Нет снимка части правил WAN.", "Проверьте зоны Internet и Gateway в UniFi Network.")
    elif all(row["total"] == 0 for row in filters):
        add("ok", "В цепочках WAN Local нет дополнительных разрешений TCP и UDP.",
            "Проверьте также системные правила UniFi и удалённый доступ.")
    if any(item and item["any_source"] for item in filters):
        add("warn", "Для части правил WAN Local не найден фильтр адреса отправителя.",
            "Сверьте порты, наборы адресов и порядок правил зон Internet и Gateway в UniFi Network.")
    rules = data["dnat"]
    if rules is None or rules["unclassified"] or any(row and row["unparsed"] for row in (*filters, rules)):
        add("unknown", "Не все правила удалось отнести к входящему трафику.",
            "Сверьте таблицу NAT и правила перенаправления в UniFi Network.")
    if rules is not None:
        if rules["sensitive"]:
            add("crit", "Найден проброс на типичный порт управления или базы данных без видимого ограничения источника.",
                "Проверьте назначение сервиса и разрешённые сети в UniFi Network → Port Forwarding.")
        elif rules["any_source"]:
            add("warn", "В правилах проброса есть порты без видимого ограничения источника.",
                "Проверьте источники в UniFi Network → Port Forwarding.")
        elif not rules["total"] and not rules["unclassified"] and not rules["unparsed"]:
            add("ok", "В снимке IPv4 нет распознанных пробросов с WAN.", "Системные правила и UPnP проверяются отдельно.")
    ssh = data["sshd"]
    if not ssh:
        add("unknown", "Нет результата проверки SSH.", "Проверьте настройки SSH в консоли UniFi OS.")
    elif data["processes"]["ssh"] and (ssh["passwordauthentication"] or ssh["kbdinteractiveauthentication"]):
        add("info", "В общей конфигурации SSH разрешён пароль или интерактивный вход.",
            "Проверьте доступ по ключу и ограничьте источники SSH. Учитывайте отдельные условия Match.")
    if data["auth"] and data["auth"]["count"]:
        add("warn", "В журнале есть ошибки входа SSH с публичных адресов.",
            "Проверьте журнал UniFi OS и доступ к SSH с WAN.")
    if data["processes"]["upnp"]:
        add("warn", "Обнаружен процесс UPnP.", "Проверьте необходимость UPnP для каждой сети в настройках Internet.")
    eve = data["alerts"]
    if eve and eve["count"]:
        add("warn" if eve["high"] else "info", "Есть события Suricata за последние сутки.",
            "Сверьте оповещения в UniFi Network → CyberSecure → Protection.")
    pct = data["conntrack"].get("pct")
    if pct is not None and pct >= 85:
        add("warn", "Таблица соединений заполнена минимум на 85%.", "Проверьте нагрузку и статистику клиентов.")
    levels = ("crit", "warn", "unknown", "info", "ok")
    data["findings"] = sorted(findings, key=lambda x: levels.index(x["level"]))
    data["counts"] = {level: sum(f["level"] == level for f in findings) for level in levels}
    data["review_ports"] = sorted({port for item in (rules, data["ipv4"]) if item for port in item["review_ports"]})
    data["score"] = (max(0, 100 - 25 * data["counts"]["crit"] - 10 * data["counts"]["warn"])
                     if not data["counts"]["unknown"] else None)
    return data


def inspect(base=config.BASE, root=Path("/")):
    now = int(time.time())
    wan = config.read(base / "config.json", {}).get("wan")
    if not isinstance(wan, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}", wan):
        wan = ""
    result = {
        "time": now, "age": 0, "ttl": _TTL,
        "dnat": wan_rules.forwardings(_read("iptables-save", "-c", "-t", "nat"), wan),
        "ipv4": wan_rules.firewall(_read("iptables-save", "-c", "-t", "filter")),
        "ipv6": wan_rules.firewall(_read("ip6tables-save", "-c", "-t", "filter")),
        "sshd": _sshd(_read("/usr/sbin/sshd", "-T")),
        "auth": _log(root / "var/log/auth.log", now, "auth"),
        "processes": _processes(root / "proc"),
        "alerts": _log(root / "run/ips/eve_alert.json", now, "eve"),
        "conntrack": reports.conntrack(),
        "inbound": _connections(root / "proc/net/nf_conntrack", _addresses(wan)),
    }
    _evaluate(result)
    # Keep the complete summary. Trim detail rows only for very long multiport rules.
    while len(json.dumps(result, ensure_ascii=False).encode()) > 27400:
        groups = [result[key]["rows"] for key in ("dnat", "ipv4", "ipv6") if result[key]]
        if not any(groups):
            raise ValueError("Отчёт не помещается в ответ контроллера.")
        max(groups, key=len).pop()
    return result


def cached():
    """Only for the controller process. The CLI always takes its own fresh sample."""
    global _cache
    with _CACHE_LOCK:
        age = time.monotonic() - _cache[0] if _cache else _TTL
        if not 0 <= age < _TTL:
            value = inspect()
            _cache = time.monotonic(), value
            return value
        return dict(_cache[1], age=int(age))


def lines(result):
    score = result["score"]
    yield "Входящий трафик WAN · локальная проверка правил, без проверки доступности из интернета"
    yield "Индекс по замечаниям · " + (str(score) + "/100" if score is not None else "недостаточно данных")
    for item in result["findings"]:
        yield f'[{item["level"]}] {item["message"]} {item["note"]}'
    for key, title in (("dnat", "DNAT"), ("ipv4", "WAN Local IPv4"), ("ipv6", "WAN Local IPv6")):
        data = result[key]
        if data is None:
            yield title + " · нет данных"
            continue
        yield f'{title} · правил {data["total"]} · без видимого ограничения источника {data["any_source"]}'
        for row in data["rows"]:
            target = (" → " + row.get("target", "—") + ":" + (row.get("local_port") or "—")) if key == "dnat" else ""
            yield ("  %s %s%s · %s · источник %s · порт источника %s · пакеты %s" %
                   (row["protocol"], row["port"] or "—", target, row.get("service") or "—", row["source"],
                    row["source_port"] or "—", row["packets"] if row["packets"] is not None else "—"))
        if data["total"] > len(data["rows"]):
            yield "  Показано первых %d правил." % len(data["rows"])
        if key != "dnat" and data["counters"]:
            yield "  DROP/REJECT %d · отдельно INVALID %d · транзит %d" % (
                data["dropped"], data["invalid"], data["forwarded_drops"])
    if result["review_ports"]:
        yield "Сверить порты IPv4 · " + ", ".join(map(str, result["review_ports"]))
    yield "Обнаруженные процессы · " + (", ".join(k for k, v in result["processes"].items() if v) or "—")
    if result["sshd"]:
        yield "SSH · " + " · ".join(f"{k}={v}" for k, v in result["sshd"].items() if v is not None)
    for key, title in (("auth", "Ошибки SSH с публичных IP"), ("alerts", "Оповещения Suricata")):
        log = result[key]
        value = str(log["count"]) if log else "нет данных"
        if log and (log["truncated"] or log["unreadable"]):
            value += " (неполная выборка)"
        yield f"{title} за 24 часа в журнале · {value}"
    incoming = result["inbound"]
    if incoming:
        yield "Conntrack на адрес WAN · %d · с публичных адресов %d%s" % (
            incoming["total"], incoming["public"], " (неполная выборка)" if incoming["truncated"] else "")
