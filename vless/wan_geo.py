"""Map configured VLESS endpoints locally. Never send their addresses to a lookup API."""
import gzip
import io
import ipaddress
import re
import time
import zlib

from . import chain, config, profiles, routeconfig, routelists

URL = "https://iptoasn.com/data/ip2country-v4-u32.tsv.gz"
CACHE = "wan-country-preview.json"
AGE = 7 * 86400
INVALID = "Не удалось проверить общую таблицу стран IPv4."
STALE = "Адреса VLESS или таблица стран изменились. Повторите просмотр."


def endpoints(base):
    records = [config.read(base / "config.json")]
    records.extend(row for row in profiles.read_registry(base).values()
                   if row.get("enabled") and "shared" not in row)
    return sorted({int(ipaddress.IPv4Address(ip)) for row in records for ip in chain.addresses(row)
                   if routeconfig.public4(ip)})


def match(payload, ips):
    """Scan a bounded, ordered u32 TSV in one pass. No database or IPs are persisted."""
    found, pos, count, previous = set(), 0, 0, -1
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(payload)) as data:
            while True:
                line = data.readline(65)
                if not line:
                    break
                count += 1
                if count > 1500000 or not re.fullmatch(rb"[0-9]{1,10}\t[0-9]{1,10}\t(?:[A-Z]{2}|None|Unknown)\r?\n?", line):
                    raise ValueError(INVALID)
                low, high, code = line.split()
                start, end = int(low), int(high)
                if not previous < start <= end < 2**32:
                    raise ValueError(INVALID)
                previous = end
                cc = code.decode("ascii").lower()
                while pos < len(ips) and ips[pos] <= end:
                    if ips[pos] >= start and cc in routeconfig.COUNTRIES:
                        found.add(cc)
                    pos += 1
        if count < 50000:
            raise ValueError(INVALID)
    except (OSError, EOFError, zlib.error):
        raise ValueError(INVALID) from None
    return sorted(found)


def validate(data):
    if (not isinstance(data, dict) or set(data) != {"stamp", "signature", "countries"}
            or type(data["stamp"]) is not int or data["stamp"] <= 0
            or not isinstance(data["signature"], str) or not re.fullmatch("[a-f0-9]{64}", data["signature"])
            or not isinstance(data["countries"], list) or len(data["countries"]) > 72
            or any(not isinstance(cc, str) or cc not in routeconfig.COUNTRIES for cc in data["countries"])
            or data["countries"] != sorted(set(data["countries"]))):
        raise ValueError(INVALID)
    return data


def valid(base, data):
    return bool(data and 0 <= time.time() - validate(data)["stamp"] < AGE
                and data["signature"] == chain.revision(endpoints(base)))


def derive(base, runtime, *, force=False, offline=False):
    if not force:
        old = config.read(runtime / CACHE, {})
        if valid(base, old):
            return old
    if offline:
        raise ValueError(STALE)
    ips = endpoints(base)
    if not ips:
        raise ValueError("Нет публичных IPv4-адресов каналов VLESS.")
    state = config.read(runtime / "state.json", {})
    device = state.get("active")
    if not state.get("pbr_ok") or not chain.primary(device):
        raise ValueError("Для загрузки списка стран нужен работающий основной профиль VLESS.")
    countries = match(routelists.fetch(URL, device, "tunnel"), ips)
    if ips != endpoints(base):
        raise ValueError(STALE)
    data = dict(stamp=int(time.time()), signature=chain.revision(ips), countries=countries)
    config.save(runtime / CACHE, data)
    return data


def merge(policy, derived):
    countries = sorted(set(policy["countries"]) | set(derived["countries"]))
    if len(countries) > 16:
        raise ValueError("Вместе со странами VLESS допускается до 16 стран.")
    return dict(policy, countries=countries)
