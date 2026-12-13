"""Fixed-size hourly observations. Only normalized measurements leave the report store."""
import math

from . import chain

FIELDS = ("known", "up", "active", "probes", "errors", "elapsed", "deferred", "rx", "tx", "io")


def identities(slot, entry):
    # Separate slots and roles, even when two profiles share the same server.
    # This local change detector never leaves the router. No names or links are stored.
    links = [entry.get("main"), entry.get("backup"), *(item["link"] for item in chain.items(entry))]
    return {role: chain.revision([slot, role, link])[:24] for role, link in zip(chain.ROLES, links) if link}


def _number(value):
    return type(value) in (int, float) and 0 <= value < 2**64 and math.isfinite(value)


def bytes_delta(channel, prior):
    if (not channel.get("pid") or channel["pid"] != prior.get("pid")
            or channel.get("key") != prior.get("key")
            or "counter_id" in channel and (not channel["counter_id"] or channel["counter_id"] != prior.get("counter_id"))):
        return {}
    result = {}
    for key in ("rx", "tx"):
        new, old = channel.get(key), prior.get(key)
        if _number(new) and _number(old) and new >= old:
            result[key] = new - old
    return result


def _checks(current, previous):
    if not all(isinstance(row, list) and len(row) == 5 and all(_number(v) for v in row)
               for row in (current, previous)):
        return None
    if current[0] != previous[0]:
        return None
    probes, errors, elapsed, deferred = [a - b for a, b in zip(current[1:], previous[1:])]
    if (not 0 <= errors <= probes or elapsed < 0 or deferred < 0 or
            (probes == errors and elapsed != 0)):
        return None
    return dict(probes=probes, errors=errors, elapsed=elapsed, deferred=deferred)


def accumulate(bucket, slot, role, channel, prior, active, delta):
    rows = bucket.setdefault("channels", {}).setdefault(slot, {})
    key = channel["key"]
    if rows.get(role, {}).get("key") != key:
        rows[role] = dict(dict.fromkeys(FIELDS, 0), key=key)
    row = rows[role]
    value = channel.get("available")
    if type(value) is bool:
        row["known"] += 1
        row["up"] += int(value)
    row["active"] += int(active == role)
    if prior.get("key") == key:
        diff = _checks(channel.get("counters"), prior.get("counters"))
        if diff:
            for name, count in diff.items():
                row[name] += count
        if len(delta) == 2:
            row["io"] += 1
            row["rx"] += delta["rx"]
            row["tx"] += delta["tx"]


def _ratio(num, den):
    return round(100 * num / den, 2) if den else None


def _stats(row):
    successes = row["probes"] - row["errors"]
    return dict(minutes=row["known"], active_minutes=row["active"], up_pct=_ratio(row["up"], row["known"]),
                probes=row["probes"], failed=row["errors"], deferred=row["deferred"],
                loss_pct=_ratio(row["errors"], row["probes"]),
                ms=round(row["elapsed"] / successes, 1) if successes else None,
                rx=row["rx"] if row["io"] else None, tx=row["tx"] if row["io"] else None,
                traffic_minutes=row["io"])


def _values(row, key):
    if (not isinstance(row, dict) or row.get("key") != key or not all(_number(row.get(k)) for k in FIELDS)
            or row["up"] > row["known"] or row["errors"] > row["probes"]):
        return None
    return row


def _entry(hour, section, slot):
    data = hour.get(section) if isinstance(hour, dict) else None
    row = data.get(slot) if isinstance(data, dict) else None
    return row if isinstance(row, dict) else {}


def profile(slot, entry, timeline):
    channels = {}
    for role, key in identities(slot, entry).items():
        total = dict.fromkeys(FIELDS, 0)
        series = []
        for hour in timeline:
            row = _values(_entry(hour, "channels", slot).get(role), key)
            if row is None:
                series.append(None)
                continue
            for name in FIELDS:
                total[name] += row[name]
            series.append(_stats(row))
        channels[role] = dict(total=_stats(total), hours=series)
    # Time spent on the primary role is a routing statistic. A user can
    # replace its server without changing the historical choice of role.
    counts = dict.fromkeys((*chain.ROLES, "blocked", "wan", "unknown"), 0)
    for hour in timeline:
        row = _entry(hour, "profiles", slot)
        for key in counts:
            value = row.get(key)
            if type(value) is int and 0 <= value <= 60:
                counts[key] += value
    known = sum(counts.values()) - counts["unknown"]
    return dict(channels=channels, main_pct=_ratio(counts["main"], known), route_minutes=known,
                blocked_minutes=counts["blocked"], wan_minutes=counts["wan"], unknown_minutes=counts["unknown"])
