"""Read-only UDR-VLESS audit. No endpoint data, arguments, PIDs or history lines in the report."""
from collections import Counter
import os
from pathlib import Path
import re

from . import chain, config, inspection, metrics, profiles, selftest, nexus

HISTORY_LIMIT = 1024 * 1024
FAILURES = (AttributeError, OSError, TypeError, KeyError, ValueError, RuntimeError, RecursionError)
LABEL = {"private_state": "права и владелец настроек", "installation": "программа и Xray",
         "units": "файлы служб и автозапуск", "service": "служба маршрутизации",
         "panel": "служба панели", "clock": "синхронизация часов", "space": "место на диске",
         "oom": "сбои памяти", "io": "ошибки диска",
         "configuration": "чтение профилей", "fresh": "состояние контроллера",
         "route": "маршрут и защита", "duplicates": "повторы правил",
         "process": "процесс Xray", "tun": "активный TUN", "owner": "связь TUN с процессом",
         "mtu": "MTU", "https": "проба HTTPS", "history": "переданную историю команд",
         "backup": "резервное копирование"}


def history(stream):
    """Only explicit stdin. Do not locate or open shell history on the host."""
    data = stream.read(HISTORY_LIMIT + 1)
    if len(data) > HISTORY_LIMIT:
        raise ValueError("Передайте не более 1 МиБ истории через стандартный ввод.")
    return sum(any(prefix in line.lower() for prefix in (b"vless://", b"nexus://")) for line in data.splitlines())


def _owner(folder, device):
    # Linux reports the bound TUN as "iff:" in its file descriptor info.
    # Limit work even when Xray has thousands of active connections.
    seen = False
    for number in range(128):
        try:
            with (folder / "fdinfo" / str(number)).open("rb") as stream:
                fields = stream.read(512)
        except OSError:
            continue
        match = re.search(rb"(?m)^iff:\s*([a-zA-Z0-9._-]{1,15})$", fields)
        if match:
            if match[1] == device.encode("ascii"):
                return True
            seen = True
    return False if seen else None


def channel(base, proc, net, name, pid, unique, expected, https, *, h3=False):
    result = dict(process=False, owner=None, tun=False, mtu=False, https=https)
    if not chain.allowed(name):
        return result
    if type(pid) is int and 1 <= pid <= 2**31 - 1 and unique:
        folder = proc / str(pid)
        try:
            binary = nexus.binary(base) if h3 else base / "xray"
            if os.path.samefile(folder / "exe", binary):
                result["owner"] = _owner(folder, name)
                result["process"] = os.path.samefile(folder / "exe", binary)
        except (OSError,ValueError):
            pass
    device = net / name
    try:
        kind = int((device / "tun_flags").read_text(), 16)
        flags = int((device / "flags").read_text(), 16)
        result["tun"] = bool(kind & 1 and flags & 1)
        result["mtu"] = int((device / "mtu").read_text()) == expected
    except (OSError, ValueError):
        pass
    return result


def _rows(base, runtime, network, proc, net):
    main, registry = base / "config.json", base / profiles.REGISTRY
    versions = {path: metrics._version(path) for path in (main, registry)}
    entries = {"primary": config.read(main), **profiles.read_registry(base)}
    if set(entries) != set(network):
        raise ValueError
    jobs, rows = [], {}
    counts = Counter()
    owner_pids = {}
    for slot, entry in entries.items():
        view = network[slot]
        local = slot == "primary"
        worker = runtime if local else runtime / ("profile-" + slot)
        source = main if local else registry
        state = metrics._state(source, versions[source], worker) if view["enabled"] else {}
        checks = dict(route=view["ok"], duplicates=not any(view.get("duplicates", {}).values()))
        rows[slot] = dict(enabled=view["enabled"], checks=checks, channels={})
        if not view["enabled"]:
            continue
        checks["fresh"] = bool(state) and view["monitor"] and state.get("pbr_ok") is True
        names = chain.names(slot, entry)
        if local:
            owner_pids = state.get("pids", {})
        for role, name in zip(chain.ROLES, names):
            pid = state.get("pids", {}).get(name)
            if "shared" in entry:
                # Count the physical Xray exactly once. A borrower's PID must
                # match the owner's observation for this particular device.
                if owner_pids.get(name) != pid:
                    pid = None
                ref = entry["shared"][chain.ROLES.index(role)]
                mtu = (chain.mtu_for(entries["primary"], ref)
                       if name in chain.names("primary", entries["primary"]) else None)
            else:
                mtu = chain.mtu_for(entry, role)
            if "shared" not in entry and type(pid) is int:
                counts[pid] += 1
            status = view["diagnosis"]["channels"][role]["status"]
            owner, key = (entries["primary"], ref) if "shared" in entry else (entry, role)
            h3 = nexus.is_link(owner.get(key) if key in config.ROLES else chain.link_at(owner, key))
            jobs.append((slot, role, name, pid, mtu, status == "up", h3))
    for slot, role, name, pid, mtu, up, h3 in jobs:
        distinct = type(pid) is int and counts[pid] == 1
        rows[slot]["channels"][role] = channel(base, proc, net, name, pid, distinct, mtu, up, h3=h3)
    if any(metrics._version(path) != generation for path, generation in versions.items()):
        raise ValueError
    return rows


def inspect(base=config.BASE, runtime=config.RUN, *, history_input=None,
            proc=Path("/proc"), net=Path("/sys/class/net")):
    result = {"checks": {}, "profiles": {}, "version": None, "xray": None}
    checks = result["checks"]
    if history_input is not None:
        result["history_lines"] = history(history_input)
        checks["history"] = result["history_lines"] == 0
    try:
        checks.update(inspection.system(base))
        # Never execute the installed self-test helpers on an unverified kit.
        if checks.get("installation"):
            main = base / "config.json"
            registry = base / profiles.REGISTRY
            before = (metrics._version(main), metrics._version(registry))
            report = selftest.report(base, runtime)
            if before != (metrics._version(main), metrics._version(registry)):
                raise ValueError
            result["version"], result["xray"] = report["version"], report["xray"]
            checks["service"] = report["service_active"]
            checks["installation"] = bool(report["manifest_ok"] and report["xray"])
            if "backups" in report:
                checks["backup"] = not any(report["backups"].get(key) for key in
                                           ("invalid", "local_error", "remote_error", "telegram_error"))
            result["profiles"] = _rows(base, runtime, report["profiles"], proc, net)
            checks["configuration"] = True
    except FAILURES:
        checks["configuration"] = False
    outcome = list(checks.values())
    for item in result["profiles"].values():
        outcome.extend(item["checks"].values())
        for row in item["channels"].values():
            outcome.extend(row.values())
    result["counts"] = dict(passed=outcome.count(True), failed=outcome.count(False), unknown=outcome.count(None))
    result["ok"] = not result["counts"]["failed"] and bool(result["profiles"])
    return result


def _text(checks):
    failed = [LABEL[key] for key, value in checks.items() if value is False]
    missing = [LABEL[key] for key, value in checks.items() if value is None]
    result = ["проверьте " + ", ".join(failed)] if failed else ["OK"]
    if missing:
        result.append("нет данных · " + ", ".join(missing))
    return " · ".join(result)


def lines(data):
    counts = data["counts"]
    title = "Аудит UDR-VLESS " + (data["version"] or "—") + " · Xray " + (data["xray"] or "—")
    result = [title, f"Пройдено {counts['passed']} · ошибок {counts['failed']} · нет данных {counts['unknown']}",
              "Система · " + _text(data["checks"])]
    if "history_lines" in data:
        result.append("Строк со ссылками VLESS в переданных данных · " + str(data["history_lines"]))
    for slot, row in data["profiles"].items():
        result.append("Профиль " + slot + ("" if row["enabled"] else " · отключён") + " · " + _text(row["checks"]))
        for role, values in row["channels"].items():
            result.append("  " + role + " · " + _text(values))
    if not data["ok"]:
        result.append("Проверьте udr-vless drift и udr-vless diagnose")
    return result
