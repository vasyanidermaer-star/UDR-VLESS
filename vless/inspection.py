"""Opt-in live checks and ordered operator guidance. Never print endpoints, paths from state or keys."""
import shutil
import stat
from concurrent.futures import ThreadPoolExecutor

from . import bench, chain, config, diagnostics, reports, selftest


def private_state(base):
    from . import upgrade

    def protected(path, directory):
        meta = path.lstat()
        return (meta.st_uid == 0 and not meta.st_mode & 0o077
                and (stat.S_ISDIR(meta.st_mode) if directory else
                     stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1))

    try:
        # The public TLS certificate may be readable. The key must be private.
        files = tuple(name for name in upgrade.CRITICAL if name != "web.crt")
        return protected(base, True) and all(protected(path, folder)
                                             for path, folder in upgrade._entries(base, files))
    except (OSError, ValueError, RecursionError):
        return False


def system(base):
    from . import boot

    checks = reports.checks(base)
    result = {"private_state": private_state(base), "clock": checks.get("clock"),
              "space": shutil.disk_usage(base).free >= 512 * 2**20}
    if (base / "web.json").is_file():
        result["panel"] = checks.get("udr-vless-web")
    for kind in ("oom", "io"):
        result[kind] = checks[kind] == 0 if checks.get(kind) is not None else None
    try:
        boot.validate_install(base)
        result["installation"] = True
        result["units"] = all(boot.unit_state(base, boot.UNITS, name) == "match"
                              and boot._enabled(name) for name in boot._required(base))
    except (OSError, ValueError, RuntimeError, RecursionError):
        result["installation"] = False
    return result


def _live(pair):
    slot, role = pair
    try:
        name = chain.live_device(slot, role)
        before, _ = bench.snapshot(name)
        probe = diagnostics.probe_details(name)
        dns = diagnostics.safe(diagnostics.dns_probe, name) is True
        doh = diagnostics.safe(diagnostics.doh_probe, name) is True
        address = diagnostics.safe(diagnostics.external_ip, name)
        cfg, state, generation, device = diagnostics.channel(role, slot)
        if name != device or generation != before[2]:
            raise ValueError
        if slot == "primary" and (checks := diagnostics.resolver_checks(name, cfg)):
            probe["resolvers"] = checks
        if bench.snapshot(name)[0] != before:
            raise ValueError
        saved = chain.mtu_for(cfg, role)
        actual = state.get("mtu_actual", {}).get(name)
        return dict(**probe, udp_dns=dns, doh=doh, external_ip=bool(address), mtu_ok=saved == actual)
    except (OSError, ValueError, RuntimeError):
        return {"error": "channel_state"}


RESOLVERS = {"primary": "Основной DoH", "secondary": "Резервный DoH"}
DOH_PROBLEMS = {
    "timeout": "истекло время ожидания", "tls": "ошибка TLS", "network": "сбой сети",
    "response": "ошибка ответа DNS", "doh_http": "ошибка HTTP", "doh_limited": "HTTP 429",
    "doh_unsupported": "нет поддержки HTTP/2", "servfail": "SERVFAIL",
    "refused": "REFUSED", "truncated": "неполный ответ DNS",
}


def _resolvers(live):
    """Project only fixed resolver roles, valid timings and known failure codes."""
    rows = live.get("resolvers")
    if not isinstance(rows, dict):
        return {}
    result = {}
    for key in RESOLVERS:
        row = rows.get(key)
        if not isinstance(row, dict):
            continue
        ms, error = row.get("ms"), row.get("error")
        if type(ms) is int and 0 < ms <= 60000 and error is None:
            result[key] = dict(ms=ms, http2=row.get("http2") is True, error=None)
        else:
            result[key] = dict(ms=None, http2=False,
                               error=error if error in diagnostics.DOH_ERRORS else "response")
    return result


def checks(report):
    """Use a bounded pool. Do not mix checks of different profile revisions."""
    from . import profiles
    registry = profiles.read_registry(config.BASE)
    targets = [(slot, role) for slot, data in report["profiles"].items() if data["enabled"]
               for role, channel in data["diagnosis"]["channels"].items()
               if "shared" not in registry.get(slot, {}) and not channel.get("startup")]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = dict(zip(targets, pool.map(_live, targets)))
    host = system(config.BASE)
    host.update(reports.vpn_check(config.BASE, config.RUN))
    state = config.read(config.RUN / "state.json", {})
    for field in ("routing", "dns"):
        if isinstance(state.get(field), dict):
            host[field] = not bool(state[field].get("error"))
    for (slot, role), row in results.items():
        report["profiles"][slot]["diagnosis"]["channels"][role]["live"] = row
    for slot, entry in registry.items():
        if "shared" in entry and entry.get("enabled") and slot in report["profiles"]:
            channels = report["profiles"][slot]["diagnosis"]["channels"]
            for role, ref in zip(chain.ROLES, entry["shared"]):
                if role in channels:
                    channels[role]["live"] = results.get(("primary", ref), {})
    if report.get("backups", {}).get("verified_at_creation"):
        from . import backup_schedule
        try:
            backup_schedule.verify(base=config.BASE, runtime=config.RUN)
            host["backup_digest"] = True
        except (ValueError, OSError):
            host["backup_digest"] = False
    report["system_checks"] = host


EXPLANATIONS = {
    "private_state": ("владелец или права закрытых настроек требуют проверки", "stat /data/udr-vless"),
    "installation": ("файлы установки или Xray отличаются от проверенной версии", "udr-vless drift"),
    "units": ("служба изменена или снята с автозапуска", "udr-vless drift"),
    "panel": ("включённая панель не отвечает", "systemctl status udr-vless-web"),
    "clock": ("системные часы не синхронизированы", "timedatectl status"),
    "space": ("свободно менее 512 МиБ", "df -h /data"),
    "oom": ("ядро сообщало о нехватке памяти за сутки", "udr-vless router"),
    "io": ("ядро сообщало об ошибках хранилища за сутки", "udr-vless router"),
    "dns": ("есть ошибка DNS роутера", "udr-vless dns"),
    "routing": ("есть ошибка правил маршрутизации", "udr-vless drift"),
    "lan_tso": ("на проводном порту снова включён TSO IPv4", "ethtool -k switch0.1"),
    "vpn_subnets": ("маршрут выбранной VPN-подсети не подтверждён", "udr-vless routing --discover-vpn"),
    "duplicates": ("повторяются правила UDR-VLESS", "udr-vless dedup"),
    "channel_starting": ("дождитесь запуска канала и первой проверки HTTPS", "udr-vless selftest --full --explain"),
    "channel_state": ("нет стабильного снимка процесса Xray", "udr-vless dashboard --once"),
    "live_https": ("через канал не прошёл запрос HTTPS", "udr-vless ping"),
    "udp_dns": ("нет ответа UDP DNS через канал", "udr-vless probe"),
    "doh": ("нет ответа DNS-over-HTTPS через канал", "udr-vless probe"),
    "doh_primary": ("основной сервер DoH не вернул верный ответ", "udr-vless selftest --full --explain"),
    "doh_secondary": ("резервный сервер DoH не вернул верный ответ", "udr-vless selftest --full --explain"),
    "external_ip": ("нет подтверждения внешнего IPv4", "udr-vless ip"),
    "backup_digest": ("не удалось подтвердить SHA-256 копии", "udr-vless backup schedule check"),
    "backup_local": ("проверьте создание резервных копий", "udr-vless backup schedule status"),
    "backup_telegram": ("проверьте доставку копий в Telegram", "udr-vless backup telegram status"),
    "backup_sftp": ("не подтверждена отправка копии", "udr-vless backup remote status"),
    "mtu_ok": ("фактический MTU отличается от заданного", "udr-vless mtu"),
}
COMMANDS = {"service": "systemctl status udr-vless", "manifest": "udr-vless drift",
            "xray": "udr-vless xray status", "missing_primary": "udr-vless setup --help",
            "emergency_wan": "udr-vless wan-fallback status", "stale_monitor": "systemctl status udr-vless",
            "no_active_channel": "udr-vless events", "ipv6_route": "udr-vless ipv6 status",
            "ipv6_probe": "udr-vless ipv6 status"}


def _issue(code, slot=None, role=None):
    if code in EXPLANATIONS:
        description, command = EXPLANATIONS[code]
    else:
        description = selftest.CAUSES[code]
        command = COMMANDS.get(code, "udr-vless drift" if code in selftest.CHECKS
                               or code in ("pbr_reconcile", "effective_route") else "udr-vless events")
    if slot in chain.SLOTS and role in chain.ROLES:
        if code in ("active_probe_failed", "standby_failed", "doh_primary", "doh_secondary"):
            command = "udr-vless probe " + role + " --profile " + slot
        elif code in ("live_https", "udp_dns", "doh", "external_ip", "mtu_ok"):
            command += " " + role + " --profile " + slot
    return dict(code=code, reason=description, command=command, profile=slot, role=role)


def issues(report):
    for code in report["system_issues"]:
        yield _issue(code)
    for code, ok in report.get("system_checks", {}).items():
        if ok is False:
            yield _issue(code)
    backup = report.get("backups", {})
    if backup.get("local_error") or backup.get("invalid"):
        yield _issue("backup_local")
    if backup.get("remote_error"):
        yield _issue("backup_sftp")
    if backup.get("telegram_error"):
        yield _issue("backup_telegram")
    for slot, data in report["profiles"].items():
        if any(data.get("duplicates", {}).values()):
            yield _issue("duplicates", slot)
        for cause in data["diagnosis"]["causes"]:
            if cause in ("active_probe_failed", "standby_failed"):
                role = next((name for name, row in data["diagnosis"]["channels"].items()
                             if row["status"] == "failed" and (name == data["active"]) == (cause == "active_probe_failed")), None)
                yield _issue(cause, slot, role)
            else:
                yield _issue(cause, slot)
        for role, channel in data["diagnosis"]["channels"].items():
            if channel.get("startup"):
                yield _issue("channel_starting", slot, role)
                continue
            live = channel.get("live")
            if not live:
                continue
            if live.get("error"):
                yield _issue("channel_state", slot, role)
                continue
            if live["https_ms"] is None:
                yield _issue("live_https", slot, role)
            for code in ("udp_dns", "doh", "external_ip", "mtu_ok"):
                if not live[code]:
                    yield _issue(code, slot, role)
            for resolver, sample in _resolvers(live).items():
                if sample["error"]:
                    yield _issue("doh_" + resolver, slot, role)


def inspect(full=False):
    report = selftest.report()
    if full:
        checks(report)
    link = reports.wired_lan_check(config.RUN, live=full)
    if link:
        report.setdefault("system_checks", {}).update(link)
    findings = list(issues(report))
    report.update(findings=findings, first=findings[0] if findings else None,
                  ok=report["ok"] and not findings)
    return report


def panel_report(*, full=True):
    """Only bounded checks and built-in advice may cross the local tool socket."""
    from . import profiles

    def revision():
        versions = []
        for name in ("config.json", profiles.REGISTRY):
            try:
                entry = (config.BASE / name).stat()
                versions.append((entry.st_ino, entry.st_mtime_ns))
            except FileNotFoundError:
                versions.append(None)
        return versions

    version = revision()
    report = inspect(full=full)
    if revision() != version:
        raise ValueError("Состав профилей изменился. Повторите самопроверку.")
    result = {}
    for slot in chain.SLOTS:
        data = report["profiles"].get(slot, {})
        if not data.get("enabled"):
            continue
        tests = {key: data.get(key) is True for key in ("binding", "blackhole")}
        tests.update(selftest.blocked_direct(data))
        tests["route"] = data.get("effective_route") is True and data.get("selected_route") is True
        tests["emergency"] = data.get("emergency_wan") is True
        if data.get("native_mode") in ("ipv4", "ipv6", "both"):
            tests["native_mode"] = data["native_mode"]
        tests["channels"] = {}
        for role, channel in data["diagnosis"]["channels"].items():
            if not full or role not in chain.ROLES:
                continue
            live = channel.get("live") or {}
            tests["channels"][role] = dict(
                **diagnostics.probe_fields(live),
                **{key: live.get(key) is True for key in ("udp_dns", "doh", "external_ip", "mtu_ok")})
            if samples := _resolvers(live):
                tests["channels"][role]["resolvers"] = samples
        result[slot] = tests
    findings = report["findings"]
    advice = []
    for item in findings[:12]:
        code, slot, role = item.get("code"), item.get("profile"), item.get("role")
        if code in EXPLANATIONS or code in selftest.CAUSES:
            advice.append(_issue(code, slot if slot in chain.SLOTS else None, role if role in chain.ROLES else None))
    checks = report.get("system_checks", {})
    if not full:
        checks = {key: report.get(key) for key in ("manifest_ok", "service_active", "panel_active")}
    return dict(ok=report["ok"] is True, findings=advice, count=len(findings), profiles=result,
                passed=sum(v is True for v in checks.values()), unknown=sum(v is None for v in checks.values()))


def explain(report):
    lines = [selftest.explain(report)]
    for slot, data in report["profiles"].items():
        for role, channel in data["diagnosis"]["channels"].items():
            live = channel.get("live")
            if not live:
                continue
            ms = live.get("https_ms")
            parts = [slot + "/" + role, "HTTPS " + (str(ms) + " мс" if ms is not None else "—")]
            timing = diagnostics.probe_fields(live)
            if timing["failed_stages"]:
                if timing["https_total_ms"] is not None:
                    parts.append(f'всего {timing["https_total_ms"]} мс')
                for i, stage in enumerate(timing["failed_stages"], 1):
                    parts.append(f"цель {i} · сбой · {selftest.STAGES[stage]}")
                if ms is not None:
                    parts.append("ответила вторая цель" if len(timing["failed_stages"]) == 1 else "ответила третья цель")
            for key, label in (("udp_dns", "UDP DNS"), ("doh", "DoH"), ("external_ip", "IPv4"), ("mtu_ok", "MTU")):
                parts.append(label + (" OK" if live.get(key) else " —"))
            lines.append(" · ".join(parts))
            for resolver, sample in _resolvers(live).items():
                protocol = "HTTP/2" if sample["http2"] else "HTTP/1.1"
                value = DOH_PROBLEMS.get(sample["error"]) or f'{protocol} · {sample["ms"]} мс'
                lines.append(f'  {RESOLVERS[resolver]} · {value}')
    if "system_checks" in report:
        if report["system_checks"].get("lan_tso") is not None:
            state = "отключён" if report["system_checks"]["lan_tso"] else "включён"
            lines.append("Проводная LAN · TSO IPv4 на switch0.1 " + state)
        unknown = [key for key, ok in report["system_checks"].items() if ok is None]
        if unknown:
            lines.append("Нет данных · " + ", ".join(unknown))
    first = report["first"]
    if first:
        where = "/".join(x for x in (first["profile"], first["role"]) if x)
        lines.append("Первая проблема · " + (where + " · " if where else "") + first["reason"])
        lines.append("Следующий шаг · " + first["command"])
    else:
        lines.append("Выполненные проверки прошли.")
    return "\n".join(lines)
