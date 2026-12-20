"""Registry and read-only checks for explicitly managed Xray servers."""
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile

from . import chain, config, profiles, ssh, versions, vps, vps_release

FILE = "managed-vps.json"
FIELDS = ("ip", "port", "ssh_port", "user", "sni", "fingerprint")
CHECKS = ("unit", "active", "enabled", "listening", "config", "bbr", "logs", "fail2ban", "auto_updates")
ACTIONS = ("list", "key", "register", "audit", "rename", "forget", "protect-check", "protect",
           "key-preview", "addkey", "route", "versions", "key-only-check", "key-only")
MAX = 64
IDENTITY = "id_ed25519"


@contextmanager
def locked(base):
    with (base / "install.lock").open("a") as installer, (base / ".vps.lock").open("a") as lock:
        try:
            fcntl.flock(installer, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Уже запущена другая операция VPS.") from None
        yield


def _identifier(spec):
    return "vps-" + hashlib.sha256(f'{spec["ip"]}:{spec["port"]}'.encode()).hexdigest()[:12]


def _name(value):
    if (not isinstance(value, str) or not value.isprintable() or len(value) > 60
            or (value and not value.strip())):
        raise ValueError("Подпись VPS должна содержать до 60 печатных символов.")
    return value.strip()


def _spec(record, password=""):
    if not isinstance(record, dict) or set(record) - {"via", "build"} != {*FIELDS, "name"}:
        raise ValueError("Проверьте поля реестра VPS.")
    # Never resolve a hostname or take a new endpoint from a remote response.
    ip = config._validate_ip(record["ip"])
    if type(record["port"]) is not int or type(record["ssh_port"]) is not int:
        raise ValueError("Проверьте порты в реестре VPS.")
    _name(record["name"])
    result = vps.normalize(dict(record, host=ip, password=password))
    if "via" in record:
        result["via"] = ssh.via(record["via"])
    if "build" in record:
        result["build"] = vps_release.validate(record["build"])
    return result


def records(base=config.BASE):
    rows = config.read(base / FILE, {})
    if not isinstance(rows, dict) or len(rows) > MAX:
        raise ValueError("Проверьте реестр управляемых VPS.")
    paths = {}
    for key, row in rows.items():
        spec = _spec(row)
        if key != _identifier(spec) or any(row[k] != spec[k] for k in FIELDS):
            raise ValueError("Некорректная запись VPS.")
        address = (row["ip"], row["ssh_port"])
        if paths.setdefault(address, row.get("via")) != row.get("via"):
            raise ValueError("У этого узла SSH разные маршруты. Проверьте записи VPS.")
    return rows


def _get(rows, key):
    if not isinstance(key, str) or key not in rows:
        raise ValueError("Выберите VPS из реестра.")
    return rows[key]


def _sources(base):
    return {"primary": config.read(base / "config.json", {}), **profiles.read_registry(base)}


def endpoint(entry, role):
    names = chain.ROLES[:len(chain.addresses(entry))]
    if role not in names:
        raise ValueError("Канал отсутствует в профиле.")
    index = names.index(role)
    server = chain.servers(entry)[index]
    ip = chain.addresses(entry)[index]
    if (server["type"] != "tcp" or server["security"] != "reality" or server["flow"] != "xtls-rprx-vision"
            or server["host"] != ip or not re.fullmatch("[a-f0-9]{16}", server["sid"])):
        raise ValueError("Нужен VLESS TCP REALITY с Vision и закреплённым IPv4 из мастера VPS.")
    client = dict(uuid=server["uuid"], public_key=server["pbk"], short_id=server["sid"])
    fingerprint = hashlib.sha256(json.dumps(client, sort_keys=True).encode("ascii")).hexdigest()
    return dict(ip=ip, port=server["port"], sni=server["sni"]), fingerprint


def bindings(record, base, credential=None):
    rows = []
    for slot, entry in _sources(base).items():
        if not config.configured(entry):
            continue
        for role, ip in zip(chain.ROLES, chain.addresses(entry)):
            if ip != record["ip"]:
                continue
            try:
                target, current = endpoint(entry, role)
            except ValueError:
                continue
            if any(record[k] != v for k, v in target.items()):
                continue
            row = dict(profile=slot, role=role, enabled=bool(entry.get("enabled", True)))
            if credential:
                row["matches"] = hmac.compare_digest(current, credential)
            rows.append(row)
    return rows


def listing(base=config.BASE):
    rows = records(base)
    channels, paths = [], []
    for slot, entry in _sources(base).items():
        if not config.configured(entry):
            continue
        for role, _ in zip(chain.ROLES, chain.addresses(entry)):
            if slot == "primary" or entry.get("enabled") is True:
                paths.append(dict(profile=slot, role=role, value=slot + "/" + role))
            try:
                target, _ = endpoint(entry, role)
            except ValueError:
                continue
            channels.append(dict(target, profile=slot, role=role))
    from . import maintenance
    return {"pending": maintenance.public(base),
            "servers": [dict(row, id=key, bindings=bindings(row, base), route_revision=_route_revision(rows, row))
                        for key, row in sorted(rows.items())],
            "channels": channels, "paths": paths}


def _same_ssh(rows, record):
    return {key:row for key, row in rows.items()
            if (row["ip"], row["ssh_port"]) == (record["ip"], record["ssh_port"])}


def _route_revision(rows, record):
    return chain.revision(_same_ssh(rows, record))


def _route(fields, rows, record, base):
    if (set(fields) != {"operation", "id", "via", "confirm", "expected"} or fields["confirm"] is not True
            or fields["expected"] != _route_revision(rows, record)):
        raise ValueError("Обновите список серверов и подтвердите маршрут SSH.")
    channel = fields["via"]
    if channel != "system":
        ssh.via(channel)
        info = ssh.scan(record["ip"], record["ssh_port"], base, selected=channel)
        if not hmac.compare_digest(info["fingerprint"], record["fingerprint"]):
            raise ValueError("Ключ SSH не совпадает. Маршрут не изменён.")
    for item in _same_ssh(rows, record).values():
        if channel == "system":
            item.pop("via", None)
        else:
            item["via"] = channel
    config.save(base / FILE, rows)
    return listing(base)


def add(rows, spec, name=None):
    key = _identifier(spec)
    old = rows.get(key, {})
    if not old and len(rows) >= MAX:
        raise ValueError("В реестре уже 64 сервера. Уберите неиспользуемую запись.")
    if old and (old["ip"], old["port"]) != (spec["ip"], spec["port"]):
        raise ValueError("Конфликт идентификаторов VPS.")
    record = {field: spec[field] for field in FIELDS}
    record["name"] = old.get("name", "") if name is None else _name(name)
    saved = next((row["via"] for row in _same_ssh(rows, record).values() if row.get("via")), None)
    if old.get("via") and old["ssh_port"] != record["ssh_port"]:
        raise ValueError("Сначала проверьте маршрут SSH для зарегистрированного порта.")
    if spec.get("via") and any(row.get("via") != spec["via"] for row in _same_ssh(rows, record).values()):
        raise ValueError("Измените маршрут SSH в реестре VPS.")
    if saved or "via" in spec:
        record["via"] = ssh.via(saved or spec["via"])
    if "build" in old:
        record["build"] = vps_release.validate(old["build"])
    _spec(record)
    rows[key] = record
    return key


def key(base=config.BASE):
    """Create on explicit request. No VPS login or authorized_keys change here."""
    folder = ssh._folder(base)
    path = folder / IDENTITY
    if not path.exists() and not path.is_symlink():
        with tempfile.TemporaryDirectory(prefix=".vps-key-", dir=folder) as temp:
            work = Path(temp)
            rc, _ = ssh._execute(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "udr-vless",
                                  "-f", str(work / IDENTITY)], work, timeout=15)
            if rc:
                raise ValueError("Не удалось создать локальный ключ SSH.")
            os.link(work / IDENTITY, path)
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Проверьте права на файл ssh/id_ed25519. Нужны права 0600.")
    rc, public = ssh._execute(["ssh-keygen", "-y", "-P", "", "-f", str(path)], folder, timeout=15)
    pieces = public.split()
    if rc or len(pieces) < 2 or pieces[0] != b"ssh-ed25519" or not re.fullmatch(rb"[A-Za-z0-9+/]{68}", pieces[1]):
        raise ValueError("Не удалось прочитать открытый ключ Ed25519.")
    return {"public_key": b" ".join(pieces[:2]).decode("ascii") + " udr-vless"}


def audit(spec, base):
    script = Path(__file__).with_name("remote.py").read_bytes()
    result = ssh.deploy(spec, base, script, action="audit")
    if isinstance(result, dict) and isinstance(result.get("error"), str):
        raise ValueError(vps.ERRORS.get(result["error"], "Не удалось проверить управляемый VPS."))
    row = result.get("audit") if isinstance(result, dict) else None
    if (not isinstance(row, dict) or set(row) - {"arch"} != {*CHECKS, "version", "credential", "free_mib"}
            or any(type(row[k]) is not bool for k in CHECKS)
            or "arch" in row and row["arch"] not in ("amd64", "arm64")
            or not isinstance(row["version"], str) or row["version"] not in vps_release.accepted(spec)
            or type(row["free_mib"]) is not int or not 0 <= row["free_mib"] <= 2**48
            or not isinstance(row["credential"], str) or not re.fullmatch("[a-f0-9]{64}", row["credential"])):
        raise ValueError("Некорректный отчёт VPS.")
    report = {k: row[k] for k in (*CHECKS, "version", "free_mib")}
    if "arch" in row:
        report["arch"] = row["arch"]
    if "build" in spec and (report.get("arch"), report["version"]) != (spec["build"]["arch"], spec["build"]["version"]):
        raise ValueError("Версия или архитектура VPS расходится с подтверждённой записью UDR.")
    report["bindings"] = bindings(spec, base, row["credential"])
    report["healthy"] = (all(report[k] for k in ("active", "enabled", "unit", "config", "listening"))
                         and bool(report["bindings"]) and all(b["matches"] for b in report["bindings"]))
    return report


def valid_digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _protection(spec, base, expected=""):
    from . import remote
    script = Path(__file__).with_name("remote.py").read_bytes()
    action = "protect" if expected else "protect-check"
    reply = ssh.deploy(spec, base, script, action=action, expected=expected)
    error = reply.get("error") if isinstance(reply, dict) else None
    if isinstance(error, str):
        raise ValueError(vps.ERRORS.get(error, vps.ERRORS["PROTECTION"]))
    row = reply.get("protection") if isinstance(reply, dict) else None
    flags = ("sshd", "fail2ban", "periodic", "timers", "managed_jail", "managed_apt")
    if (not isinstance(row, dict) or set(row) != {*flags, "ssh_port", "ticket", "missing", "credential"}
            or any(type(row[k]) is not bool for k in flags)
            or type(row["ssh_port"]) is not int or row["ssh_port"] != spec["ssh_port"]
            or not isinstance(row["missing"], list) or len(row["missing"]) > len(remote.PACKAGES)
            or any(name not in remote.PACKAGES for name in row["missing"])
            or row["missing"] != [name for name in remote.PACKAGES if name in row["missing"]]
            or any(not valid_digest(row[k]) for k in ("ticket", "credential"))):
        raise ValueError("Некорректный отчёт VPS.")
    linked = bindings(spec, base, row["credential"])
    if not linked or not all(item["matches"] for item in linked):
        raise ValueError(vps.ERRORS["BINDING"])
    # The browser only sees a confirmation digest, never the VLESS or SSH credentials.
    status = {k: row[k] for k in (*flags, "ssh_port", "missing")}
    status["ok"] = not row["missing"] and all(row[k] for k in ("sshd", "fail2ban", "periodic", "timers"))
    if expected and not status["ok"]:
        raise ValueError(vps.ERRORS["PROTECTION"])
    binding = [row["ticket"], linked, status, {k: spec[k] for k in FIELDS}]
    return status, chain.revision(binding), row["ticket"]


def protect(fields, record, base, progress):
    from . import maintenance
    if maintenance.pending(base):
        raise ValueError(maintenance.PENDING)
    apply = fields["operation"] == "protect"
    required = {"operation", "id", "expected", "confirm"} if apply else {"operation", "id"}
    if (set(fields) != required or apply and (fields["confirm"] is not True
            or not valid_digest(fields["expected"]))):
        raise ValueError("Повторите проверку защиты VPS и подтвердите действие.")
    spec = _spec(record)
    if not bindings(spec, base):
        raise ValueError(vps.ERRORS["BINDING"])
    progress("Проверяю вход по ключу, привязку Xray, Fail2ban и APT…")
    state, ticket, remote_ticket = _protection(spec, base)
    if not apply:
        return dict(id=fields["id"], protection=state, expected=ticket)
    if not hmac.compare_digest(ticket, fields["expected"]):
        raise ValueError(vps.ERRORS["PROTECT_CHANGED"])
    if not state["ok"]:
        progress("Настраиваю защиту SSH и автоматические обновления VPS…")
        state, _, _ = _protection(spec, base, remote_ticket)
    return dict(id=fields["id"], protection=state)


def _policy(spec, base, action, nonce="", ticket=""):
    script = Path(__file__).with_name("ssh_policy.py").read_bytes()
    reply = ssh.deploy(spec, base, script, action=action, transaction=nonce, expected=ticket)
    if isinstance(reply, dict) and isinstance(reply.get("error"), str):
        raise ValueError(vps.ERRORS.get(reply["error"], vps.ERRORS["SSH_POLICY"]))
    row = reply.get("ssh") if isinstance(reply, dict) else None
    flags = ("key_only", "password", "interactive")
    if (not isinstance(row, dict) or set(row) != {"ticket", "ssh_port", *flags}
            or type(row["ssh_port"]) is not int or row["ssh_port"] != spec["ssh_port"]
            or not valid_digest(row["ticket"]) or any(type(row[k]) is not bool for k in flags)
            or row["key_only"] and (row["password"] or row["interactive"])
            or ticket and (not row["key_only"] or not hmac.compare_digest(ticket, row["ticket"]))):
        raise ValueError("Некорректный отчёт VPS.")
    return {k: row[k] for k in (*flags, "ssh_port")}, row["ticket"]


def key_only(fields, record, base, progress):
    from . import maintenance
    if maintenance.pending(base):
        raise ValueError(maintenance.PENDING)
    apply = fields["operation"] == "key-only"
    required = {"operation", "id"}
    if apply:
        required.update(("expected", "confirm", "console"))
    if (set(fields) != required or apply and (fields["confirm"] is not True
            or fields["console"] is not True or not valid_digest(fields["expected"]))):
        raise ValueError("Подтвердите доступ к консоли VPS и проверьте режим SSH ещё раз.")
    spec = _spec(record)
    linked = bindings(spec, base)
    if not linked:
        raise ValueError(vps.ERRORS["BINDING"])
    progress("Проверяю вход по ключу UDR, привязку Xray и режим SSH…")
    if not audit(spec, base)["healthy"]:
        raise ValueError(vps.ERRORS["BINDING"])
    status, ticket = _policy(spec, base, "ssh-check")
    expected = chain.revision(["key-only", record, linked, status, ticket])
    if not apply:
        return dict(id=fields["id"], ssh=status, expected=expected)
    if (not hmac.compare_digest(expected, fields["expected"]) or status["key_only"]
            or linked != bindings(spec, base)):
        raise ValueError(vps.ERRORS["SSH_CHANGED"])
    nonce = secrets.token_hex(16)
    progress("Запускаю пробный режим SSH с таймером возврата…")
    _policy(spec, base, "ssh-begin", nonce, ticket)
    try:
        # deploy opens a separate pinned connection, with neither a password
        # nor an SSH agent available. Only this connection may commit.
        progress("Проверяю новое соединение по ключу UDR…")
        if linked != bindings(spec, base):
            raise ValueError(vps.ERRORS["BINDING"])
        status, _ = _policy(spec, base, "ssh-confirm", nonce, ticket)
    except (OSError, ValueError):
        raise ValueError("Нет подтверждения SSH. Через 3 минуты проверьте режим входа из консоли VPS.") from None
    return dict(id=fields["id"], ssh=status)



def authorize(fields, record, base, progress):
    preview = fields["operation"] == "key-preview"
    required = {"id", "operation"} if preview else {"id", "operation", "expected", "confirm", "ssh_password"}
    if (set(fields) != required or not preview and
            (fields["confirm"] is not True or not valid_digest(fields["expected"]) or not fields["ssh_password"])):
        raise ValueError("Подтвердите установку ключа и введите пароль SSH.")
    spec = _spec(record, fields.get("ssh_password", ""))
    linked = bindings(spec, base)
    if not linked:
        raise ValueError(vps.ERRORS["BINDING"])
    public = key(base)["public_key"]
    expected = chain.revision([record, linked, public])
    if preview:
        return dict(id=fields["id"], target=f'{spec["user"]}@{spec["ip"]}:{spec["ssh_port"]}',
                    fingerprint=spec["fingerprint"], public_key=public, expected=expected)
    if not hmac.compare_digest(fields["expected"], expected):
        raise ValueError("Изменились ключ или данные VPS. Повторите проверку.")
    progress("Сверяю ключ сервера и добавляю открытый ключ UDR…")
    script = Path(__file__).with_name("ssh_authorize.py").read_bytes()
    try:
        result = ssh.deploy(spec, base, script, action="addkey", expected=public.split()[1])
        if not isinstance(result, dict) or type(result.get("added")) is not bool:
            raise ValueError("Проверьте права на домашний каталог и файл authorized_keys пользователя SSH.")
        progress("Проверяю вход по ключу UDR без пароля…")
        status = audit(_spec(record), base)
        if not status["bindings"] or not all(item["matches"] for item in status["bindings"]):
            raise ValueError(vps.ERRORS["BINDING"])
    except (OSError, ValueError):
        raise ValueError("Вход по ключу и привязка VLESS не подтверждены. Ключ мог сохраниться. Проверьте authorized_keys и повторите аудит.") from None
    finally:
        spec["password"] = ""
    return dict(id=fields["id"], added=result["added"], verified=True)


def _register(fields, rows, base):
    slot, role = fields["profile"], fields["role"]
    if slot not in chain.SLOTS:
        raise ValueError("Выберите профиль.")
    entry = versions.current(base, slot)
    target, _ = endpoint(entry, role)
    if target["ip"] != fields["ip"]:
        raise ValueError("Адрес изменился. Снова проверьте отпечаток.")
    spec = vps.normalize(dict(target, host=target["ip"], user=fields["user"], ssh_port=fields["ssh_port"],
                              password=fields["ssh_password"], fingerprint=fields["fingerprint"]))
    if "via" in fields:
        spec["via"] = ssh.via(fields["via"])
    server_id = add(rows, spec, fields["name"])
    release = {"version", "arch", "sha256"}
    if release.intersection(fields):
        if not release.issubset(fields):
            raise ValueError(vps_release.INVALID)
        approved = vps_release.reattach(base, config.RUN, **{k: fields[k] for k in release})
        if rows[server_id].get("build", approved) != approved:
            raise ValueError(vps_release.STALE)
        rows[server_id]["build"] = approved
    spec = _spec(rows[server_id], fields["ssh_password"])
    report = audit(spec, base)
    if "build" in spec and not report["healthy"]:
        raise ValueError(vps.ERRORS["BINDING"])
    if not any(row["profile"] == slot and row["role"] == role and row["matches"] for row in report["bindings"]):
        raise ValueError("Данные доступа VLESS на VPS отличаются от выбранного канала.")
    if versions.current(base, slot) != entry:
        raise ValueError("Во время проверки изменился профиль. Повторите операцию.")
    config.save(base / FILE, rows)
    return {"id": server_id, "audit": report}


def run(fields, base=config.BASE, *, progress=lambda message: None, verify=None):
    from . import maintenance
    operation = fields.get("operation")
    if operation == "list" and set(fields) == {"operation"}:
        return listing(base)
    if operation not in (*ACTIONS, *maintenance.ACTIONS):
        raise ValueError("Неизвестная операция VPS.")
    with locked(base):
        if operation in maintenance.ACTIONS:
            record = _get(records(base), fields.get("id"))
            return maintenance.execute(fields, record, base, progress=progress, verify=verify)
        if operation in ("register", "forget", "key-preview", "addkey", "route") and maintenance.pending(base):
            raise ValueError(maintenance.PENDING)
        if operation == "key" and set(fields) == {"operation"}:
            return key(base)
        rows = records(base)
        if operation == "register" and set(fields) - {"via", "version", "arch", "sha256"} == {
                "operation", "profile", "role", "ip", "name", "ssh_port", "user", "ssh_password", "fingerprint"}:
            return _register(fields, rows, base)
        server_id = fields.get("id")
        row = _get(rows, server_id)
        if operation == "versions":
            return vps_release.check(fields, row, base)
        if operation == "route":
            return _route(fields, rows, row, base)
        if operation in ("key-preview", "addkey"):
            return authorize(fields, row, base, progress)
        if operation in ("protect-check", "protect"):
            return protect(fields, row, base, progress)
        if operation in ("key-only-check", "key-only"):
            return key_only(fields, row, base, progress)
        if operation == "audit" and set(fields) == {"operation", "id", "ssh_password"}:
            return {"id": server_id, "audit": audit(_spec(row, fields["ssh_password"]), base)}
        if operation == "forget" and set(fields) == {"operation", "id"}:
            del rows[server_id]
        elif operation == "rename" and set(fields) == {"operation", "id", "name"}:
            row["name"] = _name(fields["name"])
        else:
            raise ValueError("Проверьте параметры операции VPS.")
        config.save(base / FILE, rows)
        return listing(base)
