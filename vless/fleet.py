"""Registry and read-only checks for explicitly managed Xray servers."""
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import tempfile

from . import chain, config, profiles, ssh, versions, vps

FILE = "managed-vps.json"
FIELDS = ("ip", "port", "ssh_port", "user", "sni", "fingerprint")
CHECKS = ("unit", "active", "enabled", "listening", "config", "bbr", "logs", "fail2ban", "auto_updates")
ACTIONS = ("list", "key", "register", "audit", "rename", "forget", "protect-check", "protect")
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
    if not isinstance(record, dict) or set(record) != {*FIELDS, "name"}:
        raise ValueError("Проверьте поля реестра VPS.")
    # Never resolve a hostname or take a new endpoint from a remote response.
    ip = config._validate_ip(record["ip"])
    if type(record["port"]) is not int or type(record["ssh_port"]) is not int:
        raise ValueError("Проверьте порты в реестре VPS.")
    _name(record["name"])
    return vps.normalize(dict(record, host=ip, password=password))


def records(base=config.BASE):
    rows = config.read(base / FILE, {})
    if not isinstance(rows, dict) or len(rows) > MAX:
        raise ValueError("Проверьте реестр управляемых VPS.")
    for key, row in rows.items():
        spec = _spec(row)
        if key != _identifier(spec) or any(row[k] != spec[k] for k in FIELDS):
            raise ValueError("Некорректная запись VPS.")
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
    channels = []
    for slot, entry in _sources(base).items():
        if not config.configured(entry):
            continue
        for role, _ in zip(chain.ROLES, chain.addresses(entry)):
            try:
                target, _ = endpoint(entry, role)
            except ValueError:
                continue
            channels.append(dict(target, profile=slot, role=role))
    from . import maintenance
    return {"pending": maintenance.public(base),
            "servers": [dict(row, id=key, bindings=bindings(row, base)) for key, row in sorted(rows.items())],
            "channels": channels}


def add(rows, spec, name=None):
    key = _identifier(spec)
    old = rows.get(key, {})
    if not old and len(rows) >= MAX:
        raise ValueError("В реестре уже 64 сервера. Уберите неиспользуемую запись.")
    if old and (old["ip"], old["port"]) != (spec["ip"], spec["port"]):
        raise ValueError("Конфликт идентификаторов VPS.")
    record = {field: spec[field] for field in FIELDS}
    record["name"] = old.get("name", "") if name is None else _name(name)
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
    if (not isinstance(row, dict) or set(row) != {*CHECKS, "version", "credential", "free_mib"}
            or any(type(row[k]) is not bool for k in CHECKS)
            or row["version"] not in ("26.11.9", "26.10.31")
            or type(row["free_mib"]) is not int or not 0 <= row["free_mib"] <= 2**48
            or not isinstance(row["credential"], str) or not re.fullmatch("[a-f0-9]{64}", row["credential"])):
        raise ValueError("Некорректный отчёт VPS.")
    report = {k: row[k] for k in (*CHECKS, "version", "free_mib")}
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
    server_id = add(rows, spec, fields["name"])
    report = audit(spec, base)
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
        if operation in ("register", "forget") and maintenance.pending(base):
            raise ValueError(maintenance.PENDING)
        if operation == "key" and set(fields) == {"operation"}:
            return key(base)
        rows = records(base)
        if operation == "register" and set(fields) == {
                "operation", "profile", "role", "ip", "name", "ssh_port", "user", "ssh_password", "fingerprint"}:
            return _register(fields, rows, base)
        server_id = fields.get("id")
        row = _get(rows, server_id)
        if operation in ("protect-check", "protect"):
            return protect(fields, row, base, progress)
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
