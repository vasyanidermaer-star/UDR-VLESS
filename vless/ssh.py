"""Short-lived OpenSSH connections for the VPS installer. One-time password handoff."""
import base64
import contextlib
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import re
import selectors
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import time
from pathlib import Path

_CHANGED = "Ключ SSH изменился. Проверьте отпечаток в консоли VPS. Подключение отменено."
_SCAN = "Не удалось получить ключ SSH. Проверьте адрес, порт и наличие OpenSSH на роутере."
_BAD = "Неожиданный ответ при установке на VPS."
_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C"}
# OpenSSH closes inherited descriptors. An ephemeral FIFO allows its helper
# to read the password once from a kernel pipe. Only the node exists on
# disk, inside a private temporary directory, not the password.
_ASKPASS = """#!/usr/bin/python3 -I
import os, sys
if os.environ.get("SSH_ASKPASS_PROMPT"):
    sys.exit(1)
fd = os.open(os.path.join(os.path.dirname(__file__), "password.fifo"), os.O_RDONLY | os.O_NONBLOCK)
sys.stdout.buffer.write(os.read(fd, 1025))
"""


class _Failure(ValueError):
    """Only fixed, non-sensitive diagnostics may reach the panel."""


def _port(n):
    if type(n) is not int or not 1 <= n <= 65535:
        raise _Failure("Проверьте номера портов SSH и VLESS.")
    return str(n)


def _endpoint(ip, port):
    if not isinstance(ip, str) or str(ipaddress.IPv4Address(ip)) != ip:
        raise _Failure("Нужен IPv4-адрес VPS.")
    return ip if _port(port) == "22" else "[%s]:%d" % (ip, port)


def _folder(directory):
    folder = Path(directory) / "ssh"
    folder.mkdir(mode=0o700, exist_ok=True)
    if folder.is_symlink() or not folder.is_dir() or folder.stat().st_mode & 0o077:
        raise _Failure("Каталог ssh на роутере должен иметь права 0700.")
    return folder


def _execute(cmd, work, data=b"", password=b"", timeout=300, *, max_output=65536):
    """Bound stdin, stdout and authentication to the same process deadline."""
    env = dict(_ENV)
    with selectors.DefaultSelector() as queue, contextlib.ExitStack() as stack:
        if password:
            ask = work / "askpass"
            ask.write_text(_ASKPASS, encoding="ascii")
            ask.chmod(0o700)
            fifo = work / "password.fifo"
            os.mkfifo(fifo, 0o600)
            fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            stack.callback(os.close, fd)
            os.write(fd, password + b"\n")
            env.update(SSH_ASKPASS=str(ask), SSH_ASKPASS_REQUIRE="force", DISPLAY=":0")
        deadline = time.monotonic() + timeout
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True, env=env)
        output = bytearray()
        try:
            queue.register(proc.stdout, selectors.EVENT_READ)
            if data:
                queue.register(proc.stdin, selectors.EVENT_WRITE)
            else:
                proc.stdin.close()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _Failure("Истекло время ожидания SSH. Проверьте VPS и повторите попытку.")
                for key, _ in queue.select(remaining):
                    if key.fileobj is proc.stdin:
                        try:
                            data = data[os.write(key.fd, data[:4096]):]
                        except BrokenPipeError:
                            data = b""
                        if not data:
                            queue.unregister(proc.stdin)
                            proc.stdin.close()
                    else:
                        chunk = os.read(key.fd, 8192)
                        if not chunk:
                            return proc.wait(timeout=max(.01, deadline - time.monotonic())), bytes(output)
                        output.extend(chunk)
                        if len(output) > max_output:
                            raise _Failure(_BAD)
        finally:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            proc.stdin.close()
            proc.stdout.close()


def _options(file):
    return ["-oConnectTimeout=12", "-oServerAliveInterval=20", "-oServerAliveCountMax=3",
            "-oGlobalKnownHostsFile=/dev/null", "-oUserKnownHostsFile=" + str(file),
            "-oUpdateHostKeys=no", "-oVerifyHostKeyDNS=no", "-oHashKnownHosts=no",
            "-oIdentityAgent=none", "-oIdentitiesOnly=yes", "-oClearAllForwardings=yes",
            "-oForwardAgent=no", "-oKbdInteractiveAuthentication=no"]


def _args(port, file):
    return ["ssh", "-F", "/dev/null", "-4", "-T", "-p", _port(port), *_options(file)]


def via(value):
    from . import chain
    if not isinstance(value, str) or value not in {slot + "/" + role for slot in chain.SLOTS for role in chain.ROLES}:
        raise _Failure("Выберите профиль и канал VLESS для SSH.")
    return value


def _channel(value, dest, base, runtime):
    from . import chain, config, profiles
    slot, role = via(value).split("/")
    path = base / ("config.json" if slot == "primary" else profiles.REGISTRY)
    folder = runtime if slot == "primary" else runtime / ("profile-" + slot)
    try:
        generation = path.stat().st_mtime_ns
        cfg = config.read(path) if slot == "primary" else profiles.read_registry(base).get(slot, {})
        device = chain.device(slot, role, cfg)
        state = config.read(folder / "state.json", {})
        address = chain.addresses(cfg)[chain.ROLES.index(role)]
        if (not config.configured(cfg) or slot != "primary" and cfg.get("enabled") is not True
                or device not in chain.names(slot, cfg) or address == dest or state.get("mtu_test")
                or state.get("generation") != generation or path.stat().st_mtime_ns != generation
                or not state.get("stamp") or not config.request_current(state["stamp"], time.monotonic(), 25)
                or not state.get("pids", {}).get(device) or state.get("latency", {}).get(device) is None):
            raise ValueError
        return device
    except (OSError, KeyError, TypeError, IndexError, AttributeError, ValueError, RecursionError):
        raise _Failure("Канал управления SSH недоступен. Нужен свежий рабочий канал через другой VPS.") from None


def _proxy(ip, port, directory, selected=None):
    from . import config, fleet
    bound = {row["via"] for row in fleet.records(directory).values()
             if row["ip"] == ip and row["ssh_port"] == port and row.get("via")}
    if len(bound) > 1:
        raise _Failure("У этого узла SSH разные маршруты. Проверьте записи VPS.")
    chosen = selected if selected is not None else next(iter(bound), None)
    if chosen is None:
        return []
    device = _channel(chosen, ip, directory, config.RUN)
    worker = str(Path(__file__).resolve().with_name("ssh_channel.py"))
    if any(c in worker for c in '%\r\n$"\\'):
        raise _Failure("Проверьте путь к программе UDR-VLESS.")
    _endpoint(ip, port)
    command = shlex.join(["/usr/bin/python3", "-IB", worker, device, ip, str(port)])
    return ["-oProxyUseFdpass=yes", "-oProxyCommand=" + command]


def _anonymous_probe(ip, port, work, proxy=()):
    # Works even on routers without ssh-keyscan. The first connection is
    # deliberately anonymous, has no agent, and cannot use any default key.
    probe = work / "probe"
    args = _args(port, probe) + list(proxy) + [
        "-oStrictHostKeyChecking=accept-new", "-oBatchMode=yes", "-oPreferredAuthentications=none",
        "-oIdentityFile=none", "-oPubkeyAuthentication=no", "-oPasswordAuthentication=no",
        "-oNumberOfPasswordPrompts=0", "-oHostbasedAuthentication=no", "-oGSSAPIAuthentication=no",
        "root@" + ip, "true"]
    _execute(args, work, timeout=18)
    return probe.read_bytes()


def _discover(ip, port, work, proxy=()):
    record = b""
    if not proxy and shutil.which("ssh-keyscan", path=_ENV["PATH"]):
        _, record = _execute(["ssh-keyscan", "-4", "-T", "8", "-t", "ed25519", "-p", str(port), ip],
                             work, timeout=12)
        record = b"\n".join(line for line in record.splitlines() if not line.startswith(b"#"))
    return _key_record(ip, port, record or _anonymous_probe(ip, port, work, proxy))


def _key_record(ip, port, record):
    fields = record.split()
    if len(fields) != 3 or fields[0] != _endpoint(ip, port).encode():
        raise _Failure(_SCAN)
    kind, blob = fields[1:]
    if kind not in (b"ssh-ed25519", b"ssh-rsa", b"ecdsa-sha2-nistp256", b"ecdsa-sha2-nistp384",
                    b"ecdsa-sha2-nistp521"):
        raise _Failure("Тип ключа сервера SSH не поддерживается.")
    raw = base64.b64decode(blob, validate=True)
    if not raw.startswith(len(kind).to_bytes(4, "big") + kind):
        raise _Failure(_SCAN)
    fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")
    return fingerprint, b" ".join(fields)


def _pin(folder, record, save):
    """Only pin after the caller has explicitly supplied a matching fingerprint."""
    path = folder / "known_hosts"
    with (folder / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if path.is_symlink():
            raise _Failure(_CHANGED)
        records = path.read_bytes().splitlines() if path.exists() else []
        target = record.split()[0]
        known = False
        for line in records:
            fields = line.split()
            if not fields or fields[0].startswith(b"#"):
                continue
            if len(fields) < 3:
                raise _Failure("Проверьте файл ssh/known_hosts на роутере.")
            if fields[0] == target:
                if b" ".join(fields[:3]) != record:
                    raise _Failure(_CHANGED)
                known = True
        if save and not known:
            with tempfile.NamedTemporaryFile(dir=folder, delete=False) as out:
                out.write(b"\n".join(records + [record]) + b"\n")
                out.flush()
                os.fsync(out.fileno())
            os.replace(out.name, path)
        return known


def scan(ip, ssh_port, directory, *, selected=None):
    try:
        _endpoint(ip, ssh_port)
        folder = _folder(directory)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            proxy = _proxy(ip, ssh_port, directory, selected)
            fingerprint, record = _discover(ip, ssh_port, Path(tmp), proxy)
            return {"fingerprint": fingerprint, "known": _pin(folder, record, False)}
    except _Failure:
        raise
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        raise ValueError(_SCAN) from None


def _response(code, output, action="install"):
    if code == 255:
        raise _Failure("Не удалось подключиться к VPS. Проверьте SSH, отпечаток и данные входа.")
    try:
        data = json.loads(output.rstrip().splitlines()[-1])
    except (ValueError, IndexError, RecursionError):
        data = None
    if isinstance(data, dict) and set(data) == {"error"}:
        if isinstance(data["error"], str) and re.fullmatch("[A-Z0-9_]{1,64}", data["error"]):
            return data
    if code:
        raise _Failure("Скрипт VPS не запущен. Нужны Python 3, root или sudo без пароля.")
    expected = {"uuid", "public_key", "short_id"}
    if action == "audit":
        expected = {"audit"}
    elif action == "addkey":
        expected = {"added"}
    elif action in ("protect-check", "protect"):
        expected = {"protection"}
    elif action in ("ssh-check", "ssh-begin", "ssh-confirm"):
        expected = {"ssh"}
    elif action in ("rotate", "update"):
        expected = {"trial"}
    elif action in ("confirm", "cancel"):
        expected = {"installed"}
    if not isinstance(data, dict) or set(data) != expected:
        raise _Failure(_BAD)
    return data


def deploy(spec, directory, script, *, action="install", transaction="", expected=""):
    try:
        if action in ("rotate", "update", "confirm", "cancel"):
            if not re.fullmatch("[0-9a-f]{32}", transaction) or not re.fullmatch("[0-9a-f]{64}", expected):
                raise _Failure("Некорректные данные операции VPS.")
        elif action in ("protect-check", "protect"):
            if (spec.get("password") != "" or transaction or not isinstance(expected, str)
                    or (expected != "" if action == "protect-check" else not re.fullmatch("[a-f0-9]{64}", expected))):
                raise _Failure("Для защиты VPS нужны вход по ключу UDR и проверка настроек.")
        elif action in ("ssh-check", "ssh-begin", "ssh-confirm"):
            preview = action == "ssh-check"
            if (spec.get("password") != "" or not isinstance(expected, str) or not isinstance(transaction, str)
                    or preview and (transaction or expected)
                    or not preview and (not re.fullmatch("[a-f0-9]{64}", expected)
                                        or not re.fullmatch("[a-f0-9]{32}", transaction))):
                raise _Failure("Для защиты VPS нужны вход по ключу UDR и проверка настроек.")
        elif action == "addkey":
            if (not spec.get("password") or transaction or not isinstance(expected, str)
                    or not re.fullmatch("[a-zA-Z0-9+/]{68}", expected)):
                raise _Failure("Нужны пароль SSH и открытый ключ UDR.")
        elif action not in ("install", "audit"):
            raise _Failure("Неизвестная операция VPS.")
        ip, port = spec["ip"], spec["ssh_port"]
        _endpoint(ip, port)
        user, password, sni = spec["user"], spec["password"].encode(), spec["sni"]
        listen = _port(spec["port"])
        logs, bbr = spec.get("logs", False), spec.get("bbr", False)
        if type(logs) is not bool or type(bbr) is not bool:
            raise _Failure("Некорректные параметры Xray.")
        if (not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_-]{0,31}", user)
                or len(sni) > 253 or len(sni.split(".")) < 2
                or not all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                           for part in sni.split("."))
                or port == spec["port"] or len(password) > 1024 or re.search(rb"[\x00\r\n]", password)
                or not isinstance(script, bytes) or not script):
            raise _Failure("Проверьте имя пользователя, пароль, SNI и порты VPS.")
        folder = _folder(directory)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            work = Path(tmp)
            checked = work / "known_hosts"
            proxy = _proxy(ip, port, directory, spec.get("via"))
            args = _args(port, checked) + proxy + ["-oStrictHostKeyChecking=yes"]
            if password:
                args += ["-oPubkeyAuthentication=no", "-oPreferredAuthentications=password",
                         "-oIdentityFile=none", "-oNumberOfPasswordPrompts=1"]
            else:
                identity = folder / "id_ed25519"
                if (identity.is_symlink() or not identity.is_file()
                        or stat.S_IMODE(identity.stat().st_mode) & 0o077):
                    raise _Failure("Введите пароль или установите ssh/id_ed25519 на роутере с правами 0600.")
                args += ["-i", str(identity), "-oPasswordAuthentication=no",
                         "-oPreferredAuthentications=publickey", "-oBatchMode=yes"]
            fingerprint, record = _discover(ip, port, work, proxy)
            if not hmac.compare_digest(fingerprint, spec["fingerprint"]):
                raise _Failure(_CHANGED)
            _pin(folder, record, True)
            # This snapshot contains only the confirmed endpoint, so even a
            # different key pinned for the same IP on port 22 cannot match.
            checked.write_bytes(record + b"\n")
            args.append(user + "@" + ip)
            if action == "addkey":
                args += ["python3", "-I", "-", user, expected]
                return _response(*_execute(args, work, script, password, timeout=40), action=action)
            if user != "root":
                args += ["sudo", "-n", "--"]
            args += ["python3", "-I", "-"]
            if action in ("ssh-check", "ssh-begin", "ssh-confirm"):
                args += [action, _port(port), transaction or "-", expected or "-", '"${SSH_CONNECTION##* }"']
                return _response(*_execute(args, work, script, timeout=70), action=action)
            if "build" in spec or "candidate" in spec:
                from . import vps_release
                approved = []
                for field in ("build", "candidate"):
                    if field in spec and spec[field] not in approved:
                        approved.append(vps_release.validate(spec[field]))
                args += ["catalog", json.dumps(approved, separators=(",", ":")).encode("ascii").hex()]
            if action == "audit":
                args += ["audit", listen, sni]
                return _response(*_execute(args, work, script, password, timeout=60), action=action)
            if action in ("protect-check", "protect"):
                # Expand on the server before sudo clears SSH_CONNECTION. Only the server
                # port is passed to the worker. No user-controlled shell fragment.
                args += ["protect", _port(port), expected or "-", listen, sni, '"${SSH_CONNECTION##* }"']
                limit = 60 if action == "protect-check" else 600
                return _response(*_execute(args, work, script, password, timeout=limit), action=action)
            if action != "install":
                args += ["maintain", action, transaction, expected, listen, sni]
                return _response(*_execute(args, work, script, password, timeout=160), action=action)
            args += [listen, sni, str(int(logs)), str(int(bbr))]
            return _response(*_execute(args, work, script, password))
    except _Failure:
        raise
    except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        raise ValueError("Не удалось настроить VPS по SSH. Проверьте данные и доступность сервера.") from None
