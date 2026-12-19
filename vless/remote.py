"""VPS installer streamed to python3 -I - PORT SNI [LOGS [BBR]] over SSH."""
import contextlib
import fcntl
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
import zipfile
from pathlib import Path

BASE = Path("/opt/udr-vless")
SERVICE = "udr-vless-server.service"
UNIT = Path("/etc/systemd/system") / SERVICE
LOCK = Path("/run/udr-vless-server.lock")
TCP_SETTINGS = Path("/proc/sys/net/ipv4")
VERSION = "26.11.9"
# XTLS/Xray-core v26.11.9. Verify both the release archive and an existing executable.
BUILDS = {
    "x86_64": ("Xray-linux-64.zip",
               "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
               "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"),
    "aarch64": ("Xray-linux-arm64-v8a.zip",
                "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
                "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a"),
}
PREVIOUS = {
    # Release 26.10.31, from the pinned archives in vless/core_release.py.
    "x86_64": "cc4b84d3069569f297a61f04b914f2bb37e9d202fd7b84cb50def1fc30fd40e1",
    "aarch64": "5939649960deaf535bcd5f7ce0467a2b1d63b72a2758a6f42eade714ae8d5328",
}

UNIT_TEXT = """[Unit]
Description=UDR-VLESS managed Xray REALITY server
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
LoadCredential=server.json:/opt/udr-vless/server.json
ExecStart=/opt/udr-vless/xray run -c ${CREDENTIALS_DIRECTORY}/server.json
Restart=on-failure
RestartSec=5
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
UMask=0077
LimitCORE=0

[Install]
WantedBy=multi-user.target
"""
# Xray emits a banner and some startup diagnostics before applying loglevel.
# Keep the original unit verbatim when logging is requested (also used in 1.1.0).
QUIET_UNIT = UNIT_TEXT.replace("[Service]\n", "[Service]\nStandardOutput=null\nStandardError=null\n")


class Failure(Exception):
    """Only these fixed codes may cross SSH on failure."""


def validate(port, sni, logs=False, bbr=False):
    if type(port) is not int or not isinstance(sni, str) or type(logs) is not bool or type(bbr) is not bool:
        raise Failure("ARGUMENTS")
    labels = sni.split(".")
    if (not 1 <= port <= 65535 or len(sni) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in labels)):
        raise Failure("ARGUMENTS")


def require_bbr():
    # The service runs without CAP_NET_ADMIN. Linux must also allow unprivileged
    # sockets to select BBR. Never load modules or change the host's sysctls.
    try:
        for name in ("tcp_available_congestion_control", "tcp_allowed_congestion_control"):
            if "bbr" not in (TCP_SETTINGS / name).read_text().split():
                raise Failure("BBR")
    except OSError:
        raise Failure("BBR") from None


def command(*args, error="SERVICE", check=True):
    try:
        proc = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        raise Failure(error) from None
    if check and proc.returncode:
        raise Failure(error)
    return proc


def system(*args, **kwargs):
    return command("systemctl", *args, **kwargs)


def platform_check():
    if os.geteuid() != 0:
        raise Failure("ROOT")
    if (sys.version_info < (3, 9) or not Path("/run/systemd/system").is_dir()
            or Path("/data/unifi-core").exists() or Path("/data/unifi").exists()):
        raise Failure("SYSTEM")
    info = Path("/etc/os-release").read_text()
    if not re.search(r'^ID="?(debian|ubuntu)"?$', info, re.MULTILINE):
        raise Failure("SYSTEM")
    version = command("systemctl", "--version", error="SYSTEM").stdout.split()
    if len(version) < 2 or not version[1].isdigit() or int(version[1]) < 247:
        raise Failure("SYSTEM")
    if platform.machine() not in BUILDS:
        raise Failure("ARCH")


class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise Failure("DOWNLOAD")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


CATALOG = ()


def _arch():
    return {"aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())


def _catalog(raw):
    """Only numeric versions and checked digests may supplement this kit's pinned builds."""
    try:
        if not isinstance(raw, str) or not re.fullmatch("[0-9a-f]{2,1600}", raw):
            raise ValueError
        rows = json.loads(bytes.fromhex(raw))
        if not isinstance(rows, list) or not 1 <= len(rows) <= 2 or not _arch():
            raise ValueError
        previous = tuple(map(int, VERSION.split(".")))
        for item in rows:
            if (not isinstance(item, dict) or set(item) != {"version", "arch", "sha256", "binary"}
                    or item["arch"] != _arch() or not re.fullmatch(r"[1-9][0-9]{0,3}(?:\.(?:0|[1-9][0-9]{0,2})){2}", item["version"])
                    or any(not re.fullmatch("[0-9a-f]{64}", item[k]) for k in ("sha256", "binary"))):
                raise ValueError
            number = tuple(map(int, item["version"].split(".")))
            if number <= previous:
                raise ValueError
            previous = number
        return tuple(rows)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise Failure("CHECKSUM") from None


def _build():
    filename, archive, binary = BUILDS[platform.machine()]
    if CATALOG:
        archive, binary = CATALOG[-1]["sha256"], CATALOG[-1]["binary"]
    return filename, archive, binary


def _version(path, allow_previous=True):
    sha = digest(path)
    if sha == _build()[2]:
        return CATALOG[-1]["version"] if CATALOG else VERSION
    if allow_previous:
        known = {BUILDS[platform.machine()][2]: VERSION, PREVIOUS[platform.machine()]: "26.10.31"}
        known.update({item["binary"]: item["version"] for item in CATALOG})
        if sha in known:
            return known[sha]
    raise Failure("CONFLICT")


def download(archive, file):
    target = CATALOG[-1]["version"] if CATALOG else VERSION
    url = "https://github.com/XTLS/Xray-core/releases/download/v%s/%s" % (target, file)
    try:
        with urllib.request.build_opener(HTTPSOnly).open(url, timeout=30) as src, archive.open("xb") as dst:
            deadline = time.monotonic() + 120
            while True:
                chunk = src.read(262144)
                if not chunk:
                    break
                if time.monotonic() > deadline or dst.tell() + len(chunk) > 64 * 1024 * 1024:
                    raise Failure("DOWNLOAD")
                dst.write(chunk)
    except OSError:
        raise Failure("DOWNLOAD") from None


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as src:
        for chunk in iter(lambda: src.read(262144), b""):
            h.update(chunk)
    return h.hexdigest()


def core(directory):
    filename, expected_zip, expected_binary = _build()
    archive = directory / "release.zip"
    exe = directory / "xray"
    download(archive, filename)
    if digest(archive) != expected_zip:
        raise Failure("CHECKSUM")
    with zipfile.ZipFile(archive) as z:
        candidates = [i for i in z.infolist() if i.filename == "xray"]
        if len(candidates) != 1 or not 0 < candidates[0].file_size <= 128 * 1024 * 1024:
            raise Failure("CHECKSUM")
        with z.open(candidates[0]) as src, exe.open("xb") as dst:
            shutil.copyfileobj(src, dst)
    archive.unlink()
    if digest(exe) != expected_binary:
        raise Failure("CHECKSUM")
    exe.chmod(0o755)
    if CATALOG:
        fields = command(str(exe), "version", error="XRAY").stdout.split()
        if len(fields) < 2 or fields[0] != b"Xray" or fields[1] != CATALOG[-1]["version"].encode("ascii"):
            raise Failure("CHECKSUM")
    return exe


def server_config(port, sni, private, client, logs=False, bbr=False):
    user = {"id": client["uuid"], "flow": "xtls-rprx-vision"}
    reality = {"target": sni + ":443", "serverNames": [sni],
               "privateKey": private, "shortIds": [client["short_id"]]}
    inbound = {"listen": "0.0.0.0", "port": port, "protocol": "vless",
               "settings": {"users": [user], "decryption": "none"},
               "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality}}
    outbound = {"protocol": "freedom"}
    if bbr:
        inbound["streamSettings"]["sockopt"] = {"tcpCongestion": "bbr"}
        outbound["streamSettings"] = {"sockopt": {"tcpCongestion": "bbr"}}
    log = ({"loglevel": "warning", "access": "none"} if logs
           else {"loglevel": "none", "error": "none", "access": "none"})
    return {"log": log, "inbounds": [inbound], "outbounds": [outbound]}


def prepare(directory, port, sni, logs=False, bbr=False, *, local=False):
    exe = directory / "xray" if local else core(directory)
    output = command(str(exe), "x25519", error="XRAY").stdout.decode("ascii")
    fields = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    private, public = fields.get("PrivateKey", ""), fields.get("Password (PublicKey)", "")
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]{43}", x) for x in (private, public)):
        raise Failure("XRAY")
    client = {"uuid": str(uuid.uuid4()), "public_key": public, "short_id": secrets.token_hex(8)}
    data = {"server.json": server_config(port, sni, private, client, logs, bbr), "client.json": client}
    for name, obj in data.items():
        with (directory / name).open("x") as dst:
            os.fchmod(dst.fileno(), 0o600)
            json.dump(obj, dst)
    command(str(exe), "run", "-test", "-c", str(directory / "server.json"), error="XRAY")
    return client


def existing(port, sni, logs=False, bbr=False, *, allow_previous=False, directory=None):
    directory = BASE if directory is None else directory
    # Refuse partial installs, edits and foreign units. Never rotate a working
    # client's credentials merely because the router retried after a timeout.
    try:
        for path in (directory, UNIT, directory / "xray", directory / "server.json", directory / "client.json"):
            if path.is_symlink() or path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o022:
                raise Failure("CONFLICT")
        unit = UNIT.read_text()
        _version(directory / "xray", allow_previous)
        if (unit not in (UNIT_TEXT, QUIET_UNIT)
                or (directory / "server.json").stat().st_mode & 0o077
                or (directory / "client.json").stat().st_mode & 0o077):
            raise Failure("CONFLICT")
        client = json.loads((directory / "client.json").read_text())
        saved = json.loads((directory / "server.json").read_text())
        private = saved["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
        if (set(client) != {"uuid", "short_id", "public_key"} or str(uuid.UUID(client["uuid"])) != client["uuid"]
                or not re.fullmatch(r"[0-9a-f]{16}", client["short_id"])
                or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", client["public_key"])
                or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", private)):
            raise Failure("CONFLICT")
        # Accept exactly the managed profiles, including 1.1.0 (logs on, BBR off).
        if not any(saved == server_config(port, sni, private, client, old_logs, old_bbr)
                   for old_logs in (False, True) for old_bbr in (False, True)):
            raise Failure("CONFLICT")
        desired = server_config(port, sni, private, client, logs, bbr)
        changed = saved != desired or unit != (UNIT_TEXT if logs else QUIET_UNIT)
        return client, desired if changed else None
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise Failure("CONFLICT") from None


def credential_hash(client):
    return hashlib.sha256(json.dumps(client, sort_keys=True).encode("ascii")).hexdigest()


def audit(port, sni):
    """Report only defined service properties. No keys, logs or command output."""
    validate(port, sni)
    platform_check()
    client, _ = existing(port, sni, allow_previous=True)
    saved = json.loads((BASE / "server.json").read_text())
    stream = saved["inbounds"][0]["streamSettings"]
    logs = saved["log"]["loglevel"] != "none"
    listening = False
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            listening = True
    except OSError:
        pass

    def check(unit, action="is-active"):
        return system(action, "--quiet", unit, check=False).returncode == 0

    return {"audit": {
        "credential": credential_hash(client),
        "version": _version(BASE / "xray"), "arch": _arch(),
        "unit": UNIT.read_text() == (UNIT_TEXT if logs else QUIET_UNIT),
        "active": check(SERVICE), "enabled": check(SERVICE, "is-enabled"),
        "listening": listening, "logs": logs, "bbr": bool(stream.get("sockopt")),
        "config": command(str(BASE / "xray"), "run", "-test", "-c", str(BASE / "server.json"),
                          check=False, error="XRAY").returncode == 0,
        "fail2ban": check("fail2ban.service"),
        "auto_updates": check("apt-daily-upgrade.timer"),
        "free_mib": shutil.disk_usage(BASE).free // (1024 * 1024),
    }}


# Only the override is active during a trial. Both it and the rollback
# timer disappear on reboot, leaving the verified installation in place.
TRIAL = Path("/run/systemd/system") / (SERVICE + ".d") / "95-udr-vless-trial.conf"
TIMEOUT = 300
FILES = ("xray", "client.json", "server.json")

# Independent of SSH and of the router. No passwords, keys, config data or
# user-provided paths in the systemd command line.
WATCHDOG = """import fcntl, os, sys, subprocess
from pathlib import Path
token, lock, override, service, candidate = sys.argv[1:]
with open(lock, 'a') as fd:
    fcntl.flock(fd, fcntl.LOCK_EX)
    path = Path(override)
    flag = path.with_suffix('.state')
    if flag.is_file() and not flag.is_symlink() and flag.read_text().splitlines()[0] == token:
        if path.is_symlink() or (path.exists() and not path.read_text().startswith('# udr-vless ' + token + chr(10))):
            raise SystemExit(1)
        path.unlink(missing_ok=True)
        for args in (['daemon-reload'], ['reset-failed', service], ['restart', service]):
            result = subprocess.run(['/usr/bin/systemctl', *args], timeout=45)
            if args[0] != 'reset-failed':
                result.check_returncode()
        flag.unlink()
        directory = Path(candidate)
        expected = {'xray', 'server.json', 'client.json'}
        if (directory.is_dir() and not directory.is_symlink() and directory.stat().st_uid == os.geteuid()
                and {p.name for p in directory.iterdir()} == expected
                and all(p.is_file() and not p.is_symlink() and p.stat().st_uid == os.geteuid()
                        for p in directory.iterdir())):
            for name in expected:
                (directory / name).unlink()
            directory.rmdir()
"""


def _timer(token):
    return "udr-vless-revert-" + token


def _stage(token):
    if not isinstance(token, str) or not re.fullmatch("[a-f0-9]{32}", token):
        raise Failure("ARGUMENTS")
    return BASE.parent / (".udr-vless-trial-" + token)


def _override(token):
    stage = _stage(token)
    return (f"# udr-vless {token}\n[Service]\nLoadCredential=trial.json:{stage}/server.json\n"
            f"ExecStart=\nExecStart={stage}/xray run -c " + "${CREDENTIALS_DIRECTORY}/trial.json\n")


def _snapshot(directory):
    _strict(directory)
    return hashlib.sha256(" ".join(digest(directory / n) for n in FILES).encode()).hexdigest()


def _trial_id():
    flag = TRIAL.with_suffix(".state")
    if not os.path.lexists(flag) and not os.path.lexists(TRIAL):
        return ""
    if (flag.is_symlink() or not flag.is_file() or TRIAL.parent.is_symlink()
            or flag.stat().st_uid != os.geteuid() or flag.stat().st_mode & 0o077):
        raise Failure("CONFLICT")
    value = flag.read_text()
    if not re.fullmatch(r"[a-f0-9]{32}\n[a-f0-9]{64}\n[a-f0-9]{64}\n", value):
        raise Failure("CONFLICT")
    token = value.splitlines()[0]
    if os.path.lexists(TRIAL) and (TRIAL.is_symlink() or not TRIAL.is_file() or TRIAL.read_text() != _override(token)):
        raise Failure("CONFLICT")
    return token


def _strict(directory):
    if (directory.is_symlink() or not directory.is_dir() or directory.stat().st_uid != os.geteuid()
            or directory.stat().st_mode & 0o022 or {p.name for p in directory.iterdir()} != set(FILES)
            or any(p.is_symlink() or not p.is_file() or p.stat().st_uid != os.geteuid()
                   or p.stat().st_mode & 0o022 for p in directory.iterdir())):
        raise Failure("CONFLICT")


def _exchange(left, right):
    """Atomic directory exchange on one filesystem. Both names always exist."""
    import ctypes
    try:
        exchange = ctypes.CDLL(None, use_errno=True).renameat2
        if exchange(-100, os.fsencode(left), -100, os.fsencode(right), 2):
            raise Failure("EXCHANGE")
    except (AttributeError, OSError):
        raise Failure("EXCHANGE") from None


def _discard(stage):
    if stage.parent != BASE.parent or not re.fullmatch(r"\.udr-vless-trial-[0-9a-f]{32}", stage.name):
        raise Failure("CONFLICT")
    _strict(stage)
    for name in FILES:
        (stage / name).unlink()
    stage.rmdir()


def _prepare_trial(port, sni, token, operation, expected):
    _strict(BASE)
    client, _ = existing(port, sni, allow_previous=True)
    if credential_hash(client) != expected:
        raise Failure("BINDING")
    if operation == "update" and digest(BASE / "xray") == _build()[2]:
        raise Failure("CURRENT")
    saved = json.loads((BASE / "server.json").read_text())
    logs = saved["log"]["loglevel"] != "none"
    bbr = bool(saved["inbounds"][0]["streamSettings"].get("sockopt"))
    stage = _stage(token)
    if (UNIT.read_text() != (UNIT_TEXT if logs else QUIET_UNIT) or os.path.lexists(stage)
            or system("show", "-p", "DropInPaths", "--value", SERVICE).stdout.strip()
            or system("is-enabled", "--quiet", SERVICE, check=False).returncode):
        raise Failure("CONFLICT")
    ready(port)
    with tempfile.TemporaryDirectory(prefix=".udr-vless-check-", dir=BASE.parent) as tmp:
        work = Path(tmp)
        # Reject unsupported filesystems before touching the running service.
        (work / "left").mkdir()
        (work / "right").mkdir()
        _exchange(work / "left", work / "right")
        candidate = work / "candidate"
        candidate.mkdir()
        if operation == "rotate":
            os.link(BASE / "xray", candidate / "xray")
            client = prepare(candidate, port, sni, logs, bbr, local=True)
        else:
            core(candidate)
            for name in ("server.json", "client.json"):
                shutil.copyfile(BASE / name, candidate / name)
                (candidate / name).chmod(0o600)
            command(str(candidate / "xray"), "run", "-test", "-c", str(candidate / "server.json"), error="XRAY")
        _strict(candidate)
        candidate.chmod(0o755)
        candidate.rename(stage)
    return client


def _arm(token):
    unit = _timer(token)
    command("systemd-run", "--quiet", "--collect", "--unit=" + unit,
            "--on-active=" + str(TIMEOUT) + "s", "--timer-property=AccuracySec=1s",
            "/usr/bin/python3", "-I", "-c", WATCHDOG, token, str(LOCK), str(TRIAL),
            SERVICE, str(_stage(token)), error="WATCHDOG")
    system("is-active", "--quiet", unit + ".timer", error="WATCHDOG")


def _stop_timer(token):
    with contextlib.suppress(Failure):
        system("stop", _timer(token) + ".timer", check=False)


def _withdraw(port, token):
    if _trial_id() != token:
        raise Failure("STALE")
    TRIAL.unlink(missing_ok=True)
    try:
        system("daemon-reload")
        system("reset-failed", SERVICE, check=False)
        system("restart", SERVICE)
        ready(port)
        TRIAL.with_suffix(".state").unlink()
    except BaseException:
        # Keep the independent watchdog armed and able to retry.
        with TRIAL.open("x") as stream:
            stream.write(_override(token))
        raise
    _stop_timer(token)


def _begin(port, sni, token, operation, expected):
    if _trial_id():
        raise Failure("BUSY")
    before = _snapshot(BASE)
    client = _prepare_trial(port, sni, token, operation, expected)
    try:
        _arm(token)
        TRIAL.parent.mkdir(exist_ok=True, mode=0o755)
        if (TRIAL.parent.is_symlink() or TRIAL.parent.stat().st_mode & 0o022
                or TRIAL.parent.stat().st_uid != os.geteuid()):
            raise Failure("CONFLICT")
        if before != _snapshot(BASE):
            raise Failure("CONFLICT")
        with TRIAL.with_suffix(".state").open("x") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(token + "\n" + before + "\n" + _snapshot(_stage(token)) + "\n")
        with TRIAL.open("x") as out:
            out.write(_override(token))
        system("daemon-reload")
        system("restart", SERVICE)
        ready(port)
        system("is-active", "--quiet", _timer(token) + ".timer", error="WATCHDOG")
        return {"trial": client}
    except BaseException:
        if _trial_id() == token:
            _withdraw(port, token)
        else:
            _stop_timer(token)
        _discard(_stage(token))
        raise


def _finish(port, sni, token, operation, expected):
    stage = _stage(token)
    current = _trial_id()
    if current and current != token:
        raise Failure("BUSY")
    if operation == "confirm":
        if not current:
            raise Failure("STALE")
        system("is-active", "--quiet", _timer(token) + ".timer", error="WATCHDOG")
        if (not TRIAL.is_file() or TRIAL.with_suffix(".state").read_text().splitlines()
                != [token, _snapshot(BASE), _snapshot(stage)]):
            raise Failure("CONFLICT")
        candidate, _ = existing(port, sni, allow_previous=True, directory=stage)
        if credential_hash(candidate) != expected:
            raise Failure("BINDING")
        ready(port)
        _exchange(BASE, stage)
        try:
            _withdraw(port, token)
        except BaseException:
            _exchange(BASE, stage)
            if _trial_id() == token:
                _withdraw(port, token)
            raise
    elif current:
        _withdraw(port, token)
    if stage.exists():
        _discard(stage)
    client, _ = existing(port, sni, allow_previous=True)
    return {"installed": {"credential": credential_hash(client), "version": _version(BASE / "xray")}}


def maintain(operation, token, expected, port, sni):
    validate(port, sni)
    platform_check()
    _stage(token)
    if (operation not in ("rotate", "update", "confirm", "cancel") or not isinstance(expected, str)
            or not re.fullmatch("[0-9a-f]{64}", expected)):
        raise Failure("ARGUMENTS")
    with LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("BUSY") from None
        if operation in ("rotate", "update"):
            return _begin(port, sni, token, operation, expected)
        return _finish(port, sni, token, operation, expected)


# Explicitly requested OS maintenance on a verified managed host. SSH configuration,
# authorized_keys, Xray and the administrator's firewall policy are never edited.
PACKAGES = ("fail2ban", "python3-systemd", "unattended-upgrades")
ETC = Path("/etc")
APT_FILE = ETC / "apt/apt.conf.d/90udr-vless-periodic"
JAIL_FILE = ETC / "fail2ban/jail.d/95-udr-vless.local"
DAILY = ("apt-daily.timer", "apt-daily-upgrade.timer")
BAN = "fail2ban.service"
RELOAD_JAIL = ("fail2ban-client", "reload", "--if-exists", "sshd")
PERIODIC = ('APT::Periodic::Enable "1";\nAPT::Periodic::Update-Package-Lists "1";\n'
            'APT::Periodic::Unattended-Upgrade "1";\n')
APT = ("apt-get", "--assume-yes", "--no-install-recommends", "--no-upgrade", "--no-remove",
       "-o", "DPkg::Lock::Timeout=15", "-o", "Acquire::Retries=1",
       "-o", "Dpkg::Options::=--force-confold")


def _pkg_missing():
    missing = []
    for package in PACKAGES:
        probe = command("dpkg-query", "-W", "-f=${db:Status-Status}", package, check=False, error="APT")
        if probe.returncode not in (0, 1):
            raise Failure("APT")
        if probe.returncode or probe.stdout.strip() != b"installed":
            missing.append(package)
    return missing


def _apt_settings():
    # Keep proxy credentials and all other local configuration off the wire.
    raw = command("apt-config", "dump", error="APT").stdout.decode(errors="replace")
    values = {k.lower(): v.lower() for k, v in re.findall(r'^([\w:-]+)\s+"([^"]*)";$', raw, re.MULTILINE)}

    def on(key, default="0"):
        value = values.get(key.lower(), default)
        return value in ("yes", "on", "true", "always") or bool(re.fullmatch(r"[1-9][0-9]*", value))

    return (on("APT::Periodic::Enable", "1") and on("APT::Periodic::Update-Package-Lists")
            and on("APT::Periodic::Unattended-Upgrade")), on("Unattended-Upgrade::Automatic-Reboot")


def _unit_ready(unit):
    return all(not system(action, "--quiet", unit, check=False, error="PROTECTION").returncode
               for action in ("is-active", "is-enabled"))


def _jail():
    return (not system("is-active", "--quiet", BAN, check=False, error="PROTECTION").returncode
            and not command("fail2ban-client", "status", "sshd", check=False, error="PROTECTION").returncode)


def _jail_text(ssh_port):
    if shutil.which("iptables"):
        action = "iptables-multiport"
    elif shutil.which("nft"):
        action = "nftables-multiport"
    else:
        raise Failure("PROTECT_FIREWALL")
    return ("[sshd]\nenabled = true\nbackend = systemd\nport = %d\nbanaction = %s\n"
            "maxretry = 6\nfindtime = 600\nbantime = 600\n") % (ssh_port, action)


def _owned_dropin(path, text):
    # No symlink in a parent and no foreign file at the chosen destination.
    if ETC not in path.parents:
        raise Failure("PROTECT_CONFLICT")
    for folder in path.parents:
        if os.path.lexists(folder):
            meta = folder.lstat()
            if (folder.is_symlink() or not folder.is_dir() or meta.st_uid != os.geteuid()
                    or meta.st_mode & 0o022):
                raise Failure("PROTECT_CONFLICT")
        if folder == ETC:
            break
    if not os.path.lexists(path):
        return False
    meta = path.lstat()
    if (path.is_symlink() or not path.is_file() or meta.st_uid != os.geteuid() or meta.st_nlink != 1
            or meta.st_mode & 0o022 or meta.st_size != len(text) or path.read_bytes() != text.encode()):
        raise Failure("PROTECT_CONFLICT")
    return True


def _install_plan(missing):
    if not missing:
        return ""
    if command("dpkg", "--audit", error="APT_PLAN").stdout.strip():
        raise Failure("APT_PLAN")
    simulation = command(*APT, "--simulate", "install", *missing, error="APT_PLAN")
    rows = [line for line in simulation.stdout.splitlines() if line.startswith((b"Inst ", b"Conf ", b"Remv ", b"Purg "))]
    if (not rows or any(line.startswith((b"Remv ", b"Purg ")) or
                        (line.startswith(b"Inst ") and re.match(rb"Inst \S+ \[", line)) for line in rows)):
        raise Failure("APT_PLAN")
    return hashlib.sha256(b"\n".join(rows)).hexdigest()


def _security_plan(port, sni, ssh_port):
    report = audit(port, sni)["audit"]
    if not all(report[k] for k in ("active", "unit", "config", "listening")):
        raise Failure("BINDING")
    missing = _pkg_missing()
    periodic, reboot = _apt_settings()
    sshd = "fail2ban" not in missing and _jail()
    # Existing custom jails may use an action other than iptables or nftables.
    jail_text = _jail_text(ssh_port) if not sshd or os.path.lexists(JAIL_FILE) else ""
    state = dict(credential=report["credential"], missing=missing, sshd=sshd, fail2ban=_unit_ready(BAN),
                 periodic=periodic, timers=all(_unit_ready(unit) for unit in DAILY), ssh_port=ssh_port,
                 managed_jail=_owned_dropin(JAIL_FILE, jail_text),
                 managed_apt=_owned_dropin(APT_FILE, PERIODIC))
    if reboot and not (state["periodic"] and state["timers"] and "unattended-upgrades" not in missing):
        raise Failure("PROTECT_REBOOT")
    if not sshd and not state["managed_jail"]:
        local = JAIL_FILE.parent.parent / "jail.local"
        if os.path.lexists(local) or any(JAIL_FILE.parent.glob("*.local")):
            raise Failure("PROTECT_CONFLICT")
    contents = [_snapshot(BASE), state, jail_text, _install_plan(missing)]
    return dict(state, ticket=hashlib.sha256(json.dumps(contents, sort_keys=True).encode()).hexdigest())


def _dropin(path, text, created):
    if _owned_dropin(path, text):
        return
    if not path.parent.is_dir():
        raise Failure("PROTECT_CONFLICT")
    with path.open("x", encoding="ascii") as fp:
        created.append((path, os.fstat(fp.fileno()).st_ino, text))
        fp.write(text)
        fp.flush()
        os.fchmod(fp.fileno(), 0o644)
        os.fsync(fp.fileno())


def _add_packages(missing):
    if not missing:
        return
    try:
        # Keep existing configurations. Do not start a system upgrade.
        subprocess.run([*APT, "install", *missing], check=True, timeout=360, umask=0o022,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                       env=dict(os.environ, DEBIAN_FRONTEND="noninteractive", NEEDRESTART_MODE="l"))
    except (OSError, subprocess.SubprocessError):
        raise Failure("APT_INSTALL") from None


def _apply_security(state):
    _add_packages(state["missing"])
    created = []
    was_active = not system("is-active", "--quiet", BAN, check=False, error="PROTECTION").returncode
    try:
        if _pkg_missing():
            raise Failure("APT_INSTALL")
        if not state["sshd"]:
            _dropin(JAIL_FILE, _jail_text(state["ssh_port"]), created)
            command("fail2ban-client", "-t", error="PROTECTION")
        if not state["periodic"]:
            _dropin(APT_FILE, PERIODIC, created)
        periodic, reboot = _apt_settings()
        if not periodic or (reboot and not (state["periodic"] and state["timers"])):
            raise Failure("PROTECTION")
        if not _unit_ready(BAN):
            system("enable", "--now", BAN, error="PROTECTION")
        if was_active and not state["sshd"]:
            # A running daemon may have started before the first sshd jail existed.
            command(*RELOAD_JAIL, error="PROTECTION")
        for _ in range(12):
            if _jail():
                break
            time.sleep(.5)
        else:
            raise Failure("PROTECTION")
        for timer in DAILY:
            if not _unit_ready(timer):
                system("enable", "--now", timer, error="PROTECTION")
        if not all(_unit_ready(name) for name in (BAN, *DAILY)):
            raise Failure("PROTECTION")
    except (Failure, OSError):
        # A package installation cannot safely be undone. Remove only files
        # exclusively created here, never a pre-existing or changed administrator file.
        for path, inode, text in reversed(created):
            try:
                if path.lstat().st_ino == inode and _owned_dropin(path, text):
                    path.unlink()
            except (OSError, Failure):
                pass
        raise Failure("PROTECTION") from None


def protect(port, sni, ssh_port, expected):
    if (type(ssh_port) is not int or not 1 <= ssh_port <= 65535 or ssh_port == port
            or not isinstance(expected, str) or not re.fullmatch(r"-|[a-f0-9]{64}", expected)):
        raise Failure("ARGUMENTS")
    validate(port, sni)
    platform_check()
    connection = os.environ.get("SSH_CONNECTION", "").split()
    if connection and (len(connection) != 4 or connection[-1] != str(ssh_port)):
        raise Failure("PROTECT_PORT")
    with LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("BUSY") from None
        if _trial_id():
            raise Failure("BUSY")
        state = _security_plan(port, sni, ssh_port)
        if expected != "-":
            if expected != state["ticket"]:
                raise Failure("PROTECT_CHANGED")
            _apply_security(state)
            state = _security_plan(port, sni, ssh_port)
            if state["missing"] or not all(state[key] for key in ("periodic", "timers", "fail2ban", "sshd")):
                raise Failure("PROTECTION")
        return {"protection": state}


def available(port):
    try:
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
            sock.listen(1)
    except OSError:
        raise Failure("PORT") from None


def ready(port):
    for _ in range(20):
        if not system("is-active", "--quiet", SERVICE, check=False).returncode:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                    return
            except OSError:
                pass
        time.sleep(.25)
    raise Failure("SERVICE")


def firewall(port):
    if shutil.which("ufw"):
        status = command("ufw", "status", error="FIREWALL").stdout.splitlines()
        if status and status[0].strip() == b"Status: active":
            command("ufw", "allow", "%d/tcp" % port, error="FIREWALL")


def replace_unit(text):
    # /etc and /opt may be different filesystems.
    with tempfile.TemporaryDirectory(prefix=".udr-vless-", dir=UNIT.parent) as tmp:
        stage = Path(tmp) / SERVICE
        stage.write_text(text)
        stage.chmod(0o644)
        os.replace(stage, UNIT)
    system("daemon-reload")


@contextlib.contextmanager
def update_config(desired, active, port):
    if desired is None:
        yield
        return
    current = BASE / "server.json"
    old_unit = UNIT.read_text()
    new_unit = QUIET_UNIT if desired["log"]["loglevel"] == "none" else UNIT_TEXT
    if old_unit not in (UNIT_TEXT, QUIET_UNIT):
        raise Failure("CONFLICT")
    with tempfile.TemporaryDirectory(prefix=".update-", dir=BASE) as tmp:
        candidate, backup = Path(tmp) / "new.json", Path(tmp) / "old.json"
        with candidate.open("x") as dst:
            os.fchmod(dst.fileno(), 0o600)
            json.dump(desired, dst)
        command(str(BASE / "xray"), "run", "-test", "-c", str(candidate), error="XRAY")
        os.link(current, backup)
        try:
            os.replace(candidate, current)
            if old_unit != new_unit:
                replace_unit(new_unit)
            # LoadCredential takes a snapshot during service startup.
            if active:
                system("restart", SERVICE)
            yield
        except BaseException:
            if candidate.exists():  # Replacement itself failed. The running config is untouched.
                raise
            os.replace(backup, current)
            if old_unit != new_unit and UNIT.read_text() == new_unit:
                replace_unit(old_unit)
            if active:
                # A failed activation may have hit systemd's start rate limit.
                with contextlib.suppress(Failure):
                    system("reset-failed", SERVICE, check=False)
                system("restart", SERVICE)
                ready(port)
            raise


def deploy(port, sni, logs=False, bbr=False):
    if bbr:
        require_bbr()
    desired = None
    present = os.path.lexists(BASE) or os.path.lexists(UNIT)
    if present:
        client, desired = existing(port, sni, logs, bbr)
        command(str(BASE / "xray"), "run", "-test", "-c", str(BASE / "server.json"), error="XRAY")
    else:
        state = system("show", "-p", "LoadState", "--value", SERVICE, check=False)
        if state.stdout.strip() != b"not-found":
            raise Failure("CONFLICT")
    active = present and not system("is-active", "--quiet", SERVICE, check=False).returncode
    enabled = present and not system("is-enabled", "--quiet", SERVICE, check=False).returncode
    if not active:
        available(port)
    created = linked = started = enabled_now = False
    try:
        if not present:
            if not BASE.parent.exists():
                BASE.parent.mkdir()
                BASE.parent.chmod(0o755)
            with tempfile.TemporaryDirectory(prefix=".udr-vless-", dir=BASE.parent) as tmp:
                stage = Path(tmp)
                client = prepare(stage, port, sni, logs, bbr)
                # mkdir and O_EXCL preserve unrelated files created during download.
                BASE.mkdir()
                created = True
                for name in ("xray", "server.json", "client.json"):
                    (stage / name).rename(BASE / name)
                BASE.chmod(0o755)
            with UNIT.open("x") as f:
                linked = True
                f.write(UNIT_TEXT if logs else QUIET_UNIT)
                os.fchmod(f.fileno(), 0o644)
            system("daemon-reload")
        with update_config(desired, active, port):
            if not active:
                started = True
                system("start", SERVICE)
            ready(port)
            if not enabled:
                enabled_now = True
                system("enable", SERVICE)
            firewall(port)
        return client
    except BaseException:
        if enabled_now:
            with contextlib.suppress(Failure):
                system("disable", SERVICE, check=False)
        if started:
            with contextlib.suppress(Failure):
                system("stop", SERVICE, check=False)
        if linked:
            UNIT.unlink(missing_ok=True)
        if created:
            for name in ("server.json", "client.json", "xray"):
                (BASE / name).unlink(missing_ok=True)
            BASE.rmdir()
        if linked:
            with contextlib.suppress(Failure):
                system("daemon-reload", check=False)
        raise


def install(port, sni, logs=False, bbr=False):
    validate(port, sni, logs, bbr)
    platform_check()
    with LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("BUSY") from None
        if _trial_id():
            raise Failure("BUSY")
        return deploy(port, sni, logs, bbr)


def interrupted(*_):
    raise Failure("INSTALL")


def parse_args(args):
    if (not 2 <= len(args) <= 4 or not re.fullmatch("[0-9]{1,5}", args[0])
            or any(x not in ("0", "1") for x in args[2:])):
        raise Failure("ARGUMENTS")
    logs = len(args) >= 3 and args[2] == "1"
    bbr = len(args) == 4 and args[3] == "1"
    return int(args[0]), args[1].lower(), logs, bbr


def parse_protection(args):
    if len(args) != 5 or not re.fullmatch("[0-9]{1,5}", args[0]):
        raise Failure("ARGUMENTS")
    if args[-1] != args[0]:
        raise Failure("PROTECT_PORT")
    port, sni, _, _ = parse_args(args[2:4])
    return port, sni, int(args[0]), args[1]


def main():
    global CATALOG
    os.umask(0o077)
    os.environ.update(LC_ALL="C", PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    os.chdir("/")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupted)
    try:
        if sys.argv[1:2] == ["catalog"]:
            if len(sys.argv) < 4:
                raise Failure("ARGUMENTS")
            CATALOG = _catalog(sys.argv[2])
            del sys.argv[1:3]
        if sys.argv[1:2] == ["maintain"]:
            if len(sys.argv) != 7:
                raise Failure("ARGUMENTS")
            port, sni, _, _ = parse_args(sys.argv[5:])
            result = maintain(*sys.argv[2:5], port, sni)
        elif sys.argv[1:2] == ["protect"]:
            result = protect(*parse_protection(sys.argv[2:]))
        elif sys.argv[1:2] == ["audit"]:
            port, sni, _, _ = parse_args(sys.argv[2:])
            result = audit(port, sni)
        else:
            result = install(*parse_args(sys.argv[1:]))
    except Failure as exc:
        print(json.dumps({"error": str(exc)}))
        return 1
    except Exception:
        print('{"error": "INSTALL"}')
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
