"""VPS installer streamed to python3 -I - PORT SNI over SSH. No router imports."""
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


class Failure(Exception):
    """Only these fixed codes may cross SSH on failure."""


def validate(port, sni):
    labels = sni.split(".")
    if (not 1 <= port <= 65535 or len(sni) > 253 or len(labels) < 2 or labels[-1].isdigit()
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in labels)):
        raise Failure("ARGUMENTS")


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


def download(archive, file):
    url = "https://github.com/XTLS/Xray-core/releases/download/v%s/%s" % (VERSION, file)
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
    filename, expected_zip, expected_binary = BUILDS[platform.machine()]
    archive = directory / "release.zip"
    exe = directory / "xray"
    download(archive, filename)
    if digest(archive) != expected_zip:
        raise Failure("CHECKSUM")
    with zipfile.ZipFile(archive) as z, z.open("xray") as src, exe.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    archive.unlink()
    if digest(exe) != expected_binary:
        raise Failure("CHECKSUM")
    exe.chmod(0o755)
    return exe


def server_config(port, sni, private, client):
    user = {"id": client["uuid"], "flow": "xtls-rprx-vision"}
    reality = {"target": sni + ":443", "serverNames": [sni],
               "privateKey": private, "shortIds": [client["short_id"]]}
    inbound = {"listen": "0.0.0.0", "port": port, "protocol": "vless",
               "settings": {"users": [user], "decryption": "none"},
               "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": reality}}
    return {"log": {"loglevel": "warning", "access": "none"},
            "inbounds": [inbound], "outbounds": [{"protocol": "freedom"}]}


def prepare(directory, port, sni):
    exe = core(directory)
    output = command(str(exe), "x25519", error="XRAY").stdout.decode("ascii")
    fields = dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)
    private, public = fields.get("PrivateKey", ""), fields.get("Password (PublicKey)", "")
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]{43}", x) for x in (private, public)):
        raise Failure("XRAY")
    client = {"uuid": str(uuid.uuid4()), "public_key": public, "short_id": secrets.token_hex(8)}
    data = {"server.json": server_config(port, sni, private, client), "client.json": client}
    for name, obj in data.items():
        with (directory / name).open("x") as dst:
            os.fchmod(dst.fileno(), 0o600)
            json.dump(obj, dst)
    command(str(exe), "run", "-test", "-c", str(directory / "server.json"), error="XRAY")
    return client


def existing(port, sni):
    # Refuse partial installs, edits and foreign units. Never rotate a working
    # client's credentials merely because the router retried after a timeout.
    try:
        for path in (BASE, UNIT, BASE / "xray", BASE / "server.json", BASE / "client.json"):
            if path.is_symlink() or path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o022:
                raise Failure("CONFLICT")
        if (UNIT.read_text() != UNIT_TEXT or digest(BASE / "xray") != BUILDS[platform.machine()][2]
                or (BASE / "server.json").stat().st_mode & 0o077
                or (BASE / "client.json").stat().st_mode & 0o077):
            raise Failure("CONFLICT")
        client = json.loads((BASE / "client.json").read_text())
        saved = json.loads((BASE / "server.json").read_text())
        private = saved["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"]
        if (set(client) != {"uuid", "short_id", "public_key"} or str(uuid.UUID(client["uuid"])) != client["uuid"]
                or not re.fullmatch(r"[0-9a-f]{16}", client["short_id"])
                or not re.fullmatch(r"[a-zA-Z0-9_-]{43}", client["public_key"])
                or saved != server_config(port, sni, private, client)):
            raise Failure("CONFLICT")
        return client
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise Failure("CONFLICT") from None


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


def deploy(port, sni):
    present = os.path.lexists(BASE) or os.path.lexists(UNIT)
    if present:
        client = existing(port, sni)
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
                client = prepare(stage, port, sni)
                # mkdir and O_EXCL preserve unrelated files created during download.
                BASE.mkdir()
                created = True
                for name in ("xray", "server.json", "client.json"):
                    (stage / name).rename(BASE / name)
                BASE.chmod(0o755)
            with UNIT.open("x") as f:
                linked = True
                f.write(UNIT_TEXT)
                os.fchmod(f.fileno(), 0o644)
            system("daemon-reload")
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


def install(port, sni):
    validate(port, sni)
    platform_check()
    with LOCK.open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure("BUSY") from None
        return deploy(port, sni)


def interrupted(*_):
    raise Failure("INSTALL")


def main():
    os.umask(0o077)
    os.environ.update(LC_ALL="C", PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    os.chdir("/")
    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, interrupted)
    try:
        if len(sys.argv) != 3 or not re.fullmatch("[0-9]{1,5}", sys.argv[1]):
            raise Failure("ARGUMENTS")
        result = install(int(sys.argv[1]), sys.argv[2].lower())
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
