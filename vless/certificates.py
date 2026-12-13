"""Choose an existing UniFi TLS pair without copying private keys into the app."""
from contextlib import contextmanager
import fcntl
import hashlib
import os
import re
from pathlib import Path
import ssl
import subprocess
import time

from . import config, dnswire

FILE = "panel-certificate.json"
SOURCES = {"unifi": "unifi-core", "unifi-direct": "unifi-core-direct"}
DIRECTORY = Path("/data/unifi-core/config")
REFRESH_SECONDS = 300


def choice(mode, hostname=""):
    if mode == "local" and hostname == "":
        return {"mode": "local", "hostname": ""}
    if not isinstance(mode, str) or mode not in SOURCES:
        raise ValueError("Выберите сертификат панели или UniFi.")
    if not hostname or not isinstance(hostname, str) or re.fullmatch(r"[0-9.]+", hostname):
        raise ValueError("Укажите DNS-имя, которое есть в сертификате UniFi.")
    return {"mode": mode, "hostname": dnswire.hostname(hostname)}


def read(directory=config.BASE):
    selected = config.read(directory / FILE, choice("local"))
    if not isinstance(selected, dict) or set(selected) != {"mode", "hostname"}:
        raise ValueError("Некорректный выбор сертификата панели.")
    return choice(**selected)


def context(directory, selected, root=None):
    root = DIRECTORY if root is None else root
    selected = choice(**selected)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    mode, hostname = selected["mode"], selected["hostname"]
    if mode == "local":
        cert, key = directory / "web.crt", directory / "web.key"
    else:
        stem = SOURCES[mode]
        cert, key = root / (stem + ".crt"), root / (stem + ".key")
    try:
        if not 0 < cert.stat().st_size <= 256 * 1024:
            raise ValueError("Не удалось проверить сертификат и ключ панели.")
        pem = cert.read_bytes()
        ctx.load_cert_chain(cert, key, password=b"")
        if cert.read_bytes() != pem:
            raise ValueError("Сертификат меняется. Повторите проверку.")
        ctx.udr_fingerprint = hashlib.sha256(pem).hexdigest()
        ctx.udr_expires = None
        if mode != "local":
            # Validate the bytes used for this context, even during an atomic UniFi renewal.
            probe = subprocess.run(["openssl", "x509", "-noout", "-startdate", "-enddate",
                                    "-checkhost", hostname], input=pem, timeout=5, capture_output=True,
                                   env={**os.environ, "LC_ALL": "C"}, check=True)
            rows = probe.stdout.decode("ascii", "replace").splitlines()
            if "Hostname " + hostname + " does match certificate" not in rows:
                raise ValueError("Сертификат UniFi не подходит для указанного имени.")
            dates = dict(row.split("=", 1) for row in rows if "=" in row)
            ctx.udr_expires = int(ssl.cert_time_to_seconds(dates["notAfter"]))
            if not (ssl.cert_time_to_seconds(dates["notBefore"]) <= time.time() < ctx.udr_expires - 3600):
                raise ValueError("Проверьте срок действия сертификата UniFi и часы UDR.")
    except (OSError, KeyError, subprocess.SubprocessError):
        raise ValueError("Не удалось проверить сертификат и ключ панели.") from None
    return ctx


def address(bind, port, selected):
    host = selected["hostname"] or bind
    return host if port == 443 else f"{host}:{port}"


@contextmanager
def selection_lock(directory):
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def activate(directory, bind, port, selected):
    selected = choice(**selected)
    tls = context(directory, selected)
    host = address(bind, port, selected)
    with selection_lock(directory):
        config.save(directory / FILE, selected)
    return tls, host
