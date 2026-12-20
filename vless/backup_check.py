"""Read back scheduled encrypted archives without the owner's password or private key."""
import hashlib
import hmac
import os
import re
import stat
import subprocess
import tempfile
from time import time_ns
from pathlib import Path

from . import backup, upgrade

MISSING = "Для этой копии нет отметки о проверке. Создайте новую копию."
INVALID = "Не пройдена проверка зашифрованной копии. Предыдущие копии сохранены."
MISMATCH = "Контрольная сумма резервной копии не совпадает. Проверьте носитель."


def receipt(archive):
    return archive.with_name("." + archive.name + ".sha256")


def _read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(MISMATCH)
        return stream.read(limit + 1)


def expected(archive):
    try:
        raw = _read(receipt(archive), 65)
    except FileNotFoundError:
        return None  # Older versions did not write a verification record.
    if not re.fullmatch(rb"[0-9a-f]{64}\n", raw):
        raise ValueError(MISMATCH)
    return raw[:-1].decode("ascii")


def checked_data(archive, *, require_receipt=True, password_format=None):
    from . import backup_password
    digest = expected(archive)
    if require_receipt and not digest:
        raise ValueError(MISSING)
    data = _read(archive, backup.MAX_ARCHIVE + 16384)
    if password_format is None:
        password_format = archive.suffix == ".udrbak"
        # Only the scheduled format may enter the automatic delivery path.
        if password_format and (not digest or not data.startswith(backup_password.AUTO)
                                or not archive.name.startswith("udr-" + hashlib.sha256(data[:backup_password.BOX]).hexdigest() + "-")):
            raise ValueError(MISMATCH)
    if password_format:
        ok = backup_password.bounded(data, backup.MAX_ARCHIVE)
    else:
        ok = len(data) <= backup.MAX_ARCHIVE + 16384 and backup._auth_cms(data)
    if not ok:
        raise ValueError("Локальная копия повреждена или не зашифрована.")
    actual = hashlib.sha256(data).hexdigest()
    if digest and not hmac.compare_digest(digest, actual):
        raise ValueError(MISMATCH)
    return data, actual


def _stage(stream, cipher, previous_ns):
    stream.write(cipher)
    stream.flush()
    fd = stream.fileno()
    # Linux may give several new files the same coarse mtime. The scheduler,
    # catalogue and delivery queues all order archives by st_mtime_ns. Stamp
    # the private inode before fsync and before publishing either file.
    now = time_ns()
    if previous_ns is not None and 0 <= previous_ns - now < 1_000_000_000:
        now = previous_ns + 1
    os.utime(fd, ns=(os.fstat(fd).st_atime_ns, now))
    os.fsync(fd)


def _seal(stream, temporary, recipient, plain, key, certificate, previous_ns):
    path = "/proc/self/fd/" + str(key)
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                        "-nodes", "-days", "1", "-subj", "/CN=UDR-VLESS one-time check",
                        "-keyout", path, "-out", str(certificate)], pass_fds=(key,), timeout=15,
                       stdin=subprocess.DEVNULL, capture_output=True, check=True)
    except (OSError, subprocess.SubprocessError):
        raise ValueError("Не удалось создать одноразовый ключ для проверки копии.") from None

    cipher = backup._openssl(["-encrypt", "-binary", "-aes-256-gcm", "-outform", "DER",
                              "-recip", str(recipient), "-recip", str(certificate)], plain)
    if not backup._auth_cms(cipher) or len(cipher) > backup.MAX_ARCHIVE + 16384:
        raise ValueError(INVALID)
    _stage(stream, cipher, previous_ns)
    digest = hashlib.sha256(cipher).digest()
    del cipher
    # Compare the complete envelope as well as the decrypted payload. The GCM
    # tag does not authenticate every field of the recipient list.
    written = _read(temporary, backup.MAX_ARCHIVE + 16384)
    if not hmac.compare_digest(digest, hashlib.sha256(written).digest()):
        raise ValueError(INVALID)
    decoded = backup._openssl(["-decrypt", "-binary", "-inform", "DER", "-recip", str(certificate),
                               "-inkey", path, "-passin", "pass:"], written, extra_fds=(key,))
    if not hmac.compare_digest(plain, decoded):
        raise ValueError(INVALID)
    return digest.hex()


def seal(stream, temporary, destination, recipient, plain, previous_ns=None):
    # The key has no filesystem name, even if the worker is interrupted.
    with tempfile.TemporaryDirectory(prefix="udr-backup-check-") as work:
        key = os.memfd_create("udr-cms-check", os.MFD_CLOEXEC)
        try:
            digest = _seal(stream, temporary, recipient, plain, key, Path(work) / "check.pem", previous_ns)
        finally:
            os.close(key)
    record(destination, digest)


def seal_password(stream, temporary, destination, keybox, plain, previous_ns=None):
    from . import backup_password
    cipher, key = backup_password.scheduled(plain, keybox)
    _stage(stream, cipher, previous_ns)
    digest = hashlib.sha256(cipher).digest()
    del cipher
    written = _read(temporary, backup.MAX_ARCHIVE + 16384)
    if (not hmac.compare_digest(digest, hashlib.sha256(written).digest())
            or not hmac.compare_digest(plain, backup_password.check_scheduled(written, key))):
        raise ValueError(INVALID)
    record(destination, digest.hex())


def record(destination, digest):
    # Make the record durable before the corresponding archive becomes visible.
    marker = receipt(destination)
    fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as meta:
            meta.write(digest.encode("ascii") + b"\n")
            meta.flush()
            os.fsync(meta.fileno())
        upgrade._sync_dir(marker.parent)
    except OSError:
        marker.unlink(missing_ok=True)
        raise
