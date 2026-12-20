"""Portable password backups. The scheduler only needs a public encryption key."""
import base64
from functools import lru_cache
import hashlib
import hmac
import secrets

MAGIC = b"UDR-VLESS BACKUP PASSWORD 1\n"
SALT = 16
NONCE = 12
TAG = 16
HEADER = len(MAGIC) + SALT + NONCE
AUTO = b"UDR-VLESS BACKUP PASSWORD 2\n"
KEY_BYTES = 32
# AUTO | recipient public key | salt | nonce | encrypted private key | GCM tag
BOX = len(AUTO) + KEY_BYTES + SALT + NONCE + KEY_BYTES + TAG
# The complete, portable box is followed by a fresh sender public key and nonce.
AUTO_HEADER = BOX + KEY_BYTES + NONCE
ITERATIONS = 600000
UNAVAILABLE = "Для копий с паролем нужен python3-cryptography или OpenSSL 3 с AES-256-GCM. Доступны копии CMS с сертификатом."
INVALID = "Неверный пароль или повреждён архив UDR-VLESS."
BAD_BOX = "Проверьте ключ расписания резервных копий с паролем."
NEED_CRYPTO = "Для расписания с паролем нужны X25519 и HKDF в python3-cryptography или OpenSSL 3."


def _probe_errors():
    common = (ImportError, OSError, AttributeError, ValueError)
    try:
        from cryptography.exceptions import InternalError, InvalidTag, UnsupportedAlgorithm
    except (ImportError, OSError):
        return common
    return common + (InternalError, InvalidTag, UnsupportedAlgorithm)


def _cipher_provider():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except (ImportError, OSError):
        from .backup_openssl import AESGCM, InvalidTag
    return AESGCM, InvalidTag


@lru_cache(maxsize=1)
def _crypto():
    """Probe the selected provider before asking for a password. Cache only the API."""
    try:
        aes, invalid_tag = _cipher_provider()
        if not callable(getattr(hashlib, "pbkdf2_hmac", None)):
            raise ValueError
        nonce = secrets.token_bytes(NONCE)
        probe = aes(secrets.token_bytes(KEY_BYTES))
        if probe.decrypt(nonce, probe.encrypt(nonce, MAGIC, MAGIC), MAGIC) != MAGIC:
            raise ValueError
        return aes, invalid_tag
    except _probe_errors():
        raise ValueError(UNAVAILABLE) from None


def validate(password):
    if (not isinstance(password, str) or not 12 <= len(password.strip()) <= len(password) <= 256
            or any(c in password for c in "\x00\r\n") or any(0xd800 <= ord(c) <= 0xdfff for c in password)):
        raise ValueError("Для копии нужен отдельный пароль от 12 до 256 символов.")


def envelope(data):
    return isinstance(data, bytes) and ((data.startswith(MAGIC) and len(data) > HEADER + TAG)
                                       or (data.startswith(AUTO) and len(data) > AUTO_HEADER + TAG))


def bounded(data, limit):
    return envelope(data) and len(data) <= limit + (AUTO_HEADER if data.startswith(AUTO) else HEADER) + TAG


def available():
    try:
        _crypto()
        return True
    except ValueError:
        return False


def schedule_available():
    try:
        _crypto()
        _exchange()
        return True
    except ValueError:
        return False


def capabilities():
    """Report only the verified APIs. Never serialize a key, a plan or the probe data."""
    def provider(fn):
        return "OpenSSL 3" if fn.__module__ == __package__ + ".backup_openssl" else "python3-cryptography"

    manual = available()
    scheduled = manual and schedule_available()
    return dict(manual=manual, scheduled=scheduled,
                aes256_gcm=provider(_crypto()[0]) if manual else None,
                x25519_hkdf=provider(_exchange()[0]) if scheduled else None)


def _key(password, salt):
    validate(password)
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS, dklen=32)


def seal(plain, password):
    aes, _ = _crypto()
    salt, nonce = secrets.token_bytes(SALT), secrets.token_bytes(NONCE)
    header = MAGIC + salt + nonce
    return header + aes(_key(password, salt)).encrypt(nonce, plain, header)


def unseal(data, password):
    if not envelope(data):
        raise ValueError(INVALID)
    if data.startswith(AUTO):
        return _open_scheduled(data, password)
    aes, invalid_tag = _crypto()
    header = data[:HEADER]
    salt = header[len(MAGIC):len(MAGIC) + SALT]
    try:
        return aes(_key(password, salt)).decrypt(header[-NONCE:], data[HEADER:], header)
    except invalid_tag:
        raise ValueError(INVALID) from None


def _exchange_provider():
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives import serialization as fmt
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.hashes import SHA256
    except (ImportError, OSError):
        from . import backup_openssl as native
        return native.generate, native.public, native.derive

    def generate():
        key = X25519PrivateKey.generate()
        return key.private_bytes(fmt.Encoding.Raw, fmt.PrivateFormat.Raw, fmt.NoEncryption())

    def public(raw):
        key = X25519PrivateKey.from_private_bytes(raw)
        return key.public_key().public_bytes(fmt.Encoding.Raw, fmt.PublicFormat.Raw)

    def derive(raw, peer, salt, info):
        shared = X25519PrivateKey.from_private_bytes(raw).exchange(X25519PublicKey.from_public_bytes(peer))
        return HKDF(algorithm=SHA256(), length=KEY_BYTES, salt=salt, info=info).derive(shared)

    return generate, public, derive


@lru_cache(maxsize=1)
def _exchange():
    """Manual archives remain usable on systems without X25519 or HKDF."""
    try:
        generate, public, derive = _exchange_provider()
        first, second = generate(), generate()
        key = derive(first, public(second), secrets.token_bytes(NONCE), AUTO)
        if len(key) != KEY_BYTES:
            raise ValueError
        return generate, public, derive
    except _probe_errors():
        raise ValueError(NEED_CRYPTO) from None


def recipient(password):
    """Lock a new recipient key once, before persisting the schedule."""
    validate(password)
    aes, _ = _crypto()
    generate, public, _ = _exchange()
    raw = generate()
    salt, nonce = secrets.token_bytes(SALT), secrets.token_bytes(NONCE)
    header = AUTO + public(raw) + salt + nonce
    box = header + aes(_key(password, salt)).encrypt(nonce, raw, header)
    # Verify a full round trip before the previous schedule can be replaced.
    sample = secrets.token_bytes(32)
    if not hmac.compare_digest(unseal(scheduled(sample, box)[0], password), sample):
        raise ValueError(BAD_BOX)
    return dict(keybox=base64.b64encode(box).decode("ascii"), fingerprint=hashlib.sha256(box).hexdigest())


def decode_box(plan):
    """Check length, encoding and checksum on every reload, even without crypto installed."""
    try:
        text = plan["keybox"]
        if not isinstance(text, str) or len(text) != 4 * ((BOX + 2) // 3):
            raise ValueError
        value = base64.b64decode(text, validate=True)
        if (len(value) != BOX or not value.startswith(AUTO) or base64.b64encode(value).decode() != text
                or hashlib.sha256(value).hexdigest() != plan["fingerprint"]):
            raise ValueError
        return value
    except (ValueError, KeyError, TypeError):
        raise ValueError(BAD_BOX) from None


def scheduled(plain, box):
    """Return a self-contained archive and a transient key for disk read-back."""
    aes, _ = _crypto()
    generate, public, derive = _exchange()
    if not isinstance(box, bytes) or len(box) != BOX or not box.startswith(AUTO):
        raise ValueError(BAD_BOX)
    ephemeral = generate()
    header = box + public(ephemeral) + secrets.token_bytes(NONCE)
    try:
        key = derive(ephemeral, box[len(AUTO):len(AUTO) + KEY_BYTES], header[-NONCE:], header)
    except ValueError:
        raise ValueError(BAD_BOX) from None
    return header + aes(key).encrypt(header[-NONCE:], plain, header), key


def check_scheduled(data, key):
    aes, invalid_tag = _crypto()
    header = data[:AUTO_HEADER]
    try:
        return aes(key).decrypt(header[-NONCE:], data[AUTO_HEADER:], header)
    except (ValueError, invalid_tag):
        raise ValueError(INVALID) from None


def _open_scheduled(data, password):
    aes, invalid_tag = _crypto()
    _, public, derive = _exchange()
    prefix = data[:BOX - KEY_BYTES - TAG]
    password_key = _key(password, prefix[-(NONCE + SALT):-NONCE])
    try:
        raw = aes(password_key).decrypt(prefix[-NONCE:], data[len(prefix):BOX], prefix)
        if not hmac.compare_digest(public(raw), prefix[len(AUTO):len(AUTO) + KEY_BYTES]):
            raise ValueError
        header = data[:AUTO_HEADER]
        key = derive(raw, data[BOX:BOX + KEY_BYTES], header[-NONCE:], header)
    except (ValueError, invalid_tag):
        raise ValueError(INVALID) from None
    return check_scheduled(data, key)
