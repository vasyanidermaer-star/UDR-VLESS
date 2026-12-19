"""Portable password backups. The scheduler only needs a public encryption key."""
import base64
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
UNAVAILABLE = "Для ручного архива с паролем нужен python3-cryptography. Доступен обычный экспорт CMS с сертификатом."
INVALID = "Неверный пароль или повреждён архив UDR-VLESS."
BAD_BOX = "Проверьте ключ расписания резервных копий с паролем."
NEED_CRYPTO = "Для расписания с паролем нужен python3-cryptography с поддержкой X25519."


def _crypto():
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except (ImportError, OSError):
        raise ValueError(UNAVAILABLE) from None
    return AESGCM, InvalidTag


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


def _exchange():
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives.hashes import SHA256
    except (ImportError, OSError):
        raise ValueError(NEED_CRYPTO) from None
    return X25519PrivateKey, X25519PublicKey, serialization, HKDF, SHA256


def _public(key, fmt):
    return key.public_key().public_bytes(fmt.Encoding.Raw, fmt.PublicFormat.Raw)


def recipient(password):
    """Lock a new recipient key once, before persisting the schedule."""
    validate(password)
    aes, _ = _crypto()
    private, _, fmt, _, _ = _exchange()
    key = private.generate()
    raw = key.private_bytes(fmt.Encoding.Raw, fmt.PrivateFormat.Raw, fmt.NoEncryption())
    salt, nonce = secrets.token_bytes(SALT), secrets.token_bytes(NONCE)
    header = AUTO + _public(key, fmt) + salt + nonce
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


def _derive(key, peer, header):
    _, public, _, hkdf, sha = _exchange()
    shared = key.exchange(public.from_public_bytes(peer))
    return hkdf(algorithm=sha(), length=KEY_BYTES, salt=header[-NONCE:], info=header).derive(shared)


def scheduled(plain, box):
    """Return a self-contained archive and a transient key for disk read-back."""
    aes, _ = _crypto()
    private, _, fmt, _, _ = _exchange()
    if not isinstance(box, bytes) or len(box) != BOX or not box.startswith(AUTO):
        raise ValueError(BAD_BOX)
    ephemeral = private.generate()
    header = box + _public(ephemeral, fmt) + secrets.token_bytes(NONCE)
    try:
        key = _derive(ephemeral, box[len(AUTO):len(AUTO) + KEY_BYTES], header)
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
    private, _, fmt, _, _ = _exchange()
    prefix = data[:BOX - KEY_BYTES - TAG]
    password_key = _key(password, prefix[-(NONCE + SALT):-NONCE])
    try:
        raw = aes(password_key).decrypt(prefix[-NONCE:], data[len(prefix):BOX], prefix)
        recipient_key = private.from_private_bytes(raw)
        if not hmac.compare_digest(_public(recipient_key, fmt), prefix[len(AUTO):len(AUTO) + KEY_BYTES]):
            raise ValueError
        key = _derive(recipient_key, data[BOX:BOX + KEY_BYTES], data[:AUTO_HEADER])
    except (ValueError, invalid_tag):
        raise ValueError(INVALID) from None
    return check_scheduled(data, key)
