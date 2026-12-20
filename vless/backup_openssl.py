"""Password archive compatibility for Linux installations without python3-cryptography.

Use the system OpenSSL 3 provider through its public EVP interface. All
operations have independent contexts. Passwords and keys stay in-process.
"""
import ctypes as c
from contextlib import contextmanager
from functools import lru_cache

_PTR, _INT, _SIZE = c.c_void_p, c.c_int, c.c_size_t
_GET_TAG, _SET_TAG = 0x10, 0x11  # EVP_CTRL_AEAD_{GET,SET}_TAG, openssl/evp.h
_KEY, _IV, _TAG = 32, 12, 16
_MAX = (1 << 31) - 65  # input lengths passed to EVP_CipherUpdate are signed int


class InvalidTag(ValueError):
    """Authenticated decryption failed."""


def _load(prototypes):
    lib = c.CDLL("libcrypto.so.3")
    for name, result, *args in (("ERR_clear_error", None), *prototypes):
        fn = getattr(lib, name)
        fn.restype = result
        fn.argtypes = args
    return lib


def _require(result):
    if not result:
        raise ValueError("OpenSSL EVP")


def _bytes(value, size=None):
    if type(value) is not bytes or len(value) > _MAX or (size is not None and len(value) != size):
        raise ValueError("OpenSSL EVP")


@contextmanager
def _owned(ptr, release):
    _require(ptr)
    try:
        yield ptr
    finally:
        release(ptr)


@contextmanager
def _buffer(size):
    buf = c.create_string_buffer(size)
    try:
        yield buf
    finally:
        c.memset(buf, 0, size)


@lru_cache(maxsize=1)
def _cipher_api():
    p, i = _PTR, _INT
    return _load((
        ("EVP_CIPHER_fetch", p, p, p, p), ("EVP_CIPHER_free", None, p),
        ("EVP_CIPHER_get_key_length", i, p), ("EVP_CIPHER_get_iv_length", i, p),
        ("EVP_CIPHER_CTX_new", p), ("EVP_CIPHER_CTX_free", None, p),
        ("EVP_CipherInit_ex2", i, p, p, p, p, i, p), ("EVP_CIPHER_CTX_ctrl", i, p, i, i, p),
        ("EVP_CipherUpdate", i, p, p, c.POINTER(i), p, i), ("EVP_CipherFinal_ex", i, p, p, c.POINTER(i)),
    ))


class AESGCM:
    """UDR archive parameters only. Authenticate the entire header as AAD."""

    def __init__(self, key):
        _bytes(key, _KEY)
        self._key = key

    def encrypt(self, nonce, data, header):
        return self._run(True, nonce, data, header)

    def decrypt(self, nonce, data, header):
        return self._run(False, nonce, data, header)

    def _run(self, encrypt, nonce, data, header):
        _bytes(nonce, _IV)
        _bytes(data)
        _bytes(header)
        n = len(data) if encrypt else len(data) - _TAG
        if n < 0:
            raise InvalidTag
        lib = _cipher_api()
        try:
            with _owned(lib.EVP_CIPHER_fetch(None, b"AES-256-GCM", None), lib.EVP_CIPHER_free) as cipher, \
                    _owned(lib.EVP_CIPHER_CTX_new(), lib.EVP_CIPHER_CTX_free) as ctx, _buffer(n + 48) as out:
                _require(lib.EVP_CIPHER_get_key_length(cipher) == _KEY and lib.EVP_CIPHER_get_iv_length(cipher) == _IV)
                _require(lib.EVP_CipherInit_ex2(ctx, cipher, self._key, nonce, int(encrypt), None) == 1)
                length = _INT()
                _require(lib.EVP_CipherUpdate(ctx, None, c.byref(length), header, len(header)) == 1)
                _require(lib.EVP_CipherUpdate(ctx, out, c.byref(length), data, n) == 1 and length.value == n)
                if not encrypt:
                    _require(lib.EVP_CIPHER_CTX_ctrl(ctx, _SET_TAG, _TAG, data[n:]) == 1)
                result = lib.EVP_CipherFinal_ex(ctx, c.byref(out, n), c.byref(length))
                if not encrypt and result != 1:
                    raise InvalidTag
                _require(result == 1 and length.value == 0)
                if encrypt:
                    _require(lib.EVP_CIPHER_CTX_ctrl(ctx, _GET_TAG, _TAG, c.byref(out, n)) == 1)
                return c.string_at(out, n + _TAG if encrypt else n)
        finally:
            lib.ERR_clear_error()


@lru_cache(maxsize=1)
def _exchange_api():
    p, i, size = _PTR, _INT, _SIZE
    return _load((
        ("EVP_PKEY_CTX_new_from_name", p, p, p, p), ("EVP_PKEY_CTX_new_from_pkey", p, p, p, p),
        ("EVP_PKEY_CTX_free", None, p), ("EVP_PKEY_free", None, p),
        ("EVP_PKEY_keygen_init", i, p), ("EVP_PKEY_generate", i, p, c.POINTER(p)),
        ("EVP_PKEY_new_raw_private_key_ex", p, p, p, p, p, size),
        ("EVP_PKEY_new_raw_public_key_ex", p, p, p, p, p, size),
        ("EVP_PKEY_get_raw_private_key", i, p, p, c.POINTER(size)),
        ("EVP_PKEY_get_raw_public_key", i, p, p, c.POINTER(size)),
        ("EVP_PKEY_derive_init", i, p), ("EVP_PKEY_derive_set_peer", i, p, p),
        ("EVP_PKEY_derive", i, p, p, c.POINTER(size)),
        ("EVP_sha256", p), ("EVP_PKEY_CTX_set_hkdf_md", i, p, p),
        ("EVP_PKEY_CTX_set1_hkdf_salt", i, p, p, i), ("EVP_PKEY_CTX_set1_hkdf_key", i, p, p, i),
        ("EVP_PKEY_CTX_add1_hkdf_info", i, p, p, i),
    ))


def _read(fn, key, out):
    size = _SIZE(_KEY)
    _require(fn(key, out, c.byref(size)) == 1 and size.value == _KEY)


def _private(lib, raw):
    _bytes(raw, _KEY)
    ptr = lib.EVP_PKEY_new_raw_private_key_ex(None, b"X25519", None, raw, _KEY)
    return _owned(ptr, lib.EVP_PKEY_free)


def generate():
    lib = _exchange_api()
    try:
        with _owned(lib.EVP_PKEY_CTX_new_from_name(None, b"X25519", None), lib.EVP_PKEY_CTX_free) as ctx:
            key = _PTR()
            _require(lib.EVP_PKEY_keygen_init(ctx) == 1)
            _require(lib.EVP_PKEY_generate(ctx, c.byref(key)) == 1)
            with _owned(key, lib.EVP_PKEY_free), _buffer(_KEY) as out:
                _read(lib.EVP_PKEY_get_raw_private_key, key, out)
                return out.raw
    finally:
        lib.ERR_clear_error()


def public(raw):
    lib = _exchange_api()
    try:
        with _private(lib, raw) as key, _buffer(_KEY) as out:
            _read(lib.EVP_PKEY_get_raw_public_key, key, out)
            return out.raw
    finally:
        lib.ERR_clear_error()


def derive(raw, peer, salt, info):
    _bytes(peer, _KEY)
    _bytes(salt, _IV)
    _bytes(info)
    lib = _exchange_api()
    try:
        with _buffer(_KEY) as shared, _buffer(_KEY) as out:
            with _private(lib, raw) as key, \
                    _owned(lib.EVP_PKEY_new_raw_public_key_ex(None, b"X25519", None, peer, _KEY),
                           lib.EVP_PKEY_free) as other, \
                    _owned(lib.EVP_PKEY_CTX_new_from_pkey(None, key, None), lib.EVP_PKEY_CTX_free) as ctx:
                _require(lib.EVP_PKEY_derive_init(ctx) == 1 and lib.EVP_PKEY_derive_set_peer(ctx, other) == 1)
                _read(lib.EVP_PKEY_derive, ctx, shared)
            with _owned(lib.EVP_PKEY_CTX_new_from_name(None, b"HKDF", None), lib.EVP_PKEY_CTX_free) as ctx:
                sha = lib.EVP_sha256()
                _require(sha and lib.EVP_PKEY_derive_init(ctx) == 1)
                _require(lib.EVP_PKEY_CTX_set_hkdf_md(ctx, sha) == 1)
                _require(lib.EVP_PKEY_CTX_set1_hkdf_salt(ctx, salt, len(salt)) == 1)
                _require(lib.EVP_PKEY_CTX_set1_hkdf_key(ctx, shared, _KEY) == 1)
                _require(lib.EVP_PKEY_CTX_add1_hkdf_info(ctx, info, len(info)) == 1)
                _read(lib.EVP_PKEY_derive, ctx, out)
                return out.raw
    finally:
        lib.ERR_clear_error()
