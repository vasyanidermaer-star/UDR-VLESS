"""Portable password archives on firmware with only system OpenSSL."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout
import ctypes
import io
import json
import secrets
import sys
import unittest
from unittest.mock import patch

from vless import backup_openssl as native, backup_password as archive


def _system_library():
    try:
        ctypes.CDLL("libcrypto.so.3")
        return True
    except OSError:
        return False


@contextmanager
def _without_package():
    """Simulate a clean firmware process even when another test imported cryptography."""
    hidden = ("cryptography", "cryptography.exceptions", "cryptography.hazmat.primitives.ciphers.aead",
              "cryptography.hazmat.primitives.asymmetric.x25519")
    with patch.dict(sys.modules, dict.fromkeys(hidden)):
        archive._crypto.cache_clear()
        archive._exchange.cache_clear()
        try:
            yield
        finally:
            archive._crypto.cache_clear()
            archive._exchange.cache_clear()


class Capabilities(unittest.TestCase):
    def test_missing_python_and_native_support_declines_before_saving_anything(self):
        missing = dict(manual=False, scheduled=False, aes256_gcm=None, x25519_hkdf=None)
        for error in (OSError("unavailable"), AttributeError("symbol"), ValueError("provider")):
            with _without_package(), patch.object(native, "_cipher_api", side_effect=error):
                self.assertEqual(archive.capabilities(), missing)
                with self.assertRaisesRegex(ValueError, "AES-256-GCM"):
                    archive.seal(b"data", "test password string")
                with self.assertRaisesRegex(ValueError, "AES-256-GCM"):
                    archive.recipient("test password string")
        with patch.object(archive.hashlib, "pbkdf2_hmac", None, create=True), _without_package():
            self.assertEqual(archive.capabilities(), missing)

    def test_cli_probe_has_no_password_argument_or_private_output(self):
        import ctl
        stream = io.StringIO()
        with patch.object(ctl, "secret") as prompt, redirect_stdout(stream):
            ctl.dispatch(ctl.argument_parser().parse_args(["backup", "capabilities"]))
        prompt.assert_not_called()
        result = json.loads(stream.getvalue())
        self.assertEqual(result, archive.capabilities())
        self.assertEqual(set(result), {"manual", "scheduled", "aes256_gcm", "x25519_hkdf"})
        for key in ("aes256_gcm", "x25519_hkdf"):
            self.assertIn(result[key], (None, "OpenSSL 3", "python3-cryptography"))


@unittest.skipUnless(_system_library(), "OpenSSL 3 shared library required")
class NativeArchives(unittest.TestCase):
    phrase = "separate test password · пароль"
    payload = b"\x00backup\x00" + bytes(range(256)) * 40

    def test_manual_support_independent_of_schedule(self):
        for error in (OSError, AttributeError, ValueError):
            with _without_package(), patch.object(native, "_exchange_api", side_effect=error):
                self.assertEqual(archive.capabilities(), dict(manual=True, scheduled=False,
                                                              aes256_gcm="OpenSSL 3", x25519_hkdf=None))
                sealed = archive.seal(self.payload, self.phrase)
                self.assertEqual(archive.unseal(sealed, self.phrase), self.payload)
                with self.assertRaisesRegex(ValueError, "X25519"):
                    archive.recipient(self.phrase)

    def test_native_archives_authenticate_contents_and_headers(self):
        with _without_package():
            self.assertEqual(archive.capabilities(), dict(manual=True, scheduled=True,
                                                          aes256_gcm="OpenSSL 3", x25519_hkdf="OpenSSL 3"))
            plan = archive.recipient(self.phrase)
            self.assertEqual(set(plan), {"keybox", "fingerprint"})
            box = archive.decode_box(plan)
            manual = archive.seal(self.payload, self.phrase)
            auto, key = archive.scheduled(self.payload, box)
            self.assertEqual(archive.check_scheduled(auto, key), self.payload)
            self.assertNotEqual(auto, archive.scheduled(self.payload, box)[0])
            self.assertNotEqual(manual, archive.seal(self.payload, self.phrase))
            for blob, positions in ((manual, (len(archive.MAGIC), archive.HEADER - 1)),
                                    (auto, (len(archive.AUTO), archive.BOX - 1, archive.BOX, archive.AUTO_HEADER - 1))):
                self.assertEqual(archive.unseal(blob, self.phrase), self.payload)
                self.assertNotIn(self.phrase.encode(), blob)
                self.assertNotIn(self.payload, blob)
                with self.assertRaisesRegex(ValueError, archive.INVALID):
                    archive.unseal(blob, "wrong sample password")
                for position in (*positions, len(blob) - archive.TAG - 1, len(blob) - 1):
                    changed = bytearray(blob)
                    changed[position] ^= 1
                    with self.assertRaisesRegex(ValueError, archive.INVALID):
                        archive.unseal(bytes(changed), self.phrase)
            with self.assertRaisesRegex(ValueError, archive.BAD_BOX):
                archive.scheduled(self.payload, archive.AUTO + bytes(32) + box[len(archive.AUTO) + 32:])

    def test_password_files_and_plans_work_in_both_directions(self):
        if archive.capabilities()["x25519_hkdf"] != "python3-cryptography":
            self.skipTest("both libraries required")
        self.assertEqual(archive.capabilities()["aes256_gcm"], "python3-cryptography")
        python_file = archive.seal(self.payload, self.phrase)
        python_plan = archive.recipient(self.phrase)
        python_auto, _ = archive.scheduled(self.payload, archive.decode_box(python_plan))
        with _without_package():
            for data in (python_file, python_auto):
                self.assertEqual(archive.unseal(data, self.phrase), self.payload)
            native_file = archive.seal(self.payload, self.phrase)
            native_plan = archive.recipient(self.phrase)
            native_auto, _ = archive.scheduled(self.payload, archive.decode_box(native_plan))
            continued, _ = archive.scheduled(self.payload, archive.decode_box(python_plan))
        for data in (native_file, native_auto, continued):
            self.assertEqual(archive.unseal(data, self.phrase), self.payload)
        resumed, _ = archive.scheduled(self.payload, archive.decode_box(native_plan))
        with _without_package():
            self.assertEqual(archive.unseal(resumed, self.phrase), self.payload)

    def test_strict_lengths_and_types_before_native_calls(self):
        for size in (0, 12, 31, 33):
            with self.assertRaises(ValueError):
                native.public(bytes(size))
            with self.assertRaises(ValueError):
                native.AESGCM(bytes(size))
            with self.assertRaises(ValueError):
                native.derive(bytes(32), bytes(size), bytes(12), b"info")
        with self.assertRaises(ValueError):
            native.derive(bytes(32), bytes(32), b"short", b"info")
        for value in (None, 42, "not bytes", bytearray(12), bytes(13)):
            with self.assertRaises(ValueError):
                native.AESGCM(bytes(32)).encrypt(value, b"text", b"header")
        with self.assertRaises(native.InvalidTag):
            native.AESGCM(bytes(32)).decrypt(bytes(12), bytes(15), b"header")
        with patch.object(native, "_MAX", 33), self.assertRaises(ValueError):
            native.AESGCM(bytes(32)).encrypt(bytes(12), bytes(34), b"header")

    def test_independent_contexts_after_authentication_failure(self):
        def roundtrip(size):
            obj = native.AESGCM(secrets.token_bytes(32))
            nonce = secrets.token_bytes(12)
            body = secrets.token_bytes(size)
            data = obj.encrypt(nonce, body, b"header")
            with self.assertRaises(native.InvalidTag):
                obj.decrypt(nonce, data, b"changed")
            self.assertEqual(len(data), len(body) + 16)
            self.assertEqual(obj.decrypt(nonce, data, b"header"), body)
            a, b = native.generate(), native.generate()
            self.assertEqual(native.derive(a, native.public(b), nonce, b"info"),
                             native.derive(b, native.public(a), nonce, b"info"))
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(roundtrip, (0, 1, 15, 16, 17, 127, 1024, 10240, 1024 * 1024) * 2))
