"""Access control invariants and RFC 6238 test vectors."""
import base64
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import access, config, web, web_sessions

PWD = "a local test password"
IP = "192.168.10.17"


class AccessTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        web.set_password(self.base, PWD)
        self.auth = access.Auth(self.base)

    def test_rfc_6238_sha1_truncated_to_six_digits(self):
        secret = base64.b32encode(b"12345678901234567890").decode()
        for timestamp, digits in ((59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
                                  (1234567890, "005924"), (2000000000, "279037"),
                                  (20000000000, "353130")):
            self.assertEqual(access.totp(secret, timestamp // 30), digits)

    def test_enrollment_replay_and_recovery(self):
        _, old = self.auth.login(IP, "admin", PWD)
        key = self.auth.change(old, "totp/begin", {"password": PWD})["secret"]
        self.assertNotIn(key, repr(self.auth.access(old)))
        self.assertFalse((self.base / access.USERS).exists())
        with patch.object(access.time, "time", return_value=3000):
            code = access.totp(key, 100)
            self.auth.change(old, "totp/finish", {"code": code})
            self.assertIsNone(self.auth.get(IP, old))
            self.assertEqual(self.auth.login(IP, "admin", PWD, code)[0], 401)
            self.assertEqual(self.auth.login(IP, "admin", PWD)[0], 401)
        with patch.object(access.time, "time", return_value=3030):
            code = access.totp(key, 101)
            ok, session = self.auth.login(IP, "admin", PWD, code)
            self.assertEqual(ok, 200)
            self.assertEqual(access.Auth(self.base).login(IP, "admin", PWD, code)[0], 401)
            with self.assertRaises(ValueError):
                self.auth.change(session, "totp/disable", {"password": PWD, "code": code})
            access.factor("admin", None, directory=self.base, recovery=True)
            self.assertIsNone(self.auth.get(IP, session))
            self.assertEqual(self.auth.login(IP, "admin", PWD)[0], 200)

    def test_expired_and_exhausted_enrollment_forgets_pending_material(self):
        _, old = self.auth.login(IP, "admin", PWD)
        with patch.object(access.time, "monotonic", return_value=access.time.monotonic()) as clock:
            result = self.auth.change(old, "totp/begin", {"password": PWD})
            session = self.auth.sessions[web_sessions.key(old)]
            self.assertEqual((result["user"], result["expires_in"]), ("admin", 300))
            self.assertIn("pending", session)
            clock.return_value += 300
            self.auth.refresh()
            self.assertNotIn("pending", session)
            with self.assertRaises(ValueError):
                self.auth.change(old, "totp/finish", {"code": "000000"})
            self.auth.change(old, "totp/begin", {"password": PWD})
            for _ in range(5):
                with self.assertRaises(ValueError):
                    self.auth.change(old, "totp/finish", {"code": "invalid"})
            self.auth.refresh()
            self.assertNotIn("pending", session)
            self.assertFalse((self.base / access.USERS).exists())

    def test_secondary_access_and_revocation(self):
        access.set_user("guest", "viewer", PWD, self.base)
        self.assertEqual((self.base / access.USERS).stat().st_mode & 0o777, 0o600)
        self.assertNotIn(PWD, (self.base / access.USERS).read_text())
        _, owner = self.auth.login(IP, "admin", PWD)
        _, guest = self.auth.login(IP, "guest", PWD)
        self.assertIsNone(self.auth.get("192.168.10.18", guest))
        view = self.auth.access(guest)
        self.assertEqual(view["users"], [])
        self.assertEqual(len(view["sessions"]), 1)
        self.assertNotIn(guest, repr(view))
        self.assertNotIn("csrf", repr(view))
        with self.assertRaises(ValueError):
            self.auth.change(guest, "session/revoke", {"id": self.auth.get(IP, owner)["id"]})
        self.auth.change(owner, "session/revoke", {"id": self.auth.get(IP, guest)["id"]})
        self.assertIsNone(self.auth.get(IP, guest))
        _, guest = self.auth.login(IP, "guest", PWD)
        access.set_user("guest", "operator", "differentpassword", self.base)
        self.assertIsNone(self.auth.get(IP, guest))
        self.assertEqual(self.auth.get(IP, owner)["role"], "admin")
        access.remove_user("guest", self.base)
        with self.assertRaises(ValueError):
            access.remove_user("admin", self.base)

    def test_rate_limits_and_inactivity(self):
        with patch.object(access.time, "monotonic", return_value=0):
            for _ in range(240):
                self.assertTrue(self.auth.rate(IP, True))
            self.assertFalse(self.auth.rate(IP, True))
            _, token = self.auth.login(IP, "admin", PWD)
        with patch.object(access.time, "monotonic", return_value=800):
            self.assertTrue(self.auth.rate(IP, True))
            self.assertTrue(self.auth.get(IP, token))
        with patch.object(access.time, "monotonic", return_value=901):
            self.assertIsNone(self.auth.get(IP, token))

    def test_restart_without_credentials_or_unfinished_enrollment(self):
        _, old = self.auth.login(IP, "admin", PWD)
        csrf = self.auth.session(IP, old)
        secret = self.auth.change(old, "totp/begin", {"password": PWD})["secret"]
        self.auth.change(old, "session/touch", {})
        snapshot = web_sessions.path(self.base)
        self.assertEqual(snapshot.stat().st_mode & 0o777, 0o600)
        self.assertEqual(snapshot.parent.stat().st_mode & 0o777, 0o700)
        for value in (old, csrf, secret, PWD, self.auth.users["admin"]["record"], "pending"):
            self.assertNotIn(value, snapshot.read_text())
        restored = access.Auth(self.base)
        self.assertEqual(restored.session(IP, old), csrf)
        self.assertIsNone(restored.get("10.0.0.2", old))
        with self.assertRaises(ValueError):
            restored.change(old, "totp/finish", {"code": "000000"})
        self.assertFalse(access.Auth(self.base, ["other", "certificate"]).get(IP, old))
        self.assertIsNone(access.Auth(self.base).get(IP, old))
        restored.change(old, "session/touch", {})
        with patch.object(web_sessions, "boot_id", return_value="changed"):
            self.assertIsNone(access.Auth(self.base).get(IP, old))
        restored.change(old, "session/touch", {})
        restored.logout(old)
        self.assertIsNone(access.Auth(self.base).get(IP, old))

    def test_signed_sessions_reject_edits_and_untrusted_permissions(self):
        _, token = self.auth.login(IP, "admin", PWD)
        file = web_sessions.path(self.base)
        saved = config.read(file)
        for broken in (None, {}, [[None, {}, []]], [], ["x"*66000], saved*33):
            config.save(file, broken)
            self.assertFalse(access.Auth(self.base).sessions)
        config.save(file, saved)
        file.chmod(0o644)
        self.assertFalse(access.Auth(self.base).sessions)
        saved[0][1]["ip"] = "10.0.0.2"
        config.save(file, saved)
        self.assertIsNone(access.Auth(self.base).get("10.0.0.2", token))
        file.write_text("invalid")
        self.assertFalse(access.Auth(self.base).sessions)

    def test_restart_checks_absolute_timeout_activity_and_policy_revision(self):
        web_sessions.change(self.base, dict(idle_minutes=2, lifetime_minutes=3))
        with patch.object(access.time, "monotonic", return_value=0):
            _, token = self.auth.login(IP, "admin", PWD)
        with patch.object(access.time, "monotonic", return_value=100):
            self.auth.change(token, "session/touch", {})
        with patch.object(access.time, "monotonic", return_value=179):
            self.assertTrue(access.Auth(self.base).get(IP, token))
        with patch.object(access.time, "monotonic", return_value=180):
            self.assertIsNone(access.Auth(self.base).get(IP, token))
        with patch.object(access.time, "monotonic", return_value=99):
            self.assertIsNone(access.Auth(self.base).get(IP, token))
        _, new = self.auth.login(IP, "admin", PWD)
        self.assertTrue(access.Auth(self.base).get(IP, new))
        web_sessions.change(self.base)
        self.assertIsNone(access.Auth(self.base).get(IP, new))
        self.assertIsNone(self.auth.get(IP, new))

    def test_policy_limits_and_user_revocation(self):
        for idle, lifetime in [(0, 60), (True, 120), (10, 9), (15, 1441), (2.1, 120), ("2", 30)]:
            with self.assertRaises(ValueError):
                web_sessions.change(self.base, dict(idle_minutes=idle, lifetime_minutes=lifetime))
        access.set_user("guest", "viewer", PWD, self.base)
        _, owner = self.auth.login(IP, "admin", PWD)
        _, guest = self.auth.login(IP, "guest", PWD)
        access.set_user("guest", "operator", PWD, self.base)
        restored = access.Auth(self.base)
        self.assertIsNone(restored.get(IP, guest))
        self.assertTrue(restored.get(IP, owner))
        _, guest = restored.login(IP, "guest", PWD)
        with self.assertRaises(ValueError):
            restored.change(guest, "session/revoke-all", {"password": PWD})
        restored.change(owner, "session/revoke", {"id": restored.get(IP, guest)["id"]})
        self.assertIsNone(access.Auth(self.base).get(IP, guest))
        web.set_password(self.base, PWD)
        self.assertIsNone(access.Auth(self.base).get(IP, owner))

    def test_invalid_user_files_fail_closed(self):
        config.save(self.base / access.USERS, {"other": {"role": "admin", "record": "a" * 96}})
        with self.assertRaises(ValueError):
            access.identities(self.base)
        config.save(self.base / access.USERS, {"admin": {"totp": ""}})
        with self.assertRaises(ValueError):
            access.identities(self.base)
