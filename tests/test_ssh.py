"""Offline SSH transport tests with synthetic host keys and credentials."""
import base64
import hashlib
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import ssh


def host_key(seed=b"a", label=b"[192.0.2.4]:2222"):
    key = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + seed * 32
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")
    return fp, label + b" ssh-ed25519 " + base64.b64encode(key)


FP, RECORD = host_key()
SPEC = dict(ip="192.0.2.4", ssh_port=2222, port=443, user="root", password="synthetic-password",
            fingerprint=FP, sni="www.example.org")
RESULT = dict(uuid="11111111-2222-3333-4444-555555555555", public_key="a" * 43, short_id="abcd" * 4)
SCRIPT = b'print("sample")\n'


class Transport(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.folder = self.base / "ssh"

    @patch("vless.ssh.shutil.which", return_value="/usr/bin/ssh-keyscan")
    def test_keyscan_comments_and_known(self, _):
        scan_output = b"# 192.0.2.4:2222 SSH-2.0-OpenSSH\n" + RECORD + b"\n"
        with patch("vless.ssh._execute", return_value=(0, scan_output)) as run:
            self.assertEqual(ssh.scan("192.0.2.4", 2222, self.base), dict(fingerprint=FP, known=False))
            self.assertEqual(run.call_args.args[0][0], "ssh-keyscan")
            self.assertFalse((self.folder / "known_hosts").exists())
            ssh._pin(self.folder, RECORD, True)
            self.assertEqual(ssh.scan("192.0.2.4", 2222, self.base), dict(fingerprint=FP, known=True))
            run.return_value = 0, host_key(b"b")[1]
            with self.assertRaisesRegex(ValueError, "изменился"):
                ssh.scan("192.0.2.4", 2222, self.base)

    @patch("vless.ssh.shutil.which", return_value=None)
    def test_fallback_never_authenticates(self, _):
        def anonymous(cmd, work, **kwargs):
            self.assertIn("-oBatchMode=yes", cmd)
            self.assertIn("-oPubkeyAuthentication=no", cmd)
            self.assertIn("-oPasswordAuthentication=no", cmd)
            self.assertIn("-oIdentityAgent=none", cmd)
            self.assertIn("-oPreferredAuthentications=none", cmd)
            self.assertNotIn("password", kwargs)
            (work / "probe").write_bytes(host_key(label=b"192.0.2.4")[1] + b"\n")
            return 255, b""
        with patch("vless.ssh._execute", side_effect=anonymous):
            self.assertEqual(ssh.scan("192.0.2.4", 22, self.base)["fingerprint"], FP)

    @patch("vless.ssh._discover", return_value=(FP, RECORD))
    def test_strict_single_host_snapshot_and_no_secret_in_arguments(self, _):
        def inspect(cmd, work, data, password):
            self.assertEqual((work / "known_hosts").read_bytes(), RECORD + b"\n")
            self.assertIn("-oStrictHostKeyChecking=yes", cmd)
            self.assertIn("-oUserKnownHostsFile=" + str(work / "known_hosts"), cmd)
            self.assertIn("-oGlobalKnownHostsFile=/dev/null", cmd)
            self.assertIn("-oNumberOfPasswordPrompts=1", cmd)
            self.assertIn("-oPubkeyAuthentication=no", cmd)
            self.assertEqual(cmd[-8:], ["root@192.0.2.4", "python3", "-I", "-", "443", "www.example.org", "0", "0"])
            self.assertEqual(password, SPEC["password"].encode())
            self.assertNotIn(SPEC["password"], repr(cmd))
            self.assertEqual(data, SCRIPT)
            return 0, b"server message\n" + json.dumps(RESULT).encode() + b"\n"
        with patch("vless.ssh._execute", side_effect=inspect):
            self.assertEqual(ssh.deploy(SPEC, self.base, SCRIPT), RESULT)
        self.assertEqual((self.folder / "known_hosts").stat().st_mode & 0o777, 0o600)
        self.assertFalse(any(p.is_dir() for p in self.folder.iterdir()))
        for p in self.folder.iterdir():
            self.assertNotIn(SPEC["password"].encode(), p.read_bytes())

    @patch("vless.ssh._discover", return_value=(FP, RECORD))
    def test_signing_key_permissions_and_sudo(self, _):
        spec = dict(SPEC, user="ubuntu", password="", logs=True, bbr=False)
        identity = ssh._folder(self.base) / "id_ed25519"
        with patch("vless.ssh._execute", return_value=(2, b'{"error":"PORT"}\n')) as run:
            with self.assertRaisesRegex(ValueError, "0600"):
                ssh.deploy(spec, self.base, SCRIPT)
            identity.write_bytes(b"example")
            identity.chmod(0o644)
            with self.assertRaisesRegex(ValueError, "0600"):
                ssh.deploy(spec, self.base, SCRIPT)
            run.assert_not_called()
            identity.chmod(0o600)
            self.assertEqual(ssh.deploy(spec, self.base, SCRIPT), {"error": "PORT"})
            cmd, _, _, pw = run.call_args.args
            self.assertIn("-oBatchMode=yes", cmd)
            self.assertIn("-oPasswordAuthentication=no", cmd)
            self.assertEqual(cmd[cmd.index("-i") + 1], str(identity))
            self.assertEqual(cmd[-11:-7], ["ubuntu@192.0.2.4", "sudo", "-n", "--"])
            self.assertEqual(cmd[-2:], ["1", "0"])
            self.assertEqual(pw, b"")

    @patch("vless.ssh._discover", return_value=host_key(b"b"))
    def test_changed_host_or_changed_pin_never_gets_the_password(self, _):
        with patch("vless.ssh._execute") as run:
            with self.assertRaisesRegex(ValueError, "изменился"):
                ssh.deploy(SPEC, self.base, SCRIPT)
            ssh._pin(self.folder, RECORD, True)
            with self.assertRaisesRegex(ValueError, "изменился"):
                ssh.deploy(dict(SPEC, fingerprint=host_key(b"b")[0]), self.base, SCRIPT)
            run.assert_not_called()

    @patch("vless.ssh._discover", return_value=(FP, RECORD))
    def test_audit_uses_same_pinned_transport(self, discover):
        with patch.object(ssh, "_execute", return_value=(0, b'{"audit": {}}')) as execute:
            self.assertEqual(ssh.deploy(SPEC, self.base, SCRIPT, action="audit"), {"audit": {}})
            args = execute.call_args.args[0]
            self.assertEqual(args[-3:], ["audit", str(SPEC["port"]), SPEC["sni"]])
            self.assertIn("-oStrictHostKeyChecking=yes", args)
            self.assertNotIn(SPEC["password"], str(args))
            with self.assertRaises(ValueError):
                ssh.deploy(SPEC, self.base, SCRIPT, action="unknown")
            execute.assert_called_once()

    @patch("vless.ssh._discover", return_value=(FP, RECORD))
    def test_route_never_uses_direct_keyscan_or_unbound_authentication(self, discover):
        from vless import config
        import time
        via = "primary/backup"
        example = dict(SPEC, via=via)
        path = self.base / "config.json"
        config.save(path, dict(main="m",backup="b",ips=[SPEC["ip"], "192.0.2.3"]))
        state = dict(generation=path.stat().st_mtime_ns, stamp=time.monotonic(),
                     pids={"vlbackup":477}, latency={"vlbackup":12})
        with patch.object(config, "RUN", self.base), patch.object(ssh, "_execute", return_value=(0, b'{"audit": {}}')) as run:
            for bad in (dict(state, stamp=0), dict(state, latency={}), dict(state, generation=0), dict(state, pids={})):
                config.save(self.base / "state.json", bad)
                with self.assertRaises(ValueError):
                    ssh.deploy(example, self.base, SCRIPT, action="audit")
            run.assert_not_called()
            discover.assert_not_called()
            config.save(self.base / "state.json", state)
            ssh.deploy(example, self.base, SCRIPT, action="audit")
            proxy = discover.call_args.args[3]
            self.assertIn("-oProxyUseFdpass=yes", proxy)
            self.assertTrue(proxy[1].endswith(" vlbackup 192.0.2.4 2222"))
            self.assertIn(proxy[1], run.call_args.args[0])
            self.assertNotIn(SPEC["password"], str(proxy))
            for invalid in ("primary/main", "primary/wan", "vlbackup", "primary/main -v", None, []):
                with self.assertRaises(ValueError):
                    ssh._channel(invalid, SPEC["ip"], self.base, self.base)

    def test_probe_with_proxy_skips_direct_keyscan(self):
        with patch.object(ssh, "_anonymous_probe", return_value=RECORD) as anonymous, patch.object(ssh, "_execute") as direct:
            proxy = ["-oProxyUseFdpass=yes", "-oProxyCommand=test"]
            self.assertEqual(ssh._discover(SPEC["ip"], SPEC["ssh_port"], self.base, proxy), (FP, RECORD))
            anonymous.assert_called_once_with(SPEC["ip"], SPEC["ssh_port"], self.base, proxy)
            direct.assert_not_called()

    @patch("vless.ssh._discover", return_value=(FP, RECORD))
    def test_key_install_is_single_password_login_without_sudo(self, discover):
        spec = dict(SPEC, user="cloud")
        blob = RECORD.split()[2].decode("ascii")
        with patch.object(ssh, "_execute", return_value=(0, b'{"added": true}')) as execute:
            result = ssh.deploy(spec, self.base, SCRIPT, action="addkey", expected=blob)
            self.assertTrue(result["added"])
            args = execute.call_args.args[0]
            self.assertEqual(args[-5:], ["python3", "-I", "-", "cloud", blob])
            self.assertIn("-oStrictHostKeyChecking=yes", args)
            self.assertIn("-oNumberOfPasswordPrompts=1", args)
            self.assertNotIn("sudo", args)
            self.assertNotIn(SPEC["password"], str(args))
            for value in (blob + " ", "a;b", "A"*67):
                with self.assertRaises(ValueError):
                    ssh.deploy(spec, self.base, SCRIPT, action="addkey", expected=value)
            execute.assert_called_once()

    @patch("vless.ssh._discover", return_value=(FP, RECORD))
    def test_protection_uses_only_the_pinned_endpoint_and_key_authentication(self, discover):
        spec = dict(SPEC, password="")
        key = ssh._folder(self.base) / "id_ed25519"
        key.write_bytes(b"synthetic-key")
        key.chmod(0o600)
        with patch.object(ssh, "_execute", return_value=(0, b'{"protection":{}}')) as execute:
            for current, action, expected in ((SPEC, "protect-check", ""), (spec, "protect", ""),
                                              (spec,"protect-check", "b"*64), (spec,"protect", "a;bad")):
                with self.assertRaises(ValueError):
                    ssh.deploy(current, self.base, SCRIPT, action=action, expected=expected)
            execute.assert_not_called()
            for action, expected in (("protect-check", ""), ("protect","c"*64)):
                self.assertEqual(ssh.deploy(spec, self.base, SCRIPT, action=action, expected=expected), {"protection":{}})
                cmd, _, script, pw = execute.call_args.args
                self.assertEqual(pw, b"")
                self.assertEqual(script, SCRIPT)
                self.assertEqual(cmd[-6:], ["protect", "2222", expected or "-", "443", spec["sni"],
                                            '"${SSH_CONNECTION##* }"'])
                self.assertIn("-oBatchMode=yes", cmd)
                self.assertIn("-oStrictHostKeyChecking=yes", cmd)
                self.assertNotIn("synthetic-key", str(cmd))

    @patch("vless.ssh._discover", return_value=(FP, RECORD))
    def test_maintenance_metadata_is_strict_and_secret_free(self, discover):
        with patch.object(ssh, "_execute", return_value=(0, b'{"trial":{}}')) as execute:
            params = dict(action="rotate", transaction="a" * 32, expected="b" * 64)
            for value in (dict(params, transaction="a;bad"), dict(params, expected="c" * 65)):
                with self.assertRaises(ValueError):
                    ssh.deploy(SPEC, self.base, SCRIPT, **value)
            self.assertFalse(execute.called)
            self.assertEqual(ssh.deploy(SPEC, self.base, SCRIPT, **params), {"trial": {}})
            args = execute.call_args.args[0]
            self.assertEqual(args[-6:], ["maintain", "rotate", "a" * 32, "b" * 64, str(SPEC["port"]), SPEC["sni"]])
            self.assertNotIn(SPEC["password"], str(args))

    def test_no_injection_or_raw_remote_errors(self):
        with patch("vless.ssh._execute") as run:
            for change in (dict(ip="-oProxyCommand=cmd"), dict(user="x;id"), dict(sni="a.org\nid"),
                           dict(sni="a.org$(id)"), dict(password="hello\nworld"), dict(ssh_port=False),
                           dict(port=65536), dict(port=2222), dict(port="443;id"),
                           dict(logs="0"), dict(bbr="0;cmd")):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    ssh.deploy(dict(SPEC, **change), self.base, SCRIPT)
            run.assert_not_called()
        for code, data in ((255, b"secret"), (1, b"secret"), (0, b'{"error":"secret"}'),
                           (0, b'{"uuid":"secret"}'), (0, b"secret")):
            with self.assertRaises(ValueError) as error:
                ssh._response(code, data)
            self.assertNotIn("secret", str(error.exception))

    def test_askpass_fifo_and_script_are_independent(self):
        password = " test$' пароЛь! ".encode()
        child = r"""
import hashlib, os, subprocess, sys
askpass = os.environ["SSH_ASKPASS"]
pw = subprocess.check_output([askpass, "Password:"])
assert pw.endswith(b"\n") and pw[:-1] not in repr(os.environ).encode()
print(hashlib.sha256(pw[:-1] + sys.stdin.buffer.read()).hexdigest())
"""
        cmd = [sys.executable, "-I", "-c", child]
        data = SCRIPT * 8000
        rc, out = ssh._execute(cmd, self.base, data, password, timeout=5)
        self.assertEqual(rc, 0)
        self.assertEqual(out.strip(), hashlib.sha256(password + data).hexdigest().encode())
        self.assertTrue(stat.S_ISFIFO((self.base / "password.fifo").stat().st_mode))
        self.assertNotIn(password, (self.base / "askpass").read_bytes())

    def test_limit_output_and_timeout(self):
        with self.assertRaisesRegex(ValueError, "ответ"):
            ssh._execute([sys.executable, "-c", "print('x'*70000)"], self.base)
        with self.assertRaisesRegex(ValueError, "время"):
            ssh._execute([sys.executable, "-c", "import time; time.sleep(10)"], self.base, timeout=.15)


if __name__ == "__main__":
    unittest.main()
