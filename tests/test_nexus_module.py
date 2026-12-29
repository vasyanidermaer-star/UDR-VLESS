import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tools.package_nexus import package
from vless import connection_engine as engine
from vless import nexus
from vless import nexus_module as module

PROJECT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == "posix" and shutil.which("openssl"), "Linux/OpenSSL module integration")
class SignedModule(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.base = self.root / "app-state"
        self.key = self.root / "test-only-key"
        self.target = nexus.bundled(self.base)
        self.target.parent.mkdir(parents=True)
        self.arch = nexus.architecture()
        if not (PROJECT / "vless" / self.target.name).exists():
            self.skipTest("Nexus not bundled")
        shutil.copy2(PROJECT / "vless" / self.target.name, self.target)
        self.target.chmod(0o700)
        shutil.copy2(PROJECT / "SHA256SUMS", self.base / "app")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.key],
            check=True,
            capture_output=True,
            timeout=6,
        )

    def kit(self, seq):
        path = self.root / ("kit" + str(seq))
        signer = package(self.arch, seq, self.base / "app", self.key, path)
        return path, signer

    def test_detached_signatures_selection_rollback_and_tamper(self):
        self.assertEqual(nexus.checked(self.base), self.target)
        signed, pub = self.kit(1)
        with self.assertRaises(ValueError):
            module.install(self.base, signed, self.arch, "f" * 64)
        self.assertEqual(nexus.binary(self.base), self.target)
        original = (signed / "module.sig").read_bytes()
        (signed / "module.sig").write_bytes(bytes(64))
        with self.assertRaises(ValueError):
            module.install(self.base, signed, self.arch, pub)
        self.assertEqual(nexus.binary(self.base), self.target)
        (signed / "module.sig").write_bytes(original)
        self.assertEqual(module.install(self.base, signed, self.arch, pub)["sequence"], 1)
        self.assertTrue(engine.ready(self.base, "nexus"))
        self.assertNotEqual(nexus.checked(self.base), self.target)
        self.assertEqual(module.rollback(self.base, self.arch)["source"], "kit")
        with self.assertRaises(ValueError):
            module.install(self.base, signed, self.arch, pub)
        for seq in (2, 3):
            signed, pub = self.kit(seq)
            self.assertEqual(module.install(self.base, signed, self.arch, pub)["sequence"], seq)
        active = nexus.checked(self.base)
        self.assertEqual(active.stat().st_mode & 0o777, 0o700)
        active.write_bytes(b"corrupt")
        self.assertFalse(engine.ready(self.base, "nexus"))
        self.assertEqual(module.rollback(self.base, self.arch)["sequence"], 2)
        self.assertTrue(engine.ready(self.base, "nexus"))
        self.assertEqual(nexus.checked(self.base).read_bytes(), self.target.read_bytes())

    def test_symlink_and_manifest_mismatch(self):
        signed, pub = self.kit(4)
        (signed / self.target.name).unlink()
        (signed / self.target.name).symlink_to(self.target)
        with self.assertRaises((ValueError, OSError)):
            module.install(self.base, signed, self.arch, pub)
        self.target.write_bytes(b"broken")
        self.assertFalse(engine.ready(self.base, "nexus"))
        with self.assertRaises(ValueError):
            nexus.checked(self.base)
