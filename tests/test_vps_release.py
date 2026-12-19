"""Separation of router binaries, remote architecture and the approved server hash."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from vless import core_release, remote, vps_release


class ServerRelease(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.archive = self.root / "example.zip"
        # A minimal, inert ELF header for a foreign architecture.
        self.payload = (b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x02\x00\xb7\x00\x01\x00\x00\x00"
                        + bytes(28) + b"\x40\x00" + bytes(10) + b"synthetic")
        with zipfile.ZipFile(self.archive, "w") as z:
            z.writestr("xray", self.payload)
        self.sha = core_release.digest(self.archive)
        self.version = "28.1.1"
        self.status = dict(arch="arm64", version=core_release.PIN, healthy=True)
        self.build = dict(arch="arm64", version=self.version, sha256=self.sha,
                          binary=hashlib.sha256(self.payload).hexdigest())
        self.info = dict(version=self.version, arch="arm64", sha256=self.sha, file=core_release.FILES["arm64"])

    @patch.object(core_release, "interfaces", return_value=["vlbackup"])
    @patch.object(core_release, "read_version", side_effect=AssertionError("foreign binary execution"))
    def test_metadata_then_exact_version_and_foreign_digest(self, running, channels):
        def fetch(url, dest, limit, devices):
            self.assertTrue(url.endswith("v28.1.1/Xray-linux-arm64-v8a.zip"))
            self.assertEqual(devices, ["vlbackup"])
            dest.write_bytes(self.archive.read_bytes())
        with patch.object(core_release, "describe", return_value=self.info) as metadata, \
                patch.object(core_release, "_fetch", side_effect=fetch) as get:
            view = vps_release.inspect(self.status, self.root, self.root)
            self.assertEqual(view["sha256"], self.sha)
            self.assertTrue(view["newer"] and view["available"])
            self.assertEqual(metadata.call_args.kwargs, {"arch":"arm64"})
            for version, sha in [(self.version, "0"*64), ("28.1.2", self.sha)]:
                with self.assertRaises(ValueError):
                    vps_release.inspect(self.status, self.root, self.root, version=version, sha256=sha)
            get.assert_not_called()
            selected = vps_release.inspect(self.status, self.root, self.root, version=self.version, sha256=self.sha)
            self.assertEqual(selected, self.build)
            get.assert_called_once()
            running.assert_not_called()
            for call in channels.call_args_list:
                self.assertEqual(call.args[0], "tunnel")
        self.assertEqual(list(self.root.iterdir()), [self.archive])

    def test_optional_archive_review_hashes_foreign_binary_and_checks_elf_without_running(self):
        from vless import fleet
        fields = dict(operation="versions", id="test", ssh_password="", verify=True)
        with patch.object(fleet, "_spec", return_value={}), patch.object(fleet, "audit", return_value=self.status), \
                patch.object(core_release, "interfaces", return_value=["vlbackup"]), \
                patch.object(core_release, "describe", return_value=self.info), \
                patch.object(core_release, "read_version", side_effect=AssertionError), \
                patch.object(core_release, "_fetch", side_effect=lambda url, dest, lim, dev: dest.write_bytes(self.archive.read_bytes())):
            review = vps_release.check(fields, {}, self.root)
            self.assertEqual(review["release"]["binary"], self.build["binary"])
            self.assertTrue(review["release"]["available"])
            for value in (1, "true", None, []):
                with self.assertRaises(ValueError):
                    vps_release.check(dict(fields, verify=value), {}, self.root)
            with self.assertRaises(ValueError):
                vps_release.inspect(self.status, self.root, self.root, verify=True, version=self.version, sha256=self.sha)
            with patch.object(core_release, "describe", return_value=dict(self.info, version=core_release.PIN)):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    vps_release.check(fields, {}, self.root)
        self.assertEqual(list(self.root.iterdir()), [self.archive])
        with self.assertRaises(ValueError):
            vps_release._binary(self.archive, self.sha, "amd64")
        for invalid in (self.payload[:40], b"bad" + self.payload, self.payload.replace(b"\x7fELF\x02", b"\x7fELF\x01")):
            with zipfile.ZipFile(self.archive, "w") as z:
                z.writestr("xray", invalid)
            with self.assertRaises(ValueError):
                vps_release._binary(self.archive, core_release.digest(self.archive), "arm64")

    def test_reattach_requires_exact_newer_release_via_tunnel(self):
        args = dict(arch="arm64", version=self.version, sha256=self.sha)
        with patch.object(core_release, "interfaces", return_value=["vlbackup"]) as channels, \
                patch.object(core_release, "describe", return_value=self.info) as metadata, \
                patch.object(core_release, "_fetch") as fetch:
            for change in (dict(arch="i386"), dict(version=core_release.PIN),
                           dict(version="latest"), dict(version=None), dict(sha256="0"*63)):
                with self.assertRaises(ValueError):
                    vps_release.reattach(self.root, self.root, **dict(args, **change))
            channels.assert_not_called()
            for change in (dict(arch="amd64"), dict(version="28.1.2"), dict(sha256="0"*64)):
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    vps_release.reattach(self.root, self.root, **dict(args, **change))
            fetch.assert_not_called()
            fetch.side_effect = lambda url, dest, limit, devices: dest.write_bytes(self.archive.read_bytes())
            self.assertEqual(vps_release.reattach(self.root, self.root, **args), self.build)
            channels.assert_called_with("tunnel", self.root, self.root)
            self.assertEqual(metadata.call_args.args[1:], (self.version, ["vlbackup"]))
            self.assertEqual(metadata.call_args.kwargs, {"arch":"arm64"})
            self.assertEqual(fetch.call_args.args[-1], ["vlbackup"])
            self.archive.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                vps_release.reattach(self.root, self.root, **args)
        self.assertEqual(list(self.root.iterdir()), [self.archive])

    def test_catalogue_rejects_foreign_architecture_arbitrary_strings_and_tampering(self):
        def parse(items):
            return remote._catalog(json.dumps(items).encode("ascii").hex())
        bad = [dict(self.build, version="v1;"), dict(self.build, version="26.10.31"),
               dict(self.build, sha256="0"*63), dict(self.build, binary="q"*64), dict(self.build, url="example")]
        with patch.object(remote.platform, "machine", return_value="aarch64"):
            with self.assertRaises(remote.Failure):
                parse([dict(self.build, arch="amd64")])
            for row in bad:
                with self.assertRaises(remote.Failure):
                    parse([row])
                with self.assertRaises(ValueError):
                    vps_release.validate(row)
            with self.assertRaises(remote.Failure):
                parse([self.build]*2)
            with patch.object(remote, "CATALOG", parse([self.build])):
                exe = self.root / "exe"
                exe.write_bytes(self.payload)
                self.assertEqual(remote._version(exe), self.version)
                exe.write_bytes(b"modified")
                with self.assertRaises(remote.Failure):
                    remote._version(exe)
                self.assertEqual(remote._build()[1:], (self.sha,self.build["binary"]))

    def test_server_extraction_checks_embedded_version_and_ignores_other_entries(self):
        def fetch(path, filename):
            path.write_bytes(self.archive.read_bytes())
        with patch.object(remote.platform, "machine", return_value="aarch64"), \
                patch.object(remote, "CATALOG", (self.build,)), patch.object(remote, "download", side_effect=fetch), \
                patch.object(remote, "command") as run:
            run.return_value.stdout = b"Xray 28.1.1 (build)"
            self.assertEqual(remote.core(self.root).read_bytes(), self.payload)
            run.return_value.stdout = b"Xray 28.1.0"
            tmp = self.root / "second"
            tmp.mkdir()
            with self.assertRaisesRegex(remote.Failure, "CHECKSUM"):
                remote.core(tmp)
            self.archive.write_bytes(b"new")
            with self.assertRaises(ValueError):
                vps_release._binary(self.archive, self.sha, "arm64")
