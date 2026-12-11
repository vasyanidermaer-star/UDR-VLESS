"""Offline UDR-VLESS regression tests. Only Xray's local configuration check runs."""

import ipaddress
import os
import shutil
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vless import config, ssh, vps


XRAY = os.getenv("XRAY_BIN") or shutil.which("xray")
ROUTE = {"rail": "wgclt3", "mark": "0x6a0000/0x7e0000", "table": 172, "wan": "eth3"}
DOMAIN = "main.example.test"
MAIN_IP = "192.0.2.11"
BACKUP_IP = "192.0.2.12"
REPLACEMENT_IP = "192.0.2.10"
REPLY = {
    "uuid": "11111111-2222-4333-8444-555555555555",
    "short_id": "137a357bbcd123fa",
    "public_key": "ymjmBtlT4uNNT_GRJwDm54s_f6xBIv8vfum-Omp8ChI",
}


def manual(host):
    return "vless://%s@%s:443?security=tls&sni=site.example.test" % (REPLY["uuid"], host)


def managed(ip):
    return dict(host=ip, ip=ip, ssh_port=22, user="root", sni="www.example.test",
                port=443, fingerprint="SHA256:" + "B" * 43)


@unittest.skipUnless(XRAY, "Set XRAY_BIN to Xray 26.11.9 for local run -test checks.")
class ProvisioningRegression(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.target = self.directory / "config.json"
        (self.directory / "xray").symlink_to(Path(XRAY).resolve())
        self.domain_ip = MAIN_IP
        self.patch(config.socket, "gethostbyname", side_effect=self.lookup)
        self.deploy = self.patch(ssh, "deploy", return_value=REPLY)
        self.verify = self.patch(vps, "verify_link")
        config.update(route=ROUTE, directory=self.directory)
        config.update(manual(DOMAIN), manual(BACKUP_IP), directory=self.directory)
        self.original = self.target.read_bytes()

    def patch(self, obj, name, **kwargs):
        helper = patch.object(obj, name, **kwargs)
        self.addCleanup(helper.stop)
        return helper.start()

    def lookup(self, host):
        if host == DOMAIN:
            if self.domain_ip is None:
                raise socket.gaierror(socket.EAI_AGAIN, "DNS temporarily unavailable")
            return self.domain_ip
        return str(ipaddress.IPv4Address(host))

    def assert_rejected_before_deployment(self, request):
        with self.assertRaises(ValueError):
            vps.provision(request, self.directory)
        self.assertEqual(self.target.read_bytes(), self.original)
        self.assertEqual(self.deploy.call_count, 0, "SSH deployment ran before local checks finished")
        self.assertEqual(self.verify.call_count, 0)

    def test_bad_tls_fingerprint_is_rejected_before_ssh(self):
        # The format is syntactically valid, but this fingerprint is unknown to Xray.
        self.assert_rejected_before_deployment({
            "main": manual(DOMAIN) + "&fp=invalid_browser",
            "backup": managed(REPLACEMENT_IP),
        })

    def test_dns_collision_with_unchanged_channel_is_rejected_before_ssh(self):
        self.domain_ip = REPLACEMENT_IP
        self.assert_rejected_before_deployment({"backup": managed(REPLACEMENT_IP)})

    def test_moved_domain_does_not_block_reuse_of_its_old_address(self):
        self.domain_ip = "192.0.2.33"
        try:
            vps.provision({"backup": managed(MAIN_IP)}, self.directory)
        except ValueError as exc:
            self.fail(f"Current IPv4 addresses are distinct, but the cached address caused rejection: {exc}")
        self.assertEqual(self.deploy.call_count, 1)
        self.assertEqual(self.verify.call_count, 1)
        saved = config.read(self.target)
        self.assertEqual(saved["main"], manual(DOMAIN))
        self.assertEqual(saved["ips"], [self.domain_ip, MAIN_IP])

    def test_rollback_uses_previous_domains_own_address_during_dns_outage(self):
        config.update(main=manual(REPLACEMENT_IP), directory=self.directory)
        previous = config.read(self.directory / "previous.json")
        self.assertEqual(previous["ips"], [MAIN_IP, BACKUP_IP])
        self.domain_ip = None
        try:
            config.update(rollback=True, directory=self.directory)
        except ValueError as exc:
            self.fail(f"Previous pair cannot be restored offline despite saved addresses: {exc}")
        restored = config.read(self.target)
        for key in ("main", "backup", "ips"):
            self.assertEqual(restored[key], previous[key])


if __name__ == "__main__":
    unittest.main()
