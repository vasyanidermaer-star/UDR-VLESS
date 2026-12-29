"""Integration boundaries with synthetic, single-use credentials."""
import base64
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from vless import app_restore, chain, config, links, nexus, package, transfer, versions, vps, xray_worker

VLESS = "vless://11111111-2222-3333-4444-555555555555@192.0.2.20:443?security=tls"


class Nexus(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.spec = dict(protocol="nexus", host="192.0.2.10", port=8443, sni="edge.example",
                         token=secrets.token_urlsafe(32), ca="")
        self.link = nexus.encode(self.spec)
        self.path = self.root / "config.json"
        self.cfg = config.update(directory=self.root, route=dict(
            rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan="eth3"))

    def test_network_worker_accepts_only_the_checked_address_and_wan(self):
        from vless import tool_control
        fields = dict(link=self.link, wan="eth3", ip=self.spec["host"])
        def verify(**change):
            return tool_control.execute("verify-nexus", dict(fields, **change), None, self.root)
        with patch.object(nexus,"probe",return_value={"mtu":1280}) as probe:
            for change in (dict(wan="other"), dict(ip="127.0.0.1"), dict(ip="192.0.2.11"),
                           dict(ip=None), dict(link=VLESS), dict(extra=1), dict(link="x"*8193)):
                with self.assertRaises(ValueError):
                    verify(**change)
            probe.assert_not_called()
            self.assertEqual(verify(), {"mtu":1280})
            probe.assert_called_once_with(self.root, self.link, "eth3", self.spec["host"])

    def test_h3_has_no_tcp_trace_or_mtu_trial(self):
        from vless import wantrace
        with patch.object(config, "check"), patch.object(nexus, "probe"):
            cfg = config.update(self.link, VLESS, directory=self.root)
        with self.assertRaisesRegex(ValueError, "1280"):
            chain.with_mtu(cfg, "main", 1400)
        with self.assertRaisesRegex(ValueError, "HTTP/3"):
            wantrace.trace("main", directory=self.root)
        self.assertEqual(chain.mtu_for(chain.with_mtu(cfg, "backup", 1350), "backup"), 1350)

    def test_strict_profile_and_no_raw_uri_in_link_fields(self):
        self.assertEqual(nexus.encode(nexus.parse(self.link)["nexus"]), self.link)
        self.assertEqual(nexus.input_link(self.spec), self.link)
        for action in (nexus.input_link, links.parse_vless):
            with self.assertRaises(ValueError):
                action(self.link)
        for change in (dict(protocol="vless"), dict(port=True), dict(port="443"), dict(port=65536),
                       dict(host="0177.1"), dict(sni="test/other"), dict(sni=[]), dict(ca="/etc/passwd"),
                       dict(token="a"*43), dict(token="z"*42), dict(token=None), dict(transport="auto"),
                       dict(insecure=True), dict(ca_file="/etc/passwd"), dict(pin="a"*64), dict(auth="mtls")):
            with self.assertRaises(ValueError) as ctx:
                nexus.encode(dict(self.spec, **change))
            self.assertNotIn(self.spec["token"], str(ctx.exception))
        for bad in (self.link+"=", self.link+"!", "nexus://", "nexus://"+("x"*8192)):
            with self.assertRaises(ValueError):
                nexus.parse(bad)
        with self.assertRaises(ValueError):
            nexus.probe(self.root, nexus.encode(dict(self.spec, host="127.0.0.1")), "eth3")

    def test_bundle_uses_inline_data_and_pin_without_file_access(self):
        ca = b"-----BEGIN CERTIFICATE-----\nZHVtbXk=\n-----END CERTIFICATE-----\n"
        fp = hashlib.sha256(b"dummy").hexdigest()
        p = dict(Host=self.spec["host"], Port=8443, TLSName="edge.example", Auth="token", CA="ignore.pem",
                 Secret="ignore.key", Pin=fp, Transport="auto")
        bundle = dict(profile=p, ca=base64.b64encode(ca).decode(),
                      secret=base64.b64encode(self.spec["token"].encode()).decode())
        item = nexus.normalize(dict(protocol="nexus", bundle=bundle))
        self.assertEqual(item, dict(self.spec, ca=ca.decode(), pin=fp))
        for change in (dict(profile=dict(p, Transport="h2")), dict(profile=dict(p, Pin="c"*64)),
                       dict(profile=dict(p, Auth="mtls")), dict(certificate="YQ=="), dict(ca=""),
                       dict(profile=[]), dict(secret="%%%")):
            with self.assertRaises(ValueError):
                nexus.normalize(dict(protocol="nexus", bundle=dict(bundle, **change)))

    def test_live_check_is_atomic_and_uses_resolved_ip_once(self):
        saved = self.path.read_bytes()
        with patch.object(config, "check"), patch.object(nexus, "probe", side_effect=ValueError("offline")) as probe:
            with self.assertRaisesRegex(ValueError, "offline"):
                config.update(self.link, VLESS, directory=self.root)
            probe.assert_called_once_with(self.root, self.link, "eth3", "192.0.2.10")
        self.assertEqual(self.path.read_bytes(), saved)
        self.assertFalse((self.root / "previous.json").exists())
        with patch.object(config, "check"), patch.object(nexus, "probe") as probe:
            cfg = config.update(self.link, VLESS, directory=self.root)
            config.update(directory=self.root, recover=120)
            config.update("", VLESS, directory=self.root)
            self.assertEqual(probe.call_count, 1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(config.mtu_for(cfg, "main"),1280)
        self.assertEqual(config.mtu_for(cfg, "backup"),1400)
        with self.assertRaisesRegex(ValueError,"1280"):
            config.update(directory=self.root, mtu_main=1400)
        view = config.status(self.root,self.root)
        self.assertEqual(view["main"]["type"],nexus.TYPE)
        self.assertEqual(view["backup"]["type"],"tcp")
        with self.assertRaises(app_restore.IncompatibleRelease):
            app_restore.compatible(self.root,"1.6.0-rc.91")
        app_restore.compatible(self.root,"1.6.0-rc.92")
        with patch.object(config, "check"), patch.object(nexus, "probe"):
            config.update(VLESS, self.link, directory=self.root)
            previous = config.update(rollback=True, directory=self.root)
        self.assertEqual(previous["main"], self.link)
        bundle = transfer.export(self.root,"primary")
        with patch.object(config, "check"):
            restored, summary = transfer._profile(bundle, previous, "primary", self.root)
        self.assertEqual(restored["main"], self.link)
        public = json.dumps([view, versions.catalog(self.root), chain.catalog(self.root),
                             chain.listing(self.root,self.root), summary])
        for hidden in (self.spec["token"], self.link, "edge.example"):
            self.assertNotIn(hidden,public)

    def test_two_nexus_channels_and_promoted_standby(self):
        second = nexus.encode(dict(self.spec, host="192.0.2.30", token=secrets.token_urlsafe(32)))
        with patch.object(config, "check"), patch.object(nexus, "probe") as probe:
            pair = config.update(self.link, second, directory=self.root)
            self.assertEqual(probe.call_count,2)
            with self.assertRaises(ValueError):
                config.update(self.link, self.link, directory=self.root)
        pair["standbys"] = [dict(link=VLESS, mtu=1390, ip="192.0.2.20")]
        moved = chain.exchanged(pair, "extra1", "main")
        self.assertEqual(chain.mtu_for(moved,"extra1"),1280)
        self.assertEqual(chain.mtu_for(moved,"main"),1390)
        plans = chain.render(moved, chain.addresses(moved), chain.names("primary", moved))
        self.assertIn("nexus",plans["vlmain"])
        self.assertIn("nexus",plans["vlbackup"])
        self.assertEqual(plans["vlex1"]["outbounds"][0]["protocol"],"vless")
        self.assertNotIn(self.spec["token"], json.dumps(plans["vlex1"]))
        self.assertEqual(len(nexus.runtime(plans["vlmain"], "vlmain", "198.18.253.1")["local6"]),9)

    def test_vps_plan_checks_h3_before_authorizing_ssh(self):
        ssh = {"host":"192.0.2.20", "ip":"192.0.2.20"}
        with patch.object(vps,"normalize",return_value=ssh), patch.object(config,"check"), \
                patch.object(nexus,"probe",side_effect=ValueError("offline")), patch.object(vps.ssh,"deploy") as deploy:
            with self.assertRaisesRegex(ValueError,"offline"):
                vps.provision(dict(main=ssh,backup=self.spec), self.root)
            deploy.assert_not_called()
        with self.assertRaisesRegex(ValueError, "VPS"):
            vps.plan(dict(main=self.spec,single=True), self.cfg)

    def test_probe_result_drops_unexpected_fields_and_cleans_up(self):
        checked=patch.object(nexus,"checked",side_effect=nexus.bundled)
        checked.start()
        self.addCleanup(checked.stop)
        before = list(self.root.iterdir())
        def simulate(args, **kw):
            self.assertEqual(args[1:3],["probe","-c"])
            self.assertEqual(kw["stderr"],subprocess.DEVNULL)
            self.assertNotIn(self.spec["token"], str(args))
            path = Path(args[3])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            info = dict(transport="h3", protocol="connect-ip", mtu=1280, rtt_ms=5, ipv6=False,
                        malicious=self.spec["token"])
            return subprocess.CompletedProcess(args,0,json.dumps(info).encode())
        with patch.object(subprocess,"run",side_effect=simulate):
            res = nexus.probe(self.root, self.link, "eth3")
        self.assertNotIn(self.spec["token"], str(res))
        with patch.object(subprocess,"run",side_effect=subprocess.TimeoutExpired("probe",14)):
            with self.assertRaisesRegex(ValueError,"CONNECT-IP"):
                nexus.probe(self.root, self.link, "eth3")
        self.assertEqual(list(self.root.iterdir()),before)

    def test_named_workers_and_manifest(self):
        path = self.root / "vlmain.json"
        binary = nexus.binary(config.BASE)
        with patch.object(xray_worker, "_limit", return_value=200*1024**2), \
                patch.object(xray_worker, "_member", return_value=True):
            cmd = xray_worker.command(binary, path)
            self.assertEqual(cmd[-2:],[str(path),str(binary)])
        with self.assertRaises(ValueError):
            xray_worker.run(path,"/tmp/untrusted")
        self.assertEqual(package.file_limit("vless/nexus-arm64"),16*2**20)
        self.assertEqual(package.file_limit("vless/nexus-other"),8*2**20)
        raw = "".join("0"*64+"  "+p+"\n" for p in sorted(package.REQUIRED))
        for more in (["vless/nexus-arm64"], ["vless/nexus-other"], ["vless/nexus.py"]):
            extra = (raw+"0"*64+"  "+more[0]+"\n").encode()
            with self.assertRaises(ValueError):
                package.entries(extra,package.digest(extra))
