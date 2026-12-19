"""No external traffic. The real bound TLS/ICMP checks run in sitecheck_netns.py."""
import io
import ipaddress
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import ctl
from vless import bench, config, diagnostics, path_tools as tools, probes, reports, tool_control, wantrace


class PathTools(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.args = dict(profile="primary", role="backup", direct=False)
        config.save(self.root / "config.json", dict(main="never-export", backup="second", rail="wgclt1",
                                                   table=100, mark="0x1", wan="wan0"))
        for item, name, value in ((config, "BASE", self.root), (config, "RUN", self.root)):
            ctx = patch.object(item, name, value)
            ctx.start()
            self.addCleanup(ctx.stop)
        self.snap = self.mock(bench, "snapshot", ("identity", 0))
        self.wan = self.mock(wantrace, "_route_uses_wan", True)

    def mock(self, module, name, value):
        ctx = patch.object(module, name, return_value=value)
        self.addCleanup(ctx.stop)
        return ctx.start()

    def test_only_one_public_destination_and_explicit_wan(self):
        for bad in [None, [], "", "0", "127.1", "localhost", "223.333.5.5", "224.1.1.1", "100.64.1.4",
                    "169.254.169.254", "10.0.0.1", "foo.local", "router.home.arpa", "x.onion",
                    "https://example.com", "ip.org:443", "127.0.0.1\n", "::1", "a;echo", "a.b --help"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                tools.target(bad)
        self.assertEqual(tools.target("Www.Example.COM."), "www.example.com")
        valid = dict(self.args, target="1.1.1.1", method="auto", count=3)
        for override in [dict(count=True), dict(count=11), dict(profile="0"), dict(role="all"), dict(role="wan"),
                         dict(direct=True), dict(method="icmp"), dict(port=80), dict(device="eth0"), dict(direct=0)]:
            with self.assertRaises(ValueError):
                tool_control.validate("path-ping", dict(valid, **override))
        for bad in [dict(mib=32, streams=2), dict(mib=4, streams=2.0)]:
            with self.assertRaises(ValueError):
                tools.validate("path-speed", dict(self.args, role="all", **bad))
        self.snap.assert_not_called()
        self.wan.assert_not_called()

    def test_pinned_public_answer_via_the_selected_interface_only(self):
        def answer(device, query):
            self.assertEqual(device, "vlbackup")
            return (query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + query[12:]
                    + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 100, 4) + ipaddress.IPv4Address(address).packed)
        data = dict(self.args, target="example.com", method="tcp", count=2)
        with patch.object(diagnostics, "_doh_request", side_effect=answer) as dns, \
                patch.object(tools, "_tls", return_value=80) as tls:
            address = "10.0.0.1"
            self.assertFalse(tools.run("path-ping", data)["ok"])
            tls.assert_not_called()
            address = "8.8.8.8"
            result = tools.run("path-ping", data)
            self.assertTrue(result["ok"])
            self.assertEqual(dns.call_count, 2)
            self.assertEqual(tls.call_count, 2)
            self.assertEqual(tls.call_args.args[:3], ("vlbackup", address, "example.com"))
            self.assertNotIn(address, json.dumps(result))
            self.assertNotIn("example.com", json.dumps(result))
            self.assertEqual(result["results"]["backup"]["method"], "tcp_tls")
            self.wan.assert_not_called()

    def test_wan_fallback_and_no_fallback_when_route_stale(self):
        data = dict(self.args, target="1.0.0.1", role="wan", direct=True, method="auto", count=2)
        with patch.object(probes, "_icmp", return_value=None) as icmp, patch.object(probes, "_tcp", return_value=41) as tcp:
            row = tools.run("path-ping", data)["results"]["wan"]
            icmp.assert_called_once_with("wan0", "1.0.0.1")
            self.assertEqual(row["method"], "tcp")
            self.assertEqual(row["samples_ms"], [41, 41])
            self.wan.return_value = False
            self.assertFalse(tools.run("path-ping", data)["ok"])
            self.assertEqual(tcp.call_count, 2)
        self.snap.assert_not_called()

    def test_proxy_syn_ack_is_an_edge_only_and_cannot_pass_tls(self):
        with patch.object(wantrace, "bound", return_value=dict(hops=[dict(hop=1)], reached=True)) as trace, \
                patch.object(tools, "_tls", side_effect=TimeoutError()):
            row = tools.run("path-trace", dict(self.args, target="9.9.9.9", hops=12))["results"]["backup"]
            self.assertFalse(row["ok"])
            self.assertTrue(row["proxy"] and row["edge_replied"])
            self.assertNotIn("reached", row)
            self.assertEqual(trace.call_args.args[1:], ("vlbackup", "9.9.9.9", 443, 12, False))
            self.wan.assert_not_called()

    def test_all_roles_masked_and_no_extra_path_without_consent(self):
        with patch.object(diagnostics, "external_ip", return_value="8.8.8.8") as query:
            data = dict(self.args, role="all")
            result = tools.run("path-ip",data)
            self.assertEqual(list(result["results"]), ["main", "backup"])
            self.assertEqual(result["results"]["main"]["external_ip"], "8.8.x.x")
            self.assertEqual([x.args[0] for x in query.call_args_list], ["vlmain", "vlbackup"])
            self.wan.assert_not_called()
            result = tools.run("path-ip", dict(data,direct=True), show=True)
            self.assertEqual(result["results"]["wan"]["external_ip"], "8.8.8.8")
            self.assertEqual(query.call_args.args, ("wan0",))
            self.snap.side_effect = [(1, 0), (1, 0), (2, 0)]
            self.assertFalse(tools.run("path-ip", self.args)["ok"])

    def test_wan_speed_with_pinned_download_and_upload(self):
        data = dict(self.args, role="wan", direct=True, streams=2, mib=4)
        def run(argv, **kwargs):
            self.assertIn("if!wan0", argv)
            self.assertIn("speed.cloudflare.com:443:8.8.8.8", argv)
            self.assertNotIn("--insecure", argv)
            return SimpleNamespace(stdout=b"200 " + argv[-1].split("=")[-1].encode(), returncode=0)
        with patch.object(tools, "_resolve", return_value="8.8.8.8"), \
                patch.object(tools.subprocess, "run", side_effect=run) as download, \
                patch.object(diagnostics, "upload", return_value=83) as upload, \
                patch.object(reports, "record_speed") as record:
            row = tools.run("path-speed", data)["results"]["wan"]
            self.assertTrue(row["ok"])
            self.assertEqual([s["streams"] for s in row["samples"]], [1, 2])
            self.assertEqual(download.call_count, 3)
            upload.assert_called_once_with("wan0", "8.8.8.8", 4, 24)
            record.assert_called_once_with("primary","wan",row,self.root)

    def test_cli_uses_only_requested_paths(self):
        parser = ctl.argument_parser()
        with patch.object(tools, "run", return_value={"ok": True}) as call, patch("sys.stdout", new_callable=io.StringIO):
            for args, direct in [(["ip", "all"], False), (["ip","all","--include-wan"], True),
                                 (["ping","main","--target","example.com"], False),
                                 (["bench","wan"],True), (["trace","wan","--target","1.1.1.1"],True)]:
                ctl.dispatch(parser.parse_args(args))
                self.assertIs(call.call_args.args[1]["direct"], direct)
