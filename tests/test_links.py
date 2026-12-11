"""Only synthetic credentials. Run with XRAY_BIN=/path/to/xray to test the core."""

import json
import os
import shutil
import subprocess
import unittest

from vless.links import parse_pair, parse_vless, xray_conf


UUID = "11111111-2222-3333-4444-555555555555"
PUBLIC = "ymjmBtlT4uNNT_GRJwDm54s_f6xBIv8vfum-Omp8ChI"
BASE = f"vless://{UUID}@one.example.com:443?"
REALITY = (BASE + f"encryption=none&security=reality&sni=www.example.com&pbk={PUBLIC}"
           "&fp=chrome&sid=a0b1&spx=%2Fhome%3Fx%3D1%26y%3D2")
MAIN = REALITY + "&type=raw&flow=xtls-rprx-vision#%D0%A2%D0%B5%D1%81%D1%82%20%E2%9C%93"
WS = (f"vless://{UUID}@203.0.113.20:8443?type=ws&security=tls&sni=cdn.example.org&"
      "path=%2Fsocket%252Fpart%3Fed%3D2048&host=front.example.org&alpn=http%2F1.1#Backup")
GRPC = REALITY + "&type=grpc&mode=multi&serviceName=sample%2Fone&authority=test.example.org"
XHTTP = REALITY + "&type=xhttp&mode=stream-one&host=example.org&path=%2Fapi"
UPGRADE = BASE + "security=tls&type=httpupgrade&path=%2Fupgrade&host=www.example.org%3A8443"
ENCRYPTED = BASE + "security=none&encryption=mlkem768x25519plus.native.1rtt." + PUBLIC
XRAY = os.environ.get("XRAY_BIN") or shutil.which("xray")


def config(link):
    return xray_conf("vlmain", parse_vless(link), "203.0.113.10", 1400, "eth3")


def stream(link):
    return config(link)["outbounds"][0]["streamSettings"]


class TestLinks(unittest.TestCase):
    def test_pair_keeps_order_and_normalizes_domains(self):
        main, backup = parse_pair(" \n" + MAIN.replace("one.example.com", "ONE.example.COM.") + "\t", WS)
        self.assertEqual((main["host"], main["port"]), ("one.example.com", 443))
        self.assertEqual((backup["host"], backup["port"]), ("203.0.113.20", 8443))
        self.assertEqual(main["remark"], "Тест ✓")
        self.assertEqual(main["uuid"], UUID)
        self.assertEqual(main["type"], "tcp")

    def test_same_server_even_when_other_details_change(self):
        for link, host in ((MAIN, "ONE.example.com."), (WS, "203.0.113.20")):
            with self.assertRaisesRegex(ValueError, "разные"):
                parse_pair(link, f"vless://{UUID.replace('1','a')}@{host}:1234?security=tls")

    def test_errors_identify_role_without_disclosing_credentials(self):
        for bad in (BASE + "flow=secret", BASE.replace("443", "secret"), BASE + "sni=%FF",
                    BASE.replace("one.example.com", "[secret"), BASE + "path=%0Asecret",
                    BASE + "security=secret", BASE + "type=secret", REALITY + "&sid=secret"):
            with self.assertRaisesRegex(ValueError, "Резервный") as exc:
                parse_pair(WS, bad)
            for secret in (UUID, "secret", PUBLIC, "one.example.com", "203.0.113.20"):
                self.assertNotIn(secret, str(exc.exception))

    def test_invalid_links(self):
        invalid = [
            "", None, "https://example.org", "vmess://abc", MAIN + "\n" + WS, WS + " " + MAIN,
            BASE + "x" * 8192, BASE.replace(UUID, "bad"), BASE.replace(UUID, UUID + ":pass"),
            BASE.replace("443", "0"), BASE.replace("443", "65536"), BASE.replace(":443", ""),
            BASE.replace("443", "443/secret"), BASE + "security=tls&security=none",
            BASE + "security=tls&allowInsecure=1", BASE + "security=tls&pcs=abc",
            BASE + "type=kcp", BASE + "encryption=unknown", BASE + "sni=a%0d%0ab",
            BASE + "security=reality", REALITY.replace(PUBLIC, PUBLIC[:-2]),
            REALITY.replace("sid=a0b1", "sid=123"), REALITY + "&type=ws",
            REALITY + "&flow=xtls-rprx-vision&type=grpc", REALITY + "&pqv=no",
            BASE + "security=tls&type=xhttp&mode=oops", BASE + "type=grpc&mode=bad",
            BASE + "type=ws&path=%GG", BASE + "type=ws&host=foo%40example.com",
            BASE + "type=tcp&headerType=http", BASE + "type=xhttp&extra=%7B%22a%22%3A1%7D",
        ]
        invalid.extend(BASE.replace("one.example.com", bad) for bad in
                       ("", "a..test", "-abc.org", "999.0.0.1", "127.1", "0127.0.0.1",
                        "0x7f000001", "123456", "[::1]", "a@b", "x/host", "x%00.com"))
        for bad in invalid:
            with self.subTest(link=bad):
                with self.assertRaises(ValueError):
                    parse_vless(bad)

    def test_tun_and_single_vless_outbound(self):
        cfg = config(MAIN)
        self.assertEqual(cfg["log"], {"loglevel": "none", "access": "none", "error": "none"})
        self.assertNotIn("routing", cfg)
        self.assertEqual(len(cfg["inbounds"]), 1)
        self.assertEqual(cfg["inbounds"][0]["protocol"], "tun")
        self.assertEqual(cfg["inbounds"][0]["settings"], {"name": "vlmain", "mtu": 1400, "userLevel": 0})
        self.assertEqual(len(cfg["outbounds"]), 1)
        ob = cfg["outbounds"][0]
        self.assertEqual(ob["protocol"], "vless")
        self.assertEqual(ob["settings"], {"address": "203.0.113.10", "port": 443, "id": UUID,
                                          "flow": "xtls-rprx-vision", "encryption": "none"})
        self.assertEqual(ob["streamSettings"]["sockopt"], {"interface": "eth3"})
        self.assertEqual(ob["streamSettings"]["realitySettings"],
                         {"password": PUBLIC, "shortId": "a0b1", "fingerprint": "chrome",
                          "serverName": "www.example.com", "spiderX": "/home?x=1&y=2"})
        for address, wan in (("203.0.113.10", ""), ("203.0.113.10", "vlmain"), ("invalid", "eth3")):
            with self.assertRaises(ValueError):
                xray_conf("vlmain", parse_vless(MAIN), address, 1400, wan)

    def test_tls_and_transports(self):
        ws = stream(WS)
        self.assertEqual(ws["wsSettings"], {"host": "front.example.org", "path": "/socket%2Fpart?ed=2048"})
        self.assertEqual(ws["tlsSettings"]["serverName"], "cdn.example.org")
        self.assertEqual(ws["tlsSettings"]["alpn"], ["http/1.1"])
        self.assertEqual(stream(GRPC)["grpcSettings"], {"authority": "test.example.org",
                                                       "serviceName": "sample/one", "multiMode": True})
        self.assertEqual(stream(XHTTP)["xhttpSettings"], {"host": "example.org", "path": "/api",
                                                         "mode": "stream-one"})
        self.assertEqual(stream(UPGRADE)["httpupgradeSettings"], {"host": "www.example.org:8443",
                                                                 "path": "/upgrade"})
        tls = stream(BASE + "security=tls&alpn=h2%2Chttp%2F1.1&vcn=example.org&pcs=" + "ab" * 32)["tlsSettings"]
        self.assertEqual(tls["serverName"], "one.example.com")
        self.assertEqual(tls["alpn"], ["h2", "http/1.1"])
        self.assertEqual(tls["pinnedPeerCertSha256"], "ab" * 32)
        self.assertEqual(tls["verifyPeerCertByName"], "example.org")

    @unittest.skipUnless(XRAY, "Укажите XRAY_BIN для проверки настоящим Xray")
    def test_real_xray_accepts_generated_configs(self):
        variants = [MAIN, WS, GRPC, XHTTP, UPGRADE, ENCRYPTED, BASE + "type=tcp&security=tls",
                    MAIN.replace("vision#", "vision-udp443#")]
        for link in variants:
            with self.subTest(link=link):
                check = subprocess.run([XRAY, "run", "-test", "-format", "json", "-c", "stdin:"],
                                       input=json.dumps(config(link)), text=True, capture_output=True, timeout=15)
                self.assertEqual(check.returncode, 0, check.stdout + check.stderr)


if __name__ == "__main__":
    unittest.main()
