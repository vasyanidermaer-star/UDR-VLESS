"""MQTT packet, discovery and end-to-end TLS tests, all confined to loopback."""
import hashlib
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from vless import config, integrations, mqtt, mqttwire as wire


def settings(**overrides):
    cfg = dict(mqtt.DEFAULTS, address="127.0.0.1", username="mqtt-user",
               password="synthetic-only", control=True)
    return dict(cfg, **overrides)


def snapshot():
    channel = dict(up=True, latency_seconds=.126, probe_loss_ratio=.05, rx_bps=1200, tx_bps=800)
    profile = dict(rail="wgclt1", enabled=True, active="backup", temporary_priority=None,
                   channels={"main": channel, "backup": channel})
    return dict(profiles={"primary": profile, "1": dict(profile, rail="wgclt2")}, host={"cpu_ratio": .485})


class MqttTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_explicit_control_and_private_telemetry(self):
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "disabled")
        for invalid in [dict(tls=False), dict(username=""), dict(control=False, reboot=True),
                        dict(control=1), dict(port=True), dict(address="169.254.169.254"),
                        dict(address="224.0.0.1"), dict(fingerprint="ab"), dict(node="router/#"),
                        dict(username="", password="", control=False, tls=False, address="8.8.8.8")]:
            with self.assertRaises(ValueError):
                mqtt.configure(settings(**invalid), self.root)
        mqtt.configure(settings(), self.root)
        self.assertNotIn("synthetic-only", json.dumps(mqtt.public(self.root, self.root)))
        self.assertEqual((self.root / mqtt.FILE).stat().st_mode & 0o777, 0o600)
        cfg = settings(username="", password="", control=False, tls=False)
        mqtt.configure(cfg, self.root)
        self.assertEqual(mqtt.settings(self.root), cfg)
        mqtt.configure(None, self.root)
        self.assertIsNone(mqtt.settings(self.root))

    def test_discovery_no_keys_or_unknown_actions(self):
        discovery, values, commands = mqtt.message(settings(), snapshot())
        self.assertEqual(values["cpu_ratio"], 48.5)
        self.assertEqual(values["p1_backup_latency"], 126)
        self.assertEqual(values["pprimary_main_loss"], 5)
        self.assertEqual(values["p1_priority"], "auto")
        self.assertEqual(values["pprimary_active"], "backup")
        self.assertEqual(values["p1_up"], "ON")
        self.assertEqual(len(commands), 14)
        held = commands["udrvless/udrvless/cmd/1/wgclt2/priority", "backup_until_failure"]
        self.assertEqual(held, ("priority", dict(id="1", rail="wgclt2", role="backup", seconds=0, until_failure=True)))
        state = snapshot()
        state["profiles"]["1"]["temporary_priority"] = {"role": "backup", "until_failure": True}
        self.assertEqual(mqtt.message(settings(), state)[1]["p1_priority"], "backup_until_failure")
        self.assertEqual(commands["udrvless/udrvless/cmd/1/wgclt2/priority", "backup"][1],
                         dict(id="1", rail="wgclt2", role="backup", seconds=300))
        self.assertFalse(any(action == "reboot" for action, _ in commands.values()))
        self.assertNotIn("synthetic-only", json.dumps(discovery))
        self.assertNotIn("mqtt-user", json.dumps(values))
        self.assertEqual(len({v["unique_id"] for v in discovery["components"].values()}),
                         len(discovery["components"]))
        limited, _, commands = mqtt.message(settings(control=False), snapshot())
        self.assertFalse(commands)
        self.assertFalse(any("command_topic" in v for v in limited["components"].values()))
        self.assertIn("reboot", mqtt.message(settings(reboot=True), snapshot())[0]["components"])

    def test_reboot_only_opt_in_and_after_startup(self):
        from vless import reboot
        with patch.object(reboot, "schedule") as call:
            with self.assertRaises(ValueError):
                mqtt.handle("reboot", {}, self.root, self.root)
            call.assert_not_called()
            mqtt.configure(settings(reboot=True), self.root)
            mqtt.handle("reboot", {}, self.root, self.root)
            call.assert_called_once_with("mqtt", self.root)

    def test_malformed_and_retained_packets(self):
        left, right = socket.socketpair()
        with left, right:
            for n in (0, 1, 127, 128, 4096):
                left.sendall(wire.packet(0x30, b"a" * n))
                self.assertEqual(wire.receive(right), (0x30, b"a" * n))
            left.sendall(wire.packet(0x31, wire.field("old/cmd") + b"RESTART"))
            self.assertIsNone(wire.poll(right, 1))
            for invalid in (b"\x30\x80\x00", b"\x30\x81\x20", b"\x30\x80\x80\x80\x80"):
                left.sendall(invalid)
                with self.assertRaises(ValueError):
                    wire.receive(right)
            left.sendall(wire.packet(0x30, wire.field("bad/+") + b"main"))
            with self.assertRaises(ValueError):
                wire.poll(right, 1)

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl")
    def test_tls_broker_commands_disconnect_and_wrong_pin(self):
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                        "-subj", "/CN=mqtt.example", "-keyout", "key", "-out", "crt"],
                       cwd=self.root, capture_output=True, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / "crt", self.root / "key")
        fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.root / "crt").read_text())).hexdigest()
        stop = threading.Event()
        errors = []
        prefix, discovery = mqtt.topics("udrvless")
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(8)
            cfg = settings(port=listener.getsockname()[1], fingerprint=fingerprint, hostname="mqtt.example")
            mqtt.configure(cfg, self.root)

            def broker():
                try:
                    for case in range(2):
                        with listener.accept()[0] as raw:
                            raw.settimeout(8)
                            with context.wrap_socket(raw, server_side=True) as tls:
                                if not case:
                                    try:
                                        self.assertEqual(tls.recv(1), b"")
                                    except (BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
                                        pass  # TCP reset instead of orderly EOF on a pin mismatch
                                    continue
                                kind, connect = wire.receive(tls)
                                self.assertEqual(kind, 0x10)
                                self.assertTrue(connect.startswith(b"\x00\x04MQTT\x04\xe6"))
                                self.assertIn(wire.field(prefix + "/availability") + wire.field("offline"), connect)
                                self.assertTrue(connect.endswith(wire.field(cfg["password"])))
                                tls.sendall(wire.packet(0x20, b"\x00\x00"))
                                self.assertEqual(wire.receive(tls),
                                                 (0x82, b"\x00\x01" + wire.field(prefix + "/cmd/#") + b"\x00"))
                                tls.sendall(wire.packet(0x90, b"\x00\x01\x00"))
                                kind, body = wire.receive(tls, limit=wire.MAX_OUTPUT)
                                self.assertEqual(kind, 0x31)
                                self.assertTrue(body.startswith(wire.field(discovery)))
                                self.assertNotIn(cfg["password"].encode(), body)
                                self.assertEqual(wire.receive(tls)[0], 0x30)
                                self.assertEqual(wire.receive(tls), (0x31, wire.field(prefix + "/availability") + b"online"))
                                command = wire.field(prefix + "/cmd/primary/wgclt1/priority")
                                tls.sendall(wire.packet(0x31, command + b"main") +
                                            wire.packet(0x30, command + b"delete") +
                                            wire.packet(0x30, command + b"backup"))
                                self.assertEqual(wire.receive(tls), (0x30, wire.field(prefix + "/result") + b"accepted"))
                                mqtt.configure(None, self.root)
                                self.assertEqual(wire.receive(tls), (0x31, wire.field(prefix + "/availability") + b"offline"))
                                self.assertEqual(wire.receive(tls), (0x31, wire.field(discovery)))
                                self.assertEqual(wire.receive(tls), (0xe0, b""))
                except Exception as exc:
                    errors.append(exc)
                    stop.set()

            thread = threading.Thread(target=broker, daemon=True)
            thread.start()
            with self.assertRaises(ssl.SSLError):
                wire.connect(dict(cfg, fingerprint="0" * 64), prefix)
            data = snapshot()
            del data["profiles"]["1"]
            with patch.object(integrations, "snapshot", return_value=data), patch.object(integrations, "operate") as op:
                try:
                    mqtt.session(stop, self.root, self.root, cfg)
                finally:
                    thread.join(10)
                    if errors:
                        raise errors[0]
                self.assertFalse(thread.is_alive())
                op.assert_called_once_with("mqtt", "priority",
                    dict(id="primary", rail="wgclt1", role="backup", seconds=300), self.root, self.root)
