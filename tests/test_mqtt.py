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

from vless import chain, config, integrations, mqtt, mqttwire as wire, profiles


def settings(**overrides):
    cfg = dict(mqtt.DEFAULTS, address="127.0.0.1", username="mqtt-user",
               password="synthetic-only", control=True)
    return dict(cfg, **overrides)


def snapshot():
    channel = dict(up=True, latency_seconds=.126, probe_loss_ratio=.05, rx_bps=1200, tx_bps=800)
    profile = dict(rail="wgclt1", enabled=True, active="backup", ready=True, kill_switch=True, temporary_priority=None,
                   channels={"main": channel, "backup": channel})
    return dict(profiles={"primary": profile, "1": dict(profile, rail="wgclt2")}, host={"cpu_ratio": .485},
                health=dict(status="ok", issues=0))


class MqttTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_prefix_interval_dns_and_legacy_settings(self):
        first=settings()
        legacy={key:first[key] for key in mqtt.LEGACY}
        mqtt.configure(legacy,self.root)
        self.assertEqual(mqtt.public(self.root,self.root)["settings"]["interval"],15)
        self.assertEqual(mqtt._binding(first), mqtt._binding(legacy))
        cfg=settings(prefix="home/lab",interval=600,address="mqtt.lan")
        mqtt.configure(cfg,self.root)
        self.assertEqual(mqtt.Discovery(self.root,cfg).topic,"home/lab/device/udrvless/config")
        self.assertNotEqual(mqtt._binding(first),mqtt._binding(dict(first,prefix="home/lab")))
        for invalid in (dict(prefix="home/#"),dict(prefix="/bad"),dict(prefix="home//lab"),
                        dict(interval=9),dict(interval=True),dict(interval=601),dict(address="example.net",tls=False)):
            with self.assertRaises(ValueError):
                mqtt.validate(dict(cfg,**invalid))
        with patch("vless.routecheck.resolve",return_value=["192.168.10.5"]) as resolve:
            self.assertEqual(mqtt.resolve(cfg),"192.168.10.5")
            resolve.return_value=["169.254.169.254"]
            with self.assertRaises(ValueError):
                mqtt.resolve(cfg)

    def test_anonymous_dns_telemetry_rechecks_every_answer_on_reconnect(self):
        from vless import app_restore
        fields = settings(address="mqtt.lan", username="", password="", control=False, tls=False, port=1883)
        with patch("vless.routecheck.resolve", return_value=["10.0.0.5"]) as resolve:
            mqtt.configure(fields, self.root)
            self.assertEqual(mqtt.resolve(mqtt.settings(self.root)), "10.0.0.5")
            with self.assertRaisesRegex(ValueError, "MQTT"):
                app_restore.compatible(self.root, "1.6.0-rc.73")
            for bad in ([], ["8.8.8.8"], ["10.0.0.5", "1.1.1.1"], ["127.0.0.1"], ["169.254.169.254"]):
                resolve.return_value = bad
                with patch("socket.create_connection") as connect, self.assertRaises(ValueError):
                    wire.connect(fields, "test")
                connect.assert_not_called()
                with self.assertRaises(ValueError):
                    mqtt.configure(fields, self.root)
        for change in (dict(control=True), dict(password="secret", username="mqtt-user"), dict(reboot=True)):
            with self.assertRaises(ValueError):
                mqtt.validate(dict(fields, **change))

    def test_empty_password_is_confined_to_original_tls_broker_and_username(self):
        original = settings(address="mqtt.lan", hostname="broker.example", fingerprint="ab"*32)
        request = dict(original, password="", interval=70)
        with self.assertRaises(ValueError):
            mqtt.configure(request, self.root, from_panel=True)
        mqtt.configure(original, self.root)
        for change in (dict(address="other.lan"), dict(port=8884), dict(fingerprint=""),
                       dict(hostname="example.com"), dict(username="reader"), dict(tls=False), dict(password=None)):
            with self.assertRaises(ValueError):
                mqtt.configure(dict(request, **change), self.root, from_panel=True)
            self.assertEqual(mqtt.settings(self.root), original)
        with self.assertRaises(ValueError):
            mqtt.configure(request, self.root)
        mqtt.configure(request, self.root, from_panel=True)
        self.assertEqual(mqtt.settings(self.root), dict(original, interval=70))
        self.assertNotIn(original["password"], str(mqtt.public(self.root, self.root)))
        mqtt.configure(dict(request, username="", control=False), self.root, from_panel=True)
        self.assertEqual(mqtt.settings(self.root)["password"], "")

    def test_downgrade_requires_legacy_broker_and_preserves_ordinary_ipv4(self):
        from vless import app_restore
        previous = "1.6.0-rc.72"
        for values in (dict(address="mqtt.lan"), dict(interval=25), dict(prefix="test/custom")):
            mqtt.configure(settings(**values), self.root)
            with self.assertRaisesRegex(ValueError, "MQTT"):
                app_restore.compatible(self.root, previous)
        named = settings(address="mqtt.lan")
        config.save(self.root / mqtt.FILE, {k: named[k] for k in mqtt.LEGACY})
        with self.assertRaisesRegex(ValueError, "MQTT"):
            app_restore.compatible(self.root, previous)
        mqtt.configure(settings(), self.root)
        self.assertEqual(set(config.read(self.root / mqtt.FILE)), mqtt.LEGACY)
        self.assertEqual(mqtt.settings(self.root), settings())
        app_restore.compatible(self.root, previous)
        mqtt._status(self.root, self.root, mqtt.settings(self.root), "online")
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "online")
        mqtt.configure(settings(interval=30), self.root)
        mqtt._status(self.root, self.root, settings(), "online")
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "pending")
        mqtt._status(self.root, self.root, settings(interval=30), "online")
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "online")

    def test_broker_status_is_bound_to_the_configuration_revision(self):
        old = settings()
        mqtt.configure(old, self.root)
        mqtt._status(self.root, self.root, old, "online")
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "online")
        replacement = dict(old, address="127.0.0.2")
        mqtt.configure(replacement, self.root)
        mqtt._status(self.root, self.root, old, "online")
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "pending")
        mqtt._status(self.root, self.root, replacement, "tls")
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "tls")
        self.assertNotIn(replacement["password"], (self.root / mqtt.STATUS).read_text())
        config.save(self.root / mqtt.STATUS, [])
        self.assertEqual(mqtt.public(self.root, self.root)["state"], "pending")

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

    def test_maximum_channel_count_fits_shared_topic_and_unchanged_packet_limit(self):
        sample = snapshot()
        profile = sample["profiles"]["primary"]
        profile["channels"] = {role: profile["channels"]["main"] for role in chain.ROLES}
        sample["profiles"] = {slot: dict(profile, rail="wgclt" + str(1000000000 + index))
                              for index, slot in enumerate(["primary", *profiles.IDS])}
        cfg = settings(node="a" * 23, reboot=True)
        discovery, values, commands = mqtt.message(cfg, sample)
        topic, config_topic = mqtt.topics(cfg["node"])
        self.assertEqual(len(discovery["components"]), 476)
        self.assertEqual(len(values), 403)
        self.assertEqual(len(commands), 226)
        self.assertEqual(discovery["state_topic"], topic + "/state")
        self.assertTrue(all("state_topic" not in spec for spec in discovery["components"].values()))
        data = wire.field(config_topic) + b"\x00\x02" + mqtt.encode(discovery)
        self.assertLess(len(data), 128 * 1024)
        self.assertEqual(wire.packet(0x33, data)[0], 0x33)

    def test_discovery_reconnect_after_removal_and_lost_ack(self):
        cfg = settings(reboot=True)
        all_channels = mqtt.message(cfg, snapshot())[0]
        limited = settings(control=False, password="changed-value")
        sample = snapshot()
        del sample["profiles"]["1"]
        sample["profiles"]["primary"]["channels"].pop("backup")
        current = mqtt.message(limited, sample)[0]
        inventory = self.root / mqtt.INVENTORY
        with patch.object(wire, "publish_config", return_value=False) as send:
            mqtt.Discovery(self.root, cfg).update(None, all_channels)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(inventory.stat().st_mode & 0o777, 0o600)
            initial = inventory.read_bytes()
            for field in ("address", "username", "password"):
                self.assertNotIn(cfg[field].encode(), initial)
            self.assertNotIn(b"wgclt", initial)
            self.assertFalse(mqtt.Discovery(self.root, dict(cfg, node="other")).known)
            self.assertFalse(mqtt.Discovery(self.root, dict(cfg, port=1884)).known)
            send.reset_mock()
            send.side_effect = [True, ConnectionError("lost PUBACK")]
            with self.assertRaises(ConnectionError):
                mqtt.Discovery(self.root, limited).update(None, current)
            self.assertEqual(inventory.read_bytes(), initial)
            send.reset_mock()
            send.side_effect = [True, False]
            self.assertTrue(mqtt.Discovery(self.root, limited).update(None, current))
            self.assertEqual(send.call_count, 2)
            remove, clean = (json.loads(call.args[2]) for call in send.call_args_list)
            for key, platform in (("p1_up", "binary_sensor"), ("reboot", "button"), ("pprimary_priority", "select"),
                                  ("pprimary_backup_latency", "sensor"), ("pprimary_backup_restart", "button")):
                self.assertEqual(remove["components"][key], {"platform": platform})
                self.assertNotIn(key, clean["components"])
            self.assertEqual(clean, current)
            self.assertEqual(remove["components"]["pprimary_up"], current["components"]["pprimary_up"])
            self.assertEqual(mqtt.Discovery(self.root, limited).known.keys(), current["components"].keys())
            send.reset_mock()
            send.side_effect = None
            registry = mqtt.Discovery(self.root, limited)
            registry.update(None, current)
            self.assertEqual(send.call_count, 1)
            self.assertEqual(json.loads(send.call_args.args[2]), current)
            send.side_effect = ConnectionError("missing PUBACK")
            with self.assertRaises(ConnectionError):
                registry.clear(None)
            self.assertTrue(inventory.exists())
            send.side_effect = None
            registry.clear(None)
            self.assertFalse(inventory.exists())

    def test_discovery_first_ack_lost_and_invalid_catalog(self):
        inventory = self.root / mqtt.INVENTORY
        cfg = settings()
        for bad in (b"{", b"[]", b'{"binding":null}'):
            inventory.write_bytes(bad)
            self.assertFalse(mqtt.Discovery(self.root, cfg).known)
        config.save(inventory, {"binding": mqtt._binding(cfg), "components": {"foreign/name": "sensor"}})
        self.assertFalse(mqtt.Discovery(self.root, cfg).known)
        discovery = mqtt.message(cfg, snapshot())[0]
        with patch.object(wire, "publish_config", side_effect=ConnectionError("missing PUBACK")):
            with self.assertRaises(ConnectionError):
                mqtt.Discovery(self.root, cfg).update(None, discovery)
        self.assertEqual(mqtt.Discovery(self.root, cfg).known.keys(), discovery["components"].keys())

    def test_discovery_ack_is_bound_to_packet_and_discards_old_commands(self):
        left, right = socket.socketpair()
        with left, right:
            right.sendall(wire.packet(0x30, wire.field("stale") + b"restart") +
                          wire.packet(0x31, wire.field("stale") + b"backup") + wire.packet(0xD0) +
                          wire.packet(0x40, b"\x01\x05"))
            self.assertTrue(wire.publish_config(left, "topic", b"payload", 261))
            self.assertEqual(wire.receive(right), (0x33, wire.field("topic") + b"\x01\x05payload"))
            for code, tag in ((0x40, b"\x01\x06"), (0x40, b"\x01"), (0x90, b"\x01\x05")):
                right.sendall(wire.packet(code, tag))
                with self.assertRaises(ConnectionError):
                    wire.publish_config(left, "topic", b"data", 261)
                wire.receive(right)

    def test_stale_guard_and_channel_do_not_imply_a_working_connection(self):
        sample = snapshot()
        sample["health"] = {"status": "unknown", "issues": None}
        sample["profiles"]["primary"].update(ready=False)
        sample["profiles"]["1"].update(kill_switch=False)
        discovery, values, commands = mqtt.message(settings(control=False), sample)
        self.assertEqual(values["health"], "unknown")
        self.assertIsNone(values["issues"])
        self.assertEqual(values["pprimary_active"], "unknown")
        for key in ("pprimary_kill_switch", "pprimary_up", "pprimary_main_up"):
            self.assertIsNone(values[key])
            self.assertEqual(discovery["components"][key]["platform"], "binary_sensor")
        self.assertEqual(values["p1_kill_switch"], "OFF")
        self.assertFalse(commands)

    def test_discovery_no_keys_or_unknown_actions(self):
        discovery, values, commands = mqtt.message(settings(), snapshot())
        self.assertEqual(values["cpu_ratio"], 48.5)
        self.assertEqual(values["pprimary_kill_switch"], "ON")
        self.assertEqual(values["health"], "ok")
        self.assertEqual(values["issues"], 0)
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

    def test_concurrent_disable_at_settings_read_is_an_orderly_stop(self):
        mqtt.configure(settings(), self.root)
        read = config.read

        def disable(path):
            mqtt.configure(None, self.root)
            return read(path)

        with patch.object(config, "read", side_effect=disable):
            self.assertIsNone(mqtt.settings(self.root))
        with patch.object(config, "read", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                mqtt.settings(self.root)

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
            cfg = settings(port=listener.getsockname()[1], fingerprint=fingerprint, hostname="mqtt.example",
                           prefix="my/home",interval=10)
            discovery = mqtt.topics(cfg["node"],cfg["prefix"])[1]
            mqtt.configure(cfg, self.root)

            def broker():
                try:
                    for case in range(3):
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
                                if case == 1:
                                    self.assertTrue(connect.startswith(b"\x00\x04MQTT\x04\xc2"))
                                    self.assertIn(b"uvtest",connect)
                                    self.assertNotIn(cfg["node"].encode(),connect)
                                    self.assertNotIn(b"/availability",connect)
                                    tls.sendall(wire.packet(0x20,b"\x00\x00"))
                                    self.assertEqual(wire.receive(tls),(0xe0,b""))
                                    continue
                                self.assertTrue(connect.startswith(b"\x00\x04MQTT\x04\xe6"))
                                self.assertIn(wire.field(prefix + "/availability") + wire.field("offline"), connect)
                                self.assertTrue(connect.endswith(wire.field(cfg["password"])))
                                tls.sendall(wire.packet(0x20, b"\x00\x00"))
                                self.assertEqual(wire.receive(tls),
                                                 (0x82, b"\x00\x01" + wire.field(prefix + "/cmd/#") + b"\x00"))
                                tls.sendall(wire.packet(0x90, b"\x00\x01\x00"))
                                kind, body = wire.receive(tls, limit=wire.MAX_OUTPUT)
                                self.assertEqual(kind, 0x33)
                                self.assertTrue(body.startswith(wire.field(discovery) + b"\x00\x02"))
                                tls.sendall(wire.packet(0x40, b"\x00\x02"))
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
                                self.assertEqual(wire.receive(tls), (0x33, wire.field(discovery) + b"\x00\x03"))
                                tls.sendall(wire.packet(0x40, b"\x00\x03"))
                                self.assertEqual(wire.receive(tls), (0xe0, b""))
                except Exception as exc:
                    errors.append(exc)
                    stop.set()

            thread = threading.Thread(target=broker, daemon=True)
            thread.start()
            with self.assertRaises(ssl.SSLError):
                wire.connect(dict(cfg, fingerprint="0" * 64), prefix)
            self.assertEqual(mqtt.test(cfg),dict(ok=True,tls=True))
            self.assertFalse((self.root/mqtt.STATUS).exists())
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
