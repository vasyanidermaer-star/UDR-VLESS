"""Run in CI with Mosquitto bound only to an ephemeral loopback port."""
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vless import integrations, mqtt, mqttwire
from test_mqtt import settings, snapshot


def run(root):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    cert, key = root / "broker.pem", root / "broker.key"
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    cfg = settings(port=port, fingerprint=pin)
    mqtt.configure(cfg, root)
    password = root / "users"
    password.write_text(f"{cfg['username']}:{cfg['password']}\n")
    password.chmod(0o600)
    subprocess.run(["mosquitto_passwd", "-U", str(password)], check=True)
    conf = root / "mosquitto.conf"
    conf.write_text(f"listener {port} 127.0.0.1\ncertfile {cert}\nkeyfile {key}\n"
                    f"password_file {password}\nallow_anonymous false\npersistence false\n")
    daemon = subprocess.Popen(["mosquitto", "-c", str(conf)])
    stop = threading.Event()
    client = None
    try:
        for _ in range(100):
            if daemon.poll() is not None:
                raise RuntimeError("Broker failed")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.2):
                    break
            except OSError:
                time.sleep(.05)
        args = ["-h", "127.0.0.1", "-p", str(port), "--cafile", str(cert),
                "-u", cfg["username"], "-P", cfg["password"]]
        topic, discovery = mqtt.topics(cfg["node"])

        def publish(value, *extra):
            subprocess.run(["mosquitto_pub", *args, "-t", topic + "/cmd/1/wgclt2/priority",
                            "-m", value, *extra], check=True, timeout=5)

        def get(target):
            return subprocess.check_output(["mosquitto_sub", *args, "-t", target,
                                            "-C", "1", "-W", "8"], timeout=10).strip()

        publish("main", "-r")
        with patch.object(integrations, "snapshot", return_value=snapshot()), \
                patch.object(integrations, "operate") as op:
            client = threading.Thread(target=mqtt.session, args=(stop, root, root, cfg), daemon=True)
            client.start()
            assert get(topic + "/availability") == b"online"
            doc = json.loads(get(discovery))
            assert doc["components"]["p1_priority"]["command_topic"] == topic + "/cmd/1/wgclt2/priority"
            assert "reboot" not in doc["components"]
            for key, platform in (("health", "sensor"), ("issues", "sensor"),
                                  ("pprimary_kill_switch", "binary_sensor"), ("p1_kill_switch", "binary_sensor")):
                assert doc["components"][key]["platform"] == platform
                assert doc["components"][key]["value_template"] == "{{ value_json." + key + " }}"
            op.assert_not_called()
            publish("backup")
            for _ in range(50):
                if op.called:
                    break
                time.sleep(.05)
            op.assert_called_once_with("mqtt", "priority",
                dict(id="1", rail="wgclt2", role="backup", seconds=300), root, root)
            stop.set()
            client.join(timeout=8)
            assert not client.is_alive()
            assert get(topic + "/availability") == b"offline"

            # New connection with one profile gone and control disabled.
            # Assert both real, acknowledged publications AND what the broker retained.
            assert (root / mqtt.INVENTORY).is_file()
            cfg = dict(cfg, control=False)
            mqtt.configure(cfg, root)
            changed = snapshot()
            del changed["profiles"]["1"]
            changed["profiles"]["primary"]["channels"].pop("backup")
            current = mqtt.message(cfg, changed)[0]
            stop = threading.Event()
            with patch.object(integrations, "snapshot", return_value=changed), \
                    patch.object(mqttwire, "publish_config", wraps=mqttwire.publish_config) as send:
                client = threading.Thread(target=mqtt.session, args=(stop, root, root, cfg), daemon=True)
                client.start()
                for _ in range(80):
                    if mqtt.public(root, root)["state"] == "online" and send.call_count == 2:
                        if get(topic + "/availability") == b"online":
                            break
                    time.sleep(.05)
                else:
                    raise RuntimeError("No second discovery")
                removal = json.loads(send.call_args_list[0].args[2])["components"]
                assert removal["p1_priority"] == {"platform": "select"}
                assert removal["pprimary_backup_restart"] == {"platform": "button"}
                assert removal["pprimary_backup_latency"] == {"platform": "sensor"}
                assert json.loads(get(discovery)) == current
                assert not any("command_topic" in row for row in current["components"].values())
                mqtt.configure(None, root)
                client.join(timeout=8)
                assert not client.is_alive()
                assert get(topic + "/availability") == b"offline"
                assert not (root / mqtt.INVENTORY).exists()
                assert send.call_count == 3 and send.call_args.args[2] == b""
                op.assert_called_once()
            print("Mosquitto TLS discovery, PUBACK, replay rejection, control, restart, removal and offline state passed")
    finally:
        stop.set()
        if client:
            client.join(timeout=3)
        daemon.terminate()
        daemon.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=os.environ.get("MQTT_TEST_ROOT")) as work:
        run(Path(work))
