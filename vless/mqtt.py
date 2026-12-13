"""Opt-in Home Assistant MQTT discovery, telemetry and guarded channel controls."""
import fcntl
import hashlib
import ipaddress
import json
import re
import ssl
import subprocess
import time

from . import config, dnswire, integrations, mqttwire

FILE = "mqtt.json"
STATUS = "mqtt-status.json"
INVENTORY = "mqtt-components.json"
KEYS = {"address", "port", "node", "tls", "hostname", "fingerprint", "username", "password",
        "control", "reboot"}
PRIVATE = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12", "127.0.0.0/8"))
DEFAULTS = dict(address="", port=8883, node="udrvless", tls=True, hostname="", fingerprint="",
                username="", password="", control=False, reboot=False)


def validate(cfg):
    if (not isinstance(cfg, dict) or set(cfg) != KEYS
            or any(type(cfg[k]) is not type(v) for k, v in DEFAULTS.items())):
        raise ValueError("Проверьте поля настройки MQTT.")
    cfg = dict(cfg)
    try:
        address = ipaddress.IPv4Address(cfg["address"])
    except ValueError:
        raise ValueError("Укажите IPv4 брокера MQTT.") from None
    private = any(address in net for net in PRIVATE)
    if not private and (not address.is_global or address.is_multicast):
        raise ValueError("Укажите индивидуальный адрес брокера MQTT.")
    config.integer(cfg["port"], 1, 65535, "Порт MQTT")
    if not re.fullmatch(r"[a-z][a-z0-9]{2,22}", cfg["node"]):
        raise ValueError("ID устройства MQTT должен начинаться с буквы, 3–23 знака a–z и 0–9.")
    if cfg["hostname"]:
        cfg["hostname"] = dnswire.hostname(cfg["hostname"])
    pin = cfg["fingerprint"].replace(":", "").lower()
    if cfg["fingerprint"] and not re.fullmatch("[a-f0-9]{64}", pin):
        raise ValueError("Проверьте SHA-256 отпечаток сертификата брокера.")
    cfg["fingerprint"] = pin
    for value in (cfg["username"], cfg["password"]):
        if len(value) > 256 or any(not c.isprintable() for c in value):
            raise ValueError("Проверьте длину и формат учётных данных MQTT.")
    if bool(cfg["username"]) != bool(cfg["password"]):
        raise ValueError("Укажите имя и пароль MQTT вместе.")
    if not cfg["tls"] and (not private or cfg["hostname"] or pin or cfg["username"] or cfg["control"]):
        raise ValueError("Без TLS допускается только анонимная телеметрия в локальной сети.")
    if (cfg["control"] and not cfg["username"]) or (cfg["reboot"] and not cfg["control"]):
        raise ValueError("Для управления MQTT нужны TLS и учётная запись. Для перезагрузки включите управление.")
    return cfg


def settings(directory=config.BASE):
    path = directory / FILE
    # An administrator may disable MQTT while the listener checks settings.
    # Treat disappearance as an orderly shutdown so retained discovery is cleared.
    try:
        fields = config.read(path)
    except FileNotFoundError:
        return None
    return validate(fields)


def configure(fields, directory=config.BASE):
    cfg = validate(fields) if fields is not None else None
    with (directory / ".config.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if cfg is None:
            (directory / FILE).unlink(missing_ok=True)
        else:
            config.save(directory / FILE, cfg)


def _revision(directory):
    try:
        info = (directory / FILE).stat()
        return [info.st_ino, info.st_mtime_ns]
    except FileNotFoundError:
        return None


def public(directory=config.BASE, runtime=config.RUN):
    revision = _revision(directory)
    cfg = settings(directory)
    try:
        status = config.read(runtime / STATUS, {}) if cfg else {}
    except (OSError, ValueError):
        status = {}
    result = {k: v for k, v in (cfg or DEFAULTS).items() if k != "password"}
    fresh = (isinstance(status, dict) and revision is not None and revision == status.get("revision")
             and status.get("node") == result["node"] and type(status.get("when")) is int
             and 0 <= time.time() - status["when"] <= 45)
    state = status.get("state") if fresh else None
    return {"enabled": bool(cfg), "settings": result,
            "state": state if state in ("online", "tls", "unavailable") else "pending" if cfg else "disabled"}


def topics(node):
    return "udrvless/" + node, "homeassistant/device/" + node + "/config"


def encode(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False).encode("ascii")


def message(cfg, snapshot):
    """Use one device discovery document and one small flat state payload."""
    node = cfg["node"]
    topic, _ = topics(node)
    components, values, commands = {}, {}, {}

    def add(key, name, platform, value=None, **extra):
        spec = dict(platform=platform, name=name, unique_id=node + "_" + key, **extra)
        if platform != "button":
            spec["value_template"] = "{{ value_json." + key + " }}"
            values[key] = value
        components[key] = spec

    def sensor(key, label, value, unit, factor=1):
        scaled = round(factor * value, 2) if value is not None else None
        add(key, label, "sensor", scaled, unit_of_measurement=unit, state_class="measurement")

    health = snapshot.get("health", {})
    add("health", "Status", "sensor", health.get("status", "unknown"))
    add("issues", "Issues", "sensor", health.get("issues"), state_class="measurement")
    host = snapshot["host"]
    for key, label, unit, scale in (("cpu_ratio", "CPU", "%", 100), ("temperature_c", "Temperature", "°C", 1),
                                    ("memory_used_bytes", "Memory used", "MiB", 1 / 2**20),
                                    ("disk_free_bytes", "Disk free", "GiB", 1 / 2**30),
                                    ("uptime_seconds", "Uptime", "s", 1)):
        sensor(key, label, host.get(key), unit, scale)
    for slot, profile in snapshot["profiles"].items():
        if not profile["enabled"] or not profile["rail"]:
            continue
        rail = profile["rail"]
        prefix = "p" + slot + "_"
        cmd = f"{topic}/cmd/{slot}/{rail}/"
        selected = "wan" if profile.get("emergency_wan") else profile["active"]
        ready = profile.get("ready", True)
        protected = profile.get("kill_switch") if ready else None
        add(prefix + "kill_switch", rail + " Kill Switch", "binary_sensor",
            "ON" if protected is True else "OFF" if protected is False else None)
        add(prefix + "active", rail + " active", "sensor", (selected or "none") if ready else "unknown")
        add(prefix + "up", rail + " online", "binary_sensor", ("ON" if profile["active"] else "OFF") if ready else None,
            device_class="connectivity")
        selectable = cfg["control"] and len(profile["channels"]) > 1
        if selectable:
            manual = profile["temporary_priority"] or {}
            choice = manual.get("role", "auto") + ("_until_failure" if manual.get("until_failure") else "")
            held = [role + "_until_failure" for role in profile["channels"]]
            add(prefix + "priority", rail + " priority (5 min or until failure)", "select", choice,
                options=["auto", *profile["channels"], *held], command_topic=cmd + "priority", retain=False)
            for role in profile["channels"]:
                commands[cmd + "priority", role + "_until_failure"] = ("priority",
                    dict(id=slot, rail=rail, role=role, seconds=0, until_failure=True))
            for role in (*profile["channels"], "auto"):
                commands[cmd + "priority", role] = ("priority", dict(id=slot, rail=rail, role=role,
                                                                      seconds=0 if role == "auto" else 300))
        for role, row in profile["channels"].items():
            key, label = prefix + role + "_", rail + " " + role + " "
            add(key + "up", label + "online", "binary_sensor", ("ON" if row["up"] else "OFF") if ready else None,
                device_class="connectivity")
            sensor(key + "latency", label + "HTTPS", row.get("latency_seconds"), "ms", 1000)
            sensor(key + "loss", label + "failed probes", row.get("probe_loss_ratio"), "%", 100)
            for direction in ("rx", "tx"):
                sensor(key + direction, label + direction.upper(), row.get(direction + "_bps"), "bit/s")
            if selectable:
                command = cmd + "restart/" + role
                add(key + "restart", label + "restart", "button", command_topic=command,
                    device_class="restart", payload_press="RESTART", retain=False)
                commands[command, "RESTART"] = ("restart", dict(id=slot, rail=rail, role=role))
    if cfg["reboot"]:
        command = topic + "/cmd/reboot"
        add("reboot", "Reboot UDR", "button", command_topic=command, device_class="restart",
            payload_press="REBOOT_UDR", enabled_by_default=False, retain=False)
        commands[command, "REBOOT_UDR"] = ("reboot", {})
    discovery = dict(device={"identifiers": [node], "name": "UDR-VLESS " + node},
                     origin={"name": "UDR-VLESS"}, components=components,
                     state_topic=topic + "/state", availability_topic=topic + "/availability")
    return discovery, values, commands


def _binding(cfg):
    """Identify a discovery target independently of credentials and permissions."""
    return hashlib.sha256(encode([cfg["address"], cfg["port"], cfg["node"]])).hexdigest()


class Discovery:
    """Retire removed entities across reconnects without republishing secrets."""
    def __init__(self, directory, cfg):
        self.path = directory / INVENTORY
        self.topic = topics(cfg["node"])[1]
        self.binding = _binding(cfg)
        self.identifier = 1  # 1 was used by SUBSCRIBE
        try:
            saved = config.read(self.path, {})
        except (ValueError, RecursionError):
            saved = {}
        old = saved.get("components") if isinstance(saved, dict) and saved.get("binding") == self.binding else {}
        self.known = old if isinstance(old, dict) and len(old) <= 512 and all(
            re.fullmatch(r"[a-z][a-z0-9_]{0,39}", key)
            and platform in ("sensor", "binary_sensor", "select", "button")
            for key, platform in old.items()) else {}

    def _save(self, inventory):
        if self.known != inventory:
            config.save(self.path, dict(binding=self.binding, components=inventory))
            self.known = inventory

    def _send(self, sock, payload):
        self.identifier = self.identifier % 65535 + 1
        return mqttwire.publish_config(sock, self.topic, payload, self.identifier)

    def update(self, sock, discovery):
        components = discovery["components"]
        current = {key: spec["platform"] for key, spec in components.items()}
        removed = {key: {"platform": platform} for key, platform in self.known.items() if key not in current}
        # A crash or missing PUBACK must leave enough information to retry
        # retirement, including entities that might have just been published.
        self._save({**self.known, **current})
        pong = False
        if removed:
            retirement = dict(discovery, components={**components, **removed})
            pong = self._send(sock, encode(retirement))
        if self._send(sock, encode(discovery)):
            pong = True
        self._save(current)
        return pong

    def clear(self, sock):
        self._send(sock, b"")
        self.path.unlink(missing_ok=True)
        self.known = {}


def handle(action, fields, directory, runtime):
    if action != "reboot":
        return integrations.operate("mqtt", action, fields, directory, runtime)
    # This permission can only be granted in the SSH CLI.
    if not (settings(directory) or {}).get("reboot"):
        raise ValueError("Перезагрузка через MQTT запрещена.")
    from . import reboot
    return reboot.schedule("mqtt", directory)


def _status(directory, runtime, cfg, state):
    revision = _revision(directory)
    if revision is not None and cfg and config.read(directory / FILE, {}) == cfg:
        config.save(runtime / STATUS, dict(node=cfg["node"], revision=revision, state=state, when=int(time.time())))


def session(stop, directory, runtime, cfg):
    topic, _ = topics(cfg["node"])
    registry = Discovery(directory, cfg)
    commands, previous = {}, {}
    next_update = next_command = 0
    ping = time.monotonic() + 20
    waiting = False
    with mqttwire.connect(cfg, topic) as sock:
        while not stop.is_set() and settings(directory) == cfg:
            now = time.monotonic()
            if now >= next_update:
                data = integrations.snapshot(directory, runtime)
                discovery, values, commands = message(cfg, data)
                if previous != discovery:
                    if registry.update(sock, discovery):
                        waiting = False
                    if stop.is_set() or settings(directory) != cfg:
                        break
                    previous = discovery
                mqttwire.publish(sock, topic + "/state", encode(values))
                mqttwire.publish(sock, topic + "/availability", b"online", True)
                _status(directory, runtime, cfg, "online")
                next_update = now + 15
            if now >= ping:
                if waiting:
                    raise TimeoutError("MQTT ping")
                sock.sendall(mqttwire.packet(0xC0))
                ping, waiting = now + 20, True
            incoming = mqttwire.poll(sock, 1)
            if incoming == "pong":
                waiting = False
            elif (cfg["control"] and incoming in commands and time.monotonic() >= next_command
                  and not stop.is_set() and settings(directory) == cfg):
                next_command = time.monotonic() + 5
                action, fields = commands[incoming]
                try:
                    handle(action, fields, directory, runtime)
                    outcome = b"accepted"
                except (ValueError, OSError, subprocess.SubprocessError):
                    outcome = b"rejected"
                mqttwire.publish(sock, topic + "/result", outcome)
                next_update = time.monotonic() + 6
        mqttwire.publish(sock, topic + "/availability", b"offline", True)
        if not stop.is_set():
            target = settings(directory)
            if target is None or _binding(target) != registry.binding:
                registry.clear(sock)
        sock.sendall(mqttwire.packet(0xE0))
        if stop.is_set():
            _status(directory, runtime, cfg, "pending")


def run(stop, directory, runtime):
    delay = 5
    while not stop.is_set():
        cfg = {}
        try:
            cfg = settings(directory)
            if cfg is None:
                stop.wait(5)
                delay = 5
                continue
            session(stop, directory, runtime, cfg)
            delay = 5
        except (OSError, ValueError, TypeError, RecursionError, KeyError) as exc:
            try:
                _status(directory, runtime, cfg, "tls" if isinstance(exc, ssl.SSLError) else "unavailable")
            except (OSError, ValueError, RecursionError):
                pass
            # Reconfiguration and shutdown should interrupt the backoff.
            for _ in range(delay):
                if stop.wait(1):
                    return
                try:
                    if settings(directory) != cfg:
                        break
                except (OSError, ValueError, RecursionError):
                    break
            delay = min(300, delay * 2)
