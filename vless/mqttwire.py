"""Small MQTT 3.1.1 clean-session client. QoS 1 discovery, QoS 0 telemetry and commands."""
import hashlib
import hmac
import secrets
import select
import socket
import ssl
import struct
import time

MAX_INPUT = 4096
MAX_OUTPUT = 128 * 1024


def field(value):
    data = value.encode("utf-8") if isinstance(value, str) else value
    if len(data) > 65535:
        raise ValueError("Поле MQTT слишком длинное.")
    return struct.pack("!H", len(data)) + data


def packet(header, data=b""):
    size = len(data)
    if size > MAX_OUTPUT:
        raise ValueError("Пакет MQTT слишком большой.")
    frame = bytearray([header])
    while True:
        digit, size = size % 128, size // 128
        frame.append(digit | (128 if size else 0))
        if not size:
            return bytes(frame) + data


def receive(sock, *, limit=MAX_INPUT, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 5

    def read(count):
        data = bytearray()
        while len(data) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("MQTT")
            sock.settimeout(remaining)
            part = sock.recv(count - len(data))
            if not part:
                raise ConnectionError("MQTT EOF")
            data.extend(part)
        return bytes(data)

    try:
        header = read(1)[0]
        size = 0
        for offset in range(4):
            digit = read(1)[0]
            size += (digit & 127) << (7 * offset)
            if size > limit:
                raise ValueError("Пакет брокера слишком большой.")
            if digit < 128:
                if offset and digit == 0:
                    break
                return header, read(size)
        raise ValueError("Неверная длина пакета MQTT.")
    finally:
        sock.settimeout(5)


def connect(cfg, topic, *, probe=False):
    from . import mqtt
    address = mqtt.resolve(cfg)
    sock = socket.create_connection((address, cfg["port"]), timeout=5)
    try:
        if cfg["tls"]:
            pin = cfg["fingerprint"]
            if pin:
                # Private broker PKI. The explicitly pinned leaf replaces CA validation.
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            else:
                context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            sock = context.wrap_socket(sock, server_hostname=cfg["hostname"] or cfg["address"])
            if pin and not hmac.compare_digest(hashlib.sha256(sock.getpeercert(binary_form=True)).hexdigest(), pin):
                raise ssl.SSLError("MQTT fingerprint")
        # Retained offline will, clean session, 45-second keepalive.
        flags = 0x02 if probe else 0x26
        payload = (field("uvtest" + secrets.token_hex(8)) if probe else
                   field(cfg["node"]) + field(topic + "/availability") + field("offline"))
        if cfg["username"]:
            flags |= 0xC0
            payload += field(cfg["username"]) + field(cfg["password"])
        sock.sendall(packet(0x10, field("MQTT") + bytes((4, flags, 0, 45)) + payload))
        if receive(sock) != (0x20, b"\x00\x00"):
            raise ConnectionError("MQTT CONNACK")
        if cfg["control"] and not probe:
            sock.sendall(packet(0x82, b"\x00\x01" + field(topic + "/cmd/#") + b"\x00"))
            # A broker can send matching messages before SUBACK. Never act on those.
            for _ in range(8):
                kind, data = receive(sock)
                if kind == 0x90 and data == b"\x00\x01\x00":
                    break
                if kind not in (0x30, 0x31):
                    raise ConnectionError("MQTT SUBACK")
            else:
                raise ConnectionError("MQTT SUBACK")
        return sock
    except BaseException:
        sock.close()
        raise


def publish(sock, topic, payload, retain=False):
    sock.sendall(packet(0x31 if retain else 0x30, field(topic) + payload))


def publish_config(sock, topic, payload, identifier):
    """One retained QoS 1 discovery update at a time, on a clean session."""
    tag = struct.pack("!H", identifier)
    sock.sendall(packet(0x33, field(topic) + tag + payload))
    pong = False
    deadline = time.monotonic() + 5
    while True:
        kind, data = receive(sock, deadline=deadline)
        if kind == 0x40 and data == tag:
            return pong
        if kind == 0xD0 and not data:
            pong = True
        elif kind not in (0x30, 0x31):
            raise ConnectionError("MQTT PUBACK")
        # A command received while the advertised controls are changing
        # could refer to a removed channel. Never replay it after the update.


def poll(sock, timeout):
    if not (isinstance(sock, ssl.SSLSocket) and sock.pending()) and not select.select([sock], [], [], timeout)[0]:
        return None
    kind, body = receive(sock)
    if kind == 0xD0 and not body:
        return "pong"
    if kind == 0x31:
        return None  # retained delivery from an old session
    if kind != 0x30 or len(body) < 3:
        raise ValueError("Неожиданный пакет MQTT.")
    size = int.from_bytes(body[:2], "big")
    if not 0 < size <= min(160, len(body) - 2) or len(body) - size - 2 > 32:
        raise ValueError("Неверная команда MQTT.")
    topic = body[2:2 + size].decode("ascii")
    payload = body[2 + size:].decode("ascii")
    if any(c in topic for c in "#+\x00"):
        raise ValueError("Недопустимый топик MQTT.")
    return topic, payload
