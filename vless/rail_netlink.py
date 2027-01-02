"""Read only the WireGuard peer metadata needed by the wizard when wg is absent.

See linux/{genetlink,wireguard}.h. One request per named wgclt interface.
Reject interrupted dumps, split devices and missing fields. A technical Rail
has one peer with one IPv4 prefix and fits in a single device message.
"""
import base64
import socket
import struct
import time

from . import pbr

_GENL = 16
_CTRL = 16
_GET_FAMILY = 3
_GET_DEVICE = 0
_DUMP = 0x300
_HEADER = struct.Struct("=IHHII")
_ATTR = struct.Struct("=HH")


def _attrs(data):
    while data:
        length, kind = _ATTR.unpack_from(data)
        if length < 4 or ((length + 3) & ~3) > len(data):
            raise ValueError
        yield kind & 0x3fff, data[4:length]
        data = data[(length + 3) & ~3:]


def _field(data, kind):
    result, = (value for tag, value in _attrs(data) if tag == kind)
    return result


def _peer(data):
    # Ignore private and preshared attributes. Only copy the public peer key.
    public = _field(data, 1)
    endpoint = _field(data, 4)
    handshake = _field(data, 6)
    if (len(public) != 32 or not any(public) or len(handshake) != 16 or len(endpoint) != 16
            or struct.unpack_from("=H", endpoint)[0] != socket.AF_INET):
        raise ValueError
    port, = struct.unpack_from("!H", endpoint, 2)
    addr = socket.inet_ntop(socket.AF_INET, endpoint[4:8])
    (_, prefix), = _attrs(_field(data, 9))
    if struct.unpack("=H", _field(prefix, 1))[0] != socket.AF_INET:
        raise ValueError
    ip = socket.inet_ntop(socket.AF_INET, _field(prefix, 2))
    bits, = struct.unpack("=B", _field(prefix, 3))
    return base64.b64encode(public).decode("ascii"), {
        "endpoints": (f"{addr}:{port}",), "allowed-ips": (f"{ip}/{bits}",),
        "latest-handshakes": ("1" if any(handshake) else "0",),
    }


def _device(data, name, index):
    if (_field(data, 2) != name.encode("ascii") + b"\0"
            or struct.unpack("=I", _field(data, 1))[0] != index):
        raise ValueError
    (_, peer), = _attrs(_field(data, 8))
    key, values = _peer(peer)
    return {key: values}


def _query(sock, family, seq, name, parse, deadline):
    lookup = family == _CTRL
    raw = name.encode("ascii") + b"\0"
    # CTRL_ATTR_FAMILY_NAME and WGDEVICE_A_IFNAME are both attribute 2.
    body = struct.pack("=BBH", _GET_FAMILY if lookup else _GET_DEVICE, 1, 0)
    body += _ATTR.pack(len(raw) + 4, 2) + raw + bytes(-len(raw) % 4)
    msg = _HEADER.pack(16 + len(body), family, 1 if lookup else 1 | _DUMP, seq, 0) + body
    sock.sendto(msg, (0, 0))
    result = None
    buf = bytearray(65536)
    try:
        for _ in range(2):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            sock.settimeout(remaining)
            size, _, flags, sender = sock.recvmsg_into([buf])
            if sender[0] or flags & socket.MSG_TRUNC:
                raise ValueError
            packet = memoryview(buf)[:size]
            while packet:
                length, typ, flags, reply, _ = _HEADER.unpack_from(packet)
                if length < 16 or length > len(packet) or reply != seq or flags & 0x10:  # DUMP_INTR
                    raise ValueError
                payload = packet[16:length]
                packet = packet[(length + 3) & ~3:]
                if typ == 3:  # NLMSG_DONE
                    if lookup or result is None or packet or (payload and struct.unpack_from("=i", payload)[0]):
                        raise ValueError
                    return result
                if typ != family or len(payload) < 4 or result is not None:
                    raise ValueError
                result = parse(payload[4:])
                if lookup:
                    return result
        raise ValueError
    finally:
        buf[:] = bytes(len(buf))


def peers(devices):
    failures = (OSError, ValueError, AttributeError, struct.error)
    deadline = time.monotonic() + 2
    rows = {}
    try:
        with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _GENL) as sock:
            family = _query(sock, _CTRL, 1, "wireguard",
                            lambda data: struct.unpack("=H", _field(data, 1))[0], deadline)
            if family <= _CTRL:
                return {}
        for seq, (name, (index, _)) in enumerate(devices.items(), 2):
            if not pbr.RAIL.fullmatch(name) or time.monotonic() >= deadline:
                continue
            try:
                with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _GENL) as sock:
                    rows[name] = _query(sock, family, seq, name, lambda data: _device(data, name, index), deadline)
            except failures:
                continue
    except failures:
        return {}
    return rows
