"""Pass a single, channel-bound TCP socket to OpenSSH using ProxyUseFdpass."""
import array
import ipaddress
import re
import socket
import sys


def send_socket(device, host, port, receiver):
    if (not re.fullmatch(r"vl(?:main|backup|ex[1-6]|r[1-8](?:m|b|e[1-6]))", device)
            or str(ipaddress.IPv4Address(host)) != host or not 1 <= port <= 65535):
        raise ValueError
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device.encode("ascii") + b"\0")
        stream.settimeout(10)
        stream.connect((host, port))
        stream.setblocking(True)
        if stream.getsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, 32).rstrip(b"\0") != device.encode():
            raise OSError
        receiver.sendmsg([b"\0"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [stream.fileno()]))])


if __name__ == "__main__":
    try:
        interface, ip, number = sys.argv[1:]
        with socket.socket(fileno=1) as peer:
            send_socket(interface, ip, int(number), peer)
    except (OSError, ValueError):
        sys.exit(1)
