"""Work around IPv4 TCP segmentation on the wired LAN of a UDR7."""

import os
from pathlib import Path
import subprocess
import sys


LAN = "switch0.1"
FEATURE = "tx-tcp-segmentation"
NET = Path("/sys/class/net")
STATE = Path("/run/udr-vless/lan-tso-ifindex")
BOARD = Path("/etc/board.info")


def command(*args):
    return subprocess.check_output(args, text=True, timeout=4,
                                   env=dict(os.environ, LC_ALL="C")).strip()


def affected():
    if os.environ.get("UDR_VLESS_LAN_TSO_WORKAROUND") == "off" or not BOARD.is_file():
        return False
    if "board.shortname=UDR7" not in BOARD.read_text().splitlines():
        return False
    if command("/usr/bin/ubnt-device-info", "firmware") not in ("6.1.7", "v6.1.7"):
        return False
    version = command("/data/udr-vless/xray", "version").split()
    return version[:2] == ["Xray", "26.11.9"]


def link_index():
    try:
        return (NET / LAN / "ifindex").read_text().strip()
    except FileNotFoundError:
        return None


def wired_lan():
    port = NET / LAN
    try:
        parent = (NET / "switch0" / "ifindex").read_text().strip()
        return ((port / "master").resolve(strict=True).name == "br0"
                and (port / "iflink").read_text().strip() == parent)
    except FileNotFoundError:
        return False


def enabled():
    for line in command("ethtool", "-k", LAN).splitlines():
        name, _, value = line.strip().partition(":")
        if name == FEATURE:
            fields = value.split()
            if fields and fields[0] in ("on", "off"):
                return fields[0] == "on"
            break
    raise RuntimeError(f"{FEATURE} недоступен на {LAN}")


def eligible():
    """Only the live service knows its opt-out and the measured platform."""
    try:
        return affected()
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return None


def observation():
    """Read the exact IPv4 feature. Never change it during a health check."""
    try:
        before = link_index()
        if not before or not wired_lan():
            return {}
        value = enabled()
        if before == link_index() and wired_lan():
            return {"lan_tso": not value}
    except (OSError, RuntimeError, subprocess.SubprocessError):
        pass
    return {"lan_tso": None}


def set_feature(value):
    command("ethtool", "-K", LAN, FEATURE, "on" if value else "off")
    if enabled() != value:
        raise RuntimeError(f"не удалось переключить {FEATURE} на {LAN}")


def apply():
    if not affected() or not wired_lan():
        return
    index = link_index()
    if not index or not enabled() or link_index() != index or not wired_lan():
        return
    # Record ownership before touching the feature so systemd can undo it
    # even if the service fails to finish startup.
    STATE.write_text(index + "\n")
    set_feature(False)
    print(f"UDR-VLESS: {FEATURE} отключён на {LAN}", flush=True)


def restore():
    try:
        index = STATE.read_text().strip()
    except FileNotFoundError:
        return
    if index and index == link_index() and wired_lan() and not enabled() and index == link_index():
        set_feature(True)
        print(f"UDR-VLESS: {FEATURE} восстановлен на {LAN}", flush=True)
    STATE.unlink()


if __name__ == "__main__":
    try:
        {"apply": apply, "restore": restore}[sys.argv[1]]()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"UDR-VLESS: настройка TSO на {LAN}: {exc}", file=sys.stderr)
        sys.exit(1)
