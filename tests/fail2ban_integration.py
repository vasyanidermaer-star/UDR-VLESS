"""Validate the shipped jail with the Ubuntu package, without installing or enabling it."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import remote


def verify(package, work):
    conf = work / "conf"
    shutil.copytree(package / "etc/fail2ban", conf)
    socket = work / "server.sock"
    pid = work / "server.pid"
    options = ["-c", str(conf), "-s", str(socket), "-p", str(pid), "--logtarget", "STDOUT"]
    env = dict(os.environ, PYTHONPATH=str(package / "usr/lib/python3/dist-packages"),
               PYTHONDONTWRITEBYTECODE="1", LC_ALL="C.UTF-8")

    def client(*args, check=True):
        return subprocess.run([sys.executable, str(package / "usr/bin/fail2ban-client"), *options, *args],
                              cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, timeout=15, check=check)

    (conf / "fail2ban.local").write_text("[Definition]\ndbfile = None\n")
    jail = conf / "jail.d/95-udr-vless.local"
    for binary, action in (("iptables", "iptables-multiport"), ("nft", "nftables-multiport")):
        with patch.object(remote.shutil, "which", side_effect=lambda name: name == binary):
            jail.write_text(remote._jail_text(2222))
        result = client("-t", check=False)
        assert not result.returncode, result.stdout
        dump = client("-d").stdout
        assert all(item in dump for item in (action, "sshd", "2222", "systemd")), dump

    # Load a real daemon without reading system logs or enabling actions. Start
    # without sshd, then exercise the exact jail-scoped reload used by the VPS.
    log = work / "empty.log"
    log.touch()
    override = conf / "jail.d/99-test.local"
    override.write_text("[sshd]\nenabled = false\n")
    server = subprocess.Popen([sys.executable, str(package / "usr/bin/fail2ban-server"), *options, "-f", "start"],
                              cwd=work, env=env, stdin=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if server.poll() is not None:
                raise RuntimeError("Test daemon stopped before startup")
            if socket.exists() and not client("ping", check=False).returncode:
                break
            time.sleep(.1)
        else:
            raise RuntimeError("Test daemon did not start")
        assert client("status", "sshd", check=False).returncode
        override.write_text("[sshd]\nbackend = polling\nlogpath = " + str(log) + "\naction =\n")
        result = client(*remote.RELOAD_JAIL[1:], check=False)
        assert not result.returncode, result.stdout
        assert "sshd" in client("status", "sshd").stdout
        assert client("get", "sshd", "maxretry").stdout.strip() == "6"
        assert not client("reload", "--if-exists", "sshd", check=False).returncode
        print("Verified both firewall actions and reload of a new and existing isolated sshd jail.")
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)


if __name__ == "__main__":
    if not os.geteuid():
        raise SystemExit("Run this isolated package test as an unprivileged user")
    with tempfile.TemporaryDirectory() as folder:
        verify(Path(sys.argv[1]).resolve(strict=True), Path(folder))
