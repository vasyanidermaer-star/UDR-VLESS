"""Offline SSH-style installer acceptance test in an isolated Linux test VM.

XRAY_ZIP points to the project's pinned test archive. All paths and network
observations are synthetic. A loopback TLS server stands in for systemd.
"""
import errno
import json
import os
from pathlib import Path
import pty
import select
import shutil
import socket
import ssl
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "example-test-only-password"


def script(path, value):
    path.write_text("#!/bin/bash\nset -eu\n" + value + "\n")
    path.chmod(0o700)


def fixture(tmp):
    kit, base, units, tools = (tmp / name for name in ("kit", "data", "units", "bin"))
    for folder in (kit, units, tools, kit / "tools"):
        folder.mkdir(mode=0o700)
    for folder in ("vless", "systemd"):
        shutil.copytree(ROOT / folder, kit / folder, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("VERSION", "tools/checksums.sh", "ctl.py", "install.sh"):
        shutil.copyfile(ROOT / name, kit / name)
    # Do not run any installed component until every target has been redirected.
    def change(name, before, after):
        path = kit / name
        text = path.read_text()
        assert before in text
        path.write_text(text.replace(before, after))
    change("install.sh", "BASE=/data/udr-vless", "BASE=" + str(base))
    change("install.sh", "UNITS=/etc/systemd/system", "UNITS=" + str(units))
    change("install.sh", "export PATH=", "export PATH=" + str(tools) + ":")
    change("install.sh", "[[ $EUID == 0 ]]", "true")
    change("install.sh", "[[ -d /data && -d /run/systemd/system && -c /dev/net/tun ]]", "true")
    change("ctl.py", "if os.geteuid() != 0:", "if False:")
    change("vless/config.py", 'BASE = Path("/data/udr-vless")', f'BASE = Path("{base}")')
    change("vless/config.py", 'RUN = Path("/run/udr-vless")', f'RUN = Path("{tmp}/run")')
    change("vless/pbr.py", 'Path("/data/awg")', f'Path("{tmp}/awg")')
    subprocess.run(["bash", "tools/checksums.sh"], cwd=kit, check=True)
    script(tools / "ip", r"""
case "$*" in
    "-j addr show")
        if [[ -e "$MOCK/client" ]]; then
            echo '[{"ifindex":42,"ifname":"wgclt1","addr_info":[{"family":"inet","local":"10.255.254.2","prefixlen":32}]}]'
        else echo '[]'; fi ;;
    "-4 rule show")
        if [[ -e "$MOCK/pbr" ]]; then echo '400: from all fwmark 0x10000 lookup 101.wgclt1'; fi ;;
    "-4 route get 1.1.1.1") echo '1.1.1.1 via 203.0.113.1 dev eth8' ;;
    "-o -4 addr show dev eth8") echo '3: eth8 inet 203.0.113.2/24' ;;
    *) exit 9 ;;
esac""")
    script(tools / "wg", r"""
case "$*" in
    "show all endpoints") value=192.0.2.1:51820 ;;
    "show all allowed-ips") value=0.0.0.0/0 ;;
    "show all latest-handshakes") value=0 ;;
    *) exit 9 ;;
esac
echo "wgclt1 $(awk '$1=="PublicKey" {print $3}' "$MOCK/data/rail.conf") $value" """)
    script(tools / "systemctl", r"""
echo "$*" >>"$MOCK/systemctl.log"
case "$1" in
    show) printf 'LoadState=not-found\nActiveState=inactive\n'; exit 4 ;;
    daemon-reload|enable|is-active|is-enabled) exit 0 ;;
    restart)
        if [[ "$2" == udr-vless-web ]]; then
            if [[ -e "$MOCK/failure" ]]; then exit 1; fi
            touch "$MOCK/serve"
        fi ;;
    *) exit 9 ;;
esac""")
    for name in ("curl", "iptables", "ip6tables", "iptables-restore", "ip6tables-restore", "sysctl"):
        script(tools / name, "exit 99")
    return kit, base


def run(tmp, kit, base, port, answers, *, fail=False):
    pid, fd = pty.fork()
    if not pid:
        os.chdir(kit)
        os.environ["MOCK"] = str(tmp)
        if (base / "xray").exists():
            os.environ.pop("XRAY_ZIP", None)  # Verify local reuse with no network.
        os.execl("/bin/bash", "bash", "install.sh", "--web", "127.0.0.1", "--port", str(port))
    # Cross-architecture emulation can take minutes to stage both verified binaries.
    timeout = max(90, int(os.environ.get("UDR_TEST_PTY_TIMEOUT", "90")))
    deadline = time.monotonic() + timeout
    todo, transcript, start = list(answers), bytearray(), 0
    listener = None
    try:
        while time.monotonic() < deadline:
            if listener is None and (tmp / "serve").exists():
                listener = socket.socket()
                listener.settimeout(max(18, timeout // 5))
                listener.bind(("127.0.0.1", port))
                listener.listen()
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(base / "web.crt", base / "web.key")
                with listener.accept()[0] as client, context.wrap_socket(client, server_side=True):
                    pass
            if not select.select([fd], [], [], 0.1)[0]:
                continue
            try:
                chunk = os.read(fd, 8192)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            transcript.extend(chunk)
            if todo and todo[0][0].encode() in transcript[start:]:
                _, action = todo.pop(0)
                start = len(transcript)
                if callable(action):
                    action = action()
                if action is not None:
                    os.write(fd, action.encode() + b"\n")
        else:
            raise AssertionError("PTY timeout while waiting for " + (todo[0][0] if todo else "installer"))
    finally:
        if listener is not None:
            listener.close()
        os.close(fd)
        _, status = os.waitpid(pid, 0)
    text = transcript.decode("utf-8", errors="replace")
    assert PASSWORD not in text and "PrivateKey" not in text
    assert not todo, ("Missing prompt", todo[0][0], text[-450:])
    assert (status != 0) == fail, (status, text[-450:])
    assert ("Установка UDR-VLESS завершена" in text) != fail
    return text


def main():
    assert Path(os.environ["XRAY_ZIP"]).is_file()
    for resume, fail in ((False, False), (True, False), (False, True)):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            kit, base = fixture(tmp)
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            if fail:
                (tmp / "failure").touch()
            def imported():
                nonlocal original
                original = (base / "rail.conf").read_bytes()
                (tmp / "client").touch()
                if not resume:
                    (tmp / "pbr").touch()
                    return ""
            original = None
            common = [("Выберите действие [1]", ""), ("[Enter] Проверить сейчас", imported)]
            if resume:
                run(tmp, kit, base, port, common + [("Ожидание правила", "q")], fail=True)
                assert not (base / "config.json").exists()
                (tmp / "pbr").touch()
                prompts = [("Продолжить установку", "")]
            else:
                prompts = common
            result = run(tmp, kit, base, port, prompts + [
                ("Использовать wgclt1", ""), ("Новый пароль admin", PASSWORD),
                ("Повторите пароль", "different"), ("Новый пароль admin", PASSWORD),
                ("Повторите пароль", PASSWORD)], fail=fail)
            assert result.count("Использовать wgclt1") == 1
            assert (base / "rail.conf").read_bytes() == original
            assert json.loads((base / "config.json").read_text())["rail"] == "wgclt1"
            journal = (base / "events.jsonl").read_text()
            assert PASSWORD not in journal and "PrivateKey" not in journal
            assert "PASSWORD_MISMATCH" in journal
            final = json.loads(journal.splitlines()[-1])
            assert final["ok"] != fail and final["stage"] == ("services" if fail else "complete")
            if fail:
                assert final["error_code"] == "SERVICE_START_FAILED"
            else:
                assert "is-active --quiet udr-vless-web" in (tmp / "systemctl.log").read_text()
            if resume:
                assert "проверенный локальный Xray" in result and "USER_CANCELLED" in journal
            print("PTY install OK", "resume" if resume else "failed-service" if fail else "clean")


if __name__ == "__main__":
    main()
