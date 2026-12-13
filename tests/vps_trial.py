"""Real REALITY client, server and HTTPS destination with no external network.

The test harness supplies SSH replies by dispatching to the actual VPS handlers.
A process supervisor stands in for systemd. The mount and network namespaces
must be private before we bind a test hosts file or start the test processes.
"""
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, fleet, maintenance as m, monitor, remote, ssh, vps

IP, SITE, SNI = "192.0.2.10", "192.0.2.200", "site.example.org"
PORT = 12443
PROBES = ("1.1.1.1", "8.8.8.8")  # Both addresses exist only on the private loopback.


def run(*args):
    subprocess.run(args, timeout=15, check=True, stdout=subprocess.DEVNULL)


class Endpoint(BaseHTTPRequestHandler):
    completed = 0

    def handle(self):
        try:
            super().handle()
        except (ssl.SSLError, ConnectionError):
            if self.server.server_port != 443:
                raise

    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != "/check":
            self.send_error(404)
            return
        Endpoint.completed += 1
        self.send_response(204)
        self.end_headers()


def websites(root, stack):
    cert = str(root / "cert.pem")
    key = str(root / "private.pem")
    subprocess.run(["openssl", "req", "-new", "-nodes", "-x509", "-newkey", "rsa:2048",
                    "-subj", "/CN=" + SNI, "-addext", "subjectAltName=DNS:" + SNI + ",IP:" + ",IP:".join(PROBES),
                    "-days", "1", "-keyout", key, "-out", cert], capture_output=True, check=True, timeout=30)
    os.environ["CURL_CA_BUNDLE"] = cert
    for address, port in ((SITE, 443), *((ip, 9443) for ip in PROBES)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        ctx.set_alpn_protocols(["h2", "http/1.1"] if port == 443 else ["http/1.1"])
        server = stack.enter_context(ThreadingHTTPServer((address, port), Endpoint))
        server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)


class Service:
    def __init__(self):
        self.live = None
        self.guard = False
        self.command = remote.command

    def stop(self):
        if self.live is not None:
            self.live.terminate()
            try:
                self.live.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.live.kill()
                self.live.wait(timeout=5)
            self.live = None

    def start(self):
        self.stop()
        # systemd reads only *.conf. The recovery marker intentionally
        # persists until the restarted service has passed its local check.
        token = remote._trial_id() if remote.TRIAL.is_file() else ""
        kit = remote._stage(token) if token else remote.BASE
        self.live = subprocess.Popen([str(kit / "xray"), "run", "-c", str(kit / "server.json")],
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)

    def system(self, action, *args, **kwargs):
        rc = 0
        if action == "is-active":
            rc = int(not self.guard) if args[-1].endswith(".timer") else int(self.live.poll() is not None)
        elif action == "stop" and args[-1].endswith(".timer"):
            self.guard = False
        elif action == "restart":
            self.start()
        elif action not in ("is-enabled", "show", "daemon-reload", "reset-failed"):
            raise AssertionError(action)
        if rc and kwargs.get("check", True):
            raise remote.Failure("SERVICE")
        return subprocess.CompletedProcess([], rc, stdout=b"", stderr=b"")

    def command_wrapper(self, *args, **kwargs):
        if args[0] == "systemd-run":
            assert "--on-active=300s" in args
            self.guard = True
            return subprocess.CompletedProcess([], 0)
        return self.command(*args, **kwargs)


def protect_trial(root, router, server, server_id, original, service):
    """Use the verified server files, real running Xray, and simulated package/service state."""
    etc = root / "etc"
    apt = etc / "apt/apt.conf.d/90udr-vless-periodic"
    jail = etc / "fail2ban/jail.d/95-udr-vless.local"
    for path in (apt, jail):
        path.parent.mkdir(parents=True)
    enabled = set()

    def system(action, *args, **kwargs):
        if not args or args[-1] not in (remote.BAN, *remote.DAILY):
            return service.system(action, *args, **kwargs)
        unit = args[-1]
        if action == "enable":
            assert args == ("--now", unit)
            enabled.add(unit)
        else:
            assert action in ("is-active", "is-enabled")
        return subprocess.CompletedProcess([], int(unit not in enabled))

    def command(*args, **kwargs):
        if args[0] == "fail2ban-client":
            assert args[1:] in (("-t",), ("status", "sshd"))
            assert jail.read_text() == remote._jail_text(22)
            return subprocess.CompletedProcess([], 0)
        assert args[0] not in ("apt-get", "systemctl", "dpkg")
        return service.command_wrapper(*args, **kwargs)

    pid = service.live.pid
    before = remote._snapshot(server)
    with patch.multiple(remote, ETC=etc, APT_FILE=apt, JAIL_FILE=jail, command=command, system=system,
                        _pkg_missing=lambda:[], _apt_settings=lambda:(apt.is_file(),False)), \
            patch.dict(os.environ, {"SSH_CONNECTION":"192.0.2.1 40000 192.0.2.10 22"}):
        plan = fleet.run(dict(operation="protect-check", id=server_id), router)
        assert not plan["protection"]["ok"] and not apt.exists() and not jail.exists() and not enabled
        result = fleet.run(dict(operation="protect", id=server_id, expected=plan["expected"], confirm=True), router)
        assert result["protection"]["ok"] and enabled == {remote.BAN, *remote.DAILY}
        assert apt.read_text() == remote.PERIODIC and jail.read_text() == remote._jail_text(22)
        assert remote._snapshot(server) == before and service.live.pid == pid
        assert config.read(router / "config.json")["main"] == original
        vps.verify_link(router, original, "lo")
        print("Isolated VPS protection trial with unchanged Xray credentials, PID and live HTTPS verified.", flush=True)


def subscription_trial(root, router, original):
    from socketserver import BaseRequestHandler, TCPServer
    from vless import subscription_tools as tools, subscriptions

    # These are addresses on a private dummy WAN in the empty network namespace.
    # Exercise public-only subscription checks without relaxing the WAN or IP rules.
    base = root / "subscription-trial"
    base.mkdir(mode=0o700)
    (base / "xray").symlink_to(router / "xray")
    wan = "subwan0"
    ips = ("9.9.9.9", "9.9.9.10", "9.9.9.11")
    run("ip", "link", "add", wan, "type", "dummy")
    run("ip", "link", "set", wan, "up")
    for address in ips:
        run("ip", "addr", "add", address + "/32", "dev", wan)
    assert not subprocess.check_output(["ip", "route", "show", "default"]).strip()
    links = [original.replace("@" + IP + ":", "@" + ip + ":") + "#NL" for ip in ips]
    cfg = dict(rail="wgclt1", wan=wan, mark="0x1/0xff", table=178, mtu=1400,
               main=links[0], single=True, ips=[ips[0]], backup="")
    config.save(base / "config.json", cfg)

    def store(rows):
        nodes, skipped = subscriptions.parse("\n".join(rows).encode())
        config.save(base / subscriptions.REGISTRY, {"demo": dict(nodes=nodes, skipped=skipped, updated=100,
                                                                 url="https://feed.example/sub", path="tunnel")})
        return ["demo/" + key for key in nodes]

    before = Endpoint.completed
    original_files = (base / "config.json").read_bytes()
    with TCPServer((ips[2], 0), BaseRequestHandler) as closed:
        # This port accepts TCP but never speaks VLESS.
        thread = threading.Thread(target=closed.serve_forever, args=(.05,), daemon=True)
        thread.start()
        try:
            wrong = links[2].replace(":" + str(PORT) + "?", ":" + str(closed.server_address[1]) + "?")
            good, bad = store([links[1], wrong])
            checked = tools.compare("demo", country="NL", directory=base)
            assert checked["recommended"] == good and len(checked["rows"]) == 2, checked
            assert all(row["tcp_ms"] for row in checked["rows"])
            assert checked["rows"][1]["status"] == "https_failed" and checked["rows"][1]["node"] == bad
            try:
                tools.assign_pair(good, bad, directory=base)
            except ValueError as exc:
                assert "Резервный узел" in str(exc)
            else:
                raise AssertionError("A TCP-only backup must never replace a running VLESS profile")
            assert not (base / "channel-history.json").exists()
        finally:
            closed.shutdown()
            thread.join(2)
    assert (base / "config.json").read_bytes() == original_files
    result = tools.assign(good, "append", follow=True, directory=base)
    assert result["role"] == "backup" and result["https_ms"] > 0
    assert config.read(base / "config.json")["ips"] == list(ips[:2])
    store([links[2]])
    subscriptions.reconcile_followed(base, threading.Event(), {})
    updated = config.read(base / "config.json")
    assert updated["ips"] == [ips[0], ips[2]] and updated["main"] == links[0] and updated["backup"] == links[2]
    result = tools.assign_pair(*store([links[1], links[0]]), directory=base)
    assert result["updated"] and all(result["https_ms"][key] > 0 for key in ("main", "backup"))
    assert config.read(base / "config.json")["ips"] == [ips[1], ips[0]]
    assert Endpoint.completed >= before + 6
    assert not subprocess.check_output(["ip", "route", "show", "default"]).strip()
    print("VLESS subscription compared over private WAN, rejected TCP-only endpoint, verified add, replacement and atomic pair import.", flush=True)


def scenario(root, net, mnt):
    assert os.stat("/proc/self/ns/net").st_ino != net and os.stat("/proc/self/ns/mnt").st_ino != mnt
    # Some kernels create inactive IP tunnel templates even in a new namespace.
    links = json.loads(subprocess.check_output(["ip", "-j", "address", "show"]))
    assert all("UP" not in row["flags"] and not row.get("addr_info") for row in links)
    assert not subprocess.check_output(["ip", "route", "show"]).strip()
    assert not subprocess.check_output(["ip", "-6", "route", "show"]).strip()
    run("ip", "link", "set", "lo", "up")
    for address in (IP, SITE, *PROBES):
        run("ip", "addr", "add", address + "/32", "dev", "lo")
    hosts = root / "hosts"
    hosts.write_text(f"127.0.0.1 localhost\n{SITE} {SNI}\n")
    run("mount", "--bind", str(hosts), "/etc/hosts")
    assert socket.gethostbyname(SNI) == SITE
    router, server = root / "router", root / "vps"
    router.mkdir()
    server.mkdir(mode=0o755)
    binary = Path(os.environ["XRAY_BIN"]).resolve()
    shutil.copy(binary, router / "xray")
    shutil.copy(binary, server / "xray")
    spec = dict(ip=IP, port=PORT, sni=SNI, ssh_port=22, user="root", fingerprint="SHA256:" + "A" * 43)
    registry = {}
    server_id = fleet.add(registry, spec)
    config.save(router / fleet.FILE, registry)
    initial = remote.prepare(server, PORT, SNI, local=True)
    if os.getenv("XRAY_PREVIOUS"):
        shutil.copy(os.environ["XRAY_PREVIOUS"], server / "xray")
    original = vps.make_link(spec, initial)
    config.save(router / "config.json", dict(rail="wgclt1", wan="lo", mark="0x1/0xff", table=178,
                                              single=True, main=original, ips=[IP]))
    unit = root / remote.SERVICE
    unit.write_text(remote.QUIET_UNIT)
    unit.chmod(0o644)
    service = Service()
    call = dict(id=server_id, confirm=True, ssh_password="")
    reject = False

    def dispatch(spec, base, script, *, action, **args):
        if action == "audit":
            return remote.audit(PORT, SNI)
        if action in ("protect-check", "protect"):
            assert spec["password"] == ""
            return remote.protect(PORT, SNI, spec["ssh_port"], args["expected"] or "-")
        answer = remote.maintain(action, args["transaction"], args["expected"], PORT, SNI)
        if action in ("rotate", "update") and shutil.which("systemd-analyze"):
            directory = root / "units"
            override = directory / (remote.SERVICE + ".d")
            override.mkdir(parents=True, exist_ok=True)
            test_unit = directory / remote.SERVICE
            test_unit.write_text(remote.QUIET_UNIT.replace("/opt/udr-vless", str(server)))
            (override / "95-trial.conf").write_text(remote.TRIAL.read_text())
            run("systemd-analyze", "verify", "--man=no", "--generators=no", str(test_unit))
        return answer

    def check_generation(items, base, runtime, **kwargs):
        if reject:
            raise ValueError("simulated route failure")
        vps.verify_link(router, config.read(router / "config.json")["main"], "lo")

    with ExitStack() as stack:
        websites(root, stack)
        stack.enter_context(patch.multiple(remote, BASE=server, UNIT=unit, LOCK=root / "lock",
                                           TRIAL=root / "overrides" / "test.conf",
                                           platform_check=lambda: None, system=service.system,
                                           command=service.command_wrapper))
        stack.enter_context(patch.object(remote, "core", side_effect=lambda d: shutil.copy(binary, d / "xray")))
        stack.enter_context(patch.object(ssh, "deploy", side_effect=dispatch))
        probes = tuple("https://" + ip + ":9443/check" for ip in PROBES)
        stack.enter_context(patch.object(monitor, "TARGETS", probes))
        stack.enter_context(patch.object(m, "_divert"))
        stack.enter_context(patch.object(m, "_wait", side_effect=check_generation))
        stack.callback(service.stop)
        service.start()
        remote.ready(PORT)
        vps.verify_link(router, original, "lo")
        subscription_trial(root, router, original)
        protect_trial(root, router, server, server_id, original, service)
        if os.getenv("XRAY_PREVIOUS"):
            assert fleet.run(dict(call, operation="update"), router)["applied"]
            assert remote.audit(PORT, SNI)["audit"]["version"] == m.PIN
            assert config.read(router / "config.json")["main"] == original
            print("Server Xray upgrade verified with unchanged credentials", flush=True)
        assert fleet.run(dict(call, operation="rotate"), router)["applied"]
        new = config.read(router / "config.json")["main"]
        assert original != new and not service.guard
        assert new == vps.make_link(spec, json.loads((server / "client.json").read_text()))
        vps.verify_link(router, new, "lo")
        reject = True
        try:
            fleet.run(dict(call, operation="rotate"), router)
        except ValueError as exc:
            assert "simulated route failure" in str(exc)
        else:
            raise AssertionError("unverified commit")
        assert not service.guard and not m.pending(router) and not remote._trial_id()
        assert config.read(router / "config.json")["main"] == new
        assert new == vps.make_link(spec, json.loads((server / "client.json").read_text()))
        vps.verify_link(router, new, "lo")
        assert Endpoint.completed >= 8
        print("Isolated REALITY rotation and rollback verified, real HTTPS requests", Endpoint.completed)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "scenario":
        scenario(Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]))
    else:
        with tempfile.TemporaryDirectory(prefix="vps-real-") as tmp:
            subprocess.run(["unshare", "--mount", "--net", "--pid", "--fork", "--kill-child",
                            "--propagation", "private", sys.executable, "-B", __file__, "scenario", tmp,
                            str(os.stat("/proc/self/ns/net").st_ino), str(os.stat("/proc/self/ns/mnt").st_ino)],
                           check=True, timeout=160)
