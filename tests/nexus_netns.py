"""End-to-end H3 with a disposable Nexus v1 gateway. Run only inside unshare -nm."""
import contextlib
from functools import partial
import http.client
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vless import chain, config, host_audit, ipv6, monitor, nexus, pbr, tool_control, versions

WAN = "wanlab"
HOST = "192.0.2.10"
TARGET = "198.18.0.2"
UUID = "11111111-2222-3333-4444-555555555555"
BACKUP = f"vless://{UUID}@10.77.8.2:12443?security=none&type=tcp"


def run(*cmd):
    return subprocess.check_output(cmd, text=True)


@contextlib.contextmanager
def fixture(base, mode):
    path = base / (mode + ".json")
    with subprocess.Popen([os.environ["NEXUS_LAB"], str(path), mode], stdout=subprocess.PIPE) as lab:
        try:
            assert lab.stdout.readline().strip() == b"ready"
            data = config.read(path)
            yield data
        finally:
            lab.terminate()
            lab.wait(timeout=5)
            path.unlink(missing_ok=True)


def exercise(tun, lab, source, target, size):
    for typ, proto in ((socket.SOCK_STREAM, "tcp"), (socket.SOCK_DGRAM, "udp")):
        data = secrets.token_bytes(size if proto == "tcp" else (1232 if ":" in target else 1252))
        family = socket.AF_INET6 if ":" in target else socket.AF_INET
        with socket.socket(family, typ) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, tun.name.encode() + b"\0")
            s.settimeout(12)
            s.bind((source, 0))
            s.connect((target, lab[proto]))
            s.sendall(data)
            received = bytearray()
            while len(received) < len(data):
                block = s.recv(65536)
                assert block
                received += block
            assert received == data
        print("PASS", tun.name, "IPv6" if family == socket.AF_INET6 else "IPv4", proto, len(data))


def rejected(f, message):
    try:
        f()
    except ValueError as exc:
        assert message in str(exc), "unexpected error: " + str(exc)
    else:
        raise AssertionError("invalid input accepted")


def panel_child(base):
    """Run real HTTPS, auth and preflight with the panel's empty capability set."""
    from vless import web
    caps = next(line for line in Path("/proc/self/status").read_text().splitlines() if line.startswith("CapEff:"))
    assert int(caps.split()[1], 16) == 0
    bundle = config.read(base / "h3.json")["bundle"]
    body = dict(protocol="nexus", bundle=bundle)
    link = nexus.encode(body)
    token = nexus.parse(link)["nexus"]["token"]
    runtime = base / "run"
    password = secrets.token_urlsafe(24)
    web.set_password(base, password)
    tls = ssl.create_default_context(cafile=str(base / "web.crt"))
    status = partial(config.status, base, runtime)
    with web._Panel("127.0.0.1", 0, base, status, partial(config.update, directory=base)) as panel:
        panel.network = partial(tool_control.request, runtime=runtime)
        thread = threading.Thread(target=panel.serve_forever, args=(.05,), daemon=True)
        thread.start()
        headers = {"Content-Type": "application/json", "Origin": "https://" + panel.host}
        def call(url, data=None, expected=200):
            conn = http.client.HTTPSConnection(panel.host, context=tls, timeout=30)
            try:
                conn.request("GET" if data is None else "POST", "/api/" + url,
                             None if data is None else json.dumps(data), headers)
                response = conn.getresponse()
                raw = response.read()
                assert all(x.encode() not in raw for x in (link, token, bundle["secret"], bundle["ca"]))
                assert response.status == expected, (url, response.status, raw[:200])
                if response.getheader("Set-Cookie"):
                    headers["Cookie"] = response.getheader("Set-Cookie").split(";")[0]
                return json.loads(raw)
            finally:
                conn.close()
        try:
            call("login", {"user":"admin", "password":password})
            headers["X-CSRF"] = call("status")["csrf"]
            res = call("nexus/probe", body)
            assert res["protocol"] == "connect-ip" and res["transport"] == "h3" and res["mtu"] == 1280
            bad = dict(nexus.parse(link)["nexus"], token=secrets.token_urlsafe(32))
            before = (base / "config.json").read_bytes()
            call("configure", dict(main=bad, single=True), 400)
            assert before == (base / "config.json").read_bytes()
            call("configure", dict(main=body, single=True))
            assert call("status")["main"]["type"] == nexus.TYPE
            call("logout", {})
        finally:
            panel.shutdown()
            thread.join(3)


def panel_test(base, runtime):
    subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-x509", "-nodes", "-days", "1",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
                    "-keyout", "web.key", "-out", "web.crt"], cwd=base, check=True, capture_output=True)
    stop = threading.Event()
    with patch.object(config, "BASE", base):
        worker = threading.Thread(target=tool_control.serve, args=(stop, runtime), daemon=True)
        worker.start()
        try:
            for _ in range(100):
                if (runtime / tool_control.SOCKET).is_socket():
                    break
                time.sleep(.02)
            subprocess.run(["setpriv", "--no-new-privs", "--bounding-set=-all", "--inh-caps=-all",
                            "--ambient-caps=-all", sys.executable, "-IBu", __file__, "panel", str(base)],
                           check=True, timeout=80)
            print("PASS capability-free HTTPS panel, CSRF, controller H3 probe, rejected token and save")
        finally:
            stop.set()
            worker.join(3)


def failover(base, cfg, plans, runtime, first, tls, port):
    """Only the physical UniFi rail is simulated. Both tunnels, mark and firewall are real."""
    run("ip", "addr", "add", "10.77.8.2/32", "dev", WAN)
    run("ip", "-4", "rule", "add", "pref", "1002", "fwmark", cfg["mark"], "lookup", "179")
    policy = cfg
    binding = pbr._validate(policy)
    test_cfg = base / "xray-lab.json"
    config.save(test_cfg, dict(log=dict(loglevel="warning"), inbounds=[
        dict(listen="10.77.8.2", port=12443, protocol="vless",
             settings=dict(clients=[{"id":UUID}], decryption="none"))],
        outbounds=[dict(protocol="freedom", settings=dict(redirect="1.1.1.1:443"))]))
    second = monitor.Tunnel("vlbackup", runtime)
    main, backup = first.name, second.name
    selector = monitor.Failover()
    url = "https://" + TARGET + "/"
    def cycle():
        samples = {name:monitor.probe_result(name) for name in (main, backup)}
        values = {name:sample[0] for name, sample in samples.items()}
        print("HTTPS probes", samples)
        selector.choose(values, time.monotonic(), recover=0)
        active, ok, reason = monitor.apply_route(policy, selector, values)
        assert ok, reason
        if active:
            assert pbr.effective_route(policy, active)
        else:
            assert "blackhole default" in run("ip", "-4", "route", "show", "table", "179")
        return active, values
    def marked(name):
        with socket.socket() as sock:
            sock.settimeout(6)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, int(cfg["mark"].split("/")[0],16))
            sock.connect((TARGET,443))
            assert sock.getsockname()[0] == config.TUN_IP[name]
            with tls.wrap_socket(sock,server_hostname=TARGET) as conn:
                conn.sendall(b"GET / HTTP/1.1\r\nHost: 198.18.0.2\r\nConnection: close\r\n\r\n")
                assert conn.recv(512).startswith(b"HTTP/1.1 204")
    gate = ["-p","udp","-s",HOST,"--sport",str(port),"-j","DROP"]
    with subprocess.Popen([os.environ["XRAY_BIN"],"run","-c",str(test_cfg)]) as gateway, \
            patch.object(pbr, "detect", return_value=binding), patch.object(monitor.health,"targets",return_value=(url,)):
        try:
            plans[backup]["log"] = dict(loglevel="warning",access=str(base/"backup-access.log"),error=str(base/"backup-error.log"))
            assert second.ensure(plans[backup])
            run("ip", "route", "add", TARGET+"/32", "dev", backup, "src", second.address, "metric", "10")
            print("Backup route",run("ip","route","get",TARGET,"oif",backup))
            for attempt in range(3):
                active, values = cycle()
                if all(values.values()):
                    break
                time.sleep(.25)
            if not all(values.values()):
                for log in base.glob("backup-*.log"):
                    print(log.read_text()[-800:])
            assert active == main and all(values.values()), (active, values)
            marked(main)
            run("iptables", "-I", "INPUT", *gate)
            try:
                for i in range(monitor.FAILS):
                    active, values = cycle()
                    assert values[main] is None and values[backup] is not None, values
                    assert active == (backup if i+1 == monitor.FAILS else main)
                marked(backup)
                print("PASS real marked HTTPS traffic switched from H3 to VLESS on UDP loss")
                gateway.terminate()
                gateway.wait(timeout=5)
                for _ in range(monitor.FAILS):
                    active, values = cycle()
                assert active is None and not any(values.values())
                with socket.socket() as sock:
                    sock.settimeout(1)
                    sock.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,int(cfg["mark"].split("/")[0],16))
                    assert sock.connect_ex((TARGET,443)) != 0
                print("PASS both down, blackhole active, no leak through the main table")
            finally:
                run("iptables", "-D", "INPUT", *gate)
            for _ in range(4):
                if not first.dev.exists():
                    assert first.ensure(plans[main])
                    run("ip","route","replace",TARGET+"/32","dev",main,"src",first.address)
                active, _ = cycle()
                if active == main:
                    break
            assert active == main
            marked(main)
            print("PASS HTTPS and marked route recovered via H3")
        finally:
            second.close()
            gateway.terminate()
            gateway.wait(timeout=5)
            pbr.reconcile(policy, None)


def saved_nexus(base,runtime,link):
    """Same local H3 peer, via the flat catalog and reviewed role path."""
    from vless import connections, connection_engine, tunnel_library, tunnel_switch
    runtime = runtime / "tunnel-library"
    runtime.mkdir(mode=0o700)
    before=config.read(base/"config.json")
    assert not before.get("main")
    draft=connections.preview(base,[("sample.txt",link.encode())],flat=True,kind="nexus",label="HTTP 3")
    connections.finish(base,"cli",draft["token"],True)
    state=tunnel_library.view(base,runtime)
    row=state["items"][0]
    assert row["available"] and row["type"]=="nexus"
    def public_fixture(host):
        assert host==HOST
        return host
    # The local H3 fixture uses the documentation-only address 192.0.2.10.
    with patch.object(connection_engine,"public_ip",side_effect=public_fixture), \
            patch.object(connections,"inventory",return_value=dict(wans=[WAN])), \
            patch.object(pbr,"detect",return_value=pbr._validate(before)),patch.object(config,"RUN",runtime):
        result=tool_control.execute("verify-tunnel",dict(id=row["id"],rev=state["rev"]),None,base)
        assert result["ok"] and result["stage"]=="nexus" and result["ms"]>0
        assert tunnel_library.view(base,runtime)["items"][0]["check"]==result
        assert config.read(base/"config.json")==before
        choices=dict(main=row["id"])
        info=tunnel_switch.perform(base,runtime,state["rev"],choices)
        assert "nexus" in info["warnings"]
        reply=tunnel_switch.perform(base,runtime,state["rev"],choices,review=lambda x:x==info,verify=nexus.probe)
        assert config.read(base/"config.json")["main"]==link
        assert tunnel_library.view(base,runtime)["roles"]==choices
        tunnel_switch.finish(base,runtime,reply["trial"]["id"],False)
        assert config.read(base/"config.json")==before
    print("PASS saved Nexus H3 probe via network agent, assignment with CONNECT-IP proof and rollback")


def test(base):
    runtime = base / "run"
    runtime.mkdir()
    target = nexus.binary(base)
    target.parent.mkdir(parents=True)
    shutil.copy2(os.environ.get("NEXUS_CLIENT", ROOT / "vless" / target.name),target)
    shutil.copy2(ROOT / "SHA256SUMS",base / "app")
    (base / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve())
    config.update(directory=base, route=dict(rail="wgclt2", table=179, mark="0x21660000/0x3ffe0000", wan=WAN))
    with fixture(base, "h3") as lab:
        link = nexus.encode(dict(protocol="nexus", bundle=lab["bundle"]))
        values = nexus.parse(link)["nexus"]
        probe = nexus.probe(base, link, WAN)
        assert probe["transport"] == "h3" and probe["mtu"] == 1280 and probe["protocol"] == "connect-ip"
        print("PASS TLS 1.3, h3, authenticated echo, CONNECT-IP, bidirectional MTU", probe)
        rejected(lambda: nexus.probe(base, nexus.encode(dict(values, sni="wrong.invalid")), WAN), "TLS")
        rejected(lambda: nexus.probe(base, nexus.encode(dict(values, ca="", pin="")), WAN), "TLS")
        rejected(lambda: nexus.probe(base, link, "missingdev"), "CONNECT-IP")
        bad = nexus.encode(dict(values, token=secrets.token_urlsafe(32)))
        original = (base / "config.json").read_bytes()
        rejected(lambda: config.update(bad, single=True, directory=base), "токен")
        assert original == (base / "config.json").read_bytes()
        print("PASS wrong name, untrusted CA, invalid WAN, rejected token, no partial write")
        with fixture(base, "tcp-only") as tcp:
            port = str(tcp["bundle"]["profile"]["Port"])
            # Count actual TCP attempts. H2 would work on this exact endpoint.
            rule = ["-p", "tcp", "-d", HOST, "--dport", port, "-j", "ACCEPT"]
            run("iptables", "-I", "OUTPUT", *rule)
            try:
                wrong = nexus.encode(dict(protocol="nexus", bundle=tcp["bundle"]))
                rejected(lambda: nexus.probe(base, wrong, WAN), "CONNECT-IP")
                counts = run("iptables", "-nvxL", "OUTPUT", "--line-numbers").splitlines()
                assert next(row for row in counts if "dpt:" + port in row).split()[1] == "0"
            finally:
                run("iptables", "-D", "OUTPUT", *rule)
            print("PASS H2-only endpoint refused, 0 TCP attempts")
        saved_nexus(base,runtime,link)
        panel_test(base, runtime)
        one = config.read(base / "config.json")
        assert one["main"] == link
        assert one["single"] and config.mtu_for(one, "main") == 1280
        cfg = config.update("", BACKUP, directory=base)
        assert not cfg.get("single")
        view = config.status(base, runtime)
        assert view["main"]["type"] == nexus.TYPE and view["backup"]["type"] == "tcp"
        pub = json.dumps([view, versions.catalog(base), chain.catalog(base), chain.listing(base, runtime)])
        assert all(secret not in pub for secret in (link, values["token"], values["pin"], "BEGIN CERTIFICATE"))
        print("PASS Nexus + VLESS pair, redacted public views")
        devices, addresses = chain.layout("primary", cfg)
        plans = chain.render(cfg, cfg["ips"], devices)
        tls = ssl.create_default_context(cadata=values["ca"])
        with patch.object(monitor, "BASE", base), patch.object(monitor, "_tls", return_value=tls):
            tun = monitor.Tunnel(devices[0], runtime, addresses[devices[0]])
            try:
                assert tun.ensure(plans[tun.name])
                pid = tun.child.pid
                assert tun.actual_mtu() == 1280 and tun.received(plans[tun.name])
                assert tun.ensure(plans[tun.name]) and tun.child.pid == pid
                assert (runtime / (tun.name + ".json")).stat().st_mode & 0o777 == 0o600
                assert values["token"].encode() not in Path("/proc", str(pid), "cmdline").read_bytes()
                checks = host_audit.channel(base, Path("/proc"), Path("/sys/class/net"), tun.name,
                                            pid, True, 1280, True, h3=True)
                assert checks["process"] and checks["owner"] is not False and checks["tun"] and checks["mtu"], checks
                run("ip", "route", "add", TARGET + "/32", "dev", tun.name, "src", tun.address)
                exercise(tun, lab, tun.address, TARGET, 65536)
                assert monitor.https_status(tun.name, "https://" + TARGET + "/", timeout=10)
                print("PASS HTTPS over Nexus via production monitor")
                for slot in ("primary", "1"):
                    src = ipv6.address(slot, tun.name)
                    run("ip", "-6", "addr", "add", src + "/128", "dev", tun.name, "nodad")
                    run("ip", "-6", "route", "replace", "2001:db8::2/128", "dev", tun.name)
                    exercise(tun, lab, src, "2001:db8::2", 32768)
                # The reference server permits two concurrent IP streams per
                # token. A third request may fail only for the extra source.
                excess = ipv6.address("2", tun.name)
                run("ip", "-6", "addr", "add", excess + "/128", "dev", tun.name, "nodad")
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(.75)
                    sock.bind((excess, 0))
                    sock.sendto(b"quota", ("2001:db8::2", lab["udp"]))
                    try:
                        sock.recv(32)
                    except socket.timeout:
                        pass
                    else:
                        raise AssertionError("expected gateway IP quota")
                assert tun.child.poll() is None
                exercise(tun, lab, tun.address, TARGET, 8192)
                exercise(tun, lab, src, "2001:db8::2", 8192)
                print("PASS per-token IP quota isolated from owner and first borrower")
                # Retain exactly the same live TUN after a logical role move.
                moved = chain.exchanged(cfg, "main", "backup")
                renamed = chain.render(moved, moved["ips"], chain.names("primary", moved))
                assert tun.ensure(renamed[tun.name]) and tun.child.pid == pid
                print("PASS stable TUN on role swap")
                failover(base, cfg, plans, runtime, tun, tls, values["port"])
            finally:
                tun.close()
            assert not tun.dev.exists() and not list(runtime.glob("*.json"))
        cfg = config.update(rollback=True, directory=base)
        assert cfg["main"] == link and cfg.get("single")
        print("PASS cleanup and rollback to single Nexus")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "panel":
        panel_child(Path(sys.argv[2]))
        sys.exit(0)
    if (os.geteuid() != 0 or os.path.samefile("/proc/self/ns/net", "/proc/1/ns/net") or
            any("UP" in item["flags"] and item["ifname"] != "lo" for item in json.loads(run("ip", "-j", "link")))):
        sys.exit("Run in a new private mount and network namespace")
    # Keep loopback as the sole up device. The production WAN validator
    # requires a non-reserved interface name.
    run("ip", "link", "set", "lo", "down")
    run("ip", "link", "set", "lo", "name", WAN)
    run("ip", "link", "set", WAN, "up")
    run("ip", "addr", "add", HOST + "/32", "dev", WAN)
    # Mirror the synthetic public HTTPS destination in shared_vless_netns.
    # No uplink exists, and the extra address belongs only to private lo.
    run("ip", "addr", "add", "1.1.1.1/32", "dev", WAN)
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp))
