"""Root-only isolated network test: real marks, ip rules, ipsets and packet flow."""
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

PY=sys.executable
SCRIPT=str(Path(__file__).resolve())
IPS=("1.1.1.1","1.0.0.1","8.8.8.8","8.8.4.4","9.9.9.9","4.2.2.2")
if os.environ.get("UDR_TEST_SINGLE_WAN") == "1":
    IPS += ("77.88.8.8",)


def cmd(*args, capture=False, timeout=15):
    return subprocess.run(list(args),check=True,text=True,timeout=timeout,
        stdout=subprocess.PIPE if capture else None).stdout


def server(marker):
    sockets=[]
    try:
        for ip, port in [(ip, 5300) for ip in IPS] + [("8.8.8.8", 443), ("4.2.2.2", 853)]:
            sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
            sock.bind((ip,port))
            sockets.append(sock)
        print("READY",flush=True)
        while True:
            ready,_,_=select.select(sockets,[],[])
            for sock in ready:
                data,addr=sock.recvfrom(1024)
                sock.sendto(marker.encode(),addr)
    finally:
        for sock in sockets: sock.close()


def client(ip,source,port=5300):
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.settimeout(1.2)
        try:
            sock.bind((source,0))
            sock.connect((ip,int(port)))
            sock.sendall(b"test")
            print(sock.recv(1024).decode())
        except OSError as exc:
            print("Client socket:", str(exc), file=sys.stderr)
            print("REFUSED" if isinstance(exc, ConnectionRefusedError) and int(port)==443 else "BLOCK")


def failover_drill(root, apply, ask):
    """Send marked packets through a real transition, including the readiness/receipt protocol."""
    from concurrent.futures import ThreadPoolExecutor
    from unittest.mock import patch
    from vless import config, monitor, pbr, switch_trial

    path = root / "config.json"
    cfg = config.read(path)
    generation = path.stat().st_mtime_ns
    runtime = root / "run"
    runtime.mkdir()
    policy = monitor.Failover()
    policy.active = "vlmain"
    latency = dict(vlmain=33, vlbackup=44)
    pids = dict.fromkeys(policy.names, os.getpid())
    trial = switch_trial.Trial()

    def publish():
        guard = pbr.kill_switch(cfg, policy.active)
        assert guard is True and pbr.effective_route(cfg, policy.active)
        config.save(runtime / "state.json", dict(stamp=time.monotonic(), generation=generation,
                    active=policy.active, pbr_ok=True, kill_switch=guard, latency=latency, pids=pids,
                    switch_trial=trial.result(policy.active, True, guard)))

    publish()
    with patch.object(config, "BASE", root), patch.object(config, "RUN", runtime), ThreadPoolExecutor(1) as pool:
        report = switch_trial.preview()
        assert report["source"] == "main" and report["target"] == "backup"
        assert not (runtime / switch_trial.FILE).exists()
        future = pool.submit(switch_trial.run, "primary", report["ticket"])
        deadline = time.monotonic() + 5
        while not (runtime / switch_trial.FILE).exists():
            if future.done():
                future.result()
            assert time.monotonic() < deadline
            time.sleep(.05)
        for i in range(monitor.FAILS):
            now = time.monotonic()
            job = switch_trial.pending(runtime, generation, now)
            assert job
            policy.choose(latency, now, report["recover"])
            trial.step(job, runtime=runtime, path=path, generation=generation, cfg=cfg, active6=None,
                       policy=policy, preferred="vlmain", latency=latency, pids=pids, busy=False)
            last = i == monitor.FAILS - 1
            assert policy.active == ("vlbackup" if last else "vlmain"), trial.receipt
            apply(policy.active)
            publish()
            ask("8.8.8.8", "BACKUP" if last else "MAIN")
        assert future.result(timeout=5)["mode"] == "switched"
        assert not (runtime / switch_trial.FILE).exists()
        assert latency == dict(vlmain=33, vlbackup=44) and policy.reason == "test"
        now = time.monotonic()
        assert policy.choose(latency, now, report["recover"]) == "vlbackup"
        assert policy.choose(latency, now + report["recover"], report["recover"]) == "vlmain"
        assert policy.reason == "preferred"
        apply(policy.active)
        assert pbr.kill_switch(cfg, "vlmain") is True
        ask("8.8.8.8", "MAIN")
        assert config.read(path) == cfg
        print("Failover preview, guarded switch, live packets and normal recovery verified.", flush=True)


def single_wan_lan(cfg, mgr, root, apply, ask):
    """Exercise UniFi WAN classification with real packets in the test router namespace."""
    from unittest.mock import patch
    from vless import config, pbr, route_sets, routing
    from test_routing import single_wan_fixture

    assert os.stat("/proc/self/ns/net").st_ino != os.stat("/proc/1/ns/net").st_ino
    def mangle(*args):
        cmd("iptables", "-t", "mangle", *args)

    mangle("-D", "PREROUTING", "-j", "UBIOS_PREROUTING_PBR")
    mangle("-F", "UBIOS_PREROUTING_PBR")
    for name in ("PREROUTING_JUMP", "WF_PRE_JUMP", "WF_RESTORE_MARK", "WF_IN_WANS",
                 "WF_IFACE_WAN0", "WF_GROUP_0_SINGLE"):
        mangle("-N", "UBIOS_" + name)
    for rule in single_wan_fixture().splitlines():
        mangle(*rule.split())
    cfg["mark"] = "0x21660000/0x3ffe0000"
    auto = "0x21940000/0x3ffe0000"
    cmd("ip", "-4", "rule", "del", "priority", "1000")
    # As on the UDR, restored marks on reply packets must not route
    # internal destinations back to the egress table after reverse NAT.
    cmd("ip", "-4", "rule", "add", "priority", "900", "to", "10.77.0.0/24", "lookup", "main")
    cmd("ip", "-4", "rule", "add", "priority", "1000", "fwmark", cfg["mark"], "lookup", "179")
    cmd("ip", "-4", "rule", "add", "priority", "1100", "fwmark", auto, "lookup", "201")
    cmd("ip", "route", "add", "default", "via", "192.0.2.2", "dev", "wan0", "table", "201")
    # Only UniFi's iproute2 table alias is simulated; do not edit /etc/iproute2.
    original = pbr._run
    def named(*args, **kwargs):
        out = original(*args, **kwargs)
        if args == ("ip", "-4", "rule", "show"):
            return out.replace("lookup 201", "lookup 201.wan0")
        return out

    assignment = dict(kind="country", value="ru", target="wan")
    included, untouched = "10.77.0.11", "10.77.0.12"
    cfg["routing"] = dict(assignments=[assignment], extra_subnets=included + "/32", extra_mode="policy")
    record = route_sets.name(assignment)
    config.save(root / route_sets.CACHE, {record:dict(timestamp=int(time.time()), nets=["77.88.8.8/32"], token=None)})
    with patch.object(pbr, "_run", side_effect=named):
        for active, via in (("vlmain", "MAIN"), ("vlbackup", "BACKUP"), (None, "BLOCK"), ("vlmain", "MAIN")):
            state = apply(active)
            assert state.get("lan_default"), (state, cmd("iptables", "-t", "mangle", "-S", capture=True))
            assert state["exits"]["counts"].get(record) == 1, state
            for src in ("10.77.0.10", included):
                ask("77.88.8.8", "WAN", src)
                ask("8.8.8.8", via, src)
            ask("8.8.8.8", "WAN", untouched)
            print("PASS single WAN", via, "native and extra LAN, country WAN, unrelated client unchanged", flush=True)
        mgr.chains.sync(routing.TABLES[0])
        ask("8.8.8.8", "BLOCK", included)
        ask("8.8.8.8", "WAN", untouched)
        assert apply("vlmain").get("lan_default")
        ask("8.8.8.8", "MAIN", included)
        mangle("-I", "UBIOS_PREROUTING_PBR", "1", "-s", included, "-j", "MARK", "--set-xmark", auto)
        assert not apply("vlmain").get("lan_default")
        ask("8.8.8.8", "WAN", included)
        print("PASS single WAN guard, repair, precedence of an explicit WAN policy", flush=True)


def router(lan,extra,wireguard,base):
    # Each packet probe starts a fresh client. Load the control plane only on the router.
    from vless import accounting, active_clients, config, dns, pbr, routing, routeconfig as policy, routelists, wan, wantrace
    from test_routing import query, answer
    cfg=dict(rail="wgclt1",table=179,mark="0x200000/0x3ffe0000",wan="wan0",
             routing=dict(mode="geoip",countries="cn",direct_domains="direct.example",
                          tunnel_domains="tunnel.example",direct_subnets="4.2.2.2",
                          extra_subnets="10.88.0.0/24\n10.89.0.0/24",extra_mode="policy"))
    p=Path(base)
    trace_dir = p / "trace"
    trace_dir.mkdir()
    link = "vless://12345678-1234-1234-1234-123456789abc@%s:443?security=none"
    config.save(trace_dir / "config.json", dict(cfg, main=link % "192.0.2.2", backup=link % "192.0.2.3",
                                                ips=["192.0.2.2", "192.0.2.3"]))
    trace = wantrace.trace("main", max_hops=3, directory=trace_dir)
    assert trace["reached"], trace
    assert len(trace["hops"]) == 1 and trace["hops"][0]["rtt_ms"] is not None, trace
    assert "address" not in trace["hops"][0], trace
    config.save(p/"config.json", cfg)
    assert routing.discover_vpn_subnets(p) == [
        {"cidr":"10.88.0.0/24","interface":"tlprt0","configured":True,"kind":"teleport"},
        {"cidr":"10.89.0.0/24","interface":"wgsrv0","configured":True,"kind":"wireguard"}
    ]
    mgr=routing.Manager(p,p)
    cmd("iptables","-t","mangle","-N","UBIOS_PREROUTING_PBR")
    cmd("iptables","-t","mangle","-A","PREROUTING","-j","UBIOS_PREROUTING_PBR")
    # Match the UDR7's Internet PBR plus local TCP/UDP DNS companions.
    # An explicit native destination remains protected before the broad rule.
    cmd("iptables","-t","mangle","-A","UBIOS_PREROUTING_PBR","-i","br7","-d","1.0.0.1/32",
        "-j","MARK","--set-xmark","0x210000/0x3fff0000")
    cmd("ipset","create","UBIOS_trafficroute_net4_1","hash:net","family","inet")
    cmd("ipset","add","UBIOS_trafficroute_net4_1","10.77.0.10/32")
    cmd("ipset","create","UBIOS_local_network","hash:net","family","inet")
    cmd("ipset","add","UBIOS_local_network","10.77.0.0/24")
    cmd("ipset","add","UBIOS_local_network","10.88.0.0/24")
    cmd("ipset","add","UBIOS_local_network","10.89.0.0/24")
    src=["-m","set","--match-set","UBIOS_trafficroute_net4_1","src"]
    mark=["-j","MARK","--set-xmark","0x210000/0x3fff0000"]
    broad=src+["-m","set","!","--match-set","UBIOS_local_network","dst"]
    for action in (mark,["-j","RETURN"]):
        cmd("iptables","-t","mangle","-A","UBIOS_PREROUTING_PBR",*broad,*action)
    for proto in ("tcp","udp"):
        local=["-p",proto,*src,"-m","set","--match-set","UBIOS_local_network","dst",
               "-m",proto,"--dport","53"]
        for action in (mark,["-j","RETURN"]):
            cmd("iptables","-t","mangle","-A","UBIOS_PREROUTING_PBR",*local,*action)
    cmd("ip","-4","rule","add","priority","1000","fwmark",cfg["mark"],"lookup","179")
    cmd("ip","-4","rule","add","priority","2000","fwmark","0x10000/0x10000","blackhole")

    def cache(nets):
        d=policy.normalize(cfg["routing"])
        config.save(p/"route-lists.json",dict(key=routelists.key_for(d),timestamp=int(time.time()),nets=nets))

    def apply(active):
        # Same route+filter machinery as real failover; no dependency on
        # named table aliases on this isolated test VM.
        pbr._firewall(cfg,active)
        pbr._routes(cfg,active)
        mgr.reconcile(cfg,active,[])
        if mgr.exits.bank.thread:
            mgr.exits.bank.thread.join(15)
            assert not mgr.exits.bank.busy()
        if mgr.lists.thread and mgr.lists.thread.is_alive():
            mgr.lists.thread.join(10)
        mgr.reconcile(cfg,active,[])
        state=mgr.status()
        assert not state["error"],state
        assert state["ready"],state
        if cfg["routing"].get("mode") in ("geoip","blocked","only_countries"):
            assert state["effective_mode"]==cfg["routing"]["mode"],state
        return state

    def local_packet(ip, expected, port=5300):
        got = cmd(PY, SCRIPT, "client", ip, "0.0.0.0", str(port), capture=True, timeout=5).strip()
        if got != expected:
            for table, chain in (("mangle", "OUTPUT"), ("mangle", "UVS4M"), ("mangle", "UVS4D"),
                                 ("mangle", "UVS4G"), ("mangle", "UVS4F"), ("nat", "POSTROUTING")):
                subprocess.run(["iptables", "-t", table, "-nvxL", chain])
            subprocess.run(["ip", "-4", "route", "get", ip, "from", "192.0.2.1",
                            "mark", cfg["mark"].split("/")[0]])
            subprocess.run(["ip", "-4", "neigh", "show"])
            subprocess.run(["ip", "-s", "link", "show", "vlmain"])
        assert got == expected, (ip, got, expected, mgr.status())

    def ask(ip,expected,src="10.77.0.10",ns=lan,port=5300):
        got=cmd("ip","netns","exec",ns,PY,SCRIPT,"client",ip,src,str(port),capture=True,timeout=5).strip()
        if got!=expected:
            print("status:",mgr.status(),flush=True)
            print(cmd("iptables","-t","mangle","-S",capture=True),flush=True)
            print(cmd("iptables","-t","filter","-S",capture=True),flush=True)
        assert got==expected,(ip,src,got,expected)

    def learn(domain, ip, ttl=3600):
        # A learned address must outlive the whole failover scenario even
        # under software emulation. Exercise expiration separately below.
        msg = query(domain)
        mgr.learn(msg, answer(msg, ip, ttl=ttl))

    try:
        if os.environ.get("UDR_TEST_SINGLE_WAN") == "1":
            single_wan_lan(cfg, mgr, p, apply, ask)
            return
        cache(["1.1.1.1/32","1.0.0.1/32"])
        state=apply("vlmain")
        assert "DNS-правил: 2" in state["native_reason"], state
        local_packet("1.0.0.1", "WAN")
        cfg["routing"]["router_pbr"] = "primary"
        preview = apply("vlmain")["router_pbr"]
        assert preview.get("destinations") == 1, preview
        local_packet("1.0.0.1", "MAIN")
        local_packet("8.8.8.8", "WAN")
        cfg["ips"] = ["1.0.0.1", "192.0.2.3"]
        apply("vlmain")
        local_packet("1.0.0.1", "WAN")
        cfg.pop("ips")
        apply("vlbackup")
        local_packet("1.0.0.1", "BACKUP")
        apply(None)
        local_packet("1.0.0.1", "BLOCK")
        local_packet("8.8.8.8", "WAN")
        apply("vlmain")
        local_packet("1.0.0.1", "MAIN")
        print("Router OUTPUT matches only explicit UniFi destinations and protects endpoints: OK",flush=True)
        cloud = dns.normalized(dict(router=True, cloud=True, encrypted_ips="4.2.2.2"))
        cmd("ipset", "create", dns.UISET, "hash:ip", "family", "inet", "timeout", "600")
        cmd("ipset", "add", dns.UISET, "8.8.8.8")
        with_cloud = (dns.OUTPUT_FILTER, dns.EGRESS, ("iptables", "mangle", "OUTPUT"))
        for channel, result in (("vlmain", "MAIN"), ("vlbackup", "BACKUP"), (None, "BLOCK")):
            apply(channel)
            rules = dns._specs(cfg, cloud, [], channel, set())
            for key in with_cloud:
                dns._sync(key, rules[key])
            local_packet("8.8.8.8", result, 443)
            local_packet("4.2.2.2", result, 853)
            local_packet("8.8.8.8", "WAN")
        for key in reversed(with_cloud):
            dns._sync(key, [])
        cmd("ipset", "destroy", dns.UISET)
        apply("vlmain")
        print("UniFi cloud and encrypted DNS follow the final local egress: OK", flush=True)
        learn("direct.example", "8.8.4.4")
        learn("tunnel.example", "1.1.1.1")
        ask("1.1.1.1","MAIN")
        # A replied UDP session identifies the tunnel via its NAT reply tuple.
        # This read is independent of the opt-in byte counters below.
        groups, limited = active_clients._counts(active_clients.router_reconnect.table_snapshot(),
                {"10.77.0.10":"02:00:00:00:00:10"}, {config.TUN_IP["vlmain"]:("primary","main",1)})
        assert not limited and any(group[2:4] == ["primary","main"] and group[-1] > 0 for group in groups)
        assert not (p / accounting.SETTINGS).exists()
        accounting.configure(True, p)
        meter = accounting.Collector(p, p)
        try:
            meter.poll()
            ask("1.1.1.1","MAIN")
            meter.poll()
            usage = accounting.report(1, p, p)
            assert usage["running"] and usage["rx"] > 0 and usage["tx"] > 0, usage
            ask("8.8.4.4","WAN")
            meter.poll()
            assert accounting.report(1, p, p) == usage
            accounting.configure(False, p)
            meter.poll()
            assert not accounting.report(7, p, p)["enabled"]
            assert accounting.report(30, p, p)["tx"] == usage["tx"]
            hook = "UVT" + accounting.settings(p)["key"]
            assert hook not in cmd("iptables", "-t", "mangle", "-S", capture=True)
            assert hook not in cmd("ipset", "list", "-n", capture=True)
        finally:
            meter.close()
        ask("1.0.0.1","MAIN")
        ask("8.8.4.4","WAN")
        ask("4.2.2.2","WAN")
        ask("8.8.8.8","MAIN")
        failover_drill(trace_dir, apply, ask)
        # A listener exists on every egress. Only plain Vision should refuse a
        # marked packet. A timeout, silent DROP or usable WAN path would fail.
        vision = link.replace("security=none", "security=tls&sni=example.com&flow=xtls-rprx-vision")
        selected = dict(cfg, main=vision % "192.0.2.2", backup=(vision % "192.0.2.3") + "-udp443")
        for dev, result in (("vlmain", "REFUSED"), ("vlbackup", "BACKUP")):
            apply(dev)
            pbr._firewall(pbr.firewall_policy(selected, dev), dev)
            assert pbr.kill_switch(selected, dev) is True
            ask("8.8.8.8", result, port=443)
            ask("8.8.8.8", "WAN", "10.77.0.11", port=443)
            ask("8.8.8.8", "MAIN" if dev == "vlmain" else "BACKUP")
        apply("vlmain")
        ask("8.8.8.8", "MAIN", port=443)
        print("Vision refuses UDP/443 on LAN only, direct WAN and explicit UDP/443 still reply.", flush=True)
        ask("9.9.9.9","WAN","10.77.0.11")
        ask("1.1.1.1","MAIN","10.77.0.11")
        learn("tunnel.example", "9.9.9.9")
        ask("9.9.9.9","MAIN","10.77.0.11")
        # A fresh country member with no explicit force rule remains direct.
        cache(["1.1.1.1/32","1.0.0.1/32","4.2.2.2/32","8.8.8.8/32"])
        # Explicit refresh uses real swap; bypass network fetching with local
        # deterministic list data in the integration test.
        from unittest.mock import patch
        with patch("vless.routelists.download",return_value=["1.1.1.1/32","1.0.0.1/32","4.2.2.2/32","8.8.8.8/32"]):
            config.refresh_lists(p)
            apply("vlmain")
        ask("8.8.8.8","WAN")
        print("GeoIP, direct CIDR/domain, forced domain and native explicit route: OK",flush=True)
        ask("8.8.8.8","WAN","10.88.0.2",extra)
        ask("9.9.9.9","MAIN","10.88.0.2",extra)
        ask("8.8.8.8","WAN","10.89.0.2",wireguard)
        ask("9.9.9.9","MAIN","10.89.0.2",wireguard)
        cfg["routing"]["extra_mode"]="all"
        apply("vlmain")
        ask("8.8.8.8","MAIN","10.88.0.2",extra)
        ask("8.8.8.8","MAIN","10.89.0.2",wireguard)
        # Reprovisioning can briefly restore a connected route while the
        # monitor still considers it absent. Assert a kernel DROP, not just
        # a missing reply, and keep both local LAN and the other client up.
        def dropped():
            counters = cmd("iptables", "-nvxL", "UVR4U", capture=True)
            return sum(int(row.split()[0]) for row in counters.splitlines()
                       if len(row.split()) > 2 and row.split()[2] == "DROP")

        for dev, octet, ns, peer, other in (("wgsrv0", "89", wireguard, "88", extra),
                                             ("tlprt0", "88", extra, "89", wireguard)):
            net = "10." + octet + ".0."
            cmd("ip", "addr", "del", net + "1/24", "dev", dev)
            assert apply("vlmain")["missing"] == [net + "0/24"]
            assert "-i " + dev + " -j DROP" in cmd("ip6tables", "-S", "UVR6G", capture=True)
            cmd("ip", "addr", "add", net + "1/24", "dev", dev)
            before = dropped()
            ask("9.9.9.9", "BLOCK", net + "2", ns)
            ask("8.8.8.8", "BLOCK", net + "2", ns)
            assert dropped() == before + 2
            ask("9.9.9.9", "MAIN", "10." + peer + ".0.2", other)
            ask("8.8.8.8", "WAN")
            assert not apply("vlmain")["missing"]
            ask("9.9.9.9", "MAIN", net + "2", ns)
        # A saved nomination must not follow the source to a different
        # interface. Confirmation is needed before intentional direct access.
        cfg["routing"]["extra_subnets"]="10.88.0.0/24@tlprt9\n10.89.0.0/24@wgsrv0"
        cfg["routing"]["extra_mode"]="policy"
        assert apply("vlmain")["missing"] == ["10.88.0.0/24"]
        before = dropped()
        ask("8.8.8.8", "BLOCK", "10.88.0.2", extra)
        assert dropped() == before + 1
        ask("8.8.8.8", "WAN", "10.89.0.2", wireguard)
        cfg["routing"]["extra_subnets"]="10.88.0.0/24@tlprt0\n10.89.0.0/24@wgsrv0"
        assert not apply("vlmain")["missing"]
        ask("8.8.8.8", "WAN", "10.88.0.2", extra)
        ask("9.9.9.9", "MAIN", "10.88.0.2", extra)
        print("WireGuard Server and Teleport route loss: guard counters, binding and recovery OK", flush=True)
        cfg["routing"]["devices"]="02:00:00:00:00:10 direct"
        apply("vlmain")
        ask("9.9.9.9","WAN")
        cfg["routing"]["devices"]="02:00:00:00:00:10 vpn"
        apply("vlmain")
        ask("4.2.2.2","MAIN")
        ask("8.8.8.8","MAIN","10.77.0.11")
        print("MAC overrides and VPN-server subnets: OK",flush=True)
        cfg["routing"]["devices"]=""
        apply("vlbackup")
        ask("9.9.9.9","BACKUP")
        ask("8.8.8.8","WAN")
        ask("9.9.9.9","BACKUP","10.77.0.11")
        apply(None)
        ask("9.9.9.9","BLOCK")
        ask("1.0.0.1","BLOCK")
        ask("4.2.2.2","WAN")
        ask("8.8.8.8","WAN")
        cmd("ipset", "test", routing.TUNNEL, "9.9.9.9")
        ask("9.9.9.9","BLOCK","10.77.0.11")
        ask("9.9.9.9","BLOCK","10.88.0.2",extra)
        ask("9.9.9.9","BLOCK","10.89.0.2",wireguard)
        print("Failover and both-down fail-closed except explicit direct traffic: OK",flush=True)
        # Only .10 is in UniFi PBR. After DNS expiry .11 returns to its
        # default path, while .10 remains blocked with both tunnels down.
        learn("tunnel.example", "9.9.9.9", ttl=1)
        time.sleep(1.2)
        ask("9.9.9.9","WAN","10.77.0.11")
        ask("9.9.9.9","BLOCK","10.77.0.10")
        print("Expired DNS override restores the configured per-client policy: OK", flush=True)
        pair = dict(cfg, main=link % "192.0.2.2", backup=link % "192.0.2.3")
        config.save(p / "config.json", pair)
        generation = (p / "config.json").stat().st_mtime_ns
        args = (pair, "primary", config.NAMES, p, generation)
        assert wan.activate(*args) is None
        consent = dict(profile="primary", current=wan.signature(pair), allowed=True, confirm_direct=True)
        # Use the service's real kernel lifetime. Booting a fresh process for
        # every client can exhaust a shorter lease on an emulated router.
        with patch("vless.pbr.detect", return_value=pbr._validate(cfg)):
            wan.configure(consent, p)
            assert wan.activate(*args)
            mgr.reconcile(dict(cfg, _wan_lease=True), None, [])
            assert wan.verify(cfg), mgr.status()
            local_packet("1.0.0.1", "BLOCK")
            ask("9.9.9.9","WAN")
            ask("1.0.0.1","WAN")
            ask("9.9.9.9","WAN","10.88.0.2",extra)
            ask("9.9.9.9","WAN","10.89.0.2",wireguard)
            # Even with a valid lease, router-originated packets cannot
            # follow the emergency forwarding route.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, int(cfg["mark"].split("/")[0], 16))
                sock.settimeout(.5)
                try:
                    sock.sendto(b"test", ("9.9.9.9", 5300))
                    sock.recv(32)
                except OSError:
                    pass
                else:
                    raise AssertionError("Emergency route was used by the router itself")
            deadline = wan.activate(*args)
            assert deadline and wan.verify(cfg)
            time.sleep(max(0, deadline - time.monotonic()) + 1)
            assert not wan.verify(cfg)
            ask("9.9.9.9","BLOCK")
            ask("1.0.0.1","BLOCK")
            ask("8.8.8.8","WAN")
            assert wan.activate(*args)
            ask("9.9.9.9","WAN")
            wan.configure(dict(consent, allowed=False, confirm_direct=False), p)
            ask("9.9.9.9","BLOCK")
            assert not wan.activate(*args)
            apply("vlmain")
            wan.cleanup(cfg)
            assert pbr.lease_name(cfg) not in cmd("ipset","list","-n",capture=True)
            ask("9.9.9.9","MAIN")
        print("Emergency WAN, kernel expiry, revocation, Teleport and WireGuard Server paths: OK",flush=True)
        cfg["routing"].update(mode="blocked",list_urls="https://example.com/list")
        cache(["9.9.9.9/32"])
        apply("vlbackup")
        ask("9.9.9.9","BACKUP")
        ask("8.8.8.8","WAN")
        ask("1.0.0.1","BACKUP")
        print("Blocked-list mode and preservation of explicit UniFi destination: OK",flush=True)
        # Explicit operator confirmation changes ONLY native destination
        # preservation. Our VPN marks/blackhole and direct policies remain.
        cfg["routing"]["native_scope"]="full"
        apply("vlbackup")
        ask("1.0.0.1","WAN")
        ask("9.9.9.9","BACKUP")
        apply(None)
        ask("9.9.9.9","BLOCK")
        ask("1.0.0.1","WAN")
        print("Explicit full-Internet scope and fail-closed VPN: OK",flush=True)
        apply("vlbackup")
        cfg["routing"]={}
        mgr.reconcile(cfg,"vlbackup",[])
        ask("8.8.8.8","BACKUP")
        ask("9.9.9.9","WAN","10.77.0.11")
        local_packet("1.0.0.1", "WAN")
        assert "UVS4M" not in cmd("iptables","-t","mangle","-S",capture=True)
        assert "UVS4G" not in cmd("iptables","-t","mangle","-S",capture=True)
        assert "UVR4P" not in cmd("iptables","-t","mangle","-S",capture=True)
        assert "UVR4U" not in cmd("iptables","-t","filter","-S",capture=True)
        assert "UBIOS_PREROUTING_PBR" in cmd("iptables","-t","mangle","-S",capture=True)
        print("Module disable restores native PBR and preserves unrelated chains: OK",flush=True)
    finally:
        if mgr.lists.thread and mgr.lists.thread.is_alive():
            mgr.lists.thread.join(10)
        mgr.cleanup()
        pbr._routes(cfg,None,remove=True)
        pbr._firewall(cfg,None,remove=True)


def run():
    token=secrets.token_hex(3)
    r,c,x,g,m,b,w=["uvr-"+token+"-"+n for n in "rcxgmbw"]
    processes,names,interfaces=[],[],[]
    def ip(ns,*args): return cmd("ip","-n",ns,*args)
    def ns(ns,*args): return cmd("ip","netns","exec",ns,*args)
    def mac(ns, dev):
        snapshot = cmd("ip", "-n", ns, "-j", "link", "show", "dev", dev, capture=True)
        return json.loads(snapshot)[0]["address"]
    def link(n,ns1,name1,addr1,ns2,name2,addr2):
        a,z="uv"+token+str(n)+"a","uv"+token+str(n)+"b"
        interfaces.extend([a,z])
        cmd("ip","link","add",a,"type","veth","peer","name",z)
        cmd("ip","link","set",a,"netns",ns1)
        cmd("ip","link","set",z,"netns",ns2)
        for s,old,new,addr in ((ns1,a,name1,addr1),(ns2,z,name2,addr2)):
            ip(s,"link","set",old,"name",new)
            ip(s,"addr","add",addr,"dev",new)
            ip(s,"link","set",new,"up")
            ns(s,"sysctl","-qw","net.ipv4.conf.%s.rp_filter=0"%new)
    def start(space,marker):
        proc=subprocess.Popen(["ip","netns","exec",space,PY,SCRIPT,"server",marker],
                              stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        processes.append(proc)
        ready,_,_=select.select([proc.stdout],[],[],5)
        if not ready or proc.stdout.readline().strip()!="READY":
            raise RuntimeError("echo server did not start")
    try:
        for s in (r,c,x,g,m,b,w):
            cmd("ip","netns","add",s);names.append(s)
            ip(s,"link","set","lo","up")
            ns(s,"sysctl","-qw","net.ipv4.conf.all.rp_filter=0","net.ipv4.conf.default.rp_filter=0")
        link(1,r,"br7","10.77.0.1/24",c,"eth0","10.77.0.10/24")
        ip(c,"link","set","eth0","address","02:00:00:00:00:10")
        ip(c,"addr","add","10.77.0.11/24","dev","eth0")
        if os.environ.get("UDR_TEST_SINGLE_WAN") == "1":
            ip(c,"addr","add","10.77.0.12/24","dev","eth0")
        link(2,r,"tlprt0","10.88.0.1/24",x,"eth0","10.88.0.2/24")
        link(6,r,"wgsrv0","10.89.0.1/24",g,"eth0","10.89.0.2/24")
        link(3,r,"vlmain","198.18.253.1/32",m,"eth0","203.0.113.1/32")
        link(4,r,"vlbackup","198.18.253.2/32",b,"eth0","203.0.113.1/32")
        link(5,r,"wan0","192.0.2.1/24",w,"eth0","192.0.2.2/24")
        ns(r,"sysctl","-qw","net.ipv4.ip_forward=1")
        ip(c,"route","add","default","via","10.77.0.1")
        ip(x,"route","add","default","via","10.88.0.1")
        ip(g,"route","add","default","via","10.89.0.1")
        ip(r,"route","add","default","via","192.0.2.2")
        # Production TUNs have no ARP. Our simulated /32 veth peers
        # otherwise lose the return neighbour on kernels requiring an
        # on-link ARP sender. Keep link-layer setup inside this fixture.
        for space, name, tunnel in ((m, "vlmain", "198.18.253.1"), (b, "vlbackup", "198.18.253.2")):
            ip(space, "route", "add", tunnel + "/32", "dev", "eth0", "scope", "link")
            ip(space, "neigh", "replace", tunnel, "lladdr", mac(r, name), "nud", "permanent", "dev", "eth0")
            peer_mac = mac(space, "eth0")
            for dest in IPS:
                ip(r, "neigh", "replace", dest, "lladdr", peer_mac, "nud", "permanent", "dev", name)
        for net in ("10.77.0.0/24","10.88.0.0/24","10.89.0.0/24"):
            ip(w,"route","add",net,"via","192.0.2.1")
        for space,marker in ((m,"MAIN"),(b,"BACKUP"),(w,"WAN")):
            for dest in IPS:
                ip(space,"addr","add",dest+"/32","dev","eth0")
            start(space,marker)
        with tempfile.TemporaryDirectory() as tmp:
            # The router runs the entire scenario, including many fresh
            # Python processes and expected packet timeouts under emulation.
            # A software-emulated guest can be much slower than native Linux.
            # Keep each packet, subprocess and handover deadline unchanged.
            limit = int(os.environ.get("TEST_ROUTER_SCENARIO_TIMEOUT", "200"))
            cmd("ip","netns","exec",r,PY,SCRIPT,"router",c,x,g,tmp,timeout=limit)
    finally:
        for proc in processes:
            proc.terminate()
            try: proc.wait(timeout=3)
            except subprocess.TimeoutExpired: proc.kill();proc.wait()
        for s in reversed(names):
            subprocess.run(["ip","netns","del",s],capture_output=True,timeout=5)
        for i in interfaces:
            subprocess.run(["ip","link","del",i],capture_output=True,timeout=5)


if __name__=="__main__":
    if len(sys.argv)==1: run()
    elif sys.argv[1]=="server": server(sys.argv[2])
    elif sys.argv[1]=="client": client(*sys.argv[2:])
    elif sys.argv[1]=="router": router(*sys.argv[2:])
