"""Exercise two managed PBR rails and a foreign one on a private Linux router."""
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import baseline, config, pbr, profiles, return_routes, routeconfig, routelists, routing, shared
from vless import direct_rules, dns, dnswire, ipv6, netfilter

PRIMARY = dict(rail="wgclt1", table=179, mark="0x200000/0x3ffe0000", wan="wan0")
SECOND = dict(rail="wgclt2", table=180, mark="0x220000/0x3ffe0000", wan="wan0", enabled=True)
THIRD = dict(rail="wgclt3", table=181, mark="0x240000/0x3ffe0000", wan="wan0")
LINKS = ("wan0", "vlmain", "vlr1m", "other0", "vlbackup")
MAC = "02:22:33:44:55:66"
SENDER = """
import socket, sys
print("ready", flush=True)
for line in sys.stdin:
    source,dest,port = line.split()
    with socket.socket(socket.AF_INET6 if ':' in dest else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((source,0))
        s.sendto(b"probe",(dest,int(port)))
    print("ok", flush=True)
"""


def cmd(*args):
    return subprocess.run(list(map(str, args)), text=True, stdout=subprocess.PIPE,
                          check=True, timeout=15).stdout


def setup(client):
    cmd("ip", "link", "add", "br7", "type", "veth", "peer", "name", "pc")
    cmd("ip", "link", "set", "pc", "netns", client)
    cmd("ip", "link", "set", "br7", "up")
    cmd("ip", "addr", "add", "10.77.0.1/24", "dev", "br7")
    cmd("ip", "-6", "addr", "add", "2001:db8:7::1/64", "dev", "br7", "nodad")
    cmd("ip", "-n", client, "link", "set", "pc", "address", MAC)
    cmd("ip", "-n", client, "link", "set", "pc", "up")
    cmd("sysctl", "-qw", "net.ipv4.ip_forward=1", "net.ipv6.conf.all.forwarding=1",
        "net.ipv4.conf.all.rp_filter=0", "net.ipv4.conf.br7.rp_filter=0")
    # A second ingress represents two WireGuard Server clients after
    # decapsulation. Source-specific routes keep LAN probes on br7.
    cmd("ip", "link", "add", "wgsrv8", "type", "veth", "peer", "name", "remote", "netns", client)
    cmd("ip", "link", "set", "wgsrv8", "up")
    cmd("ip", "-n", client, "link", "set", "remote", "up")
    for fam, prefix, bits, flags in (("-4", "10.78.0.", "/24", ()), ("-6", "2001:db8:8::", "/64", ("nodad",))):
        cmd("ip", fam, "addr", "add", prefix + "1" + bits, "dev", "wgsrv8", *flags)
        for n in ("14", "15"):
            cmd("ip", "-n", client, fam, "addr", "add", prefix + n + bits, "dev", "remote", *flags)
            cmd("ip", "-n", client, fam, "rule", "add", "from", prefix + n, "table", "188")
        cmd("ip", "-n", client, fam, "route", "add", "default", "via", prefix + "1",
            "dev", "remote", "onlink", "table", "188")
    for dev in LINKS + ("tlprt8", "tlprt9"):
        cmd("ip", "link", "add", dev, "type", "dummy")
        cmd("ip", "link", "set", dev, "up")
    cmd("ip", "addr", "add", "10.8.0.1/24", "dev", "tlprt8")
    for n, dev in enumerate(LINKS):
        cmd("ip", "addr", "add", "192.0.%d.1/24" % (n+2), "dev", dev)
        cmd("ip", "-6", "addr", "add", "2001:db8:%d::1/64" % (n+10), "dev", dev, "nodad")
    for family, tool in (("-4", "iptables"), ("-6", "ip6tables")):
        cmd("ip", family, "route", "add", "default", "dev", "wan0")
        cmd(tool, "-t", "mangle", "-N", "UBIOS_PREROUTING_PBR")
        cmd(tool, "-t", "mangle", "-A", "PREROUTING", "-j", "UBIOS_PREROUTING_PBR")
        for n, (route, dev) in enumerate(zip((PRIMARY, SECOND, THIRD), LINKS[1:]), 1):
            src = ("10.77.0.1%d/24" if family == "-4" else "2001:db8:7::1%d/64") % n
            cmd("ip", "-n", client, family, "addr", "add", src, "dev", "pc",
                *(() if family == "-4" else ("nodad",)))
            mark = hex(int(route["mark"].split("/")[0],16) | 0x10000) + "/0x3fff0000"
            cmd("ip", family, "rule", "add", "priority", 100+n, "fwmark", route["mark"], "lookup", route["table"])
            if family == "-6" or route == THIRD:
                cmd("ip", family, "route", "add", "default", "dev", dev, "table", route["table"])
            if family == "-4":
                # Both explicit native rules match an address in the GeoIP set.
                dest = ("1.0.0.1", "8.8.8.8", "9.9.9.9")[n-1]
                cmd(tool,"-t","mangle","-A","UBIOS_PREROUTING_PBR","-i","br7","-s",src.split("/")[0],
                    "-d",dest,"-j","MARK","--set-xmark",mark)
            cmd(tool,"-t","mangle","-A","UBIOS_PREROUTING_PBR","-i","br7","-s",src.split("/")[0],
                "-j","MARK","--set-xmark",mark)
        cmd(tool,"-t","mangle","-A","UBIOS_PREROUTING_PBR","-i","br7","-j","CONNMARK","--save-mark")
        cmd("ip",family,"rule","add","priority","110","fwmark","0x10000/0x10000","blackhole")
        cmd("ip","-n",client,family,"route","add","default","via",
            "10.77.0.1" if family=="-4" else "2001:db8:7::1")
        cmd(tool, "-t", "mangle", "-N", "PROBE_OUT")
        cmd(tool, "-t", "mangle", "-A", "POSTROUTING", "-p", "udp", "--dport", "51000", "-j", "PROBE_OUT")
        for dev in LINKS:
            match = ["-m","mark","--mark","0x250000/0x3fff0000"] if dev=="other0" else []
            cmd(tool, "-t", "mangle", "-A", "PROBE_OUT", "-o", dev, *match, "-j", "RETURN")
    # The second VPN address already carries a managed primary mark.
    cmd("iptables", "-t", "mangle", "-A", "UBIOS_PREROUTING_PBR", "-i", "wgsrv8",
        "-s", "10.78.0.15", "-j", "MARK", "--set-xmark", "0x210000/0x3fff0000")
    cmd("iptables", "-t", "mangle", "-N", "PROBE_DNS")
    cmd("iptables", "-t", "mangle", "-A", "INPUT", "-i", "br7", "-p", "udp", "--dport", "53", "-j", "PROBE_DNS")
    for mark in ("0x0/0x10000", "0x10000/0x10000"):
        cmd("iptables", "-t", "mangle", "-A", "PROBE_DNS", "-m", "mark", "--mark", mark,
            "-m", "connmark", "--mark", mark, "-j", "RETURN")


def manual_pause(base, send):
    """Keep the original marks in UniFi and exercise a pause under real DNS/route hooks."""
    path = base / "direct.json"
    pairs = ((PRIMARY, "vlmain", pbr.TUNNELS), (SECOND, "vlr1m", ("vlr1m", "vlr1b")))
    # UDR also has a separate late lookup for the UniFi Kill Switch bit.
    cmd("ip", "-6", "rule", "add", "priority", 65533, "fwmark", "0x10000/0x10000", "lookup", 251)
    for slot, entry in (("primary", PRIMARY), ("1", SECOND)):
        assert ipv6.policy(entry, slot, check_only=True) == "unifi"
    cmd("ip", "-6", "route", "add", "default", "dev", "wan0", "table", 251)
    try:
        ipv6.policy(PRIMARY, "primary", check_only=True)
    except RuntimeError as exc:
        assert "IPv6" in str(exc)
    else:
        raise AssertionError("A forwarding table was mistaken for a UniFi drop policy")
    cmd("ip", "-6", "route", "del", "default", "dev", "wan0", "table", 251)
    cmd("ip", "-6", "route", "add", "blackhole", "default", "table", 251)
    native_rules = ipv6._rules()
    for slot, entry in (("primary", PRIMARY), ("1", SECOND)):
        assert ipv6.policy(entry, slot, check_only=True) == "unifi"

    def snapshot():
        return {key: pbr.rule_snapshot(*key) for key in direct_rules._TABLES}

    def verify(dev):
        for dest in ("9.9.9.9", "2606:4700:4700::1111"):
            send(1, dest, dev)
            send(2, dest, dev)
            send(3, dest, "other0")

    lease = direct_rules.Lease(path)
    rules = dns._specs(PRIMARY, dnswire.normalize(dict(router=True, intercept=True, block_dot=True)),
                       ["br7"], None, set())
    try:
        for entry, name, tunnels in pairs:
            pbr._firewall(entry, None, tunnels=tunnels)
            pbr._routes(entry, None, tunnels=tunnels)
        for key, specs in rules.items():
            dns._sync(key, specs)
        before = snapshot()
        verify(None)
        with patch.object(direct_rules.cloud_dns, "sync", return_value=False), netfilter.snapshots():
            assert not lease.prepare([PRIMARY["mark"], SECOND["mark"]], ["br7"], PRIMARY["wan"])
        verify(None)
        for _ in range(2):
            with netfilter.snapshots():
                lease.renew()
            verify("wan0")
        # A partial lease must not silently grow back on the next heartbeat.
        cmd("ipset", "flush", direct_rules._name(lease.token, 4))
        try:
            lease.renew()
        except RuntimeError:
            pass
        else:
            raise AssertionError("The controller re-opened a revoked lease")
        direct_rules.recover(path)
        assert native_rules == ipv6._rules()
        assert before == snapshot() and not path.exists()
        assert lease.token not in cmd("ipset", "list", "-n")
        verify(None)
    finally:
        lease.close()
        for key in rules:
            dns._sync(key, [])
        for entry, name, tunnels in pairs:
            pbr._firewall(entry, name, tunnels=tunnels, active6=name)
            pbr._routes(entry, name, tunnels=tunnels)
    print("Manual WAN: two IPv4/IPv6 rails, foreign PBR unchanged, partial expiry, recovery and DNS guard: OK",flush=True)


def assigned_exits(base, mgr, send):
    """Three exit policies in one LAN, failover, server movement, lost rules and cleanup."""
    from test_routing import query, answer
    from vless import chain, pin_routes, route_sets
    link = "vless://11111111-2222-3333-4444-555555555555@203.0.113.%d:443?security=none"
    local = dict(PRIMARY, main=link%10, backup=link%11, ips=["203.0.113.10","203.0.113.11"],
                 _guard_confirmed=True, _exit_live=["vlmain","vlbackup"], ipv6="route", _active6="vlmain",
                 dns=dict(router=True))
    other = dict(SECOND, main=link%20, backup=link%21, ips=["203.0.113.20","203.0.113.21"], ipv6="route")
    config.save(base/profiles.REGISTRY, {"1":other})
    named = {(r["mark"],str(r["table"]),r["rail"]) for r in (PRIMARY,SECOND,THIRD)}
    server = "vless:primary:wgclt1:" + chain.node_id(chain.servers(local)[1])
    auto = "channel:1:wgclt2"
    rows = [dict(kind="domain",value="example.com",target=server),
            dict(kind="domain",value="www.example.com",target="wan"),
            dict(kind="country",value="de",target=auto),
            dict(kind="list",value="https://example.com/nets",target="wan")]
    # Verify both automatic and pinned exits on the other UniFi profile.
    secondary = "vless:1:wgclt2:" + chain.node_id(chain.servers(other)[0])
    rows.extend([dict(kind="vpn", value="10.78.0.0/24@wgsrv8", target=auto),
                 dict(kind="vpn", value="10.78.0.15@wgsrv8", target=secondary)])
    local["routing"] = dict(assignments=rows)
    config.save(base / route_sets.CACHE,
                {route_sets.name(r):dict(nets=[net],timestamp=int(time.time()))
                 for r, net in zip(rows[2:], ("9.9.9.9/32", "1.1.1.1/32"))})
    def apply(stale=False):
        config.save(base/"config.json",local)
        config.save(base/"profile-1/state.json",dict(generation=(base/profiles.REGISTRY).stat().st_mtime_ns,
                    pbr_ok=True, kill_switch=True, active="vlr1m", stamp=time.monotonic()-(90 if stale else 0),
                    ipv6=dict(active="vlr1m"), pids={"vlr1m":123},latency={"vlr1m":101}))
        with patch.object(pbr, "discover", return_value=(named,cmd("ip","-4","route","get","1.1.1.1"))):
            for _ in range(2):
                mgr.reconcile(local,"vlmain",local["ips"])
                assert not mgr.status()["error"], mgr.status()
                if mgr.exits.bank.thread:
                    mgr.exits.bank.thread.join(10)
    apply()
    assert all(r["state"]=="ready" for r in mgr.status()["exits"]["rows"]),mgr.status()
    def learn(host, ip):
        m=query(host,28 if ":" in ip else 1)
        mgr.learn(m,answer(m,ip,ttl=900))
    learn("page.example.com","8.8.8.8")
    learn("www.example.com","8.8.4.4")
    learn("page.example.com","2606:4700:4700::1111")
    learn("www.example.com","2606:4700:4700::1001")
    for n in (1,2):
        send(n,"8.8.8.8","vlbackup")
        send(n,"8.8.4.4","wan0")
        send(n,"9.9.9.9","vlr1m")
        send(n,"1.1.1.1","wan0")
        send(n,"2606:4700:4700::1111",None)
        send(n,"2606:4700:4700::1001","wan0")
    send(3,"8.8.8.8","other0")
    send(3,"8.8.4.4","other0")
    send(3,"9.9.9.9","other0")
    for source in (4, 5):
        send(source,"8.8.8.8","vlr1m")
        send(source,"8.8.4.4","vlr1m")
        send(source,"2606:4700:4700::1001",None)
    # Manual direct mode must suspend even an explicit VLESS exit. Leaving
    # the pause must restore the exact same DNS memberships and selectors.
    lease = direct_rules.Lease(base / "direct-with-assignments.json")
    try:
        with patch.object(direct_rules.cloud_dns, "sync", return_value=False), netfilter.snapshots():
            lease.prepare([PRIMARY["mark"], SECOND["mark"]], ["br7", "wgsrv8"], PRIMARY["wan"])
            lease.renew()
        for source in (4, 5):
            send(source, "8.8.8.8", "wan0")
            send(source, "2606:4700:4700::1001", "wan0")
        for dst in ("8.8.8.8", "9.9.9.9", "2606:4700:4700::1111"):
            send(1, dst, "wan0")
            send(2, dst, "wan0")
            send(3, dst, "other0")
    finally:
        lease.close()
    send(1, "8.8.8.8", "vlbackup")
    send(1, "9.9.9.9", "vlr1m")
    send(2, "2606:4700:4700::1111", None)
    send(4, "8.8.8.8", "vlr1m")
    send(5, "8.8.8.8", "vlr1m")
    # Only the /32 uses the independent pin table. It must not fall through
    # to either the /24 assignment or the ordinary profile route.
    pin_routes._route("del", "vlr1m")
    send(5, "8.8.8.8", None)
    send(4, "8.8.8.8", "vlr1m")
    apply()
    send(5, "8.8.8.8", "vlr1m")
    print("Manual pause suspended assigned exits, preserved foreign marks and restored live pins.", flush=True)
    # Removing a pin's route must not select another tunnel or the WAN.
    pin_routes._route("del", "vlbackup")
    send(1,"8.8.8.8",None)
    apply()
    send(1,"8.8.8.8","vlbackup")
    local = chain.exchanged(local, "backup", "main")
    apply()
    send(1,"8.8.8.8","vlbackup")
    local["_exit_live"] = ["vlmain"]
    apply(stale=True)
    send(1,"8.8.8.8",None)
    send(1,"9.9.9.9",None)
    send(1,"8.8.4.4","wan0")
    send(4,"8.8.4.4",None)
    send(5,"8.8.4.4",None)
    local["_exit_live"] = ["vlmain","vlbackup"]
    rows[0]["target"] = auto
    rows[2]["target"] = server
    rows[3]["target"] = "channel:primary:wgclt1"
    rows[4]["target"] = server
    rows[5]["target"] = "wan"
    apply()
    send(4,"8.8.4.4","vlbackup")
    send(5,"8.8.4.4","wan0")
    print("Remote VPN traffic across two profiles: IPv4 UDP, IPv6 guard, pause, recovery and host pin verified.", flush=True)
    send(1,"8.8.8.8","vlr1m")
    send(1,"2606:4700:4700::1111","vlr1m")
    send(1,"9.9.9.9","vlbackup")
    send(2,"1.1.1.1","vlmain")
    rows[0]["target"] = "wan"
    apply()
    send(1,"8.8.8.8","wan0")
    local["routing"] = {}
    apply()
    assert "UVA_" not in cmd("ipset","list","-n")
    assert not cmd("ip","-4","route","show","table","all","proto",pin_routes.PROTO).strip()
    assert str(pin_routes.binding("vlbackup")[1]) not in cmd("ip","-4","rule","show")
    send(1,"8.8.8.8","vlmain")
    config.save(base/profiles.REGISTRY, {"1": SECOND})
    print("Assignments: live TUN pins, WAN, two rails, foreign PBR, DNS, IPv6, loss and cleanup: OK",flush=True)


def exercise(base, pc):
    mgr = routing.Manager(base,base)
    cfg = dict(PRIMARY, ipv6="route", _active6="vlmain", _guard_confirmed=True,
               routing=dict(mode="geoip", countries="ru", direct_subnets="4.2.2.2",
                            extra_subnets="10.8.0.0/24"))
    config.save(base/"config.json", cfg)
    config.save(base/profiles.REGISTRY, {"1": SECOND})
    (base/"profile-1").mkdir()
    for entry, name, tunnels in ((PRIMARY, "vlmain", pbr.TUNNELS), (SECOND, "vlr1m", ("vlr1m","vlr1b"))):
        pbr._firewall(entry, name, tunnels=tunnels, active6=name)
        pbr._routes(entry, name, tunnels=tunnels)
    original = cmd("ip","-4","route","show","table",181), cmd("iptables","-t","mangle","-S","UBIOS_PREROUTING_PBR")
    def apply(stale=False):
        d = routeconfig.normalize(cfg["routing"])
        config.save(base/"route-lists.json",dict(key=routelists.key_for(d),timestamp=int(time.time()),
                    nets=["8.8.8.8/32","1.0.0.1/32","1.1.1.1/32"]))
        config.save(base/"profile-1/state.json",dict(generation=(base/profiles.REGISTRY).stat().st_mtime_ns,
                    pbr_ok=True,kill_switch=True,active="vlr1m",stamp=time.monotonic()-(90 if stale else 0)))
        # Debian does not name tables wgcltN. Only supply the aliases; require
        # the kernel to show the real rule and the real outbound interface.
        named = set()
        observed = cmd("ip","-4","rule","show")
        for row in (PRIMARY,SECOND,THIRD):
            assert "fwmark "+row["mark"]+" lookup "+str(row["table"]) in observed,observed
            named.add((row["mark"],str(row["table"]),row["rail"]))
        with patch.object(pbr, "discover", return_value=(named,cmd("ip","-4","route","get","1.1.1.1"))):
            for _ in range(2):
                mgr.reconcile(cfg,"vlmain",[])
                if mgr.lists.thread:
                    mgr.lists.thread.join(10)
        state=mgr.status()
        assert not state["error"],state
        assert state["lan_profiles"]["1"]["confirmed"]== (not stale),state
        return state
    def send(n,dest,want,local=False):
        six=":" in dest
        tool="ip6tables" if six else "iptables"
        name="PROBE_DNS" if local else "PROBE_OUT"
        cmd(tool,"-t","mangle","-Z",name)
        if n in (4,5):
            source=("2001:db8:8::1%d" if six else "10.78.0.1%d")%n
        else:
            source=("2001:db8:7::1%d" if six else "10.77.0.1%d")%n
        pc.stdin.write("%s %s %d\n"%(source,dest,53 if local else 51000))
        pc.stdin.flush()
        assert pc.stdout.readline().strip()=="ok"
        def counters():
            raw=cmd(tool,"-t","mangle","-nvxL",name)
            return [int(l.split()[0]) for l in raw.splitlines() if "RETURN" in l]
        expected=[int(s==want) for s in (("clear","set") if local else LINKS)]
        for _ in range(16):
            seen=counters()
            if seen==expected:break
            time.sleep(.05)
        if seen!=expected:
            print(cmd(tool,"-t","mangle","-S"),mgr.status(),flush=True)
        assert seen==expected,(n,dest,want,seen)
    try:
        state=apply()
        assert state["lan_profiles"]["1"]["destinations"]==1,state
        assert "10.8.0.0/24 dev tlprt8" in cmd("ip","-4","-N","route","show","table",179,"proto",return_routes.PROTO)
        def compare(save=False):
            state = dict(ok=True, services={}, boot={})
            baseline.compare(base, {"sha256":"a"*64}, state, dict(ok=True,profiles={"primary":{"ok":True}}), save=save)
            return state
        assert compare(True)["ok"]
        assert compare()["ok"]
        cmd("ip","-4","route","add","172.30.0.1/32","dev","other0","table",179,"proto","static")
        drift = compare()
        assert drift["baseline"]["unifi"] == ["foreign_routes"] and not drift["baseline"]["application"], drift
        cmd("ip","-4","route","del","172.30.0.1/32","dev","other0","table",179,"proto","static")
        assert compare()["ok"]
        print("Drift fingerprints detected a foreign PBR route without claiming or changing it.",flush=True)
        send(1,"1.0.0.1","vlmain")
        send(2,"1.0.0.1","wan0")
        send(1,"8.8.8.8","wan0")
        send(2,"8.8.8.8","vlr1m")
        send(2,"9.9.9.9","vlr1m")
        send(2,"4.2.2.2","wan0")
        send(3,"4.2.2.2","other0")
        # An opt-in group rule overrides broad local lists only for the selected
        # LAN client and protocol. A foreign PBR and management stay untouched.
        from vless import connections, connection_policy
        row=dict(priority=100,device="br7",protocol="udp",port=51000,source="10.77.0.12/32",
                 source6="2001:db8:7::12/128",mac=MAC)
        group=dict(id="test",enabled=True,tun="primary",rules=[row])
        store=dict(connections.new(),groups={"test":group})
        config.save(base/connections.FILE,store)
        cfg["_connection_group"]="test"
        state=apply()
        assert state["connection_rules"]["test"]==connection_policy.proof(group)
        send(2,"4.2.2.2","vlmain")
        send(2,"2606:4700:4700::1111","vlmain")
        send(1,"4.2.2.2","wan0")
        send(3,"4.2.2.2","other0")
        cfg["_connection_group"]="other"
        assert not apply().get("connection_rules")
        send(2,"4.2.2.2",None)
        send(2,"2606:4700:4700::1111",None)
        row["protocol"]="tcp"
        config.save(base/connections.FILE,store)
        apply()
        send(2,"4.2.2.2","wan0")
        cfg.pop("_connection_group")
        (base/connections.FILE).unlink()
        apply()
        send(2,"8.8.8.8","vlr1m")
        print("PASS connection group VLAN, client, MAC, protocol, port, IPv4/IPv6 fail closed and withdrawal",flush=True)
        apply(stale=True)
        send(2,"4.2.2.2","vlr1m")
        cfg["routing"].update(mode="blocked",list_urls="https://example.com/list")
        apply()
        send(2,"9.9.9.9","wan0")
        send(2,"1.1.1.1","vlr1m")
        send(3,"9.9.9.9","other0")
        for mode,dev in (("direct","wan0"), ("vpn","vlmain")):
            cfg["routing"]["devices"]=MAC+" "+mode
            apply()
            for source,expected in ((1,dev),(2,dev),(3,"other0")):
                send(source,"9.9.9.9",expected)
                send(source,"2606:4700:4700::1111",expected)
        print("Two PBRs, native destinations, GeoIP, blocked, DIRECT, IPv4/IPv6 MAC and third rail: OK",flush=True)
        cmd("ip","addr","del","10.8.0.1/24","dev","tlprt8")
        cmd("ip","addr","add","10.8.0.1/24","dev","tlprt9")
        assert not apply()["missing"]
        assert "10.8.0.0/24 dev tlprt9" in cmd("ip","-4","-N","route","show","table",179,"proto",return_routes.PROTO)
        cfg["routing"]={}
        apply()
        assert not cmd("ip","-4","-N","route","show","table",179,"proto",return_routes.PROTO).strip()
        for source,expected in ((1,"clear"),(2,"clear"),(3,"set")):
            send(source,"10.77.0.1",expected,True)
        assert original==(cmd("ip","-4","route","show","table",181),cmd("iptables","-t","mangle","-S","UBIOS_PREROUTING_PBR"))
        print("Teleport handover, owned cleanup, DNS packet and connmark, untouched foreign rail: OK",flush=True)
        assigned_exits(base, mgr, send)
        manual_pause(base, send)
        pbr.cleanup(SECOND, ("vlr1m","vlr1b"))
        config.save(base/profiles.REGISTRY,{})
        link = "vless://11111111-2222-3333-4444-555555555555@203.0.113.%d:443?security=none"
        config.save(base/"config.json",dict(cfg,main=link%10,backup=link%11,ips=["203.0.113.10","203.0.113.11"]))
        generation=(base/"config.json").stat().st_mtime_ns
        physical=cmd("iptables","-t","nat","-S","POSTROUTING")
        managed={(r["mark"],str(r["table"]),r["rail"]) for r in (PRIMARY,SECOND,THIRD)}
        with patch.object(pbr, "_named_rules", return_value=managed),patch.object(config,"BASE",base):
            profiles.set_shared("1",SECOND,["backup","main"])
            session=shared.Session("1",base,base)
            def sample(main,backup,age=0):
                timestamp=time.monotonic()
                config.save(base/"state.json",dict(stamp=timestamp-age,generation=generation,
                            active="vlmain",latency={"vlmain":main,"vlbackup":backup},
                            pids={"vlmain":123,"vlbackup":456}))
                session.step(None,time.monotonic())
                state=config.read(base/"profile-1/state.json")
                assert state["kill_switch"] is True,state
                return state["active"]
            try:
                assert sample(10,20)=="vlbackup"
                send(1,"9.9.9.9","vlmain")
                send(2,"9.9.9.9","vlbackup")
                for expected in ("vlbackup","vlbackup","vlmain"):
                    assert sample(10,None)==expected
                send(2,"9.9.9.9","vlmain")
                send(3,"9.9.9.9","other0")
                assert cmd("iptables","-t","nat","-S","POSTROUTING")==physical
                assert sample(10,20,age=35) is None
                assert "blackhole default" in cmd("ip","-4","route","show","table",180)
                send(1,"9.9.9.9","vlmain")
            finally:
                session.close()
        print("Shared TUNs, independent backup order, owner freshness, no second NAT: OK",flush=True)
    finally:
        mgr.cleanup()


def run():
    token="uvm-"+secrets.token_hex(4)
    router,client=token+"r",token+"c"
    made=[]
    try:
        for ns in (router,client):
            cmd("ip","netns","add",ns)
            made.append(ns)
            cmd("ip","-n",ns,"link","set","lo","up")
        subprocess.run(["ip","netns","exec",router,sys.executable,__file__,client],check=True,timeout=320)
    finally:
        for ns in reversed(made):
            cmd("ip","netns","del",ns)


if __name__=="__main__":
    if len(sys.argv)==1:
        run()
    else:
        client=sys.argv[1]
        setup(client)
        with tempfile.TemporaryDirectory() as top, subprocess.Popen(
                ["ip","netns","exec",client,sys.executable,"-u","-c",SENDER],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as pc:
            try:
                assert pc.stdout.readline().strip()=="ready"
                exercise(Path(top),pc)
            finally:
                pc.terminate()
