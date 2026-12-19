"""Two different HTTPS responses from the same IP in isolated network namespaces."""
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, path_tools, routecheck

ADDRESS = "93.184.216.34"
DOMAIN = "probe.example"
SCRIPT = str(Path(__file__).resolve())


def listen(code):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # The second client closes immediately after verifying the handshake.
    # Don't attempt TLS 1.3 ticket writes after it has closed.
    context.num_tickets = 0
    context.load_cert_chain("cert", "key")
    with socket.socket() as listener:
        listener.bind((ADDRESS,443))
        listener.settimeout(45)
        listener.listen(1)
        print("ready", flush=True)
        client, _ = listener.accept()
        with context.wrap_socket(client, server_side=True) as conn:
            conn.settimeout(5)
            data = conn.recv(4096)
            assert data == b"GET / HTTP/1.1\r\nHost: probe.example\r\nConnection: close\r\n\r\n"
            conn.sendall(("HTTP/1.1 " + code + " Reply\r\nLocation: https://never.invalid/\r\n"
                          "Set-Cookie: sensitive=never-return-this\r\nContent-Length: 0\r\n\r\n").encode())
        if code == "204":
            client, _ = listener.accept()
            with context.wrap_socket(client, server_side=True) as conn:
                conn.settimeout(5)
                try:
                    assert not conn.recv(1)
                except (BrokenPipeError, ConnectionResetError):
                    pass


def check():
    root = Path.cwd()
    os.environ["SSL_CERT_FILE"] = str(root / "cert")
    config.save(root / "config.json", dict(rail="wgclt1", mark="0x1", wan="wan0", table=180,
                                            main="a",backup="b",ips=["192.0.2.1","192.0.2.2"]))
    config.save(root / "state.json", dict(pbr_ok=True, kill_switch=True, stamp=time.monotonic(),
               active="vlmain", pids={"vlmain":os.getpid()}, latency={"vlmain":100},
               generation=(root/"config.json").stat().st_mtime_ns))
    with patch.object(routecheck, "resolve", return_value=[ADDRESS]) as resolve:
        request = dict(kind="compare", args={"domain":DOMAIN, "direct":True})
        data = routecheck._run_request(request,root,root)
        assert data["tunnel"].get("status") == 204 and data["wan"].get("status") == 302, data
        assert "sensitive" not in repr(data) and "never.invalid" not in repr(data)
        resolve.assert_called_once_with(DOMAIN + ".")
        print("Verified HTTPS on the same address via separate VLESS and WAN interfaces without redirects.")
    with patch.object(config, "BASE", root), patch.object(config, "RUN", root):
        opts = dict(profile="primary", role="main", direct=False, target=ADDRESS)
        main = path_tools.run("path-ping", dict(opts, method="auto", count=1))
        assert main["ok"] and main["results"]["main"]["method"] == "tcp_tls", main
        wan = dict(opts, direct=True, role="wan")
        ping = path_tools.run("path-ping", dict(wan, method="icmp", count=1))
        assert ping["ok"] and ping["results"]["wan"]["method"] == "icmp", ping
        trace = path_tools.run("path-trace", dict(wan, hops=3))
        assert trace["ok"] and trace["results"]["wan"]["reached"], trace
        assert ADDRESS not in repr(trace)
        print("Verified forced WAN ICMP and masked TCP hops. Verified certificate on the separate TUN path.")


def run():
    token = secrets.token_hex(4)
    spaces, jobs = [], []
    def ip(*args):
        subprocess.run(["ip", *args], check=True, timeout=10)
    r, a, b = [token + key for key in ("r","a","b")]
    try:
        for ns in (r,a,b):
            ip("netns","add",ns)
            spaces.append(ns)
            ip("-n",ns,"link","set","lo","up")
        for remote, device, local, metric in ((a,"vlmain","198.18.253.1","10"),(b,"wan0","192.0.2.2","20")):
            ip("-n", r, "link","add",device,"type","veth","peer","name","eth0","netns",remote)
            for space, name, addr, dst in ((r,device,local,ADDRESS),(remote,"eth0",ADDRESS,local)):
                ip("-n",space,"link","set",name,"up")
                ip("-n",space,"addr","add",addr+"/32","dev",name)
                ip("-n",space,"route","add",dst+"/32","dev",name,"scope","link","metric",metric)
                ip("netns","exec",space,"sysctl","-qw","net.ipv4.conf.all.rp_filter=0",
                   "net.ipv4.conf."+name+".rp_filter=0")
        with tempfile.TemporaryDirectory() as work:
            subprocess.run(["openssl","req","-new","-newkey","rsa:2048","-x509","-nodes","-days","1",
                            "-subj","/CN="+DOMAIN,"-addext","subjectAltName=DNS:"+DOMAIN+",IP:"+ADDRESS,
                            "-keyout","key","-out","cert"],cwd=work,check=True,capture_output=True,timeout=45)
            for ns, code in ((a,"204"),(b,"302")):
                job = subprocess.Popen(["ip","netns","exec",ns,sys.executable,SCRIPT,code],
                                       cwd=work,stdout=subprocess.PIPE,text=True)
                jobs.append(job)
                assert job.stdout.readline().strip()=="ready"
            subprocess.run(["ip","netns","exec",r,sys.executable,SCRIPT,"test"],cwd=work,check=True,timeout=40)
            assert all(job.wait(timeout=5) == 0 for job in jobs)
    finally:
        for job in jobs:
            if job.poll() is None:
                job.terminate()
                job.wait(timeout=4)
        for ns in reversed(spaces):
            subprocess.run(["ip","netns","del",ns],timeout=5)


if __name__ == "__main__":
    if len(sys.argv)==1:
        run()
    elif sys.argv[1]=="test":
        check()
    else:
        listen(sys.argv[1])
