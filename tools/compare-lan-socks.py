#!/usr/bin/env python3
"""Compare transparent routing and SOCKS5 from the same LAN client."""

import argparse
import ipaddress
import json
import math
import os
import socket
import statistics
import subprocess
from urllib.parse import urlsplit


def probe(curl, url, pinned, source, proxy, timeout):
    command = [curl, "-q", "--silent", "--show-error", "--ipv4", "--http1.1",
               "--max-time", str(timeout), "--resolve", pinned, "--output", os.devnull,
               "--write-out", "%{json}"]
    if source:
        command.extend(("--interface", str(source)))
    if proxy:
        command.extend(("--noproxy", "", "--socks5", proxy))
    else:
        command.extend(("--noproxy", "*"))
    result = subprocess.run([*command, "--", url], capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=timeout + 5)
    if not result.stdout:
        raise RuntimeError(result.stderr.strip() or "curl produced no measurement")
    data = json.loads(result.stdout)
    code = data["http_code"]
    print(f"  {('SOCKS5' if proxy else 'LAN'):6} "
          f"HTTP {code:03}  source={data['local_ip'] or '-'}  "
          f"first={data['time_starttransfer']:.3f}s  total={data['time_total']:.3f}s  "
          f"bytes={data['size_download']}", flush=True)
    if result.returncode:
        print(f"         {result.stderr.strip()}", flush=True)
    return data["time_total"] if result.returncode == 0 and 200 <= code < 300 else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url", help="HTTPS URL to download without following redirects")
    parser.add_argument("--socks", required=True, metavar="HOST:PORT",
                        help="SOCKS5 proxy used for the reference measurement")
    parser.add_argument("--ip", type=ipaddress.IPv4Address, help="pin the HTTPS destination IPv4")
    parser.add_argument("--source", type=ipaddress.IPv4Address, help="bind a LAN client IPv4")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--timeout", type=float, default=15)
    args = parser.parse_args()
    try:
        target = urlsplit(args.url)
        port = target.port or 443
    except ValueError as exc:
        parser.error(str(exc))
    if target.scheme != "https" or not target.hostname or target.username is not None:
        parser.error("URL must use HTTPS and must not contain credentials")
    if not 1 <= args.runs <= 30 or not math.isfinite(args.timeout) or not 1 <= args.timeout <= 120:
        parser.error("use 1 to 30 runs and a timeout of 1 to 120 seconds")
    try:
        address = args.ip or socket.getaddrinfo(
            target.hostname, port, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        pinned = f"{target.hostname}:{port}:{address}"
        print(f"{target.hostname}:{port} -> {address} over TCP", flush=True)
        curl = "curl.exe" if os.name == "nt" else "curl"
        times = {None: [], args.socks: []}
        for i in range(args.runs):
            for proxy in ((None, args.socks) if i % 2 == 0 else (args.socks, None)):
                elapsed = probe(curl, args.url, pinned, args.source, proxy, args.timeout)
                if elapsed is not None:
                    times[proxy].append(elapsed)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    for proxy, label in ((None, "LAN"), (args.socks, "SOCKS5")):
        results = times[proxy]
        suffix = f", median {statistics.median(results):.3f}s" if results else ""
        print(f"{label} finished {len(results)}/{args.runs}{suffix}")
    return int(any(len(results) != args.runs for results in times.values()))


if __name__ == "__main__":
    raise SystemExit(main())
