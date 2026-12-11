"""Bounded opt-in checks on a selected TUN. No arbitrary destinations or direct retries."""
import ipaddress
import json
import subprocess

from . import bench, config


def request(name, url, resolve=None):
    if name not in config.NAMES:
        raise ValueError("Неизвестный туннель.")
    args = ["curl", "-q", "-4", "--interface", "if!" + name, "--noproxy", "*",
            "--silent", "--fail", "--connect-timeout", "5", "--max-time", "10",
            "--max-filesize", "16384", "--proto", "=https"]
    if resolve:
        args += ["--resolve", resolve, "-H", "accept: application/dns-json"]
    try:
        result = subprocess.run(args + [url], capture_output=True, timeout=12)
        if result.returncode or len(result.stdout) > 16384:
            raise ValueError
        return result.stdout.decode("utf-8")
    except (OSError, UnicodeError, ValueError, subprocess.TimeoutExpired):
        raise ValueError("HTTPS-проверка через туннель не прошла.") from None


def run(role, report):
    if role not in config.ROLES:
        raise ValueError("Неизвестный канал.")
    name = config.NAMES[config.ROLES.index(role)]
    identity, _ = bench.snapshot(name)
    report("Диагностика " + name)
    ok = True
    try:
        trace = request(name, "https://1.1.1.1/cdn-cgi/trace")
        fields = dict(line.split("=", 1) for line in trace.splitlines() if "=" in line)
        address = str(ipaddress.IPv4Address(fields.get("ip", "")))
        report("HTTPS: доступен. Внешний IPv4: " + address)
    except ValueError:
        ok = False
        report("HTTPS / внешний IPv4: проверка не прошла.")
    try:
        answer = json.loads(request(name, "https://cloudflare-dns.com/dns-query?name=example.com&type=A",
                                    "cloudflare-dns.com:443:1.1.1.1"))
        if not isinstance(answer, dict) or answer.get("Status") != 0:
            raise ValueError
        ips = [str(ipaddress.IPv4Address(a["data"])) for a in answer.get("Answer", [])
               if isinstance(a, dict) and a.get("type") == 1]
        if not ips:
            raise ValueError
        report("DNS-over-HTTPS через TUN: работает (" + ", ".join(ips[:4]) + ").")
    except (ValueError, KeyError, TypeError):
        ok = False
        report("DNS-over-HTTPS через TUN: проверка не прошла.")
    if bench.snapshot(name)[0] != identity:
        raise ValueError("Туннель изменился во время диагностики.")
    report("Проверка DoH не заменяет проверку DNS обычного клиента LAN или UDP.")
    if not ok:
        raise ValueError("Одна или несколько проверок не прошли.")
