"""Read the inbound portion of iptables-save -c, without disclosing addresses from the WAN."""
import ipaddress
import re
import shlex

_LOCAL = "UBIOS_WAN_LOCAL_USER"
_IN = "UBIOS_WAN_IN_USER"
_V4_PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_SERVICE = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
            139: "SMB", 443: "HTTPS", 445: "SMB", 554: "RTSP", 1194: "OpenVPN", 1433: "SQL",
            3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
            8080: "HTTP", 8443: "HTTPS", 51820: "WireGuard"}
_PORT = re.compile(r"[0-9]{1,5}(?:[:-][0-9]{1,5})?(?:,[0-9]{1,5}(?:[:-][0-9]{1,5})?){0,14}")
MAX_ROWS = 16


def _arg(rule, *names):
    for i, word in enumerate(rule[:-1]):
        if word in names and (i == 0 or rule[i - 1] != "!"):
            return rule[i + 1]
    return ""


def _set(rule, direction):
    return any(x == "--match-set" and rule[i + 2].split(",")[0] == direction
               and (not i or rule[i - 1] != "!") for i, x in enumerate(rule[:-2]))


def _source(rule):
    value = _arg(rule, "-s", "--source")
    if value:
        try:
            if ipaddress.ip_network(value, strict=False).prefixlen:
                return "address"
        except ValueError:
            pass
    if _set(rule, "src"):
        return "set"
    if _arg(rule, "--src-range"):
        return "range"
    return "any"


def _ports(value):
    if not _PORT.fullmatch(value):
        return ""
    return value if all(0 < int(p) <= 65535 for p in re.split("[:,-]", value)) else ""


def _entry(rule, packets):
    protocol = _arg(rule, "-p", "--protocol")
    dst = _ports(_arg(rule, "--dport", "--dports", "--destination-port", "--destination-ports"))
    src = _ports(_arg(rule, "--sport", "--sports", "--source-port", "--source-ports"))
    if not protocol:
        protocol = "any"
    if protocol not in ("tcp", "udp", "sctp", "any", "icmp", "icmpv6", "ipv6-icmp", "esp", "gre"):
        protocol = "other"
    return {"protocol": protocol, "port": dst, "source_port": src, "source": _source(rule),
            "packets": packets, "destination_set": _set(rule, "dst")}


def _nat(rule, packets):
    row = _entry(rule, packets)
    target, _, port = _arg(rule, "--to-destination", "--to").partition(":")
    try:
        addr = ipaddress.IPv4Address(target)
        if any(addr in subnet for subnet in _V4_PRIVATE):
            row["target"] = str(addr)
    except ValueError:
        pass
    row["local_port"] = _ports(port) if port else row["port"]
    return row


def _record(result, row):
    port = row.get("local_port", row["port"])
    if port.isdecimal():
        row["service"] = _SERVICE.get(int(port))
    broad = row["source"] == "any"
    result["total"] += 1
    result["any_source"] += int(broad)
    if broad and row.get("service") in ("Telnet", "SSH", "SMB", "SQL", "MySQL", "PostgreSQL", "Redis", "RDP", "VNC"):
        result["sensitive"] += 1
    if broad and row["port"].isdecimal() and len(result["review_ports"]) < 32:
        if int(row["port"]) not in result["review_ports"]:
            result["review_ports"].append(int(row["port"]))
    if len(result["rows"]) < MAX_ROWS:
        result["rows"].append(row)


def _records(data, result):
    for line in data.splitlines():
        if not (line.startswith("-A ") or line.startswith("[")):
            continue
        match = re.fullmatch(r"(?:\[([0-9]{1,20}):[0-9]{1,20}\] )?-A (\S+) (.*)", line)
        if not match or len(line) > 16384:
            result["unparsed"] += 1
            continue
        try:
            tokens = shlex.split(match[3])
        except ValueError:
            result["unparsed"] += 1
            continue
        # A quoted comment may itself look like an option.
        while "--comment" in tokens:
            i = tokens.index("--comment")
            del tokens[i:i+2]
        yield match[2], tokens, int(match[1]) if match[1] else None


def _base(data, table):
    if not data or "*" + table not in data.splitlines() or "COMMIT" not in data.splitlines():
        return None
    return dict(total=0, any_source=0, sensitive=0, rows=[], review_ports=[], unparsed=0)


def forwardings(data, wan):
    result = _base(data, "nat")
    if result is None or not wan:
        return None
    result.update(unclassified=0)
    rules = list(_records(data, result))
    inbound = {name for name, _, _ in rules if name.startswith(("UBIOS_WAN_", "UBIOS_PFOR_", "UBIOS_DNAT_WAN"))}
    for _ in range(6):
        prev = len(inbound)
        for chain, rule, _ in rules:
            interface = _arg(rule, "-i", "--in-interface")
            jump = _arg(rule, "-j", "-g")
            if (chain == "PREROUTING" and interface == wan or chain in inbound) and jump.startswith("UBIOS_"):
                if not interface or interface == wan:
                    inbound.add(jump)
        if len(inbound) == prev:
            break
    for chain, rule, packets in rules:
        if _arg(rule, "-j") != "DNAT" or chain in ("OUTPUT", "POSTROUTING"):
            continue
        interface = _arg(rule, "-i", "--in-interface")
        if interface and interface != wan:
            continue
        if not interface and chain not in inbound:
            result["unclassified"] += 1
            continue
        _record(result, _nat(rule, packets))
    return result


def firewall(data):
    result = _base(data, "filter")
    if result is None or not re.search(r"^:" + _LOCAL + r"\s", data, re.M):
        return None
    result.update(dropped=0, invalid=0, forwarded_drops=0, return_traffic=0,
                  other_protocols=0, dhcp=0, counters=True, forwarded_accepts=0)
    for chain, rule, packets in _records(data, result):
        if chain not in (_LOCAL, _IN, "UBIOS_WAN_LAN_USER", "UBIOS_WAN_DMZ_USER", "UBIOS_WAN_GUEST_USER", "UBIOS_WAN_VPN_USER"):
            continue
        states = set(_arg(rule, "--ctstate", "--state").split(","))
        action = _arg(rule, "-j")
        if packets is None:
            result["counters"] = False
        if action in ("REJECT", "DROP"):
            if chain != _LOCAL:
                result["forwarded_drops"] += packets or 0
            elif states == {"INVALID"}:
                result["invalid"] += packets or 0
            else:
                result["dropped"] += packets or 0
        if action != "ACCEPT":
            continue
        if states <= {"ESTABLISHED", "RELATED"}:
            if chain == _LOCAL:
                result["return_traffic"] += packets or 0
            continue
        if chain != _LOCAL:
            result["forwarded_accepts"] += 1
            continue
        entry = _entry(rule, packets)
        if entry["protocol"] in ("icmp", "icmpv6", "ipv6-icmp", "esp", "gre"):
            result["other_protocols"] += 1
            continue
        if (entry["protocol"] == "udp" and
                (entry["source_port"], entry["port"]) in (("67", "68"), ("547", "546"))):
            result["dhcp"] += 1
            continue
        _record(result, entry)
    return result
