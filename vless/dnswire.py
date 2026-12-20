"""Small bounded DNS wire transport: IPv4, TCP/UDP, DoT, RFC 8484 DoH."""
from collections import Counter
from dataclasses import dataclass
import functools
import http.client
import ipaddress
import re
import secrets
import select
import socket
import ssl
import struct
import threading
import time

MAX_DNS = 65535
PORT = 1053
TUN_SOURCE = "198.18.253.0/25"
DOH_IDLE = 60
DOH_PER_ROUTE = 3
DOH_TUN_BURST = 6
DOH_CAP = 8
DOH_WARM_INTERVAL = 5
DOH_REFRESH = 7
TUN_IP = {"vlmain": "198.18.253.1", "vlbackup": "198.18.253.2",
          **{"vlex" + str(i + 1): "198.18.253." + str(32 + i) for i in range(6)}}
DEFAULT = {
    "intercept": False, "intercept_target": "proxy", "clients": "", "router": False, "block_dot": False,
    "mac_exempt": False, "doh_backoff": False,
    "mode": "doh", "primary": "1.1.1.1", "primary_host": "cloudflare-dns.com",
    "secondary": "9.9.9.9", "secondary_host": "dns.quad9.net",
    "cloud": False, "cloud_domains": "ui.com", "cloud_ip": "9.9.9.9",
    "cloud_host": "dns.quad9.net", "encrypted_ips": "",
}
HOST = re.compile(r"(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
PRIVATE = tuple(ipaddress.IPv4Network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def ipv4(value):
    if not isinstance(value, str):
        raise ValueError("DNS: нужен IPv4-адрес.")
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError("DNS: нужен корректный IPv4-адрес.") from None
    if (ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_link_local
            or ip.is_reserved or ip in ipaddress.IPv4Network(TUN_SOURCE)):
        raise ValueError("DNS: недопустимый IPv4-адрес.")
    return str(ip)


def hostname(value):
    if not isinstance(value, str) or not HOST.fullmatch(value):
        raise ValueError("DNS: укажите корректное DNS-имя для TLS/домена.")
    return value.lower()


def words(value, maximum):
    if not isinstance(value, str) or len(value) > 4096:
        raise ValueError("DNS: слишком длинный список.")
    items = list(dict.fromkeys(value.replace(",", " ").split()))
    if len(items) > maximum:
        raise ValueError("DNS: слишком много элементов в списке.")
    return items


def networks(value):
    out = []
    for item in words(value, 32):
        try:
            net = ipaddress.IPv4Network(item, strict=False)
        except ValueError:
            raise ValueError("DNS: список клиентов должен содержать IPv4 или IPv4/CIDR.") from None
        if net.prefixlen == 0 or net.is_loopback or net.is_multicast or net.is_link_local:
            raise ValueError("DNS: недопустимая сеть клиентов.")
        out.append(str(net))
    return list(dict.fromkeys(out))


def normalize(value=None):
    if value is None:
        value = {}
    if not isinstance(value, dict) or set(value) - set(DEFAULT):
        raise ValueError("DNS: неизвестные параметры.")
    d = dict(DEFAULT, **value)
    for k in ("intercept", "router", "block_dot", "cloud", "mac_exempt", "doh_backoff"):
        if type(d[k]) is not bool:
            raise ValueError("DNS: переключатели должны быть логическими.")
    if d["intercept_target"] not in ("proxy", "router"):
        raise ValueError("DNS: цель перехвата proxy или router.")
    if d["mode"] not in ("udp", "doh", "dot"):
        raise ValueError("DNS: режим udp, doh или dot.")
    for key in ("primary", "secondary", "cloud_ip"):
        d[key] = ipv4(d[key])
    for key in ("primary_host", "secondary_host", "cloud_host"):
        d[key] = hostname(d[key])
    d["clients"] = "\n".join(networks(d["clients"]))
    d["cloud_domains"] = "\n".join(dict.fromkeys(hostname(x) for x in words(d["cloud_domains"], 16)))
    d["encrypted_ips"] = "\n".join(dict.fromkeys(ipv4(x) for x in words(d["encrypted_ips"], 16)))
    if d["cloud"] and not d["cloud_domains"]:
        raise ValueError("Укажите домены облака UniFi.")
    if d["encrypted_ips"] and not d["router"]:
        raise ValueError("IP зашифрованных DNS роутера требуют включённого DNS роутера.")
    return d


def stored(value):
    """Keep inactive optional fields out of files read by previous releases."""
    data = normalize(value)
    for option in ("mac_exempt", "doh_backoff"):
        if not data[option]:
            data.pop(option)
    return data


def scopes(d):
    return [ipaddress.IPv4Network(x) for x in d["clients"].split()] or list(PRIVATE)


def name_at(msg, pos):
    """Decode a possibly compressed name with bounds and loop detection."""
    labels = []
    seen = set()
    end = None
    size = 0
    while True:
        if pos >= len(msg) or pos in seen or len(seen) >= 128:
            raise ValueError("bad DNS name")
        seen.add(pos)
        n = msg[pos]
        pos += 1
        if n & 0xc0 == 0xc0:
            if pos >= len(msg):
                raise ValueError("bad DNS pointer")
            if end is None:
                end = pos + 1
            pos = ((n & 0x3f) << 8) | msg[pos]
            continue
        if n > 63 or pos + n > len(msg):
            raise ValueError("bad DNS label")
        if n == 0:
            return tuple(labels), end if end is not None else pos
        label = msg[pos:pos+n].lower()
        size += n + 1
        if size > 254:
            raise ValueError("DNS name too long")
        labels.append(label)
        pos += n


def question(msg, response=False):
    if not 12 <= len(msg) <= MAX_DNS:
        raise ValueError("bad DNS length")
    _, flags, count, _, _, _ = struct.unpack_from("!6H", msg)
    if count != 1 or bool(flags & 0x8000) != response or flags & 0x7800:
        raise ValueError("unsupported DNS message")
    name, end = name_at(msg, 12)
    if end + 4 > len(msg):
        raise ValueError("bad DNS question")
    kind, cls = struct.unpack_from("!HH", msg, end)
    return (name, kind, cls), end + 4


def ordinary(msg, q, end):
    """Single uncompressed IN lookup, optionally with one well-framed EDNS OPT."""
    name, kind, cls = q
    # Exclude reserved values, transaction keys, zone transfers and meta-queries.
    # Ordinary RR types also exist above 255 (for example CAA).
    if (kind in (0, 65535) or 249 <= kind <= 255 or cls != 1 or msg[6:10] != b"\0" * 4
            or end != 17 + sum(1 + len(label) for label in name)):
        return False
    pos = 12
    for label in name:
        if msg[pos] != len(label):
            return False
        pos += 1 + len(label)
    if msg[pos] != 0:
        return False
    if msg[10:12] == b"\0\0":
        return len(msg) == end
    pos = end + 11
    if (msg[10:12] != b"\0\1" or len(msg) < pos or msg[end:end+3] != b"\0\0\x29"
            or len(msg) - pos != struct.unpack_from("!H", msg, pos - 2)[0]):
        return False
    while pos < len(msg):
        if pos + 4 > len(msg):
            return False
        pos += 4 + struct.unpack_from("!H", msg, pos + 2)[0]
    return pos == len(msg)


def shareable(msg, q, end):
    """Only plain IN A/AAAA/HTTPS questions, optionally an empty OPT."""
    return q[1] in (1, 28, 65) and len(msg) in (end, end + 11) and ordinary(msg, q, end)


def cloud_question(q, d):
    name = q[0]
    for domain in d["cloud_domains"].split():
        labels = tuple(x.encode("ascii") for x in domain.split("."))
        if len(name) >= len(labels) and name[-len(labels):] == labels:
            return True
    return False


def error_reply(msg, code=2, truncated=False):
    # Reconstruct the question, so no compressed pointer refers to bytes omitted.
    q, _ = question(msg)
    name, typ, cls = q
    flags = 0x8080 | (struct.unpack_from("!H", msg, 2)[0] & 0x0100) | code
    if truncated:
        flags |= 0x0200
    return (msg[:2] + struct.pack("!5H", flags, 1, 0, 0, 0)
            + b"".join(bytes([len(x)]) + x for x in name) + b"\0"
            + struct.pack("!HH", typ, cls))


def validate_answer(query, answer):
    if (len(answer) < 12 or answer[:2] != query[:2]
            or question(answer, True)[0] != question(query)[0]):
        raise ValueError("mismatched DNS reply")
    return struct.unpack_from("!H", answer, 2)[0]


def rr_at(msg, pos):
    owner, pos = name_at(msg, pos)
    if pos + 10 > len(msg):
        raise ValueError("bad resource record")
    typ, cls, ttl, size = struct.unpack_from("!HHIH", msg, pos)
    pos += 10
    if pos + size > len(msg):
        raise ValueError("bad rdata")
    return owner, typ, cls, ttl, pos, pos + size


def udp_limit(query):
    try:
        _, pos = question(query)
        _, _, _, an, ns, ar = struct.unpack_from("!6H", query)
        if an + ns + ar > 128:
            return 512
        for i in range(an + ns + ar):
            _, typ, cls, _, _, pos = rr_at(query, pos)
            if i >= an + ns and typ == 41:
                return max(512, min(1232, cls))
    except ValueError:
        pass
    return 512


def cloud_answers(answer):
    """Only public A records in the answer and reachable CNAME chain, not glue."""
    (name, _, cls), pos = question(answer, True)
    if cls != 1:
        return []
    count = struct.unpack_from("!H", answer, 6)[0]
    if count > 128:
        return []
    aliases, records = {}, []
    for _ in range(count):
        owner, typ, rr_cls, ttl, start, pos = rr_at(answer, pos)
        if rr_cls != 1:
            continue
        if typ == 5:
            alias, end = name_at(answer, start)
            if end == pos:
                aliases[owner] = alias, ttl
        elif typ == 1 and pos - start == 4:
            ip = ipaddress.IPv4Address(answer[start:pos])
            if ip.is_global and not ip.is_multicast and not ip.is_reserved:
                records.append((owner, str(ip), ttl))
    reachable = {name: 86400}
    for _ in range(16):
        if name not in aliases:
            break
        target, ttl = aliases[name]
        if target in reachable:
            break
        reachable[target] = min(reachable[name], ttl)
        name = target
    return [(ip, min(ttl, reachable[owner], 86400)) for owner, ip, ttl in records
            if owner in reachable and min(ttl, reachable[owner]) > 0][:16]


def exact(sock, count, deadline=None):
    chunks = bytearray()
    while len(chunks) < count:
        if deadline is not None:
            sock.settimeout(remaining(deadline))
        data = sock.recv(count - len(chunks))
        if not data:
            raise OSError("short DNS response")
        chunks.extend(data)
    return bytes(chunks)


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("DNS timeout")
    return left


@functools.lru_cache(maxsize=1)
def tls_context():
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


@dataclass(frozen=True)
class ProbeTun:
    """One diagnostic path. Production DNS still accepts only its own TUN names."""
    slot: str
    name: str
    index: int

    def source(self):
        from . import chain
        _, sources = chain.layout(self.slot, count=chain.LIMIT)
        if self.name not in sources or self.index <= 0:
            raise ValueError("invalid test TUN")
        self.check()
        return sources[self.name]

    def check(self):
        if socket.if_nametoindex(self.name) != self.index:
            raise OSError("test TUN changed")


def _tunnel(name):
    return isinstance(name, ProbeTun) or name in TUN_IP


def bound_socket(name, ip, port, kind, deadline):
    probe = name if isinstance(name, ProbeTun) else None
    # Direct DoH is restricted to the configured WAN and the two AliDNS endpoints.
    if (isinstance(name, tuple) and len(name) == 2 and name[0] == "wan"
            and ip in ("223.5.5.5", "223.6.6.6") and port == 443 and kind == socket.SOCK_STREAM):
        name, source = name[1], "0.0.0.0"
        if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", name) or name in TUN_IP:
            raise ValueError("invalid WAN")
    elif probe and port == 443 and kind == socket.SOCK_STREAM:
        name, source = probe.name, probe.source()
    elif name in TUN_IP:
        source = TUN_IP[name]
    else:
        raise ValueError("no active TUN")
    sock = socket.socket(socket.AF_INET, kind)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode("ascii") + b"\0")
        if probe:
            probe.check()
        sock.bind((source, 0))
        sock.settimeout(remaining(deadline))
        sock.connect((ip, port))
        return sock
    except BaseException:
        sock.close()
        raise


def stream_query(name, ip, host, msg, mode, deadline):
    if mode == "doh":
        pool = DoHPool()
        try:
            return pool.query(name, ip, host, msg, deadline)
        finally:
            pool.close()
    port = {"udp": 53, "dot": 853}[mode]
    with bound_socket(name, ip, port, socket.SOCK_STREAM, deadline) as sock:
        if mode == "udp":
            return framed_query(sock, msg, deadline)
        sock.settimeout(remaining(deadline))
        with tls_context().wrap_socket(sock, server_hostname=host) as conn:
            return framed_query(conn, msg, deadline)


class UpstreamError(ValueError):
    """Fixed error categories. Never keep a request, response body or name."""
    def __init__(self, reason):
        super().__init__("upstream DNS unavailable")
        self.reason = reason


class _RequiresHTTP2(UpstreamError):
    """The authenticated resolver explicitly rejected HTTP/1.1."""


def _check_status(status):
    if status != 200:
        raise UpstreamError("doh_limited" if status == 429 else "doh_http")


def _doh_exchange(conn, host, msg, deadline, *, keep_alive):
    # Fixed endpoint, host validated on save. No redirects, proxy or DNS.
    headers = ("POST /dns-query HTTP/1.1\r\nHost: %s\r\n"
               "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
               "Content-Length: %d\r\nConnection: %s\r\n\r\n"
               % (host, len(msg), "keep-alive" if keep_alive else "close")).encode("ascii")
    conn.settimeout(remaining(deadline))
    conn.sendall(headers + msg)
    conn.settimeout(remaining(deadline))
    response = http.client.HTTPResponse(conn)
    try:
        response.begin()
        if response.status in (426, 505):
            raise _RequiresHTTP2("doh_http")
        _check_status(response.status)
        if response.headers.get_content_type() != "application/dns-message":
            raise ValueError("unexpected DoH content type")
        length = response.length
        if length is not None and length > MAX_DNS:
            raise ValueError("DoH answer too large")
        conn.settimeout(remaining(deadline))
        data = response.read(MAX_DNS + 1)
        if len(data) > MAX_DNS:
            raise ValueError("DoH answer too large")
        if length is not None and len(data) != length:
            raise OSError("short DoH answer")
        close = any(token.strip().lower() == "close"
                    for header in response.headers.get_all("Connection", [])
                    for token in header.split(","))
        reusable = (keep_alive and response.version == 11 and not response.will_close and not close
                    and length is not None and len(response.headers.get_all("Content-Length", [])) == 1
                    and response.headers.get("Transfer-Encoding") is None)
        if reusable:
            validate_answer(msg, data)
        return data, reusable
    finally:
        response.close()


def _doh_connect(key, deadline):
    name, ip, host = key
    with bound_socket(name, ip, 443, socket.SOCK_STREAM, deadline) as sock:
        sock.settimeout(remaining(deadline))
        return tls_context().wrap_socket(sock, server_hostname=host)


def _idle_open(conn):
    """Consume pending TLS control records and discard EOF or unsolicited data."""
    try:
        if conn.pending():
            return False
        if not select.select([conn], [], [], 0)[0]:
            return True
        timeout = conn.gettimeout()
        try:
            conn.setblocking(False)
            conn.recv(1)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
            return True
        finally:
            conn.settimeout(timeout)
    except (OSError, ValueError):
        pass
    return False


class UnsentDoH(OSError):
    """The pool retired before the first attempt to write this DNS question."""


class DoHPool:
    """Exclusive DoH connections per route and resolver, newest first on checkout."""

    def __init__(self):
        self.lock = threading.Lock()
        self.idle = {}
        self.in_flight = Counter()
        self.negotiated = set()
        self.http2 = self.http2_reused = 0
        self.closed = False
        self.reused = self.parallel_reused = 0
        self.fresh = self.parallel_fresh = self.peak_in_flight = 0
        self.preconnected = 0
        self.next_warm = 0

    def close(self):
        with self.lock:
            self.closed = True
            for entries in self.idle.values():
                for _, conn in entries:
                    conn.close()
            self.idle.clear()
            self.negotiated.clear()

    def status(self):
        with self.lock:
            return {"doh_reused": self.reused, "doh_preconnected": self.preconnected,
                    "doh_parallel_reused": self.parallel_reused, "doh_new": self.fresh,
                    "doh_parallel_new": self.parallel_fresh, "doh_peak_in_flight": self.peak_in_flight,
                    "doh_http2": self.http2, "doh_http2_reused": self.http2_reused,
                    "doh_idle": sum(map(len, self.idle.values()))}

    def _answered(self, parallel, reused, http2=False):
        with self.lock:
            self.http2 += int(http2)
            self.http2_reused += int(http2 and reused)
            if reused:
                self.reused += 1
                self.parallel_reused += int(parallel)
            else:
                self.fresh += 1
                self.parallel_fresh += int(parallel)

    def discard_idle(self, name):
        """Expire cached sockets for one TUN. Never touch checked-out sockets."""
        with self.lock:
            for key in list(self.idle):
                if key[0] == name:
                    for _, conn in self.idle.pop(key):
                        conn.close()

    def _use_http2(self, key):
        # Quad9 retired HTTP/1.1. Discover other resolvers only on an explicit
        # protocol refusal, scoped to this route generation. Never change WAN DoH.
        return _tunnel(key[0]) and (key[2] == "dns.quad9.net" or key in self.negotiated)

    def _prune(self, key, now):
        for route, entries in list(self.idle.items()):
            keep = []
            for item in entries:
                until, conn = item
                if until <= now or (route == key and not self._use_http2(key) and not _idle_open(conn)):
                    conn.close()
                else:
                    keep.append(item)
            if keep:
                self.idle[route] = keep
            else:
                del self.idle[route]

    def _newest(self, key):
        entries = self.idle.get(key)
        return entries[-1] if entries else None

    def _take(self, key, index=-1):
        entries = self.idle.get(key)
        if not entries:
            return None
        _, conn = entries.pop(index)
        if not entries:
            del self.idle[key]
        return conn

    def _keep(self, key, conn, *, warmed=False, expected=None, http2=False):
        with self.lock:
            if self.closed or self._use_http2(key) != http2:
                return False
            if warmed and (self._newest(key) is not expected or self.in_flight[key]):
                return False
            # Two browser origins can each have A, AAAA and HTTPS in flight.
            # Only retain the extra TUN sockets after real traffic. Background
            # warming and WAN never increase an idle group past three.
            limit = DOH_TUN_BURST if _tunnel(key[0]) and not warmed else DOH_PER_ROUTE
            if len(self.idle.get(key, ())) >= limit:
                self._take(key, 0).close()
            elif sum(map(len, self.idle.values())) >= DOH_CAP:
                oldest = min(self.idle, key=lambda route: self.idle[route][0][0])
                self._take(oldest, 0).close()
            self.idle.setdefault(key, []).append((time.monotonic() + DOH_IDLE, conn))
            if warmed:
                self.preconnected += 1
            return True

    def warm(self, name, ip, host):
        """Prepare TLS only. No DNS question is sent on a background connection."""
        key = (name, ip, host)
        with self.lock:
            if self.closed or self._use_http2(key):
                return
            now = time.monotonic()
            self._prune(key, now)
            previous = self._newest(key)
            if self.in_flight[key] or now < self.next_warm:
                return
            if previous and now < previous[0] - DOH_IDLE + DOH_REFRESH:
                return
            self.next_warm = now + DOH_WARM_INTERVAL
        try:
            conn = _doh_connect(key, time.monotonic() + 2.5)
        except OSError:
            return
        if not self._keep(key, conn, warmed=True, expected=previous):
            conn.close()

    def _exchange(self, key, conn, msg, deadline):
        retained = False
        try:
            data, reusable = _doh_exchange(conn, key[2], msg, deadline, keep_alive=True)
            retained = reusable and self._keep(key, conn)
            return data
        finally:
            if not retained:
                conn.close()

    def _http2_exchange(self, key, conn, msg, deadline, parallel, *, attempted):
        try:
            from . import dohcurl
        except ImportError as exc:
            raise UpstreamError("doh_unsupported") from exc
        name, ip, host = key
        retained = False

        def check():
            with self.lock:
                if self.closed:
                    if not attempted:
                        raise UnsentDoH("DNS route changed")
                    raise OSError("DNS route changed")
            remaining(deadline)

        def connect():
            check()
            return bound_socket(name, ip, 443, socket.SOCK_STREAM, deadline)

        def ready():
            nonlocal attempted
            check()
            attempted = True

        try:
            check()
            if conn is None:
                conn = dohcurl.Connection()
            status, mime, body, h2, reused = conn.post(ipv4(ip), hostname(host), msg, deadline,
                                                      connect, ready, MAX_DNS)
            _check_status(status)
            if mime != b"application/dns-message":
                raise ValueError("unexpected DoH content type")
            validate_answer(msg, body)
            self._answered(parallel, reused, h2)
            retained = self._keep(key, conn, http2=True)
            return body
        except dohcurl.Unavailable as exc:
            raise UpstreamError("doh_unsupported") from exc
        except ssl.SSLCertVerificationError:
            raise
        except OSError:
            # A socket may have failed while an entirely unsent question was
            # still connecting. Never hand off after an HTTP attempt or refusal.
            if not attempted:
                check()
            raise
        finally:
            if conn is not None and not retained:
                conn.close()

    def query(self, name, ip, host, msg, deadline):
        key = (name, ip, host)
        with self.lock:
            if self.closed:
                raise UnsentDoH("DNS route changed")
            self._prune(key, time.monotonic())
            cached = self._take(key)
            parallel = bool(self.in_flight[key])
            self.in_flight[key] += 1
            self.peak_in_flight = max(self.peak_in_flight, self.in_flight[key])
            negotiate = self._use_http2(key)
        try:
            if negotiate:
                return self._http2_exchange(key, cached, msg, deadline, parallel, attempted=False)
            if cached is not None:
                try:
                    answer = self._exchange(key, cached, msg, min(deadline, time.monotonic() + 1))
                except (OSError, http.client.HTTPException):
                    # The resolver or network can silently retire an idle connection.
                    with self.lock:
                        if self.closed:
                            raise
                else:
                    self._answered(parallel, True)
                    return answer
            try:
                fresh = _doh_connect(key, deadline)
            except ssl.SSLCertVerificationError:
                raise
            except OSError as exc:
                with self.lock:
                    if self.closed and cached is None:
                        raise UnsentDoH("DNS route changed") from exc
                raise
            # A handshake may finish after a switch. Check before writing,
            # without holding the pool lock over network I/O. A reused
            # connection may already have sent some or all of the question.
            with self.lock:
                retired = self.closed
            if retired:
                fresh.close()
                if cached is None:
                    raise UnsentDoH("DNS route changed")
                raise OSError("DNS route changed")
            answer = self._exchange(key, fresh, msg, deadline)
            self._answered(parallel, False)
            return answer
        except _RequiresHTTP2:
            if not _tunnel(name) or not ordinary(msg, *question(msg)):
                raise
            with self.lock:
                if self.closed:
                    raise OSError("DNS route changed") from None
                if key not in self.negotiated:
                    if len(self.negotiated) >= DOH_CAP:
                        raise
                    self.negotiated.add(key)
                    for _, conn in self.idle.pop(key, ()):
                        conn.close()
            # Same endpoint, TUN and original deadline. Do not retry other HTTP
            # errors, TLS failures, non-ordinary questions or a second refusal.
            return self._http2_exchange(key, None, msg, deadline, parallel, attempted=True)
        finally:
            with self.lock:
                self.in_flight[key] -= 1
                if not self.in_flight[key]:
                    del self.in_flight[key]


def framed_query(sock, msg, deadline):
    sock.settimeout(remaining(deadline))
    sock.sendall(struct.pack("!H", len(msg)) + msg)
    size = struct.unpack("!H", exact(sock, 2, deadline))[0]
    return exact(sock, size, deadline)


def query_upstream(name, ip, host, msg, mode, timeout=3.0, *, doh_pool=None):
    deadline = time.monotonic() + timeout
    wire = secrets.token_bytes(2) + msg[2:]
    if mode == "udp":
        with bound_socket(name, ip, 53, socket.SOCK_DGRAM, deadline) as sock:
            sock.sendall(wire)
            sock.settimeout(remaining(deadline))
            answer = sock.recv(MAX_DNS)
        flags = validate_answer(wire, answer)
        if flags & 0x0200:
            answer = stream_query(name, ip, host, wire, "udp", deadline)
    elif mode == "doh" and doh_pool is not None:
        answer = doh_pool.query(name, ip, host, wire, deadline)
    else:
        answer = stream_query(name, ip, host, wire, mode, deadline)
    flags = validate_answer(wire, answer)
    if flags & 0x0200:
        raise UpstreamError("truncated")
    if flags & 0x000f in (2, 5):
        raise UpstreamError("servfail" if flags & 0x000f == 2 else "refused")
    return msg[:2] + answer[2:]
