"""Scoped DNS interception, selective UniFi DNS and a TUN-bound resolver."""
from concurrent.futures import Future, TimeoutError as WaitTimeout
import hashlib
import http.client
import ipaddress
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import threading
import time

from . import chain, cloud_dns, dns_flows, dnswire as wire, pbr

TAG = "udr-vless-dns."
LEGACY_UISET = "UDRVLESS_UI4"
NO_BRIDGE = "No eligible UniFi LAN bridge."
STARTUP_WAIT = 8.0
ACTIVATION_WAIT = 2.5
LOOKUP_WAIT = 3.25
OUTPUT_FILTER = ("iptables", "filter", "OUTPUT")
EGRESS = ("iptables", "mangle", "POSTROUTING")
TUN_SOURCE = wire.TUN_SOURCE
PORT = wire.PORT
CHAINS = (
    ("iptables", "filter", "INPUT"),
    OUTPUT_FILTER,
    EGRESS,
    ("ip6tables", "filter", "OUTPUT"),
    ("ip6tables", "mangle", "PREROUTING"),
    ("iptables", "mangle", "FORWARD"),
    ("iptables", "mangle", "PREROUTING"),
    ("iptables", "mangle", "OUTPUT"),
    ("iptables", "nat", "PREROUTING"),
    ("iptables", "nat", "OUTPUT"),
)


def normalized(d):
    return wire.normalize(d)


def _cloud_set(d):
    # The kernel can outlive the controller. Reuse learned addresses only
    # when the normalized set of domains is the same across restarts.
    domains = "\n".join(sorted(d["cloud_domains"].split()))
    return LEGACY_UISET + "_" + hashlib.sha256(domains.encode("ascii")).hexdigest()[:16]


UISET = _cloud_set(wire.DEFAULT)


def _specs(cfg, d, bridges, active, protected, *, retiring=()):
    """Return only our own rules; no modification to UniFi's dnsmasq or DHCP."""
    rules = {key: [] for key in CHAINS}
    inp = rules[("iptables", "filter", "INPUT")]
    out = rules[OUTPUT_FILTER]
    fwd = rules[("iptables", "mangle", "FORWARD")]
    pre = rules[("iptables", "mangle", "PREROUTING")]
    marks = rules[("iptables", "mangle", "OUTPUT")]
    nat = rules[("iptables", "nat", "PREROUTING")]
    local = rules[("iptables", "nat", "OUTPUT")]
    proxy_clients = d["intercept"] and d["intercept_target"] == "proxy"
    if d["router"] or d["cloud"]:
        for proto in ("udp", "tcp"):
            inp.append("-i lo -p %s --dport %d -j ACCEPT" % (proto, PORT))
            if not d["router"]:
                continue
            local.append("! -s %s -p %s --dport 53 -m addrtype ! --dst-type LOCAL "
                         "-j REDIRECT --to-ports %d" % (TUN_SOURCE, proto, PORT))
            # If a NAT hook disappears but our filter remains, don't fall through to WAN.
            out.append("! -o vl+ -p %s --dport 53 -m addrtype ! --dst-type LOCAL -j DROP" % proto)
            rules[("ip6tables", "filter", "OUTPUT")].append(
                "-p %s --dport 53 -m addrtype ! --dst-type LOCAL -j DROP" % proto)
    if d["intercept"] or d["block_dot"]:
        # These hooks share built-in chains with UniFi. A broad RETURN here
        # would skip unrelated rules. Exclude MACs only on our DNS rules.
        devices = dns_flows.exemptions(cfg, d)
        omit = "".join(" -m mac ! --mac-source " + mac.upper() for mac in sorted(devices))
        for iface in bridges:
            for net in wire.scopes(d):
                src = "-i %s -s %s" % (iface, net)
                for proto in ("udp", "tcp"):
                    if d["intercept"]:
                        if proxy_clients:
                            inp.append("%s -p %s --dport %d%s -m conntrack --ctstate DNAT "
                                       "--ctorigdstport 53 -j ACCEPT" % (src, proto, PORT, omit))
                            # Never send stale DNS redirects to dnsmasq when
                            # proxy interception is required. Explicit local
                            # DNS has no DNAT and remains available.
                            if proto == "udp":
                                inp.append("%s -p udp --dport 53%s -m conntrack --ctstate DNAT "
                                           "--ctorigdstport 53 -j DROP" % (src, omit))
                        nat.append("%s -p %s --dport 53%s -m addrtype ! --dst-type LOCAL "
                                   "-j REDIRECT --to-ports %d" % (src, proto, omit, PORT if proxy_clients else 53))
                        # NAT-ed DNS is local INPUT, never forwarded.
                        fwd.append("%s -p %s --dport 53%s -j DROP" % (src, proto, omit))
                    if d["block_dot"]:
                        pre.append("%s -p %s --dport 853 -m addrtype ! --dst-type LOCAL -j DROP" % (src, proto))
            if d["block_dot"] and not d["clients"]:
                for proto in ("udp", "tcp"):
                    rules[("ip6tables", "mangle", "PREROUTING")].extend([
                        "-i %s -p %s --dport 853 -m addrtype ! --dst-type LOCAL -j DROP" % (iface, proto),
                        "-i %s -p %s --dport 53 -m addrtype ! --dst-type LOCAL -j DROP" % (iface, proto),
                    ])
    if d["router"] or d["cloud"] or proxy_clients:
        for proto in ("udp", "tcp"):
            inp.append("-p %s --dport %d -j DROP" % (proto, PORT))
    # Route only explicitly selected encrypted resolvers, and the A records
    # learned from router DNS for UniFi domains. Exclude VLESS endpoints and
    # the resolver proxy's own TUN-bound sockets.
    destinations = [("-d " + ip, True) for ip in d["encrypted_ips"].split() if ip not in protected]
    if d["cloud"]:
        destinations.append(("-m set --match-set %s dst" % _cloud_set(d), True))
        destinations.extend(("-m set --match-set %s dst" % name, False) for name in sorted(retiring))
    for dest, mark in destinations:
        # Only outbound connections (not replies to inbound management sessions).
        for proto in ("tcp", "udp"):
            ports = "443,853" if dest.startswith("-d ") else "443"
            prefix = ("%s ! -s %s -p %s -m multiport --dports %s "
                      "-m conntrack --ctdir ORIGINAL" % (dest, TUN_SOURCE, proto, ports))
            if mark:
                marks.append(prefix + " -j MARK --set-xmark " + cfg["mark"])
            # OUTPUT may still expose the initial WAN device even after a
            # successful MARK. Check the mark here and the final device in
            # POSTROUTING, restricted to local traffic before masquerading.
            out.append(prefix + (" -m mark ! --mark " + cfg["mark"] if active else "") + " -j DROP")
            rules[EGRESS].append("-m addrtype --src-type LOCAL " + prefix +
                                 (" ! -o " + active if active else "") + " -j DROP")
    return rules


def _sync(key, specs):
    unique = list(dict.fromkeys(specs))
    pbr._sync_chain(*key, TAG, [(hashlib.sha256(s.encode()).hexdigest()[:16], s) for s in unique])


def _cloud_sets():
    if not shutil.which("ipset"):
        return set()
    return {name for name in pbr._run("ipset", "list", "-n").splitlines()
            if re.fullmatch(LEGACY_UISET + r"(?:_[0-9a-f]{16})?", name)}


def _destroy_set():
    for name in _cloud_sets():
        pbr._run("ipset", "destroy", name)


def cleanup():
    pending = cloud_dns.sync()
    for key in reversed(CHAINS):
        _sync(key, [])
    _destroy_set()
    return pending


def bridge_names(wan):
    return sorted(name for _, name in socket.if_nameindex()
                  if name != wan and re.fullmatch(r"br[0-9]{1,10}", name))


class _BoundServer(socketserver.ThreadingMixIn):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = True
    request_queue_size = 32
    max_packet_size = wire.MAX_DNS

    def __init__(self, iface, manager, handler, port=PORT):
        self.iface = iface
        self.manager = manager
        # OUTPUT REDIRECT changes the destination to 127.0.0.1, but the
        # source can be the original WAN address. The UDP response must
        # originate from 127.0.0.1 for conntrack reverse NAT to match.
        address = "127.0.0.1" if iface == "lo" else "0.0.0.0"
        super().__init__((address, port), handler, bind_and_activate=False)
        try:
            self.server_bind()
            self.server_activate()
        except BaseException:
            self.server_close()
            raise

    def server_bind(self):
        # Even if UniFi flushes INPUT, never listen on the WAN interface.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                               self.iface.encode("ascii") + b"\0")
        super().server_bind()

    def verify_request(self, request, address):
        return self.manager.allowed(self.iface, address[0])

    def process_request(self, request, address):
        if not self.manager.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.manager.slots.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.manager.slots.release()

    def handle_error(self, request, client_address):
        pass  # no query names or addresses in logs


class _UDP(_BoundServer, socketserver.UDPServer):
    pass


class _TCP(_BoundServer, socketserver.TCPServer):
    pass


class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        query, sock = self.request
        answer = self.server.manager.answer(query, self.server.iface, self.client_address[0])
        if answer:
            if len(answer) > wire.udp_limit(query):
                answer = wire.error_reply(query, code=0, truncated=True)
            sock.sendto(answer, self.client_address)


class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        # Bounded connection lifetime and worker count.
        try:
            for _ in range(8):
                deadline = time.monotonic() + 4
                size = struct.unpack("!H", wire.exact(self.request, 2, deadline))[0]
                query = wire.exact(self.request, size, deadline)
                answer = self.server.manager.answer(query, self.server.iface, self.client_address[0])
                if not answer:
                    return
                self.request.settimeout(3)
                self.request.sendall(struct.pack("!H", len(answer)) + answer)
        except (OSError, ValueError):
            return


class _Activation:
    """One absolute deadline per activation. New arrivals cannot extend it."""
    def __init__(self, startup):
        self.ready = Future()
        self.startup = startup
        self.start = None if startup else time.monotonic()

    def begin(self):
        if self.start is None:
            self.start = time.monotonic()
        return self.start + (STARTUP_WAIT if self.startup else ACTIVATION_WAIT)


class _DoHBackoff:
    """Short, opt-in per-source pauses. Access only under Manager.lock."""
    WINDOW = 30
    PAUSE = 15
    LIMIT = 128

    def __init__(self):
        # Only a recent timeout followed by a good backup answer gets an
        # entry. Never keep domains, client ports, messages or answers.
        self.recent = {}
        self.pauses = self.answers = 0

    def begin(self, source, now):
        state = self.recent.get(source)
        if state and now >= state[0]:
            del self.recent[source]
            return None
        return state

    def clear(self, source, previous):
        if previous is not None and self.recent.get(source) is previous:
            del self.recent[source]

    def recovered(self, source, previous, now):
        # Parallel requests (including followers of a coalesced lookup)
        # started with the same state. At most one may advance that state.
        if self.recent.get(source) is not previous:
            return
        pause = previous is not None and previous[0] > now
        if pause:
            self.pauses += 1
        self.recent.pop(source, None)
        if len(self.recent) >= self.LIMIT:
            del self.recent[next(iter(self.recent))]
        self.recent[source] = (now + (self.PAUSE if pause else self.WINDOW), pause)

    def status(self):
        if self.recent:
            now = time.monotonic()
            for source, (until, _) in list(self.recent.items()):
                if until <= now:
                    del self.recent[source]
        return dict(doh_pauses=self.pauses, doh_backup_answers=self.answers,
                    doh_paused=sum(1 for _, paused in self.recent.values() if paused))


class Manager:
    def __init__(self, learn=None, use_ali=None):
        self.learn = learn
        self.use_ali = use_ali
        self.wan = None
        self.lock = threading.RLock()
        self.slots = threading.BoundedSemaphore(32)
        self.settings = wire.normalize()
        self.active = None
        self.tun_index = None
        self.protected = set()
        self.bridges = []
        self.servers = {}
        self.requests = self.failed = self.recovered = self.coalesced = 0
        self.failures = dict(inactive=0, activation=0, changed=0, timeout=0, tls=0,
                             network=0, response=0, routing=0, servfail=0, refused=0,
                             truncated=0, doh_limited=0, doh_http=0, doh_unsupported=0)
        self.inflight = {}
        self.opening = self.handoff = None
        self.doh_handoffs = 0
        self.backoff = _DoHBackoff()
        self.waited = self.resumed = self.wait_max_ms = 0
        self.startup_ms = None
        self.doh = wire.DoHPool()
        self.doh_changed = threading.Event()
        self.error = None
        self.cloud_wait = None
        self.initialized = False
        self.flows = dns_flows.Refresh()

    def allowed(self, iface, source):
        try:
            ip = ipaddress.IPv4Address(source)
            with self.lock:
                if iface == "lo":
                    # OUTPUT REDIRECT can retain the original local WAN source.
                    # The listener is bound to lo; external ingress cannot reach it.
                    return self.settings["router"] or (self.settings["cloud"] and ip.is_loopback)
                return (self.settings["intercept"] and self.settings["intercept_target"] == "proxy"
                        and iface in self.bridges
                        and any(ip in net for net in wire.scopes(self.settings)))
        except ValueError:
            return False

    def warm_doh(self, stop):
        while not stop.is_set():
            with self.lock:
                settings = self.settings
                enabled = (settings["router"] or
                           (settings["intercept"] and settings["intercept_target"] == "proxy"))
                active, pool = self.active, self.doh
            if enabled and settings["mode"] == "doh" and active in wire.TUN_IP:
                pool.warm(active, settings["primary"], settings["primary_host"])
            self.doh_changed.wait(2)
            self.doh_changed.clear()

    def _exchange(self, target, ip, host, msg, mode, pool, requester):
        """Share only a live lookup. Never cache after completion or across TUN changes."""
        key = (pool, target, ip, host, mode, requester, msg[2:]) if requester else None
        if key:
            with self.lock:
                pending = self.inflight.get(key)
                if pending is None:
                    self.inflight[key] = Future()
                else:
                    self.coalesced += 1
            if pending is not None:
                try:
                    answer, cause = pending.result(timeout=LOOKUP_WAIT)
                    if answer is None:
                        return None, cause
                    reply = msg[:2] + answer[2:]
                    wire.validate_answer(msg, reply)
                    return reply, None
                except WaitTimeout:
                    return None, "timeout"
                except ValueError:
                    return None, "response"
        answer, cause = None, "network"
        try:
            answer = wire.query_upstream(target, ip, host, msg, mode, doh_pool=pool)
            cause = None
        except wire.UnsentDoH:
            cause = "unsent"
        except TimeoutError:
            cause = "timeout"
        except ssl.SSLError:
            cause = "tls"
        except wire.UpstreamError as exc:
            cause = exc.reason
        except (ValueError, http.client.HTTPException):
            cause = "response"
        except (OSError, RuntimeError, subprocess.SubprocessError):
            cause = "network"
        finally:
            if key:
                with self.lock:
                    self.inflight.pop(key).set_result((answer, cause))
        return answer, cause

    def _update_cloud(self, d, answer):
        skip = self.protected | {d["primary"], d["secondary"], d["cloud_ip"]}
        records = [(address, ttl) for address, ttl in wire.cloud_answers(answer) if address not in skip]
        if records:
            name = _cloud_set(d)
            commands = "".join("add %s %s timeout %d -exist\n" % (name, ip, ttl) for ip, ttl in records)
            result = subprocess.run(["ipset", "restore"], input=commands, text=True, capture_output=True, timeout=3)
            if result.returncode:
                raise ValueError("UniFi routing set update failed")

    def _publish(self, pool=None):
        """Wake only unsent questions from this activation, under the manager lock."""
        if self.opening is not None:
            if pool is not None and self.opening.startup and self.opening.start is not None:
                self.startup_ms = round((time.monotonic() - self.opening.start) * 1000)
            self.opening.ready.set_result(pool)
            self.opening = None

    def _next_tunnel(self, previous, requester, q, d, wan, started):
        """One confirmed failover can take a simple, still unsent DoH question."""
        with self.lock:
            move = self.handoff
            if move is None or move[0] is not previous:
                return None
            activation = move[1]
            # Share the switch deadline. The new connection replaces the
            # second resolver attempt and cannot add a third time budget.
            deadline = min(activation.begin(), started + LOOKUP_WAIT)
        try:
            pool = activation.ready.result(timeout=max(0, deadline - time.monotonic()))
        except WaitTimeout:
            return None
        if pool is None or (wan and self.use_ali and self.use_ali(q)):
            return None
        with self.lock:
            if (self.handoff is move and self.doh is pool and self.active in wire.TUN_IP
                    and self.settings == d and self.wan == wan and self.allowed(*requester)
                    and time.monotonic() < deadline):
                return self.active, pool
        return None

    def answer(self, msg, iface, source):
        try:
            q, end = wire.question(msg)
        except ValueError:
            return None
        with self.lock:
            if not self.allowed(iface, source):
                return None
            self.requests += 1
            d, active, wan, doh = self.settings, self.active, self.wan, self.doh
            opening = self.opening if not active else None
        special = d["cloud"] and iface == "lo" and wire.cloud_question(q, d)
        if iface == "lo" and not d["router"] and not special:
            return wire.error_reply(msg, code=5)
        simple = not special and wire.shareable(msg, q, end)
        # An ordinary question with EDNS options or a different record type
        # can wait at boot but must still get its own unmodified exchange.
        delayed = opening is not None and not special and (
            simple or (opening.startup and wire.ordinary(msg, q, end)))
        expired = False
        if delayed:
            # Only the existing 32 handler slots can wait. No DNS packet has left
            # the UDR yet. An established flow is never replayed on another TUN.
            with self.lock:
                started = time.monotonic()
                deadline = opening.begin()
                self.waited += 1
            try:
                ready = opening.ready.result(timeout=max(0, deadline - time.monotonic()))
            except WaitTimeout:
                expired = True
                ready = None
            with self.lock:
                now = time.monotonic()
                self.wait_max_ms = max(self.wait_max_ms, round((now - started) * 1000))
                expired = expired or now >= deadline
                if not self.allowed(iface, source):
                    return None
                if not expired and ready is self.doh and self.settings == d and self.wan == wan:
                    active, doh = self.active, ready
        endpoints = [(d["primary"], d["primary_host"]), (d["secondary"], d["secondary_host"])]
        if special:
            endpoints.insert(0, (d["cloud_ip"], d["cloud_host"]))
        target = active
        if active and not special and wan and self.use_ali and self.use_ali(q):
            # A deferred question may use only the newly confirmed tunnel.
            if delayed:
                active = target = None
            else:
                target = ("wan", wan)
                endpoints = [("223.5.5.5", "dns.alidns.com"), ("223.6.6.6", "dns.alidns.com")]
        mode = "doh" if target != active else d["mode"]
        requester = (iface, source) if simple and target == active else None

        def current():
            return self.doh is doh and self.active == active and self.settings == d and self.wan == wan

        cause = "activation" if expired else "inactive"
        moved = False
        if active:
            endpoints = list(dict.fromkeys(endpoints))
            lookup_started = time.monotonic()
            track = (d["doh_backoff"] and mode == "doh" and requester is not None
                     and active in wire.TUN_IP and not delayed and len(endpoints) == 2)
            previous = None
            backup_first = timed_out = False
            if track:
                with self.lock:
                    if current():
                        previous = self.backoff.begin(requester, lookup_started)
                        backup_first = previous is not None and previous[1]
                        if backup_first:
                            endpoints.reverse()
            for index, (ip, host) in enumerate(endpoints):
                with self.lock:
                    if not current():
                        cause = "changed"
                        break
                answer, cause = self._exchange(target, ip, host, msg, mode, doh, requester)
                if cause == "unsent":
                    # Never replay a previous HTTP write, a secondary DNS
                    # attempt, a special request or an earlier deferred lookup.
                    next_tunnel = None
                    if index == 0 and requester and mode == "doh" and not delayed and not backup_first:
                        next_tunnel = self._next_tunnel(doh, requester, q, d, wan, lookup_started)
                    if next_tunnel is None:
                        cause = "changed"
                        break
                    active, doh = next_tunnel
                    moved = True
                    answer, cause = self._exchange(active, ip, host, msg, mode, doh, requester)
                    if cause == "unsent":
                        cause = "changed"
                        break
                try:
                    with self.lock:
                        if not current():
                            cause = "changed"
                            break
                        if track and not moved:
                            if not index and not backup_first:
                                timed_out = cause == "timeout"
                                if not timed_out:
                                    self.backoff.clear(requester, previous)
                            elif answer is None:
                                self.backoff.clear(requester, previous)
                        if answer is None:
                            if moved:
                                break
                            continue
                        if special:
                            self._update_cloud(d, answer)
                    if self.learn is not None:
                        self.learn(msg, answer)
                    with self.lock:
                        if not current():
                            cause = "changed"
                            break
                        if moved:
                            self.doh_handoffs += 1
                        if backup_first:
                            if not index:
                                self.backoff.answers += 1
                        elif index:
                            self.recovered += 1
                            if timed_out:
                                self.backoff.recovered(requester, previous, time.monotonic())
                        if delayed:
                            self.resumed += 1
                    return answer
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                    cause = "routing"
                    if track and not moved:
                        with self.lock:
                            if current():
                                self.backoff.clear(requester, previous)
                        timed_out = False
                    if moved:
                        break
        with self.lock:
            self.failed += 1
            self.failures[cause or "response"] += 1
        return wire.error_reply(msg)

    def listeners(self, wanted):
        for key in list(self.servers):
            if key not in wanted:
                server, thread = self.servers.pop(key)
                server.shutdown()
                server.server_close()
                thread.join(timeout=1)
        for iface, proto in sorted(wanted - self.servers.keys()):
            cls, handler = (_UDP, UDPHandler) if proto == "udp" else (_TCP, TCPHandler)
            server = cls(iface, self, handler)
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .1}, daemon=True)
            thread.start()
            self.servers[(iface, proto)] = server, thread

    def reconcile(self, cfg, active, ips, *, preparing=False, failover=False, expire_idle=False):
        d = wire.normalize(cfg.get("dns"))
        enabled = d["router"] or d["cloud"] or d["intercept"] or d["block_dot"]
        if not enabled and not self.initialized:
            # Remove stale tagged DNS rules from earlier runs, but a DNS
            # cleanup failure must not stop existing PBR or Xray.
            try:
                self.cloud_wait = cleanup()
            except (OSError, RuntimeError, ValueError) as exc:
                self.error = "DNS cleanup failed: " + str(exc)[:180]
                return
            self.initialized = True
            self.error = None
            self.settings = d
            self.flows.apply(dns_flows.Policy(False))
            return
        if not enabled and self.initialized and not self.servers and not any(
                self.settings[x] for x in ("router", "cloud", "intercept", "block_dot")) and not self.error and not self.cloud_wait:
            self.settings = d
            self.flows.apply(dns_flows.Policy(False))
            return
        needs_lan = d["intercept"] or d["block_dot"]
        bridges = bridge_names(cfg["wan"]) if needs_lan else []
        protected = set(ips) | set(chain.addresses(cfg))
        # A TUN can be recreated under its old name during a restart or role trial.
        # TLS sessions on the retired device do not belong to its replacement.
        try:
            tun_index = socket.if_nametoindex(active) if active else None
        except OSError:
            tun_index = None
        with self.lock:
            wan = cfg.get("wan")
            changed = (self.settings != d or self.active != active or self.tun_index != tun_index
                       or self.wan != wan or self.bridges != bridges
                       or self.protected != protected or self.error not in (None, NO_BRIDGE))
            # Start waiting only while a specific route is being prepared. A
            # confirmed outage, new DNS policy or new LAN scope cancels all waiters.
            same_scope = (self.settings == d and self.wan == wan and self.bridges == bridges
                          and self.protected == protected)
            if not same_scope or not (preparing or active):
                self._publish()
            if self.opening is None and (preparing or (active and changed)):
                self.opening = _Activation(startup=preparing and not self.initialized)
            # Do not interrupt ordinary DNS on every unchanged monitor tick.
            if changed:
                eligible = (failover and not preparing and same_scope and not self.error
                            and d["mode"] == "doh" and self.active in wire.TUN_IP and active in wire.TUN_IP
                            and active != self.active and self.tun_index and tun_index and self.tun_index != tun_index)
                self.handoff = (self.doh, self.opening) if eligible else None
                self.active = None
                self.backoff.recent.clear()
                self.doh.close()
                self.doh = wire.DoHPool()
            elif expire_idle and active in wire.TUN_IP and d["mode"] == "doh":
                self.doh.discard_idle(active)
            self.wan = wan
            self.tun_index = tun_index
            self.settings = d
            self.bridges = bridges
            self.protected = protected
        try:
            if d["cloud"] and changed:
                basic = dict(d, cloud=False)
                base_rules = _specs(cfg, basic, bridges, active, protected)
                for key in CHAINS:
                    # Do not replace existing OUTPUT cloud safeguards before
                    # the replacement set is ready.
                    if key not in (OUTPUT_FILTER, EGRESS, ("iptables", "mangle", "OUTPUT")):
                        _sync(key, base_rules[key])
            retiring = set()
            if d["cloud"]:
                if not shutil.which("ipset"):
                    raise RuntimeError("ipset is required for UniFi cloud routing.")
                target = _cloud_set(d)
                retiring = _cloud_sets() - {target}
                pbr._run("ipset", "create", target, "hash:ip", "family", "inet",
                         "timeout", "600", "maxelem", "4096", "-exist")
                for ip in protected | {d["primary"], d["secondary"], d["cloud_ip"]}:
                    pbr._run("ipset", "del", target, ip, "-exist")
            # Keep both output guards until the new MARK rules are installed.
            # A failed transition is retried using the remaining kernel sets.
            rules = _specs(cfg, d, bridges, active, protected, retiring=retiring)
            for key in CHAINS:
                _sync(key, rules[key])
            if retiring:
                final = _specs(cfg, d, bridges, active, protected)
                for key in (OUTPUT_FILTER, EGRESS):
                    _sync(key, final[key])
                for name in retiring:
                    pbr._run("ipset", "destroy", name)
            wanted = {(name, proto) for name in (bridges if d["intercept"] and d["intercept_target"] == "proxy" else [])
                      for proto in ("udp", "tcp")}
            if d["router"] or d["cloud"]:
                wanted.update({("lo", "udp"), ("lo", "tcp")})
            if wanted:
                with self.lock:
                    if self.opening is not None:
                        # The cold-start window begins when the listener is
                        # about to accept queries, after the initial firewall.
                        self.opening.begin()
            self.listeners(wanted)
            try:
                self.cloud_wait = cloud_dns.sync(d["cloud_domains"] if d["cloud"] and not d["router"] else "")
            except (OSError, ValueError, RuntimeError):
                self.cloud_wait = "Не удалось применить отдельное правило DNS облака UniFi в dnsmasq."
            if not d["cloud"]:
                _destroy_set()
            with self.lock:
                self.active = active
                if active or not preparing:
                    self._publish(self.doh if active in wire.TUN_IP and tun_index else None)
                self.error = NO_BRIDGE if needs_lan and not bridges else None
                if changed:
                    self.doh_changed.set()
            self.initialized = True
            self.flows.apply(dns_flows.Policy.from_settings(cfg, d, bridges))
        except (OSError, RuntimeError, ValueError) as exc:
            with self.lock:
                self.active = None
                self._publish()
                self.error = "DNS rules/listener failed: " + str(exc)[:180]
            # Keep existing rules/listeners; no direct upstream fallback.
            # Monitor will retry. Do not stop PBR or other tunnel traffic.
            self.initialized = True

    def protect_endpoints(self, ips):
        # Remove newly resolved endpoint IPs before any Xray reconnect.
        with self.lock:
            added = set(ips) - self.protected
            if added:
                self.handoff = None
                self._publish()
            self.protected.update(ips)
            if self.settings["cloud"] and added:
                for ip in added:
                    try:
                        pbr._run("ipset", "del", _cloud_set(self.settings), ip, "-exist")
                    except RuntimeError:
                        self.error = "Failed to exclude VLESS endpoint from UniFi routing set."

    def close(self):
        with self.lock:
            self.active = self.handoff = None
            self.backoff.recent.clear()
            self._publish()
            self.doh.close()
            self.doh_changed.set()
        self.listeners(set())

    def status(self):
        with self.lock:
            return {"active": self.active, "listeners": sorted({key[0] for key in self.servers}),
                    "requests": self.requests, "failed": self.failed, "failures": self.failures.copy(),
                    "recovered": self.recovered, "coalesced": self.coalesced, "doh_handoffs": self.doh_handoffs,
                    "waited": self.waited, "resumed": self.resumed,
                    "startup_ms": self.startup_ms, "wait_max_ms": self.wait_max_ms,
                    "udp_refreshed": self.flows.updated, "udp_refresh_incomplete": self.flows.incomplete,
                    "error": self.error or self.cloud_wait, **self.doh.status(), **self.backoff.status()}
