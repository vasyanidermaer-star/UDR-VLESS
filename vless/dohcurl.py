"""HTTP/2 DoH and Quad9 reachability via the system libcurl on Linux. No child process, proxy or DNS lookup.

A handle belongs to exactly one (TUN, IPv4, TLS name) and one request at a
time. libcurl owns the TLS/HTTP state, including the HTTP/2 decoder. All
sockets are opened and bound by the caller before libcurl can send data.
"""
import ctypes as c
import ssl
import threading
import time

# Stable libcurl.so.4 ABI (curl/curl.h). Declare the fixed part of variadic
# calls explicitly and always pass a typed long or pointer as their last arg.
_URL, _PROXY, _POSTFIELDS, _HTTPHEADER, _CAINFO, _CONNECT_TO = 10002, 10004, 10015, 10023, 10065, 10243
_SSLVERSION, _POSTFIELDSIZE, _MAXCONNECTS, _HTTP_VERSION = 32, 60, 71, 84
_NOSIGNAL, _IPRESOLVE, _MAXFILESIZE, _TIMEOUT_MS = 99, 113, 114, 155
_WRITE, _SOCKOPT, _OPENSOCKET, _PREREQ = 20011, 20148, 20163, 20312
_RESPONSE_CODE, _CONTENT_TYPE, _NUM_CONNECTS, _VERSION = 0x200002, 0x100012, 0x20001a, 0x20002e
_OPEN_CB = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_int, c.c_void_p)
_SOCK_CB = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_int, c.c_int)
_READY_CB = c.CFUNCTYPE(c.c_int, c.c_void_p, c.c_void_p, c.c_void_p, c.c_int, c.c_int)
_WRITE_CB = c.CFUNCTYPE(c.c_size_t, c.c_void_p, c.c_size_t, c.c_size_t, c.c_void_p)
_lock = threading.Lock()
_lib = None


class Unavailable(OSError):
    """The system library lacks the required HTTP/2 or callback support."""


class _Version(c.Structure):
    """Stable prefix of curl_version_info_data at CURLVERSION_FIRST."""
    _fields_ = [("age", c.c_int), ("version", c.c_char_p), ("number", c.c_uint),
                ("host", c.c_char_p), ("features", c.c_int)]


def _check_features(features):
    # The DNS service already has worker threads at first use. Check before
    # global init, under the same lock as every other first library access.
    required = (1 << 2) | (1 << 16) | (1 << 30)  # SSL, HTTP2, THREADSAFE
    if features & required != required:
        raise Unavailable("libcurl needs TLS, HTTP/2 and thread-safe initialization")


def _library():
    global _lib
    with _lock:
        if _lib is not None:
            return _lib
        p, i, s = c.c_void_p, c.c_int, c.c_char_p
        try:
            lib = c.CDLL("libcurl.so.4")
            for name, result, args in (
                    ("curl_version_info", c.POINTER(_Version), [i]),
                    ("curl_global_init", i, [c.c_long]),
                    ("curl_easy_init", p, []), ("curl_easy_cleanup", None, [p]),
                    ("curl_easy_reset", None, [p]), ("curl_easy_perform", i, [p]),
                    ("curl_easy_setopt", i, [p, i]), ("curl_easy_getinfo", i, [p, i]),
                    ("curl_slist_append", p, [p, s]), ("curl_slist_free_all", None, [p])):
                fn = getattr(lib, name)
                fn.restype = result
                fn.argtypes = args
        except (OSError, AttributeError):
            raise Unavailable("libcurl unavailable") from None
        version = lib.curl_version_info(0)
        _check_features(version.contents.features if version else 0)
        if lib.curl_global_init(3):
            raise Unavailable("libcurl initialization failed")
        _lib = lib
        return _lib


def _list(lib, *values):
    head = None
    for value in values:
        item = lib.curl_slist_append(head, value)
        if not item:
            lib.curl_slist_free_all(head)
            raise OSError("DoH headers unavailable")
        head = item
    return c.c_void_p(head)


class Connection:
    """Exclusive libcurl connection cache. Reset all per-question state on return."""

    def __init__(self):
        self.lib = _library()
        self.handle = self.lib.curl_easy_init()
        if not self.handle:
            raise OSError("DoH initialization failed")

    def close(self):
        if self.handle:
            self.lib.curl_easy_cleanup(self.handle)
            self.handle = None

    def _set(self, option, value):
        if self.lib.curl_easy_setopt(self.handle, option, value):
            raise Unavailable("libcurl option unavailable")

    def _get(self, key, kind=c.c_long):
        out = kind()
        if self.lib.curl_easy_getinfo(self.handle, key, c.byref(out)):
            raise OSError("DoH result unavailable")
        return out.value

    def post(self, ip, host, msg, deadline, connect, ready, limit):
        """Use an already-connected, device-bound socket and check the route
        once more after TLS, immediately before libcurl can write the POST.
        """
        return self._request(ip, host, msg, deadline, connect, ready, limit)

    def probe(self, ip, host, sock, deadline, ready):
        """One bodyless GET over the monitor's connected socket, without a DNS question."""
        return self._request(ip, host, None, deadline, lambda: sock, ready, 65535)[0]

    def _request(self, ip, host, msg, deadline, connect, ready, limit):
        if not self.handle:
            raise OSError("DoH connection closed")
        body = bytearray()
        errors = []

        @_OPEN_CB
        def opening(_, purpose, address):
            try:
                if purpose == 0:
                    with connect() as sock:
                        return sock.detach()
            except BaseException as exc:
                errors.append(exc)
            return -1

        @_SOCK_CB
        def connected(_, fd, purpose):
            return 2  # CURL_SOCKOPT_ALREADY_CONNECTED

        @_READY_CB
        def before(_, remote, local, port, source):
            try:
                ready()
                return 0
            except BaseException as exc:
                errors.append(exc)
                return 1  # CURL_PREREQFUNC_ABORT

        @_WRITE_CB
        def write(ptr, size, count, _):
            length = size * count
            try:
                if length <= limit - len(body):
                    body.extend(c.string_at(ptr, length))
                    return length
            except BaseException as exc:
                errors.append(exc)
            return 0

        headers = target = None
        try:
            target = _list(self.lib, b"::" + ip.encode("ascii") + b":443")
            self._set(_CONNECT_TO, target)
            self._set(_URL, c.c_char_p(b"https://" + host.encode("ascii") + b"/dns-query"))
            self._set(_PROXY, c.c_char_p(b""))
            self._set(_NOSIGNAL, c.c_long(1))
            self._set(_IPRESOLVE, c.c_long(1))    # IPv4 only
            self._set(_SSLVERSION, c.c_long(6))  # TLS 1.2 minimum, normal CA and hostname checks
            cafile = ssl.get_default_verify_paths().cafile
            if cafile:
                self._set(_CAINFO, c.c_char_p(cafile.encode()))
            self._set(_HTTP_VERSION, c.c_long(4))  # CURL_HTTP_VERSION_2TLS
            self._set(_MAXCONNECTS, c.c_long(1))
            self._set(_OPENSOCKET, opening)
            self._set(_SOCKOPT, connected)
            self._set(_PREREQ, before)
            self._set(_WRITE, write)
            self._set(_MAXFILESIZE, c.c_long(limit))
            if msg is not None:
                headers = _list(self.lib, b"Content-Type: application/dns-message",
                                b"Accept: application/dns-message", b"Expect:")
                self._set(_HTTPHEADER, headers)
                self._set(_POSTFIELDSIZE, c.c_long(len(msg)))
                self._set(_POSTFIELDS, c.c_char_p(msg))
            remaining_ms = int((deadline - time.monotonic()) * 1000)
            if remaining_ms < 1:
                raise TimeoutError("DoH timeout")
            self._set(_TIMEOUT_MS, c.c_long(remaining_ms))
            result = self.lib.curl_easy_perform(self.handle)
            if errors:
                raise errors[0]
            if result == 28:
                raise TimeoutError("DoH timeout")
            if result in (51, 60, 77, 83, 90, 91):
                raise ssl.SSLCertVerificationError("DoH certificate rejected")
            if result == 35:
                raise ssl.SSLError("DoH TLS failed")
            if result in (23, 63):
                raise ValueError("invalid DoH body")
            if result:
                raise OSError("DoH transfer failed")
            status = self._get(_RESPONSE_CODE)
            mime = (self._get(_CONTENT_TYPE, c.c_char_p) or b"").split(b";", 1)[0].strip().lower()
            return status, mime, bytes(body), self._get(_VERSION) == 3, not self._get(_NUM_CONNECTS)
        finally:
            # Drop request pointers while callbacks, the body and slists are
            # still alive. Only the connection and TLS caches survive reset.
            self.lib.curl_easy_reset(self.handle)
            self.lib.curl_slist_free_all(headers)
            self.lib.curl_slist_free_all(target)
