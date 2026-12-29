import os
from pathlib import Path
import signal
import tempfile
import threading
import unittest
from unittest.mock import patch

from vless import cloud_dns, dns_cache, events, profile_control


class FlushResolver(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.pidfile = self.root / "dnsmasq-main.pid"
        self.pidfile.write_bytes(b"312\n")
        self.proc = self.root / "proc" / "312"
        self.proc.mkdir(parents=True)
        self.argv = (b"dnsmasq\0--pid-file=/run/dnsmasq-main.pid\0"
                     b"--conf-file=/run/dnsmasq.dns.conf.d/main.conf\0")
        self.uid = os.geteuid() or 65534
        self.status = f"Uid:\t{self.uid}\t{self.uid}\t{self.uid}\t{self.uid}\nSigCgt:\t00000001\n"
        (self.proc / "status").write_text(self.status)
        (self.proc / "cmdline").write_bytes(self.argv)
        self.patch(cloud_dns, "RUN", self.root)
        self.patch(cloud_dns, "PROC", self.proc.parent)
        self.patch(dns_cache, "_last", None)
        self.process = self.patch(cloud_dns, "_process", return_value=(312, 123, self.root, Path("/usr/sbin/dnsmasq")))
        self.opened = self.patch(os, "pidfd_open", side_effect=lambda pid: os.open(os.devnull, os.O_RDONLY), create=True)
        self.sent = self.patch(signal, "pidfd_send_signal", create=True)

    def patch(self, obj, key, *args, **kwargs):
        mock = patch.object(obj, key, *args, **kwargs)
        self.addCleanup(mock.stop)
        return mock.start()

    def test_exact_main_and_throttle(self):
        self.assertEqual(profile_control._apply("dns-flush", {}), {"signalled": True})
        self.opened.assert_called_once_with(312)
        self.sent.assert_called_once()
        fd, sig = self.sent.call_args.args
        self.assertEqual(sig, signal.SIGHUP)
        with self.assertRaises(OSError):
            os.fstat(fd)
        with self.assertRaisesRegex(ValueError, "несколько секунд"):
            dns_cache.flush()
        self.sent.assert_called_once()
        self.assertEqual(events.web_action("/api/dns/flush"), "dns.flush")

    def test_no_user_control_of_recipient_or_signal(self):
        for arg in ({"pid": 312}, {"signal": 1}, {"domain": "example.org"}, {"confirm": True}, None, []):
            with self.assertRaises(ValueError):
                profile_control._apply("dns-flush", arg)
        self.opened.assert_not_called()
        self.sent.assert_not_called()

    def test_reject_unsafe_pidfile(self):
        for data in (b"", b"0", b"1", b"-312", b" 312", b"312 313", b"312\n313", b"8" * 100):
            self.pidfile.write_bytes(data)
            with self.assertRaises(ValueError):
                dns_cache.flush()
        self.pidfile.write_bytes(b"312")
        self.pidfile.chmod(0o666)
        with self.assertRaises(ValueError):
            dns_cache.flush()
        self.pidfile.unlink()
        with self.assertRaises(ValueError):
            dns_cache.flush()
        other = self.root / "other"
        other.write_bytes(b"312")
        self.pidfile.symlink_to(other)
        with self.assertRaises(ValueError):
            dns_cache.flush()
        self.opened.assert_not_called()
        self.sent.assert_not_called()

    def test_reject_auxiliary_process_and_ignored_hup(self):
        for argv, status in (
                (self.argv.replace(b"main.pid", b"eth3.pid"), self.status),
                (self.argv.replace(b"main.conf", b"guest.conf"), self.status),
                (self.argv, self.status.replace(str(self.uid), "0")),
                (self.argv, self.status.replace("00000001", "00000002")),
                (self.argv, "")):
            (self.proc / "cmdline").write_bytes(argv)
            (self.proc / "status").write_text(status)
            with self.assertRaises(ValueError):
                dns_cache.flush()
        self.sent.assert_not_called()

    def test_fail_closed_on_pid_reuse_or_unsupported_kernel(self):
        self.process.side_effect = [(312, 1), (312, 2)]
        with self.assertRaises(ValueError):
            dns_cache.flush()
        self.process.side_effect = ValueError("sensitive path")
        with self.assertRaises(ValueError) as err:
            dns_cache.flush()
        self.assertEqual(str(err.exception), dns_cache.UNAVAILABLE)
        self.opened.side_effect = OSError("pidfd unsupported")
        with self.assertRaises(ValueError):
            dns_cache.flush()
        self.sent.assert_not_called()

    def test_socket_and_recovery_after_signal_failure(self):
        stop = threading.Event()
        ready = threading.Event()
        # A Unix socket path appears at bind(), before listen() can accept connections.
        original = profile_control.UnixStreamServer.server_activate

        def listen(server):
            original(server)
            ready.set()

        self.patch(profile_control.UnixStreamServer, "server_activate", listen)
        thread = threading.Thread(target=profile_control.serve, args=(stop, self.root), daemon=True)
        thread.start()
        try:
            self.assertTrue(ready.wait(5))
            self.sent.side_effect = ProcessLookupError("gone")
            with self.assertRaises(ValueError) as err:
                profile_control.request("dns-flush", {}, self.root, timeout=2)
            self.assertEqual(str(err.exception), dns_cache.UNAVAILABLE)
            self.sent.side_effect = None
            result = profile_control.request("dns-flush", {}, self.root, timeout=2)
            self.assertEqual(result, {"signalled": True})
            self.assertEqual(self.sent.call_count, 2)
        finally:
            stop.set()
            thread.join(3)
        self.assertFalse(thread.is_alive())
