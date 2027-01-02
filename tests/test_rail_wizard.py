"""Installer tests. No real UniFi, services, interface changes or /data."""
from argparse import Namespace
import base64
import contextlib
import errno
import io
import json
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import ctl
from vless import config, events, pbr, profiles, rail, rail_netlink, rail_wizard as ui, setup_install, setup_log as log


def key(n):
    return base64.b64encode(bytes([n]) * 32).decode()


PRIVATE, PEER, OTHER = map(key, (1, 2, 3))
PASSWORD = "demo-password-for-test"
FILE = (f"[Interface]\nPrivateKey = {PRIVATE}\nAddress = {rail.ADDRESS}\nDNS = 1.1.1.1\n\n"
        f"[Peer]\nPublicKey = {PEER}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {rail.ENDPOINT}\n")


def binding(index=1):
    return dict(rail="wgclt" + str(index), table=100 + index, mark=hex(index << 16), wan="eth8")


class Rail(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.path = self.base / "rail.conf"
        self.args = Namespace(cmd="setup", rail=None, web=None, vps=False, port=None)
        self.out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.devices = {}
        self.rules = []
        self.wan = "1.1.1.1 via 203.0.113.1 dev eth8"
        self.calls = []
        self.clock = 0
        stack.enter_context(patch.object(ctl, "BASE", self.base))
        stack.enter_context(patch.object(ctl, "service", side_effect=AssertionError))
        stack.enter_context(patch.object(pbr, "_run", side_effect=self.run_fake))
        stack.enter_context(patch.object(pbr, "require_dedicated", side_effect=lambda route: route))
        stack.enter_context(patch.object(rail, "_generate", side_effect=lambda public: PEER if public else PRIVATE))
        stack.enter_context(patch.object(ui, "interactive", return_value=True))
        stack.enter_context(patch.object(ui.select, "select", return_value=([object()], [], [])))

    def file(self, text=FILE):
        self.path.write_text(text, encoding="utf-8")
        self.path.chmod(0o600)
        return self.path.stat().st_mtime_ns

    def device(self, n=1, *, rule=True, peer=PEER, endpoint=rail.ENDPOINT, handshake=0,
               address=rail.ADDRESS, allowed="0.0.0.0/0"):
        name = binding(n)["rail"]
        self.devices[name] = (n, peer, endpoint, handshake, address, allowed)
        if rule:
            self.rule(n)

    def rule(self, n=1):
        self.rules.append("31000: from all fwmark {mark} lookup {table}.{rail}".format(**binding(n)))

    def run_fake(self, *args):
        self.calls.append(args)
        if args == ("ip", "-4", "rule", "show"):
            return "\n".join(self.rules)
        if args == ("ip", "-4", "route", "get", "1.1.1.1"):
            return self.wan
        if args == ("ip", "-j", "addr", "show"):
            return json.dumps([
                dict(ifname=name, ifindex=data[0], addr_info=[
                    dict(family="inet", local=data[4].split("/")[0], prefixlen=32)
                ] if data[4] else [])
                for name, data in self.devices.items()])
        if args[:3] == ("wg", "show", "all"):
            i = {"endpoints": 2, "latest-handshakes": 3, "allowed-ips": 5}[args[3]]
            return "\n".join(f"{name}\t{data[1]}\t{data[i]}" for name, data in self.devices.items())
        raise AssertionError(args)

    def inputs(self, inputs):
        it = iter(inputs)

        def prompt(label):
            print(label)
            answer = next(it)
            if isinstance(answer, BaseException):
                raise answer
            return answer() if callable(answer) else answer
        return patch("builtins.input", side_effect=prompt)

    def choose(self, *inputs, name=None):
        with self.inputs(inputs), log.session(self.base, self.args):
            route = ctl.choose_rail(name)
            self.args.rail = route["rail"]
            return route

    def journal(self):
        return list(reversed(events.recent(100, self.base)))

    def test_clean_install_enter_import_then_enter_and_confirm(self):
        def imported():
            self.assertEqual(self.path.read_text(), FILE)
            self.device()
            return ""
        self.assertEqual(self.choose("", imported, ""), binding())
        self.assertIn("Disconnected", self.out.getvalue())
        self.assertIn("Использовать wgclt1", self.out.getvalue())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(rail._generate.call_count, 2)
        self.assertNotIn(PRIVATE, self.out.getvalue())
        self.assertNotIn(PEER, self.out.getvalue())

    def test_existing_file_rechecks_without_changing_bytes_or_mtime(self):
        before = self.file()
        with self.assertRaisesRegex(log.Problem, "отменил"):
            self.choose("", "", "", "Q")
        self.assertEqual(self.path.read_text(), FILE)
        self.assertEqual(self.path.stat().st_mtime_ns, before)
        rail._generate.assert_not_called()
        self.assertNotIn(PRIVATE, self.out.getvalue())
        self.assertEqual(self.journal()[-1]["error_code"], "USER_CANCELLED")

    def test_only_explicit_c_displays_secret(self):
        self.file()
        with self.assertRaises(log.Problem):
            self.choose("h", "C", "Q")
        self.assertEqual(self.out.getvalue().count(PRIVATE), 1)
        self.assertNotIn(PRIVATE, (self.base / events.JOURNAL).read_text())

    def test_missing_pbr_then_enter(self):
        self.file()
        self.device(rule=False)
        def add():
            self.assertIn("Policy-Based Route", self.out.getvalue())
            self.assertNotIn("Создать конфигурацию", self.out.getvalue())
            self.rule()
            return ""
        self.assertEqual(self.choose(add, ""), binding())
        rail._generate.assert_not_called()
        self.assertEqual(self.journal()[0]["error_code"], "PBR_NOT_FOUND")
        self.assertIn("Требуется ручная проверка", self.out.getvalue())

    def test_no_hidden_generation_when_pbr_is_missing(self):
        self.device(rule=False)
        self.device(2, rule=False)
        with self.assertRaises(log.Problem):
            self.choose("c", "", "q")
        self.assertNotIn("Создать новый профиль", self.out.getvalue())
        self.assertFalse(self.path.exists())
        rail._generate.assert_not_called()

    def test_enter_after_import_uses_one_fresh_snapshot_before_confirmation(self):
        def imported():
            self.device()
            self.calls.clear()
            return ""

        def checked():
            self.assertEqual(self.calls.count(("ip", "-j", "addr", "show")), 1)
            return ""
        self.assertEqual(self.choose("", imported, checked), binding())
        self.assertEqual(self.calls.count(("ip", "-j", "addr", "show")), 2)

    def test_hidden_c_cannot_reveal_an_existing_key_on_ready_screen(self):
        self.file()
        self.device()
        self.assertEqual(self.choose("c", "g", ""), binding())
        self.assertNotIn(PRIVATE, self.out.getvalue())
        rail._generate.assert_not_called()

    def test_one_ready_with_foreign_vpn_enter_and_retry(self):
        self.file()
        self.device()
        self.device(2, endpoint="198.51.100.1:51820")
        self.device(3, handshake=20)
        self.assertEqual(self.choose("r", ""), binding())
        self.assertIn("Сторонний VPN", self.out.getvalue())
        rail._generate.assert_not_called()

    def test_ambiguous_ignores_enter_bad_input_then_number_or_name(self):
        self.device(2)
        self.device(1)
        self.assertEqual(self.choose("", "abc", "999999", "2"), binding(2))
        self.assertIn("Нет такого пункта", self.out.getvalue())
        self.assertEqual(self.choose("wgclt1"), binding())
        self.assertEqual(self.journal()[0]["error_code"], "RAIL_AMBIGUOUS")

    def test_manual_selection_and_no_bypass_even_by_name(self):
        self.device()
        self.device(2, endpoint="203.0.113.1:51820")
        self.device(3, rule=False)
        self.assertEqual(self.choose("m", "2", "wgclt3", "1"), binding())
        self.assertIn("не является выделенным", self.out.getvalue())
        self.assertIn("Создайте правило", self.out.getvalue())

    def test_explicit_rail_no_interaction_still_checked(self):
        self.file()
        self.device()
        with patch.object(ui, "interactive", return_value=False):
            self.assertEqual(self.choose(name="wgclt1"), binding())
            self.device(1, rule=False, peer=OTHER)
            with self.assertRaises(log.Problem) as err:
                self.choose(name="wgclt1")
        self.assertEqual(err.exception.code, "RAIL_CONFIG_MISMATCH")
        ui.select.select.assert_not_called()
        self.assertNotIn(OTHER, self.out.getvalue())

    def test_matching_name_and_ip_not_enough(self):
        self.file()
        for reason, params in (
            ("RAIL_CONFIG_MISMATCH", dict(peer=OTHER)),
            ("RAIL_CONFIG_MISMATCH", dict(address="10.99.1.2/32")),
            ("RAIL_NOT_DEDICATED", dict(endpoint="203.0.113.8:51820")),
            ("RAIL_NOT_DEDICATED", dict(handshake=1)),
            ("RAIL_NOT_DEDICATED", dict(allowed="10.0.0.0/8")),
            ("UNIFI_PENDING", dict(address="")),
        ):
            with self.subTest(reason=reason, fields=list(params)):
                self.device(**params)
                self.assertEqual(rail.scan(self.base)[0].code, reason)
        with patch.object(rail, "_peers", side_effect=RuntimeError("failed")):
            self.device()
            self.assertEqual(rail.scan(self.base)[0].code, "RAIL_UNVERIFIED")

    def test_read_only_kernel_fallback_without_wg_utility(self):
        self.file()
        self.device()

        def attr(kind, data):
            return struct.pack("=HH", len(data)+4, kind) + data + bytes(-len(data) % 4)

        def msg(typ, flags, seq, data):
            return struct.pack("=IHHII", len(data)+16, typ, flags, seq, 123) + data

        family = msg(16, 0, 1, bytes(4)+attr(1, struct.pack("=H", 38)))
        ipv4 = struct.pack("=H", socket.AF_INET)
        endpoint = ipv4 + struct.pack("!H", 51820) + socket.inet_aton("192.0.2.1") + bytes(8)
        prefix = attr(1, ipv4) + attr(2, bytes(4)) + attr(3, bytes(1))
        peer = (attr(1, base64.b64decode(PEER)) + attr(2, base64.b64decode(PRIVATE)) +
                attr(4, endpoint) + attr(6, bytes(16)) + attr(9, attr(0, prefix)))
        device = (attr(1, struct.pack("=I", 1)) + attr(2, b"wgclt1\0") +
                  attr(3, base64.b64decode(PRIVATE)) + attr(8, attr(0, peer)))
        full = msg(38, 2, 2, bytes(4)+device)
        done = msg(3, 2, 2, bytes(4))

        def receive(data):
            def recv(buffers):
                buffers[0][:len(data)] = data
                return len(data), [], 0, (0, 0)
            return recv

        error = RuntimeError()
        error.__cause__ = FileNotFoundError()
        with patch.object(rail, "_peers", side_effect=error), patch.object(rail_netlink.socket, "socket") as raw:
            sock = raw.return_value.__enter__.return_value
            for incomplete, expected in ((full+done, True), (full[:-3], False), (full+full+done, False),
                                         (full+msg(3, 0x10, 2, bytes(4)), False)):
                responses = iter([family, incomplete])
                sock.recvmsg_into.side_effect = lambda out: receive(next(responses))(out)
                row, = rail.scan(self.base)
                self.assertEqual(row.ready, expected)
                for value in (PEER, PRIVATE):
                    self.assertNotIn(value, repr(row))
            for request in sock.sendto.call_args_list:
                data = request.args[0]
                self.assertIn(data[16], (0, 3))
                self.assertNotIn(base64.b64decode(PRIVATE), data)

    def test_occupied_registry_and_external_owner(self):
        self.device()
        for row in (binding(), dict(binding(2), mark=binding()["mark"]), dict(binding(3), table=101)):
            config.save(self.base / profiles.REGISTRY, {"1": row})
            self.assertEqual(rail.scan(self.base)[0].code, "RAIL_ALREADY_USED")
        config.save(self.base / profiles.REGISTRY, {})
        with patch.object(pbr, "require_dedicated", side_effect=ValueError("busy")):
            with self.assertRaises(log.Problem) as err:
                self.choose(name="wgclt1")
            self.assertEqual(err.exception.code, "RAIL_ALREADY_USED")

    def test_unifi_44_ingress_and_own_source_are_not_marked_routes(self):
        self.file()
        self.device()
        marked = self.rules[0]
        skip = "30999:\tfrom all iif wgclt1 goto 31001"
        own = "31002:\tfrom 10.255.254.2 lookup 101.wgclt1"
        self.rules[:] = [skip, marked, own]
        ready = rail.selected(rail.scan(self.base), "wgclt1")
        self.assertEqual(rail.confirm(self.base, ready), binding())
        for wrong in ([skip, own], [own], [marked, own.replace("101.", "199.")],
                      [marked, own.replace("10.255.254.2", "10.0.0.5")],
                      [skip.replace("31001", "34000"), marked], [marked + " suppress_prefixlength 0", own]):
            self.rules[:] = wrong
            self.assertFalse(rail.scan(self.base)[0].ready)

    def test_unusable_rules_missing_wan_and_missing_device(self):
        self.rule()
        self.assertEqual(rail.scan(self.base)[0].code, "RAIL_NOT_FOUND")
        self.device(rule=False)
        for bad in ("lookup 254.wgclt1", "lookup wgclt1", "lookup 101.wgclt1 suppress_prefixlength 0"):
            self.rules[:] = ["10: from all fwmark 0x0 " + bad]
            self.assertEqual(rail.scan(self.base)[0].code, "PBR_INVALID")
        self.rules.clear()
        self.rule()
        self.wan = "unreachable"
        self.assertEqual(rail.scan(self.base)[0].code, "WAN_NOT_FOUND")
        self.wan = "via 203.0.113.1 dev eth8"
        self.rules.append("22: from all fwmark 0x20000 lookup 102.wgclt1")
        self.assertEqual(rail.scan(self.base)[0].code, "PBR_INVALID")

    def wait(self, delay, change=None):
        def tick(read, write, errors, timeout):
            self.assertTrue(0 < timeout <= ui.INTERVAL)
            self.clock += timeout
            if change:
                change(self.clock)
            return [], [], []
        with patch.object(ui.time, "monotonic", side_effect=lambda: self.clock), \
                patch.object(ui.select, "select", side_effect=tick):
            rows, manual = ui._wait(self.base, ui._discover(self.base, False), False)
        self.assertEqual(self.clock, delay)
        self.assertFalse(manual)
        return rows

    def test_interface_then_pbr_appear_during_poll(self):
        self.file()
        def change(t):
            if t == 5:
                self.device(rule=False)
            if t == 15:
                self.rule()
        with log.session(self.base, self.args):
            self.assertTrue(self.wait(15, change)[0].ready)
        self.assertEqual([i["error_code"] for i in self.journal()[:3]],
                         ["RAIL_NOT_FOUND", "PBR_NOT_FOUND", None])
        self.assertEqual(self.out.getvalue().count("Ожидание правила"), 1)

    def test_timeout_returns_to_manual_without_logging_every_tick(self):
        self.file()
        with log.session(self.base, self.args):
            self.assertEqual(self.wait(120), [])
        self.assertEqual(len(self.journal()), 2)
        self.assertIn("Автоожидание завершено", self.out.getvalue())
        rail._generate.assert_not_called()

    def test_no_tty_no_autoselect_or_wait(self):
        self.device()
        with patch.object(ui, "interactive", return_value=False), self.assertRaises(log.Problem) as err:
            self.choose()
        self.assertEqual(err.exception.code, "INPUT_REQUIRED")
        ui.select.select.assert_not_called()

    def test_quit_interrupt_and_eof(self):
        self.file()
        for reply, exc, code in (("q", log.Problem, "USER_CANCELLED"),
                                 (EOFError(), EOFError, "INPUT_EOF"),
                                 (KeyboardInterrupt(), KeyboardInterrupt, "USER_CANCELLED")):
            with self.assertRaises(exc):
                self.choose(reply)
            self.assertEqual(self.journal()[-1]["error_code"], code)
        self.assertEqual(self.path.read_text(), FILE)

    def test_rail_changes_during_confirmation_requires_new_confirmation(self):
        self.file()
        self.device()
        def change():
            self.rules[0] = self.rules[0].replace("101.", "199.")
            return ""
        self.assertEqual(self.choose(change, "")["table"], 199)
        self.assertIn("изменился после проверки", self.out.getvalue())
        self.assertEqual(self.out.getvalue().count("Использовать wgclt1"), 2)

    def test_config_replaced_during_key_rotation(self):
        self.file()
        def replace():
            self.file(FILE.replace(PEER, OTHER))
            return "REIMPORT"
        with self.inputs([replace]), self.assertRaises(log.Problem):
            ui._prepare(self.base, True)
        self.assertIn(OTHER, self.path.read_text())
        rail._generate.assert_not_called()

    def test_key_regeneration_requires_exact_confirmation(self):
        self.file(FILE.replace(PEER, OTHER))
        with self.inputs(["", "yes", "REIMPORT"]):
            self.assertFalse(ui._prepare(self.base, True))
            self.assertFalse(ui._prepare(self.base, True))
            self.assertIn(OTHER, self.path.read_text())
            self.assertTrue(ui._prepare(self.base, True))
        self.assertEqual(self.path.read_text(), FILE)
        self.assertIn("заново импортировать", self.out.getvalue())

    def test_invalid_rail_file_never_overwritten_or_printed(self):
        self.file("bad-" + PRIVATE)
        with self.assertRaises(log.Problem):
            rail.prepare(self.base)
        self.assertEqual(self.path.read_text(), "bad-" + PRIVATE)
        self.assertNotIn(PRIVATE, self.out.getvalue())
        self.path.unlink()
        self.path.symlink_to(self.base / "absent")
        with self.assertRaises(log.Problem):
            rail.prepare(self.base)
        self.assertTrue(self.path.is_symlink())

    def test_resume_without_config_preserves_file_and_no_prompt_if_explicit(self):
        before = self.file()
        self.device()
        (self.base / "app").mkdir()
        (self.base / "xray").write_bytes(b"untrusted")
        with self.inputs(["r", ""]), patch.object(setup_install, "pinned", return_value=True):
            setup_install.resume(self.base, self.args)
            self.args.rail = "wgclt1"
            setup_install.resume(self.base, self.args)
        self.assertIn("Подходящий профиль обнаружен", self.out.getvalue())
        self.assertEqual(self.path.stat().st_mtime_ns, before)
        self.assertFalse((self.base / "config.json").exists())

    def test_dry_run_and_validate_only_keep_json_and_write_nothing(self):
        self.device()
        self.args.rail = "wgclt1"
        self.args.dry_run = True
        with patch.object(ctl.wizard.shutil, "which", return_value="/bin/ok"), \
                patch.object(ctl.wizard.shutil, "disk_usage", return_value=Namespace(free=256 * 2**20)), \
                patch.object(Path, "is_char_device", return_value=True), \
                patch.object(Path, "is_dir", return_value=True):
            ctl.setup(self.args)
        data = json.loads(self.out.getvalue())
        self.assertEqual(data["rails"], ["wgclt1"])
        self.assertEqual(data["selected"], "wgclt1")
        self.assertTrue(data["checks"]["route"])
        self.args.dry_run = False
        self.args.validate_only = True
        ctl.setup(self.args)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_log_schema_rejects_untrusted_text_and_keeps_old_events(self):
        self.assertTrue(events.record("cli", "setup", False, directory=self.base))
        for error in log.ERRORS:
            log.write(self.base, "rail_selection", "wgclt1", error)
        self.assertEqual(len(self.journal()), 1 + len(log.ERRORS))
        dangerous = "vless://fake@" + PRIVATE + PASSWORD
        item = self.journal()[-1]
        for field in ("stage", "rail", "message", "error_code", "password"):
            self.assertFalse(events._valid(dict(item, **{field: dangerous})))
        with self.assertRaises(RuntimeError), log.session(self.base, self.args):
            log.stage("web_tls")
            raise RuntimeError(dangerous)
        self.assertNotIn(dangerous, (self.base / events.JOURNAL).read_text())
        self.assertEqual(self.journal()[-1]["error_code"], "TLS_FAILED")

    def web(self, passwords):
        self.args.web = "192.168.2.1"
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(ctl.sys.stdin, "isatty", return_value=True))
        stack.enter_context(patch.object(ctl, "secret", side_effect=passwords))
        stack.enter_context(patch.object(ctl.subprocess, "check_output", return_value=""))
        stack.enter_context(patch.object(ctl.subprocess, "run", return_value=None))
        stack.enter_context(patch.object(ctl, "_web_fingerprint", return_value="test-fingerprint"))
        stack.enter_context(patch.object(ctl, "_install_route", return_value=binding()))
        sock = stack.enter_context(patch.object(ctl.socket, "socket")).return_value.__enter__.return_value
        return sock

    def test_web_retries_password_in_place_after_import(self):
        self.web(["short", "short", PASSWORD, "other", PASSWORD, PASSWORD])
        def imported():
            self.device()
            return ""
        with self.inputs(["", imported, ""]):
            ctl.setup(self.args)
        self.assertEqual(self.out.getvalue().count("Шаг 1."), 1)
        self.assertEqual(self.out.getvalue().count("Шаг 2."), 1)
        self.assertNotIn("Установка UDR-VLESS завершена", self.out.getvalue())
        self.assertTrue(ctl.web.verify_password(self.base, PASSWORD))
        self.assertEqual(config.read(self.base / "web.json"), dict(bind="192.168.2.1", port=4443))
        codes = [i["error_code"] for i in self.journal()]
        self.assertIn("PASSWORD_MISMATCH", codes)
        self.assertIn("PASSWORD_INVALID", codes)
        for secret in (PRIVATE, PEER, PASSWORD):
            self.assertNotIn(secret, (self.base / events.JOURNAL).read_text() + self.out.getvalue())

    def test_web_busy_port_and_address_are_distinct(self):
        self.device()
        self.args.rail = "wgclt1"
        sock = self.web([])
        for error, code in ((errno.EADDRINUSE, "WEB_PORT_BUSY"), (errno.EADDRNOTAVAIL, "WEB_BIND_INVALID")):
            sock.bind.side_effect = OSError(error, "example")
            with self.assertRaises(OSError):
                ctl.setup(self.args)
            self.assertEqual(self.journal()[-1]["error_code"], code)
        ctl._install_route.assert_not_called()
        ctl.secret.assert_not_called()

    def test_revalidate_after_password_before_install(self):
        self.device()
        self.args.rail = "wgclt1"
        self.web([PASSWORD, PASSWORD])
        ctl._web_fingerprint.side_effect = lambda _: self.rules.clear() or ""
        with self.assertRaises(log.Problem):
            ctl.setup(self.args)
        ctl._install_route.assert_not_called()
        self.assertFalse((self.base / "web.auth").exists())
        self.assertEqual(self.journal()[-1]["error_code"], "PBR_NOT_FOUND")

    def test_final_message_only_after_service_and_https_checks(self):
        config.save(self.base / "config.json", binding())
        config.save(self.base / "web.json", dict(bind="192.168.2.1", port=4443))
        with patch.object(setup_install.subprocess, "run") as run, \
                patch.object(setup_install, "_https_ready") as https:
            https.side_effect = ssl.SSLError("pin mismatch")
            with self.assertRaises(ValueError):
                setup_install.finish(self.base)
            self.assertEqual(self.journal()[-1]["error_code"], "TLS_FAILED")
            https.side_effect = None
            run.side_effect = subprocess.CalledProcessError(3, "systemctl")
            with self.assertRaises(ValueError):
                setup_install.finish(self.base)
            self.assertEqual(self.journal()[-1]["error_code"], "SERVICE_START_FAILED")
            self.assertNotIn("Установка UDR-VLESS завершена", self.out.getvalue())
            run.side_effect = None
            run.reset_mock()
            setup_install.finish(self.base)
            self.assertEqual(run.call_count, 4)
            self.assertIn("Установка UDR-VLESS завершена", self.out.getvalue())
            self.assertEqual(self.journal()[-1]["stage"], "complete")

    def test_failed_handoff_never_omits_requested_panel(self):
        config.save(self.base / "config.json", binding())
        with patch.object(setup_install.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                setup_install.finish(self.base, expect_web=True)
            self.assertEqual(self.journal()[-1]["error_code"], "SERVICE_START_FAILED")
            config.save(self.base / "web.json", dict(bind="192.168.2.1", port=4443))
            with self.assertRaises(ValueError):
                setup_install.finish(self.base, expect_web=True)
            self.assertEqual(self.journal()[-1]["error_code"], "TLS_FAILED")
            run.assert_not_called()
        self.assertNotIn("Установка UDR-VLESS завершена", self.out.getvalue())

    def test_publish_preserves_unknown_files_and_blocks_reinstall(self):
        self.file()
        stage = self.base / "stage"
        (stage / "app").mkdir(parents=True)
        (self.base / "app").mkdir()
        (self.base / "app/custom.txt").write_text("user")
        for name in ("app/ctl.py", "xray", "udr-vless"):
            (stage / name).write_text("new")
        setup_install.publish(self.base, stage)
        old, = self.base.glob(".pre-resume-*")
        self.assertEqual((old / "app/custom.txt").read_text(), "user")
        self.assertEqual(self.path.read_text(), FILE)
        config.save(self.base / "config.json", binding())
        with self.assertRaises(ValueError):
            setup_install.publish(self.base, stage)
