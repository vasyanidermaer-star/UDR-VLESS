import shlex
import subprocess
import unittest
from unittest.mock import Mock, patch

from vless import dns, netfilter as nf, pbr


SAVED = """# generated
*filter
:FORWARD ACCEPT [6:11]
:UVR4G - [0:0]
-A FORWARD -j UVR4G
-A UVR4G -j RETURN
COMMIT
*mangle
:FORWARD ACCEPT [0:0]
-A FORWARD -p tcp -j RETURN
COMMIT
"""


class Netfilter(unittest.TestCase):
    def setUp(self):
        lookup = patch.object(nf.shutil, "which", side_effect=lambda name: "/sbin/" + name)
        lookup.start()
        self.addCleanup(lookup.stop)

    def test_reject_capability_check_never_commits_or_repeats(self):
        nf.can_reject.cache_clear()
        self.addCleanup(nf.can_reject.cache_clear)
        with patch.object(nf.subprocess, "run", side_effect=[Mock(returncode=0), FileNotFoundError()]) as run:
            for _ in range(2):
                self.assertTrue(nf.can_reject("iptables"))
                self.assertFalse(nf.can_reject("ip6tables"))
            self.assertEqual(run.call_count, 2)
            for call, tool in zip(run.call_args_list, nf.TOOLS):
                self.assertEqual(call.args[0], [tool+"-restore", "-w", "2", "--test", "--noflush"])
                self.assertIn("--reject-with " + nf.UNREACHABLE[tool], call.kwargs["input"])
        with self.assertRaises(KeyError):
            nf.can_reject("other")

    def test_parse_reuse_requires_the_entire_rule_and_cannot_mask_live_changes(self):
        nf._tokens.cache_clear()
        self.addCleanup(nf._tokens.cache_clear)
        drop = '-A FORWARD -m comment --comment "udr-vless.178.0x200000.0.v4" -j DROP'
        accept = drop.replace("DROP", "ACCEPT")
        run = Mock(side_effect=["*filter\n" + row + "\nCOMMIT\n" for row in (drop, drop, accept, "")])
        for expected in (drop, drop, accept, ""):
            with nf.snapshots():
                lines = nf.read(run, "iptables", "filter", "FORWARD").splitlines()
                self.assertEqual(lines, [expected] if expected else [])
                if lines:
                    parsed = nf.split_rule(lines[0])
                    self.assertEqual(parsed, shlex.split(expected))
                    parsed.clear()
        self.assertEqual(run.call_count, 4)
        self.assertEqual(nf._tokens.cache_info().hits, 1)
        self.assertEqual(nf._tokens.cache_info().currsize, 2)
        for row in (drop.replace("udr-vless", "foreign"), drop + "x" * 512):
            self.assertEqual(nf.split_rule(row), shlex.split(row))
        with self.assertRaises(ValueError):
            nf.split_rule(drop + ' "')
        self.assertEqual(nf._tokens.cache_info().currsize, 2)

    def test_scoped_snapshot_preserves_user_chain_and_order(self):
        run = Mock(return_value=SAVED)
        with nf.snapshots():
            self.assertEqual(nf.read(run, "iptables", "filter"),
                             "-N UVR4G\n-A FORWARD -j UVR4G\n-A UVR4G -j RETURN")
            self.assertEqual(nf.read(run, "iptables", "filter", "FORWARD"), "-A FORWARD -j UVR4G")
            self.assertEqual(nf.read(run, "iptables", "mangle", "FORWARD"), "-A FORWARD -p tcp -j RETURN")
            run.assert_called_once_with("iptables-save")
            nf.read(run, "ip6tables", "mangle")
            self.assertEqual(run.call_count, 2)
        nf.read(run, "iptables", "filter", "FORWARD")
        run.assert_called_with("iptables", "-w", "3", "-t", "filter", "-S", "FORWARD")

    def test_partial_snapshot_never_means_empty_firewall(self):
        for data in ("*filter\n-A FORWARD -j DROP", SAVED + SAVED, "*filter\n*mangle\nCOMMIT"):
            with nf.snapshots(), self.assertRaises(RuntimeError):
                nf.read(Mock(return_value=data), "iptables", "filter")
        empty = Mock(side_effect=["", "-P INPUT ACCEPT"])
        with nf.snapshots():
            self.assertEqual(nf.read(empty, "iptables", "filter", "INPUT"), "-P INPUT ACCEPT")
        empty.assert_called_with("iptables", "-w", "3", "-t", "filter", "-S", "INPUT")

    def test_no_save_support_uses_per_chain_read(self):
        run = Mock(return_value="line")
        with patch.object(nf.shutil, "which", return_value=None), nf.snapshots():
            self.assertEqual(nf.read(run, "iptables", "filter", "INPUT"), "line")
        run.assert_called_once_with("iptables", "-w", "3", "-t", "filter", "-S", "INPUT")

    def test_fresh_read_after_success_or_error(self):
        with patch.object(nf.subprocess, "run") as commit:
            for status in (0, 4):
                commit.return_value = subprocess.CompletedProcess([], status, "", "xtables lock")
                read = Mock(return_value=SAVED)
                with nf.snapshots():
                    nf.read(read, "iptables", "filter")
                    if status:
                        with self.assertRaisesRegex(RuntimeError, "xtables lock"):
                            nf.commit("iptables", "filter", ["-A FORWARD -j DROP"])
                    else:
                        nf.commit("iptables", "filter", ["-A FORWARD -j DROP"])
                    nf.read(read, "iptables", "filter")
                    self.assertEqual(read.call_count, 2)
                    self.assertEqual(commit.call_args.args[0], ["iptables-restore", "-w", "5", "--noflush"])
                    self.assertEqual(commit.call_args.kwargs["input"], "*filter\n-A FORWARD -j DROP\nCOMMIT\n")

    def test_single_transaction_including_removal(self):
        key = ("iptables", "mangle", "FORWARD")
        previous = "-A FORWARD -m comment --comment udr-vless-dns.0.0123456789abcdef -j DROP"
        other = "-A FORWARD -m comment --comment udr-vless-dns.foreign -j RETURN"
        with patch.object(pbr, "_run", return_value=previous + "\n" + other) as cmd, \
                patch.object(nf, "commit") as transaction:
            dns._sync(key, ["-i br0 -p tcp --dport 53 -j DROP", "-i br0 -p udp --dport 53 -j DROP"])
        cmd.assert_called_once()
        transaction.assert_called_once()
        lines = transaction.call_args.args[2]
        self.assertEqual([x.split()[0] for x in lines], ["-I", "-I", "-D"])
        self.assertIn("udr-vless-dns.1.", lines[0])
        self.assertEqual(lines[-1], "-D " + previous[3:])
        self.assertNotIn("foreign", " ".join(lines))

    def test_target_and_negation_cannot_hide_behind_comment(self):
        normal = pbr._dns_rule("-m addrtype --src-type LOCAL -d 9.9.9.9 ! -s 10.0.0.0/8 -p tcp ! -o vlmain -j DROP".split())
        saved = "! -s 10.0.0.0/8 -d 9.9.9.9/32 ! -o vlmain -p tcp -m addrtype --src-type LOCAL -j DROP"
        self.assertEqual(pbr._dns_rule(saved.split()), normal)
        for change in (saved.replace("DROP", "ACCEPT"), saved.replace("! -o", "-o"),
                       saved.replace("! -s", "-s"), saved.replace("/8", "/16")):
            self.assertNotEqual(pbr._dns_rule(change.split()), normal)

    def test_no_foreign_chain_flush_or_restore_injection(self):
        with patch.object(nf.subprocess, "run") as cmd:
            for line in ("-F", "-F FORWARD", "-X UBIOS", "-A FORWARD -j ACCEPT\nCOMMIT", "-N TEST",
                         "-D FORWARD\r-A OUTPUT", "COMMIT", "-P FORWARD ACCEPT", "-F UVR4G -t filter"):
                with self.assertRaises(RuntimeError):
                    nf.commit("iptables", "filter", [line])
            cmd.assert_not_called()
        for token in ("bad tag", "x\nCOMMIT", "'-F'", "--x\x00"):
            with self.assertRaises(RuntimeError):
                pbr._operation("-A", "FORWARD", token)

    def test_no_expired_snapshot(self):
        with nf.snapshots(), patch.object(nf.time, "monotonic", side_effect=[0, 2, 2]):
            read = Mock(return_value=SAVED)
            nf.read(read, "iptables", "filter")
            nf.read(read, "iptables", "filter")
            self.assertEqual(read.call_count, 2)
