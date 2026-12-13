"""Synthetic UniFi firewall, logs and socket. No tests inspect the host's network or log files."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from vless import config, localization, profile_control, security, wan_rules


LOCAL = "UBIOS_WAN_LOCAL_USER"
FILTER = "*filter\n:" + LOCAL + " - [0:0]\n"
NAT = "*nat\n:PREROUTING ACCEPT [0:0]\n"
END = "COMMIT\n"


def rule(options, chain=LOCAL, pkts=1):
    return f"[{pkts}:120] -A {chain} {options}\n"


class WanRules(unittest.TestCase):
    def test_return_traffic_system_protocols_and_counters(self):
        data = (FILTER + rule("-m state --state RELATED,ESTABLISHED -j ACCEPT", pkts=104) +
                rule("-p ipv6-icmp -j ACCEPT") + rule("-p udp --sport 547 --dport 546 -j ACCEPT") +
                rule("-m conntrack --ctstate INVALID -j DROP", pkts=12) +
                rule("-m conntrack --ctstate INVALID -j NFLOG", pkts=12) +
                rule("-j DROP", pkts=52) + rule("-j REJECT", "UBIOS_WAN_LAN_USER", 5) +
                rule("-j ACCEPT", "UBIOS_WAN_IN_USER") + rule("-p tcp --dport 22 -j ACCEPT", "LAN") + END)
        fw = wan_rules.firewall(data)
        self.assertEqual((fw["total"], fw["return_traffic"], fw["other_protocols"], fw["dhcp"]), (0, 104, 1, 1))
        self.assertEqual((fw["invalid"], fw["dropped"], fw["forwarded_drops"], fw["forwarded_accepts"]),
                         (12, 52, 5, 1))

    def test_negated_sources_and_negated_states_do_not_mean_restricted_or_return(self):
        data = FILTER
        for fields in ("! -s 10.1.1.1", "! --match-set allow src", "--match-set web dst",
                       "-s 0.0.0.0/0", "! --ctstate RELATED,ESTABLISHED", "--sport 22",
                       "-m comment --comment '-s 8.8.8.8 --dport 5987'"):
            data += rule("-p tcp --dport 443 " + fields + " -j ACCEPT")
        for fields in ("-s 10.0.1.0/24", "--match-set guest src", "--src-range 10.1.1.1-10.1.1.100"):
            data += rule("-p tcp --dport 22 " + fields + " -j ACCEPT")
        fw = wan_rules.firewall(data + END)
        self.assertEqual((fw["total"], fw["any_source"], fw["review_ports"], fw["sensitive"]), (10, 7, [443], 0))
        self.assertEqual(fw["rows"][5]["source_port"], "22")
        self.assertEqual([r["source"] for r in fw["rows"][-3:]], ["address", "set", "range"])
        self.assertNotIn("8.8.8.", json.dumps(fw))

    def test_dnat_is_for_selected_wan_without_loopback_or_output_and_redacts_public(self):
        target = "-p tcp --dport 4522 -j DNAT --to-destination 192.168.10.1:22"
        data = (NAT + rule("-i eth3 -j UBIOS_FORWARD", "PREROUTING") +
                rule(target, "UBIOS_FORWARD", 62) + rule("-i eth2 " + target, "PREROUTING") +
                rule("-i br0 " + target, "UBIOS_WAN_FORWARD") + rule(target, "OUTPUT") +
                rule("-p tcp --dport 80 -j DNAT --to-destination 8.8.8.8:8080", "UBIOS_WAN_FORWARD") +
                rule(target, "CUSTOM") + END)
        item = wan_rules.forwardings(data, "eth3")
        self.assertEqual((item["total"], item["sensitive"], item["unclassified"]), (2, 1, 1))
        row = item["rows"][0]
        self.assertEqual((row["target"], row["packets"], row["service"], row["port"], row["local_port"]),
                         ("192.168.10.1", 62, "SSH", "4522", "22"))
        self.assertNotIn("8.8.", json.dumps(item))

    def test_missing_data_is_not_counted_as_a_clean_result(self):
        for value in (None, "", FILTER, "*filter\n:INPUT ACCEPT [0:0]\n" + END, NAT + END):
            self.assertIsNone(wan_rules.firewall(value))
        self.assertIsNone(wan_rules.forwardings(NAT + END, ""))
        sample = wan_rules.firewall(FILTER + "[0:0] -A UBIOS_WAN_LOCAL_USER --comment 'bad\n"
                                    "-A UBIOS_WAN_LOCAL_USER -p tcp --dports 443,8443,9999 -j ACCEPT\n" + END)
        self.assertEqual(sample["unparsed"], 1)
        self.assertIsNone(sample["rows"][0]["packets"])
        self.assertFalse(sample["counters"])
        self.assertEqual(sample["rows"][0]["port"], "443,8443,9999")

    def test_rows_bounded_without_truncating_summary(self):
        item = wan_rules.firewall(FILTER + 300 * rule("-p tcp --dport 22 -j ACCEPT") + END)
        self.assertEqual(len(item["rows"]), wan_rules.MAX_ROWS)
        self.assertEqual((item["total"], item["sensitive"]), (300, 300))


class Security(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        config.save(self.root / "config.json", {"wan": "eth3"})
        for path in ("var/log", "run/ips", "proc/134", "proc/net"):
            (self.root / path).mkdir(parents=True)
        self.auth = self.root / "var/log/auth.log"
        self.eve = self.root / "run/ips/eve_alert.json"
        self.conn = self.root / "proc/net/nf_conntrack"
        self.iptables = FILTER + END
        self.nat = NAT + END

    def fake(self, *args):
        if "nat" in args:
            return self.nat
        if "filter" in args:
            return self.iptables
        if args == ("/usr/sbin/sshd", "-T"):
            return "permitrootlogin prohibit-password\npubkeyauthentication yes\npasswordauthentication no\nhostkey secret\n"
        if args == ("ip", "-j", "-4", "address", "show", "dev", "eth3"):
            return '[{"addr_info":[{"family":"inet","local":"89.89.89.89"}]}]'
        raise AssertionError(args)

    def sample(self):
        with patch.object(security, "_read", side_effect=self.fake), \
             patch.object(security.reports, "conntrack", return_value={"count": 10, "max": 100, "pct": 10}), \
             patch.object(security.time, "time", return_value=1704153600):
            return security.inspect(self.root, self.root)

    def test_no_sensitive_strings_or_raw_logs_and_source_direction(self):
        (self.root / "proc/134/comm").write_text("miniupnpd\n")
        self.auth.write_text("2024-01-01T22:39:42+00:00 udr sshd[997]: Failed password for testlogin from 8.8.8.8 port 43 ssh2\n" +
                             "2024-01-01T22:39:42+00:00 udr sshd[997]: Failed password for testlogin from 10.0.0.1 port 43 ssh2\n" +
                             "2023-01-01T22:39:42+00:00 udr sshd[997]: Failed publickey for testlogin from 8.8.8.8 port 43 ssh2\n")
        self.eve.write_text('{"event_type":"alert","alert":{"signature":"secret","severity":1},'
                            '"timestamp":"2024-01-01T22:30:45Z"}\n{error}\n{}\n')
        self.conn.write_text("ipv4 2 tcp src=10.10.1.1 dst=8.8.8.8 src=8.8.8.8 dst=89.89.89.89\n"
                             "ipv4 2 tcp src=8.8.8.8 dst=89.89.89.89 src=89.89.89.89 dst=8.8.8.8\n")
        r = self.sample()
        self.assertEqual((r["inbound"]["total"], r["inbound"]["public"]), (1, 1))
        self.assertEqual((r["auth"]["count"], r["alerts"]["high"], r["alerts"]["unreadable"]), (1, 1, 1))
        self.assertEqual((r["sshd"]["root"], r["sshd"]["pubkeyauthentication"]), ("prohibit-password", True))
        self.assertIs(r["processes"]["upnp"], True)
        self.assertIsNone(r["processes"]["ips"])
        self.assertEqual(r["counts"]["warn"], 3)
        text = json.dumps(r) + "\n".join(security.lines(r))
        for word in ("secret", "testlogin", "8.8.8.8", "89.89.89.89", "10.0.0.1", "Failed password", "997"):
            self.assertNotIn(word, text)
        self.assertNotRegex(json.dumps(localization.response(r), ensure_ascii=False), "[А-Яа-я]")

    def test_partial_tail_symlink_and_clock(self):
        self.auth.write_text("a" * 123 + "\nlast line\n")
        with patch.object(security, "_TAIL", 25):
            self.assertEqual(security._tail(self.auth), (["last line"], True))
        self.eve.symlink_to(self.auth)
        self.assertIsNone(security._tail(self.eve))
        self.assertIsNone(security._tail(self.root))
        now = security.datetime(2025, 1, 1, 1).timestamp()
        self.assertEqual(security._stamp("Dec 31 22:00:00 host sshd[1]", now), now - 10800)

    def test_incomplete_filter_unknown_and_local_admin_recommendations(self):
        self.iptables = None
        self.nat = NAT + rule("-i eth3 -p tcp --dport 4567 -j DNAT --to-destination 10.1.1.3:3389",
                               "PREROUTING") + END
        r = self.sample()
        self.assertIsNone(r["score"])
        self.assertIsNone(r["inbound"])
        self.assertIsNone(r["alerts"])
        self.assertIsNone(r["auth"])
        self.assertEqual(r["review_ports"], [4567])
        self.assertEqual(r["counts"]["crit"], 1)
        self.assertNotRegex(json.dumps(localization.response(r), ensure_ascii=False), "[А-Яа-я]")

    def test_private_socket_limits_output_and_actions(self):
        ports = ",".join(["32100:42100"] * 15)
        rule_fields = f"-p tcp --sports {ports} --dports {ports}"
        self.iptables = FILTER + 100 * rule(rule_fields + " -j ACCEPT") + END
        self.nat = NAT + 100 * rule("-i eth3 " + rule_fields + " -j DNAT --to-destination 10.0.0.1",
                                     "PREROUTING") + END
        r = self.sample()
        self.assertEqual((r["dnat"]["total"], r["ipv4"]["total"], r["ipv6"]["total"]), (100, 100, 100))
        self.assertLess(len(profile_control._line({"ok": True, "result": r})), profile_control.LIMIT)
        for args in ({"wan": "eth3"}, {"action": "apply"}, {"path": "/tmp"}, [], {"force": True}):
            with self.assertRaises(ValueError):
                profile_control._apply("security", args)

    def test_monotonic_cache_expiry(self):
        with patch.object(config, "BASE", self.root), patch.object(security, "_cache", None), \
                patch.object(security, "inspect", side_effect=[
                {"time": 12, "age": 0}, {"time": 9, "age": 0}]) as inspect, \
                patch.object(security.time, "monotonic", side_effect=[100.0, 159.999, 160.0, 160.001]):
            self.assertEqual(profile_control._apply("security", {})["time"], 12)
            self.assertEqual(profile_control._apply("security", {})["age"], 59)
            self.assertEqual(profile_control._apply("security", {})["time"], 9)
            self.assertEqual(inspect.call_count, 2)
