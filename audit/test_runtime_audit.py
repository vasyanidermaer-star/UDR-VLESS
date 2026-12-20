"""Cross-component checks using temporary directories, without router privileges."""
import configparser
import errno
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from test_pbr import CFG
from vless import config, diagnostics, dns, monitor, routing


class RuntimeAudit(unittest.TestCase):
    def test_panel_can_request_temporary_mtu_with_service_permissions(self):
        unit = configparser.ConfigParser()
        unit.read(Path(__file__).resolve().parents[1] / "systemd/udr-vless-web.service")
        service = unit["Service"]
        self.assertEqual(service["ProtectSystem"], "strict")
        writable = [Path(p) for p in service["ReadWritePaths"].split()]
        writable.extend(Path("/run") / p for p in service.get("RuntimeDirectory", "").split())
        self.assertFalse(any(config.RUN == p or p in config.RUN.parents for p in writable),
                         "The web service should not be able to rewrite controller state.")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "data"
            runtime = Path(tmp) / "run"
            base.mkdir()
            runtime.mkdir()
            original = {"mtu": 1400}
            config.save(base / "config.json", original)
            generation = (base / "config.json").stat().st_mtime_ns
            state = dict(generation=generation, active="vlmain", pbr_ok=True, stamp=time.monotonic(),
                         latency={"vlmain": 13, "vlbackup": 22})
            config.save(runtime / "state.json", state)
            real_save = config.save
            system_base, system_run = config.BASE, config.RUN

            def panel_save(path, data):
                # Translate test paths to the installed layout. Never touch /data or /run.
                for local, system in ((base, system_base), (runtime, system_run)):
                    if local in path.parents:
                        installed = system / path.relative_to(local)
                        break
                else:
                    self.fail("Unexpected path outside test directories")
                if not any(p in installed.parents for p in writable):
                    raise OSError(errno.EROFS, "Read-only file system", str(installed))
                real_save(path, data)

            def confirm(role, version, token, mtu, *, profile, active):
                self.assertEqual((profile, active), ("primary", "vlmain"))
                candidate, actual_token = monitor.transient_config(original, version, "vlmain")
                self.assertEqual(actual_token, token)
                self.assertEqual(config.mtu_for(candidate, role), mtu)
                real_save(runtime / "state.json", dict(state, mtu_test=token, mtu_actual={"vlbackup": mtu}))
                return state

            with patch.multiple(config, BASE=base, RUN=runtime), \
                 patch.multiple(monitor, BASE=base, RUN=runtime), \
                 patch.object(config, "save", side_effect=panel_save), \
                 patch.object(config, "resolve", return_value="192.0.2.1"), \
                 patch.object(diagnostics, "CANDIDATES", (1380, 1400)), \
                 patch.object(diagnostics, "wait_candidate", side_effect=confirm), \
                 patch.object(diagnostics, "dns_probe", return_value=True), \
                 patch.object(diagnostics, "score", side_effect=[100, 120]):
                try:
                    result = diagnostics.tune("backup")
                except OSError as exc:
                    self.fail(f"Panel cannot request a temporary MTU: {exc}")
                self.assertEqual(result["recommended"], 1380)
                self.assertEqual(config.read(base / "config.json"), original)
                self.assertEqual(monitor.transient_config(original, generation, "vlmain"),
                                 (original, None))

    def test_dot_block_without_lan_bridge_reports_no_protection(self):
        resolver = dns.Manager()
        with patch.object(dns, "bridge_names", return_value=[]), \
             patch.object(dns, "_sync") as sync, patch.object(dns, "_destroy_set"), \
             patch.object(resolver, "listeners"):
            resolver.reconcile(dict(CFG, dns={"block_dot": True}), "vlmain", [])
        self.assertFalse(any(call.args[1] for call in sync.call_args_list))
        self.assertTrue(resolver.status()["error"], "No LAN bridge, no applied rules and no warning")

    def test_incomplete_unifi_dns_pair_does_not_confirm_full_policy(self):
        # README, UniFi OS 6.1.7: automatic recognition requires the full pair.
        chain = "-A UBIOS_PREROUTING_PBR "
        src = "-m set --match-set UBIOS_trafficroute_net4_1 src "
        local = "--match-set UBIOS_local_network dst "
        broad = chain + src + "-m set ! " + local
        mark = "-j MARK --set-xmark 0x21670000/0x3fff0000"
        rules = [broad + mark, broad + "-j RETURN"]
        for proto in ("tcp", "udp"):
            selector = chain + "-p " + proto + " " + src + "-m set " + local + "-m " + proto + " --dport 53 "
            rules.extend([selector + mark, selector + "-j RETURN"])

        def keep(lines):
            return routing.native_keep("0x21660000/0x3ffe0000", "\n".join(lines),
                                       {"UBIOS_local_network"})

        self.assertEqual(keep(rules), [])
        self.assertIsNone(keep(rules[:-2]), "A single TCP rule was accepted without the UDP companion")


if __name__ == "__main__":
    unittest.main()
