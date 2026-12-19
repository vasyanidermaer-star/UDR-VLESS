"""Exercise an additional profile with real Xray TUNs in a disposable netns."""

from contextlib import ExitStack
import fcntl
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import chain, config, diagnostics, monitor, pbr, priority, profile_control, profiles, roles, selftest, wan
from vless import subscriptions as feeds

wan.LEASE = 4

ROUTE = dict(rail="wgclt2", table=179, mark="0x21680000/0x3ffe0000", wan="wanlab")


def cmd(*args):
    return subprocess.check_output(args, text=True, timeout=8)


def worker(root):
    config.BASE = monitor.BASE = root
    config.RUN = monitor.RUN = root / "run"
    monitor.INTERVAL = 0.25
    # This namespace has no UniFi route-table aliases or network uplink.
    # Keep the actual firewall, route, Xray and tunnel lifecycle.
    pbr.detect = lambda _: ROUTE.copy()

    def probe_result(name):
        if name.startswith("vlr1e"):
            return (None, ["tcp_connect"]) if (root / ("fail-" + name)).exists() else (650, [])
        if name != "vlr1m":
            return (None, ["tcp_connect"]) if (root / "fail-backup").exists() else (500, [])
        if (root / "allow-trial").exists() and (root / "run/profile-1" / roles.FILE).exists():
            return 320, []
        if (root / "fail-main").exists():
            return None, ["tcp_connect"]
        return (1400 if (root / "slow-main").exists() else 700), []

    monitor.probe_result = probe_result
    with profiles.worker_lock("1"):
        monitor.run("1")


def scenario():
    cmd("mount", "-t", "sysfs", "-o", "ro", "sysfs", "/sys")
    cmd("ip", "link", "set", "lo", "up")
    cmd("ip", "link", "add", ROUTE["wan"], "type", "dummy")
    cmd("ip", "link", "set", ROUTE["wan"], "up")
    cmd("ip", "-4", "addr", "add", "192.0.2.2/24", "dev", ROUTE["wan"])
    cmd("ip", "-4", "route", "add", "default", "via", "192.0.2.1", "dev", ROUTE["wan"])
    cmd("ip", "-4", "rule", "add", "priority", "1002", "fwmark", ROUTE["mark"], "lookup", "179")
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        config.BASE = root
        config.RUN = run = root / "run"
        run.mkdir(mode=0o700)
        (root / "xray").symlink_to(Path(os.environ["XRAY_BIN"]).resolve(strict=True))
        config.save(root / "config.json", {"rail": "wgclt1", "table": 178,
                                          "mark": "0x21640000/0x3ffe0000", "ips": ["10.7.0.11", "10.7.0.12"]})
        pbr.detect = lambda _: ROUTE.copy()
        stop = threading.Event()
        controller = threading.Thread(target=profile_control.serve, args=(stop, run), daemon=True)
        controller.start()
        for _ in range(50):
            with socket.socket(socket.AF_UNIX) as ready:
                try:
                    ready.connect(str(run / profile_control.SOCKET))
                except (FileNotFoundError, ConnectionRefusedError):
                    time.sleep(.05)
                    continue
                break
        else:
            raise RuntimeError("The profile controller did not begin accepting connections.")
        fields = {"id": "1", "rail": ROUTE["rail"]}

        def action(name, **changes):
            profile_control.request(name, dict(fields, **changes), runtime=run, timeout=55 if name in ("swap","assign") else 10)

        def link(address):
            return ("vless://12345678-1234-1234-1234-123456789abc@" + address
                    + ":443?security=none&type=tcp")

        action("set", main=link("10.7.0.41"), backup=link("10.7.0.42"), existing=False)
        assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
        action("quality", latency_limit_ms=1000)
        registry = root / profiles.REGISTRY
        record = config.read(registry)["1"]
        record["recover"] = 2
        config.save(registry, {"1": record})
        state = root / "run/profile-1/state.json"
        names, _ = profiles.layout("1")

        def wait_active(expected, reason=None, *, keep=None):
            started = time.monotonic()
            deadline = started + 15
            status, cooldown = {}, 0
            while time.monotonic() < deadline and process.poll() is None:
                status = config.read(state, {})
                if keep is not None:
                    assert status["active"] in (keep, expected) and status["kill_switch"] and status["pbr_ok"]
                # A failed standby can be between scheduled probes. Allow at
                # most one observed backoff before the normal recovery window.
                # Never extend a deadline for a hard failover or manual change.
                if (reason == "preferred" and status.get("generation") == registry.stat().st_mtime_ns
                        and not cooldown and status.get("active") != expected):
                    cooldown = status.get("quality", {}).get(expected, {}).get("retry_in", 0)
                    assert 0 <= cooldown <= 60
                    if cooldown:
                        assert status["failure_streak"][expected] >= 12
                        deadline += cooldown
                        print("Recovering", expected, "after scheduled retry", cooldown, "s",
                              "failures", status["failure_streak"][expected], flush=True)
                if (status and status.get("generation") == registry.stat().st_mtime_ns
                        and status["active"] == expected):
                    if reason is not None:
                        assert status["history"][-1]["reason"] == reason, status["history"]
                        if reason == "unavailable":
                            decision = status["history"][-1]
                            assert decision["outage"]["checks"] == 3, decision
                            assert decision["outage"]["stages"] == {"tcp_connect": 3}, decision
                            assert decision["from_role"] in chain.ROLES, decision
                    if expected is not None:
                        assert f"default dev {expected} " in cmd("ip", "-4", "route", "show", "table", "179")
                        assert selftest._lookup(ROUTE, expected)
                        snapshot = selftest._firewall_snapshot()
                        assert all(selftest._firewall_checks(ROUTE, expected, names, snapshot).values())
                    if cooldown:
                        print("Verified route after", round(time.monotonic() - started, 1), "s", flush=True)
                    return
                time.sleep(0.1)
            observed = {key: status.get(key) for key in ("active", "failure_streak", "quality", "pbr_ok")}
            raise RuntimeError(f"No observable route to {expected!r} ({reason}) {observed}")

        process = None
        try:
            with ExitStack() as slots:
                for index in range(profiles.COLD_START_SLOTS):
                    lock = slots.enter_context((run / (".xray-launch-%d.lock" % index)).open("a"))
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                process = subprocess.Popen([sys.executable, "-B", __file__, "worker", str(root)])
                wait_active(None)
                queued = config.read(state)
                assert queued["kill_switch"] and queued["pbr_ok"] and not wan.leased(queued)
                assert not queued["pids"] and not queued["confirmed_down"]
                assert all(queued["quality"][name]["source"] == "queued" and
                           queued["probe_totals"][name][1:] == [0, 0, 0, 0] for name in names)
                assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
                rules = selftest._firewall_checks(ROUTE, None, names, selftest._firewall_snapshot())
                assert all(rules.values()), rules
            wait_active(names[0])
            assert all((Path("/sys/class/net") / name).exists() for name in names)
            previous = config.read(state)["pids"]
            action("restart", role="main")
            wait_active(names[1], "restart")
            wait_active(names[0], "preferred")
            after = config.read(state)["pids"]
            assert previous[names[0]] != after[names[0]] and previous[names[1]] == after[names[1]]
            original = profiles.read_registry(root)["1"]
            saved = registry.read_bytes()
            commit = roles.versions.commit

            def lose_route(*args, **kwargs):
                assert registry.read_bytes() == saved
                assert isinstance(config.read(state)["generation"], str)
                # Change the real path between the worker verdict and the final locked check.
                rule = ("priority", "997", "fwmark", ROUTE["mark"], "lookup", "main")
                cmd("ip", "-4", "rule", "add", *rule)
                try:
                    return commit(*args, **kwargs)
                finally:
                    cmd("ip", "-4", "rule", "del", "priority", "997")

            with patch.object(roles.versions, "commit", side_effect=lose_route) as stage:
                try:
                    action("swap", current=roles.revision(original))
                except ValueError as exc:
                    assert str(exc) == roles.REFUSED
                else:
                    raise AssertionError("an unverified pair was committed")
                assert stage.call_count == 1
            assert registry.read_bytes() == saved and not (state.parent / roles.FILE).exists()
            wait_active(names[0])
            print("Late kernel route change rejected before saving the role swap. Original order restored.", flush=True)
            action("swap", current=roles.revision(original))
            changed = profiles.read_registry(root)["1"]
            assert changed["main"] == original["backup"]
            wait_active(names[0])
            roles.swap("1", roles.revision(changed), root, run, timeout=15)
            assert profiles.read_registry(root)["1"]["main"] == original["main"]
            wait_active(names[0])
            # A higher-priority policy can override a correctly installed default.
            cmd("ip", "-4", "rule", "add", "priority", "998", "fwmark", ROUTE["mark"], "lookup", "main")
            wait_active(None, "routing")
            assert config.read(state)["pbr_ok"] is False
            assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
            assert "-j DROP" in cmd("iptables", "-S", "FORWARD")
            cmd("ip", "-4", "rule", "del", "priority", "998")
            wait_active(names[0])
            saved_registry = registry.read_bytes()
            action("priority", role="backup", seconds=60)
            wait_active(names[1], "temporary")
            temporary_file = state.parent / priority.FILENAME
            assert priority.public(config.read(temporary_file))["role"] == "backup"
            (root / "fail-backup").touch()
            wait_active(names[0], "unavailable")
            (root / "fail-backup").unlink()
            wait_active(names[1], "preferred")
            config.save(temporary_file, dict(config.read(temporary_file), until=time.monotonic() - 1))
            wait_active(names[0], "preferred")
            assert profiles.status()["1"]["temporary_priority"] is None
            assert registry.read_bytes() == saved_registry
            action("priority", role="backup", seconds=60)
            wait_active(names[1], "temporary")
            action("priority", role="auto", seconds=0)
            wait_active(names[0], "preferred")
            assert not temporary_file.exists()
            action("priority", role="backup", seconds=0, until_failure=True)
            wait_active(names[1], "manual")
            assert profiles.status()["1"]["temporary_priority"]["until_failure"]
            action("priority", role="auto", seconds=0)
            wait_active(names[0], "preferred")
            assert profiles.status()["1"]["temporary_priority"] is None
            assert registry.read_bytes() == saved_registry
            action("priority", role="backup", seconds=0, until_failure=True)
            wait_active(names[1], "manual", keep=names[0])
            (root / "fail-backup").touch()
            wait_active(names[0], "unavailable")
            assert profiles.status()["1"]["temporary_priority"] is None
            (root / "fail-backup").unlink()
            # Recovery of the old manual choice must not reinstate it.
            time.sleep(3)
            assert config.read(state)["active"] == names[0]
            assert registry.read_bytes() == saved_registry
            (root / "slow-main").touch()
            wait_active(names[1], "quality")
            (root / "slow-main").unlink()
            wait_active(names[0], "preferred")
            pair = names
            original_pids = config.read(state)["pids"]

            def extend(action, **fields):
                nonlocal names
                entry = profiles.read_registry(root)["1"]
                chain.edit(dict(action=action, current=chain.revision(entry), profile="1", **fields), root)
                names = chain.names("1", profiles.read_registry(root)["1"])

            extend("append", link=link("10.7.0.43"), mtu=1390)
            wait_active(pair[0])
            extend("append", link=link("10.7.0.44"), mtu=1350)
            wait_active(pair[0])
            assert len(config.read(state)["pids"]) == 4
            assert all(config.read(state)["pids"][n] == original_pids[n] for n in pair)
            assert config.read(state)["mtu_actual"][names[3]] == 1350
            # The overview changes priority and the saved roles without
            # restarting any Xray process or losing the original addresses.
            initial = profiles.read_registry(root)["1"]
            identities = config.read(state)["pids"]
            for role, target in (("backup", "main"), ("main", "backup"),
                                 ("extra1", "main"), ("extra1", "main"),
                                 ("extra2", "backup"), ("extra2", "backup")):
                current = profiles.read_registry(root)["1"]
                action("assign", role=role, target=target, current=roles.revision(current))
                new = profiles.read_registry(root)["1"]
                assert chain.link_at(new, target) == chain.link_at(current, role)
                names = chain.names("1", new)
                wait_active(names[0])
                status = config.read(state)
                assert status["pids"] == identities and status["kill_switch"] is True, status
                assert profiles.status()["1"]["active"] == "main"
                assert all(chain.device("1", key, new) == name for key, name in zip(chain.ROLES, names))
                assert all(chain.mtu_for(new, key) == status["mtu_actual"][name]
                           for key, name in zip(chain.ROLES, names))
            assert profiles.read_registry(root)["1"] == initial
            print("Live primary, backup and extra role exchanges preserved all four Xray PIDs.", flush=True)
            selected = names[2]
            action("priority", role="extra1", seconds=0, until_failure=True)
            wait_active(selected, "manual")
            before = config.read(state)["history"]
            for left, right in (("extra1", "extra2"), ("extra2", "backup"),
                                ("backup", "extra2"), ("extra2", "extra1")):
                current = profiles.read_registry(root)["1"]
                action("assign", role=left, target=right, current=roles.revision(current))
                names = chain.names("1", profiles.read_registry(root)["1"])
                wait_active(selected)
                status = config.read(state)
                assert status["history"] == before and status["pids"] == identities, status
                assert status["temporary_priority"]["role"] == right and status["kill_switch"] is True
            assert profiles.read_registry(root)["1"] == initial
            action("priority", role="auto", seconds=0)
            wait_active(names[0], "preferred")
            print("Spare swaps kept the manual server, history and four PIDs with no route changes.", flush=True)
            action("assign", role="extra2", target="main", current=chain.revision(initial))
            promoted = profiles.read_registry(root)["1"]
            names = chain.names("1", promoted)
            wait_active(names[0])
            promoted_name = names[0]
            extend("remove", role="extra2")
            wait_active(promoted_name)
            assert config.read(state)["pids"] == {n: identities[n] for n in names}
            extend("append", link=initial["main"], mtu=chain.mtu_for(initial, "main"))
            wait_active(promoted_name)
            restored = profiles.read_registry(root)["1"]
            action("assign", role="extra2", target="main", current=chain.revision(restored))
            names = chain.names("1", profiles.read_registry(root)["1"])
            wait_active(pair[0])
            assert all(config.read(state)["pids"][n] == identities[n] for n in names[1:])
            print("Removing a demoted spare kept every remaining Xray process alive.", flush=True)
            # The worker must actually recreate only the tested Xray TUN and
            # restore the saved MTU once the web/CLI request is removed.
            before = config.read(state)["pids"]
            saved = registry.read_bytes()
            with patch.object(config, "resolve", return_value="192.0.2.1"), \
                    patch.object(diagnostics, "CANDIDATES", (1350, 1380)), \
                    patch.object(diagnostics, "dns_probe", return_value=True), \
                    patch.object(diagnostics, "score", side_effect=[100, 120]):
                trial = diagnostics.tune("extra2", profile="1")
            assert trial["recommended"] == 1380 and registry.read_bytes() == saved
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                current = config.read(state)
                assert current["active"] == names[0]
                assert all(current["pids"][name] == before[name] for name in names[:3])
                if current["mtu_test"] is None and current["mtu_actual"].get(names[3]) == 1350:
                    assert current["pids"][names[3]] != before[names[3]]
                    break
                time.sleep(.1)
            else:
                raise RuntimeError("Standby MTU not restored")
            wait_active(pair[0])
            (root / "fail-main").touch()
            wait_active(names[1], "unavailable")
            status = config.read(state)
            assert status["probe_failures"][names[0]] == ["tcp_connect"]
            assert status["probe_failures"][names[1]] == [] and status["pbr_ok"] is True
            (root / "fail-backup").touch()
            wait_active(names[2], "unavailable")
            assert profiles.status()["1"]["active"] == "extra1"
            # Replacing one spare must keep the active extra TUN and its protection.
            before = config.read(state)["pids"]
            extend("replace", role="extra2", link=link("10.7.0.45"), mtu=1350)
            wait_active(names[2], keep=names[2])
            current = config.read(state)
            assert current["pids"][names[2]] == before[names[2]]
            assert current["pids"][names[3]] != before[names[3]]
            action("priority", role="extra2", seconds=60)
            wait_active(names[3], "temporary")
            (root / "fail-vlr1e2").touch()
            wait_active(names[2], "unavailable")
            action("priority", role="auto", seconds=0)
            (root / "fail-vlr1e1").touch()
            wait_active(None, "unavailable")
            assert not wan.leased(config.read(state))
            assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
            (root / "fail-vlr1e2").unlink()
            wait_active(names[3])
            (root / "fail-vlr1e1").unlink()
            wait_active(names[2], "preferred")
            extend("up", role="extra2")
            wait_active(names[2])
            assert config.read(state)["mtu_actual"][names[2]] == 1350
            extend("remove", role="extra1")
            wait_active(names[2])
            assert not (Path("/sys/class/net") / "vlr1e2").exists()
            assert not (state.parent / "vlr1e2.json").exists()
            (root / "fail-backup").unlink()
            wait_active(pair[1], "preferred")
            # Wait for the real recycle/backoff, instead of assuming the ARM
            # worker ran exactly twelve times during channel edits above.
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                check = config.read(state)
                assert check["active"] == pair[1] and check["pbr_ok"] and check["kill_switch"]
                if check["quality"][pair[0]]["retry_in"] > 0:
                    assert check["failure_streak"][pair[0]] >= 12
                    assert check["pids"].get(pair[0]) != original_pids[pair[0]]
                    break
                time.sleep(.1)
            else:
                raise RuntimeError("Standby did not enter the expected retry interval")
            # A recovered process needs its scheduled probe and the configured
            # recovery delay. The healthy route must stay in service meanwhile.
            (root / "fail-main").unlink()
            wait_active(pair[0], "preferred", keep=pair[1])
            after_recovery = config.read(state)["pids"]
            assert after_recovery[pair[0]] != original_pids[pair[0]]
            extend("remove", role="extra1")
            wait_active(pair[0])
            assert names == pair
            assert config.read(state)["pids"] == {n: after_recovery[n] for n in pair}
            (root / "fail-main").touch()
            wait_active(pair[1], "unavailable")
            assert not (Path("/sys/class/net") / "vlr1e1").exists()
            assert not any("vlr1e" in line for line in cmd("iptables-save").splitlines())
            (root / "fail-main").unlink()
            wait_active(pair[0], "preferred")
            before_single = config.read(state)["pids"][pair[0]]
            extend("remove", role="backup")
            wait_active(pair[0])
            assert names == (pair[0],) and config.read(state)["pids"] == {pair[0]: before_single}
            assert not (Path("/sys/class/net") / pair[1]).exists()
            # A different restart earlier in this fast-forwarded scenario can be less than a minute old.
            with patch.object(profile_control.restart, "COOLDOWN", 0):
                action("restart-pause", role="main")
            wait_active(None, "restart")
            paused = config.read(state)
            assert paused["kill_switch"] is True and not wan.leased(paused)
            assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
            wait_active(pair[0])
            assert config.read(state)["pids"][pair[0]] != before_single
            print("Guarded restart without a standby closed forwarding and replaced the single Xray: OK")
            (root / "fail-main").touch()
            wait_active(None, "unavailable")
            assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
            assert not wan.leased(config.read(state))
            extend("append", link=link("10.7.0.42"), mtu=1400)
            wait_active(pair[1])
            assert names == pair
            print("Single VLESS TUN, closed failure and live addition of the first standby: OK")
            print("Two extra Xray processes, ordered recovery, hot reload, temporary priority and fail-closed: OK")
            grant = dict(profile="1", current=wan.signature(profiles.read_registry(root)["1"]),
                         allowed=True, confirm_direct=True)
            profile_control.request("wan-fallback", grant, runtime=run, timeout=10)
            assert wan.listing(root, run)["1"]["allowed"]
            assert not wan.listing(root, run)["1"]["active"]
            (root / "fail-backup").touch()
            wait_active(None, "emergency")
            assert wan.leased(config.read(state)) and wan.verify(ROUTE)
            check = selftest._profile(record, names, config.read(state), True, registry.stat().st_mtime_ns,
                                      selftest._firewall_snapshot())
            assert check["diagnosis"]["status"] == "emergency" and not check["ok"], check
            process.send_signal(signal.SIGSTOP)
            try:
                time.sleep(wan.LEASE + 1)
                assert not wan.verify(ROUTE) and not wan.leased(config.read(state))
            finally:
                process.send_signal(signal.SIGCONT)
            for _ in range(60):
                if wan.leased(config.read(state)):
                    break
                time.sleep(.1)
            assert wan.verify(ROUTE)
            (root / "fail-backup").unlink()
            wait_active(names[1])
            assert not wan.leased(config.read(state))
            assert pbr.lease_name(ROUTE) not in cmd("ipset", "list", "-n")
            # Exercise a production worker and real Xray PIDs with controlled
            # end-to-end probe results. No public traffic leaves this namespace.
            def feed_link(ip):
                return link(ip).replace("security=none", "security=tls") + "&sni=feed.invalid#NL"

            old_url, replacement = feed_link("9.9.9.3"), feed_link("9.9.9.5")
            source = dict(url="https://feed.invalid/list", refresh_on_failure=True, updated=100, skipped=0,
                          path="tunnel", nodes=feeds.parse(old_url.encode())[0])
            rule = feeds._tracking("demo", next(iter(source["nodes"])), source)
            current = dict(profiles.read_registry(root)["1"], main=old_url, backup=feed_link("9.9.9.4"),
                           ips=["9.9.9.3","9.9.9.4"], follow={"main":rule}, recover=30)
            source["nodes"] = feeds.parse(replacement.encode())[0]
            config.save(root / feeds.REGISTRY, {"demo":source})
            config.save(registry, {"1":current})
            wait_active(pair[1])
            before = config.read(state)
            change = dict(role="main", node=next(iter(source["nodes"])), address="9.9.9.5",
                          revision=chain.revision(source))
            expected = chain.revision(current)
            try:
                roles.replace_idle("1", expected, change, root, run, stop, timeout=4)
            except ValueError as exc:
                assert str(exc) == roles.REFUSED, exc
            else:
                raise AssertionError("A failed standby trial was committed")
            assert profiles.read_registry(root)["1"] == current
            wait_active(pair[1])
            after = config.read(state)
            assert after["history"] == before["history"] and after["pids"][pair[1]] == before["pids"][pair[1]]
            assert after["pids"][pair[0]] != before["pids"][pair[0]]
            (root / "allow-trial").touch()
            assert roles.replace_idle("1", expected, change, root, run, stop, timeout=14)
            assert profiles.read_registry(root)["1"]["main"] == replacement
            wait_active(pair[1])
            after = config.read(state)
            assert after["history"] == before["history"] and after["pids"][pair[1]] == before["pids"][pair[1]]
            assert after["kill_switch"] is True and not wan.leased(after)
            print("Idle subscription trial rolled back on probe failure, then saved only on verified success.", flush=True)
            action("disable")
            wait_active(None)
            assert not wan.records(root)
            assert all(not (Path("/sys/class/net") / name).exists() for name in names)
            assert "blackhole default" in cmd("ip", "-4", "route", "show", "table", "179")
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        assert process.returncode == 0
        try:
            action("remove")
        except ValueError:
            assert "1" in config.read(registry)
        else:
            raise AssertionError("Profile removed while the UniFi rule was still attached")
        cmd("ip", "-4", "rule", "del", "priority", "1002")
        action("remove")
        assert config.read(registry) == {}
        stop.set()
        controller.join(timeout=3)
        assert not controller.is_alive()
    print("Profile socket verified expiring priority, guarded failover, and profile lifecycle with Xray.")


if __name__ == "__main__":
    if sys.argv[1:] == ["scenario"]:
        scenario()
    elif len(sys.argv) == 3 and sys.argv[1] == "worker":
        worker(Path(sys.argv[2]))
    else:
        subprocess.run(["unshare", "--mount", "--net", "--propagation", "private",
                        sys.executable, "-B", __file__, "scenario"],
                       check=True, timeout=225)
