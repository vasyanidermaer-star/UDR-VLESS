"""Read-only, shareable checks for the running UDR-VLESS installation."""

import platform
import re
import shlex
import subprocess
import time

from . import config, pbr, profiles


def command(*args):
    try:
        return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True, timeout=8).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def guards(cfg, tool, suffix):
    tag = pbr.firewall_tag(cfg)
    rules = pbr._run(tool, "-w", "3", "-t", "filter", "-S", "FORWARD")
    for line in rules.splitlines():
        if not line.startswith("-A "):
            continue
        parts = shlex.split(line)
        if "--comment" not in parts:
            break
        comment = parts.index("--comment")
        label = parts[comment + 1]
        if not label.startswith("udr-vless."):
            break
        if not (label.startswith(tag) and label.endswith(suffix)):
            continue
        rule = parts[2:comment - 2] + parts[comment + 2:]
        if (parts[comment - 2:comment] == ["-m", "comment"] and len(rule) == 6
                and rule[:3] == ["-m", "mark", "--mark"] and rule[4:] == ["-j", "DROP"]
                and pbr._mark(rule[3]) == cfg["mark"]):
            return True
    return False


def _route(cfg, names, state, enabled, generation):
    fresh = (state.get("generation") == generation
             and 0 <= time.monotonic() - state.get("stamp", -1e9) <= 25)
    active = state.get("active") if fresh else None
    result = {"enabled": enabled, "monitor": fresh, "active": None, "binding": False,
              "selected_route": False, "blackhole": False, "guard_ipv4": False, "guard_ipv6": False}
    if active in names:
        result["active"] = config.ROLES[names.index(active)]
    try:
        route = pbr._validate(cfg)
        if not enabled and not pbr.rail_in_use(route):
            result.update(detached=True, ok=True)
            return result
        result["binding"] = pbr.detect(route["rail"]) == route
        block, defaults = pbr.inspect_defaults(route, names)
        result["blackhole"] = block
        result["selected_route"] = defaults == ([active] if active in names else [])
        result["guard_ipv4"] = guards(route, "iptables", ".block")
        result["guard_ipv6"] = guards(route, "ip6tables", ".block6")
    except (RuntimeError, ValueError):
        # Kernel errors can include addresses and arguments from the device.
        pass
    result["ok"] = (all(result[key] for key in ("binding", "selected_route", "blackhole",
                                               "guard_ipv4", "guard_ipv6"))
                    and (not enabled or bool(result["active"])))
    return result


def report(directory=config.BASE, runtime=config.RUN):
    app = directory / "app"
    result = {"kernel": platform.release(), "version": None, "xray": None,
              "service_active": command("systemctl", "is-active", "udr-vless") == "active",
              "panel_active": command("systemctl", "is-active", "udr-vless-web") == "active",
              "manifest_ok": command("bash", str(app / "install.sh"), "--verify") is not None,
              "profiles": {}}
    try:
        release = (app / "VERSION").read_text().strip()
        if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?", release):
            result["version"] = release
    except (OSError, UnicodeError):
        pass
    core = re.match(r"Xray ([0-9]+\.[0-9]+\.[0-9]+)\b", command(str(directory / "xray"), "version") or "")
    if core:
        result["xray"] = core[1]

    primary = directory / "config.json"
    if primary.is_file():
        result["profiles"]["primary"] = _route(config.read(primary), config.NAMES,
                                               config.read(runtime / "state.json", {}), True,
                                               primary.stat().st_mtime_ns)
    registry = directory / profiles.REGISTRY
    for profile, entry in sorted(profiles.read_registry(directory).items()):
        state = runtime / ("profile-" + profile) / "state.json"
        result["profiles"][profile] = _route(entry, profiles.layout(profile)[0], config.read(state, {}),
                                             entry["enabled"], registry.stat().st_mtime_ns)
    result["ok"] = (result["service_active"] and result["manifest_ok"] and bool(result["xray"])
                    and "primary" in result["profiles"]
                    and all(view["ok"] for view in result["profiles"].values()))
    return result
