"""Fixed network operations for the capability-free panel, separate from the failover thread."""
import json
import os
import re
import socket
from socketserver import StreamRequestHandler
import struct
import subprocess
import time

from . import bench, bulkcheck, chain, config, diagnostics, path_tools, probes, profile_control, subscriptions

from . import panel_checks, wan_panel

SOCKET = "network-tools.sock"
FIELDS = {
    "wan-policy": wan_panel.FIELDS,
    **{kind: set() for kind in panel_checks.CHECKS},
    **{kind: path_tools.COMMON | fields for kind, fields in path_tools.FIELDS.items()},
    "selftest": set(), "dns-test": set(), "dns-test-channel": {"profile", "role"},
    "app-version": set(), "core-version": {"force"},
    "switch-check": {"profile"}, "switch-test": {"profile", "ticket"},
    "diagnose": {"profile", "role"}, "translate": {"profile", "role"},
    "translate-compare": {"profile", "role", "other"},
    "ping": {"profile", "role"}, "bulk": set(),
    "speed": {"profile", "role", "streams", "mib"}, "mtu": {"profile", "role", "confirm"},
    "subscription-set": {"name", "url", "path"}, "subscription-refresh": {"name"},
    "subscription-check": {"node", "profile"},
    "subscription-compare": {"profile", "name", "country", "offset", "current", "revision"},
    "subscription-confirm": {"profile", "node", "current", "revision"},
    "verify-vps": {"link", "wan"}, "verify-nexus": {"link", "wan", "ip"}, "support": set(),
    "verify-tunnel": {"id", "rev"}, "tunnel-watchdog": set(),
}
TIMEOUT = {"selftest": 720, "support": 30, "mtu": 300, "speed": 360, "bulk": 1200, "verify-vps": 40,
           "verify-nexus": 20, "verify-tunnel": 60, "tunnel-watchdog": 4,
           "wan-policy": 1500, "app-version": 210, "core-version": 120,
           **{kind: 120 for kind in panel_checks.CHECKS},
           "translate-compare": 170, "path-speed": 120, "path-ip": 30, "path-ping": 100, "path-trace": 75,
           "subscription-set": 75, "subscription-refresh": 75, "subscription-check": 55}
UNAVAILABLE = "Контроллер не подтвердил сетевую проверку. Проверьте службу udr-vless."


def validate(action, fields):
    if not isinstance(action, str) or action not in FIELDS or not isinstance(fields, dict):
        raise ValueError("Неверная сетевая операция.")
    options = subscriptions.source_options(fields) if action == "subscription-set" else {}
    if set(fields) != FIELDS[action] | set(options):
        raise ValueError("Неверная сетевая операция.")
    if action == "wan-policy":
        return wan_panel.validate(fields)
    if action == "verify-tunnel":
        from . import tunnel_library
        return tunnel_library.validate_probe(fields)
    if action == "core-version" and type(fields["force"]) is not bool:
        raise ValueError("Проверьте параметры сверки версии Xray.")
    if action in path_tools.FIELDS:
        return path_tools.validate(action, fields)
    if "role" in fields and (fields["role"] not in chain.ROLES or fields["profile"] not in chain.SLOTS):
        raise ValueError("Проверьте профиль и канал.")
    if action == "translate-compare" and (fields["other"] not in chain.ROLES or fields["other"] == fields["role"]):
        raise ValueError("Выберите два разных канала VLESS одного профиля.")
    if action in ("switch-check", "switch-test") and fields["profile"] not in chain.SLOTS:
        raise ValueError("Проверьте профиль и канал.")
    if action == "switch-test" and (not isinstance(fields["ticket"], str)
                                    or not re.fullmatch("[0-9a-f]{24}", fields["ticket"])):
        raise ValueError("Повторите проверку готовности.")
    if action == "speed" and (type(fields["streams"]) is not int or fields["streams"] not in bench.STREAMS
                              or type(fields["mib"]) is not int or fields["mib"] not in bench.SIZES):
        raise ValueError("Проверьте объём теста и число соединений.")
    if action == "mtu" and fields["confirm"] is not True:
        raise ValueError("Подтвердите временный подбор MTU.")
    if action in ("subscription-compare", "subscription-confirm"):
        if (fields["profile"] not in chain.SLOTS or any(not isinstance(fields[k], str)
                or not chain.HASH.fullmatch(fields[k]) for k in ("current", "revision"))):
            raise ValueError("Проверьте параметры подписки.")
        if action == "subscription-compare":
            if (not isinstance(fields["name"], str) or not subscriptions.NAME.fullmatch(fields["name"])
                    or not isinstance(fields["country"], str) or len(fields["country"]) > 2
                    or type(fields["offset"]) is not int):
                raise ValueError("Проверьте параметры подписки.")
        elif not isinstance(fields["node"], str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,23}/[0-9a-f]{24}", fields["node"]):
            raise ValueError("Проверьте параметры подписки.")
    if action in ("subscription-set", "subscription-refresh", "subscription-check", "verify-vps", "verify-nexus") and not all(
            isinstance(fields[key], str) and 0 < len(fields[key]) <= 8192 for key in FIELDS[action]):
        raise ValueError("Неверные параметры сетевой операции.")


def execute(action, fields, progress, base):
    validate(action, fields)
    if action == "tunnel-watchdog":
        from . import connection_agent
        return {"ok": connection_agent.rollback_available()}
    if action == "verify-tunnel":
        from . import tunnel_library
        return tunnel_library.probe(base, config.RUN, fields)
    if action in ("app-version", "core-version"):
        from . import rest_details
        return rest_details.check_versions(action, fields, base)
    if action == "wan-policy":
        return wan_panel.execute(fields, base, config.RUN)
    if action in path_tools.FIELDS:
        return path_tools.run(action, fields, progress)
    if action in panel_checks.CHECKS:
        return panel_checks.run(action, base, config.RUN)
    if action in ("switch-check", "switch-test"):
        from . import switch_trial
        if action == "switch-check":
            return switch_trial.preview(fields["profile"])
        return switch_trial.run(fields["profile"], fields["ticket"], progress)
    if action in ("dns-test", "dns-test-channel"):
        return diagnostics.doh_test(**fields)
    if action == "translate-compare":
        return probes.compare_translate(fields["role"], fields["other"], fields["profile"])
    if action == "selftest":
        from . import inspection
        return inspection.panel_report()
    if action == "support":
        from . import support
        return support.cached("support", base)
    if action == "subscription-set":
        subscriptions.set_source(fields["name"], fields["url"], fields["path"], base,
                                 **subscriptions.source_options(fields))
        return {}
    if action == "subscription-refresh":
        subscriptions.refresh(fields["name"], base)
        return {}
    if action == "subscription-check":
        return subscriptions.measure(fields["node"], fields["profile"], base)
    if action in ("subscription-compare", "subscription-confirm"):
        from . import subscription_tools
        if action == "subscription-compare":
            return subscription_tools.page(base, **fields)
        return subscription_tools.confirm(base, **fields)
    if action == "verify-nexus":
        # Older UDR kernels require CAP_NET_RAW for SO_BINDTODEVICE. Keep
        # the panel capability-free. Accept only the configured primary WAN
        # and a canonical profile, never a path, command or transport option.
        from . import nexus, pbr
        link, wan = fields["link"], fields["wan"]
        row = config.read(base / "config.json", {})
        if row.get("wan") != wan or pbr._validate(row)["wan"] != wan:
            raise ValueError("Выберите WAN настроенного профиля.")
        address = config._validate_ip(fields["ip"])
        host = nexus.parse(link)["host"]
        if host.replace(".", "").isdigit() and host != address:
            raise ValueError("IPv4 сервера не соответствует ссылке.")
        return nexus.probe(base, link, wan, address)
    if action == "verify-vps":
        # No shell, SSH password, arbitrary Xray configuration or test URL.
        from . import fleet, links, pbr, vps
        link, wan = fields["link"], fields["wan"]
        server = links.parse_vless(link)
        address = config._validate_ip(server["host"])
        fleet.endpoint(dict(main=link, single=True, ips=[address]), "main")
        if not any(row.get("wan") == wan and pbr._validate(row)["wan"] == wan
                   for row in fleet._sources(base).values()):
            raise ValueError("Выберите WAN настроенного профиля.")
        return {"ms": vps.verify_link(base, link, wan)}
    if action == "bulk":
        return bulkcheck.run(mib=3, samples=1, timeout=12)
    if action == "speed":
        return diagnostics.speed(fields["role"], fields["streams"], fields["mib"], fields["profile"])
    if action == "mtu":
        return diagnostics.tune(fields["role"], progress, profile=fields["profile"])
    run = {"diagnose": diagnostics.diagnose, "translate": probes.translate, "ping": probes.ping}
    return run[action](fields["role"], fields["profile"])


def request(action, fields, progress=lambda message: None, *, runtime=None):
    validate(action, fields)
    payload = profile_control._line(dict(action=action, fields=fields, created=time.monotonic()))
    if len(payload) > profile_control.LIMIT:
        raise ValueError("Слишком большой запрос сетевой проверки.")
    try:
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(3)
            sock.connect(str((runtime or config.RUN) / SOCKET))
            sock.sendall(payload)
            sock.settimeout(TIMEOUT.get(action, 75))
            with sock.makefile("rb") as stream:
                for _ in range(10):
                    reply = profile_control._read(stream)
                    if not isinstance(reply, dict):
                        raise ValueError
                    if set(reply) != {"progress"} or not isinstance(reply["progress"], str):
                        break
                    progress(reply["progress"])
                else:
                    raise ValueError
    except (OSError, ValueError, RecursionError):
        raise ValueError(UNAVAILABLE) from None
    if isinstance(reply.get("error"), str):
        raise ValueError(reply["error"])
    if set(reply) != {"result"} or not isinstance(reply["result"], dict):
        raise ValueError(UNAVAILABLE)
    return reply["result"]


class _Handler(StreamRequestHandler):
    timeout = 3

    def send(self, value):
        data = profile_control._line(value)
        if len(data) > profile_control.LIMIT:
            raise ValueError("Ответ сетевой проверки слишком велик.")
        self.wfile.write(data)

    def handle(self):
        peer = struct.Struct("3i")
        _, uid, _ = peer.unpack(self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, peer.size))
        if uid != os.geteuid():
            return
        try:
            job = profile_control._read(self.rfile)
            if not isinstance(job, dict) or set(job) != {"action", "created", "fields"}:
                raise ValueError("Неверная операция.")
            if not config.request_current(job["created"], time.monotonic(), 5):
                raise ValueError("Запрос устарел. Повторите проверку.")
            result = execute(job["action"], job["fields"], lambda text: self.send({"progress": text}), config.BASE)
            self.send({"result": result})
            return
        except json.JSONDecodeError:
            message = "Неверная операция."
        except ValueError as exc:
            message = str(exc)
        except (OSError, RuntimeError, TypeError, RecursionError, KeyError, subprocess.SubprocessError):
            message = "Не удалось выполнить проверку. Проверьте настройки и службу udr-vless."
        try:
            self.send({"error": message})
        except (OSError, ValueError):
            pass


def serve(stop, runtime=config.RUN):
    profile_control.serve_local(stop, runtime, SOCKET, _Handler)
