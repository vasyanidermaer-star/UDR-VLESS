"""Conservative, reversible application upgrade; persistent state is never replaced."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time

# Also invoked as a script from the verified staged application.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import update_log
from vless import events, storage, wan_policy, web_sessions, access, accounting, clients, controller, fleet, maintenance, app_restore, bot, certificates, config, integrations, mqtt, notify, dnswire, metrics, pbr, profiles, routeconfig, subscriptions, versions, wan

STATE = ("config.json", "previous.json", "connections.json", "web-ipv4", "web.json", "web.auth", access.USERS, web_sessions.SETTINGS, certificates.FILE, "web.key",
         "web.crt", "web-network.json", "modules.json", "exporter.json", "update-channel.json", "ssh-login.json", "rail.conf", "ssh", "route-lists.json", "route-exits.json", "geo-url-cn.json", "routes-refresh.json",
         profiles.REGISTRY, subscriptions.REGISTRY, versions.FILE, metrics.TOKEN_FILE, integrations.FILE, mqtt.FILE, notify.FILE, bot.FILE,
         accounting.SETTINGS, clients.LABELS, controller.FILE, fleet.FILE, maintenance.FILE, wan.FILE, wan.GUARDS, wan_policy.FILE, config.BACKUP_SCHEDULE, config.BACKUP_REMOTE)
CRITICAL = tuple(n for n in STATE if n not in ("route-lists.json", "route-exits.json", "geo-url-cn.json", "routes-refresh.json"))
ARTIFACTS = ("app", "xray", "udr-vless")
SERVICES = ("udr-vless", "udr-vless-web")


def _entries(base, names):
    """Only project-owned persistent paths. Do not follow symbolic links."""
    def walk(path):
        mode = path.lstat().st_mode
        if stat.S_ISDIR(mode):
            yield path, True
            for child in sorted(path.iterdir()):
                yield from walk(child)
        elif stat.S_ISREG(mode):
            yield path, False
        else:
            raise ValueError("Неподдерживаемый тип файла: " + str(path.relative_to(base)))
    for name in names:
        path = base / name
        if path.exists() or path.is_symlink():
            yield from walk(path)


def _hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def signature(base, names=STATE):
    return {str(path.relative_to(base)): ("dir",) if directory else ("file", _hash(path))
            for path, directory in _entries(base, names)}


def snapshot(base, backup):
    """Private, non-overwriting copy, verified byte for byte."""
    target = backup / "state"
    target.mkdir(mode=0o700)
    before = signature(base)
    for path, directory in _entries(base, STATE):
        dest = target / path.relative_to(base)
        if directory:
            dest.mkdir(mode=0o700)
        else:
            with dest.open("xb") as out, path.open("rb") as src:
                shutil.copyfileobj(src, out)
                out.flush()
                os.fsync(out.fileno())
            dest.chmod(0o600)
    if signature(target) != before or signature(base) != before:
        raise ValueError("Настройки изменились во время резервного копирования. Повторите обновление.")
    # Persist the directory entries as well as file contents. A backup
    # must survive a normal filesystem sync before old binaries are moved.
    for path, is_dir in reversed(list(_entries(target, STATE))):
        if is_dir:
            _sync_dir(path)
    _sync_dir(target)
    _sync_dir(backup)
    _sync_dir(backup.parent)
    return before


def backup_dir(base):
    root = base / "backups"
    if root.is_symlink():
        raise ValueError("Каталог backups не должен быть ссылкой.")
    root.mkdir(mode=0o700, exist_ok=True)
    root.chmod(0o700)
    prefix = time.strftime("pre-update-%Y%m%d-%H%M%S-", time.gmtime())
    return Path(tempfile.mkdtemp(prefix=prefix, dir=root))


def validate(base, stage):
    """Check existing config and auth without changing anything."""
    from vless import backup_remote, backup_schedule, ipv6, chain, modules, exporter, login_screen, display, web_network

    access.records(base)
    web_sessions.policy(base)
    web_network.read(base)
    certificates.read(base)
    integrations.records(base)
    modules.read(base)
    exporter.settings(base)
    login_screen.settings(base)
    mqtt.settings(base)
    notify.settings(base)
    bot.access(base)
    accounting.settings(base)
    clients.labels(base)
    controller.settings(base)
    fleet.records(base)
    if maintenance.pending(base):
        raise ValueError(maintenance.PENDING)
    wan.records(base)
    backup_schedule.settings(base)
    backup_remote.settings(base)
    if (base / "tunnel-trial.json").exists():
        from vless import tunnel_switch
        raise ValueError(tunnel_switch.WAIT)
    # Validate the installed records against the new executables. Never stage
    # a second copy of credentials in the application directory.
    store = None
    if (base / "connections.json").exists():
        from vless import connections
        store = connections.get(base)
        if store["trial"]:
            raise ValueError(connections.TRIAL)
        if any(group["enabled"] for group in store["groups"].values()) and not connections.engine.ready(stage):
            raise ValueError(connections.engine.MISSING)
    cfg = config.read(base / "config.json")
    pbr._validate(cfg)
    from vless import guard_policy
    guard_policy.records(base)
    if "forwarding_draft" in cfg:
        guard_policy.draft(cfg["forwarding_draft"])
    ipv6.mode(cfg)
    config.preference(cfg)
    config.latency_limit(cfg)
    config.loss_limit(cfg)
    config.checks(cfg)
    for role in config.ROLES:
        config.mtu_for(cfg, role)
    config.integer(cfg.get("recover", 60), 0, 86400, "Время возврата")
    dnswire.normalize(cfg.get("dns"))
    display.normalize(cfg.get("display", {}))
    if "service_draft" in cfg:
        from vless import transfer
        transfer.services(cfg["service_draft"])
    if "wan_draft" in cfg:
        wan_policy.validate(cfg["wan_draft"])
    routeconfig.normalize(cfg.get("routing"))
    if cfg.get("main") or cfg.get("backup") or cfg.get("single") or cfg.get("standbys"):
        chain.check(stage, "primary", cfg, transport_store=store)
    registry = profiles.read_registry(base)
    if registry:
        if config.preference(cfg) in profiles.route_only(registry):
            raise ValueError(profiles.RESERVED)
        profiles.require_available(cfg, registry)
    for profile, entry in registry.items():
        pbr._validate(entry)
        ipv6.mode(entry)
        profiles.require_available(entry, registry, profile)
        config.integer(entry.get("recover", 60), 0, 86400, "Время возврата")
        config.latency_limit(entry)
        config.loss_limit(entry)
        config.checks(entry)
        if "shared" in entry:
            chain.names(profile, entry)  # References have no separate credentials to render.
        else:
            chain.check(stage, profile, entry, transport_store=store)
    auth = base / "web.auth"
    if auth.exists() and len(auth.read_bytes()) != 48:
        raise ValueError("Повреждён web.auth. Задайте пароль командой passwd; обновление отменено.")
    if (base / "web.json").exists():
        panel = config.read(base / "web.json")
        if not auth.exists():
            raise ValueError("Отсутствует web.auth. Задайте пароль командой passwd; обновление отменено.")
        if (not isinstance(panel, dict) or set(panel) != {"bind", "port"}
                or not web_network.local(panel["bind"]) or type(panel["port"]) is not int
                or not 1024 <= panel["port"] <= 65535):
            raise ValueError("Некорректен web.json. Обновление отменено.")
        # Verify certificate/key pair without regenerating or rotating it.
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(base / "web.crt"), str(base / "web.key"))
        except (OSError, ssl.SSLError):
            raise ValueError("Не удалось прочитать TLS-пару панели. Исправьте web.crt/web.key до обновления.") from None


def service(*args, check=True):
    try:
        p = subprocess.run(["systemctl", *args], capture_output=True, timeout=70)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("systemctl: не удалось выполнить " + args[0]) from None
    if check and p.returncode:
        raise RuntimeError("systemctl: ошибка " + " ".join(args))
    return p


def service_state(name):
    """Distinguish a missing unit from a stopped one and a failed D-Bus query."""
    result = service("show", "--property=LoadState,ActiveState", name + ".service", check=False)
    fields = sorted(result.stdout.splitlines())
    if result.returncode in (0, 4) and fields == [b"ActiveState=inactive", b"LoadState=not-found"]:
        return "missing"
    if result.returncode == 0:
        for state in ("active", "inactive", "failed"):
            if fields == [b"ActiveState=" + state.encode(), b"LoadState=loaded"]:
                return state
    # In particular, "activating" can mean that Restart=always is about to
    # relaunch a service. Stopping it as "inactive" would cancel the restart.
    raise RuntimeError("Не удалось определить стабильное состояние службы " + name +
                       ". Проверьте systemctl status и повторите обновление.")


def _copy_unit(src, dst):
    """Atomic replacement even when /data and /etc are different filesystems."""
    fd, name = tempfile.mkstemp(prefix=".udr-vless-unit-", dir=dst.parent)
    try:
        with os.fdopen(fd, "wb") as out, src.open("rb") as stream:
            shutil.copyfileobj(stream, out)
            out.flush()
            os.fsync(out.fileno())
        os.chmod(name, stat.S_IMODE(src.stat().st_mode))
        os.replace(name, dst)
    finally:
        Path(name).unlink(missing_ok=True)


def _sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_INSPECT = """
import json, sys
from pathlib import Path
base, runtime = map(Path, sys.argv[1:])
sys.path.insert(0, str(base / "app"))
from vless import selftest
print(json.dumps(selftest.report(base, runtime), allow_nan=False))
"""


def installed_report(base, runtime):
    """Use the installed release's exact rules, never an old module cached by the updater."""
    try:
        version = (base / "app/VERSION").read_text(encoding="ascii").strip()
        proc = subprocess.run([sys.executable, "-IB", "-X", "utf8", "-c", _INSPECT, str(base), str(runtime)],
                              capture_output=True, timeout=30, check=True)
        if len(proc.stdout) <= 256 * 1024:
            report = json.loads(proc.stdout)
            if (isinstance(report, dict) and report.get("version") == version
                    and type(report.get("ok")) is bool and isinstance(report.get("profiles"), dict)):
                return report
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        pass
    raise RuntimeError("Не удалось проверить маршруты установленной версии UDR-VLESS.")


def install_update(base, stage, units, *, health=False):
    """Replace only managed program artifacts and units; on failure restore old release.
    Services that were inactive/disabled are not enabled or started by an update.
    """
    base, stage, units = map(Path, (base, stage, units))
    update_log.step("check-services")
    for name in ARTIFACTS:
        old, new = base / name, stage / name
        if not old.exists() or old.is_symlink() or not new.exists() or new.is_symlink():
            raise ValueError("Неполная установка: " + name + ". Используйте восстановление.")
    from vless import boot
    states = {name: service_state(name) for name in SERVICES}
    boot.require_units(base, units, states)
    active = [name for name in SERVICES if states[name] == "active"]
    baseline = None
    if health and "udr-vless" in active:
        from vless import core, selftest
        # install.sh can run this module from the incoming kit. The CLI runs
        # from the installed app. Older legacy installations lack selftest.py.
        if (base / "app/vless/selftest.py").is_file() and Path(__file__).resolve().parents[1] != base / "app":
            before = installed_report(base, config.RUN)
        else:
            before = selftest.report(base, config.RUN)
        if before["ok"]:
            baseline = {k: core._up(v) for k, v in before["profiles"].items() if v["enabled"]}
    moved, deployed, unit_changes, stopped = [], [], [], []
    with (base / ".config.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("Изменяются настройки UDR-VLESS. Завершите операцию и повторите обновление.") from None
        # Old artifacts are renamed in place. Only state and a reinstallable
        # application kit are copied. Recheck under the lock after staging.
        names = STATE + (("app",) if (base / "app/install.sh").is_file() else ())
        storage.backup(base, _entries(base, names))
        # Validate all PBR bindings, credentials, TLS and every staged Xray
        # configuration while traffic still flows. No need to stop the router
        # services for invalid input or run every Xray test during downtime.
        update_log.step("check-config")
        critical = signature(base, CRITICAL)
        validate(base, stage)
        if signature(base, CRITICAL) != critical:
            raise RuntimeError("Настройки изменились во время обновления.")
        backup = backup_dir(base)
        print("Резервная копия перед обновлением: " + str(backup), flush=True)
        release = backup / "release"
        release.mkdir(mode=0o700)
        old_units = release / "units"
        old_units.mkdir(mode=0o700)
        try:
            # Downloads/verification are completed before entering this step.
            # Quiesce both services so the snapshot includes the last saved state.
            update_log.step("stop")
            for name in reversed(SERVICES):
                if states[name] != "missing":
                    stopped.append(name)
                    service("stop", name)
            update_log.step("snapshot")
            expected = snapshot(base, backup)
            # Closing the services can flush the list cache. Never trust a
            # different set of critical files than the one validated above.
            if signature(base, CRITICAL) != critical:
                raise RuntimeError("Настройки изменились во время обновления.")
            boot.require_units(base, units, states)
            for name in SERVICES:
                target = units / (name + ".service")
                if target.is_symlink():
                    raise ValueError("Не заменяю символьную ссылку systemd: " + name)
                if target.exists():
                    shutil.copy2(target, old_units / target.name)
            # Old program files reside in a persistent rollback directory,
            # outside the disposable installer stage.
            update_log.step("replace")
            for name in ARTIFACTS:
                os.replace(base / name, release / name)
                moved.append(name)
                os.replace(stage / name, base / name)
                deployed.append(name)
            _sync_dir(base)
            _sync_dir(release)
            update_log.step("units")
            for name in SERVICES:
                target = units / (name + ".service")
                unit_changes.append(name)
                _copy_unit(base / "app" / "systemd" / target.name, target)
                # The packaged units have mode 0600 in the verified app.
                target.chmod(0o644)
            _sync_dir(units)
            if signature(base) != expected:
                raise RuntimeError("Настройки изменились во время обновления.")
            service("daemon-reload")
            update_log.step("start")
            for name in active:
                service("start", name)
            if active:
                time.sleep(2)
                for name in active:
                    if service_state(name) != "active":
                        raise RuntimeError("Не запустилась прежняя активная служба " + name)
            if baseline:
                update_log.step("health")
                deadline = time.monotonic() + 55
                while not core.health_matches(installed_report(base, config.RUN), baseline):
                    if time.monotonic() >= deadline or service_state("udr-vless") != "active":
                        raise RuntimeError("После обновления не восстановились маршруты и каналы VLESS.")
                    time.sleep(2)
            # List cache can legitimately be refreshed by the new monitor.
            update_log.step("verify-state")
            if signature(base, CRITICAL) != critical:
                raise RuntimeError("Критические настройки изменились после запуска.")
        except BaseException:
            # Do not restore an older password/config over a concurrent
            # operator edit. The original snapshots remain available.
            update_log.step("recover")
            try:
                if moved or unit_changes:
                    for name in reversed(SERVICES):
                        if name in active or name in stopped:
                            service("stop", name, check=False)
                    for name in reversed(moved):
                        target = base / name
                        if name in deployed and target.exists():
                            failed = release / ("failed-" + name)
                            os.replace(target, failed)
                        os.replace(release / name, target)
                    for name in reversed(unit_changes):
                        target = units / (name + ".service")
                        old = old_units / target.name
                        if old.exists():
                            _copy_unit(old, target)
                        else:
                            target.unlink(missing_ok=True)
                    service("daemon-reload")
                for name in active:
                    if name in stopped:
                        service("start", name)
                for name in active:
                    if service_state(name) != "active":
                        raise RuntimeError("Прежняя служба не запустилась: " + name)
                update_log.step("restored")
                print("Обновление отменено; прежние файлы программы и службы восстановлены.", flush=True)
            except BaseException:
                update_log.step("recovery-failed")
                print("Автооткат не завершён. Прежние файлы и настройки находятся в " + str(backup),
                      file=sys.stderr, flush=True)
            events.record("installer", "update", False, directory=base)
            raise
    # Retain a verified reinstall kit, excluding the previous Xray, CLI and units.
    # An unrecognized older layout is still upgradable and retains the settings snapshot.
    if (release / "app/install.sh").is_file():
        try:
            app_restore.remember(base, release, backup)
            update_log.step("remember")
        except (OSError, ValueError, RecursionError):
            update_log.step("no-previous")
            print("Прежний комплект не прошёл проверку для ручного отката.", flush=True)
    try:
        shutil.rmtree(release)
    except OSError:
        update_log.step("retained")
        print("Прежние файлы программы оставлены в " + str(release), flush=True)
    print("Настройки, пароль admin, TLS и ключи SSH сохранены без изменений.", flush=True)
    events.record("installer", "update", True, directory=base)
    print("Обновление завершено. Обновите страницу панели.", flush=True)
    return backup


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("base", type=Path)
    parser.add_argument("stage", type=Path)
    parser.add_argument("units", type=Path)
    args = parser.parse_args()
    # A normal SIGTERM/SIGINT should go through the rollback handler.
    def interrupted(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    try:
        os.umask(0o077)
        with update_log.operation(args.base, "app", "installer"):
            install_update(args.base, args.stage, args.units, health=args.base == config.BASE)
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, KeyboardInterrupt) as exc:
        # Never echo arbitrary JSON, credentials, or config contents.
        if storage.message(exc):
            print(storage.message(exc), file=sys.stderr)
        elif isinstance(exc, (ValueError, RuntimeError)) and not isinstance(exc, (KeyError,)):
            print("Ошибка обновления: " + str(exc)[:240], file=sys.stderr)
        else:
            print("Ошибка обновления. Проверьте локальную резервную копию и службы.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
