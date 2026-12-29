"""Uninstall only verified service files and optional, inventoried application data."""
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vless import app_restore, boot, config, core, maintenance, package, upgrade

_PRIVATE = frozenset(upgrade.STATE) - {"ssh","web-ipv4"}
_PANEL_V4 = frozenset(("web.crt","web.key","listen.json"))
_SSH = frozenset(("id_ed25519", "id_ed25519.pub", "known_hosts", config.BACKUP_SFTP_KEY,
                  config.BACKUP_SFTP_KEY + ".pub"))
_FILES = _PRIVATE | frozenset("""
    app-previous.json app-release-job.json service-job.json xray-job.json xray-previous.json xray-selected.json update-channel.json
    update-operations.log
    install.lock firmware.json events.jsonl events.jsonl.1 client-traffic.json notification-queue.json speed-history.json
    subscription-status.json telegram-offset.json mqtt-components.json web-totp-steps.json .app-job.lock .backup-remote.lock .backup-schedule.lock
    connections-preview.json tunnel-trial.json .connections.lock .config.lock .events.lock .node-check.lock .notifications.lock .priority.lock .route-check.lock .speed.lock
    .subscriptions.lock .vps.lock .wan-security.lock .wan.lock .web-users.lock .xray-job.lock
    udr-vless xray
""".split())
_SCHEDULE = frozenset((".rotation-grant.json", ".telegram-grant.json", ".offsite.json",
                       ".telegram-delivery.json", ".rotation-files.json"))
_STALE = "Установка изменилась. Сначала повторите предварительную проверку."
_UNSAFE = "Обнаружена ссылка, точка монтирования или небезопасный объект UDR-VLESS."
_UNIT = "Служба изменена, замаскирована или использует другой файл. Остановка отменена."


def _regular(path, owner):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1
            or info.st_mode & 0o022):
        raise ValueError(_UNSAFE)
    return info


def _identity(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class Inventory:
    """Collect paths only from explicit package, state and snapshot layouts."""

    def __init__(self, base, *, purge=True, include_archives=False):
        self.base = Path(base)
        self.owner = os.geteuid()
        self.device = self.base.lstat().st_dev
        # UniFi OS overlayfs can report a different st_dev for every regular
        # file than for its parent directory. ismount(file) is true in that
        # case. Compare against the wrapper and use mountinfo for bind mounts.
        self.file_device = _regular(self.base / "udr-vless", self.owner).st_dev
        self.files = {}
        self.dirs = {}
        self.include_archives = include_archives
        self.archive_paths = set()
        self.selected_archives = self.archive_bytes = 0
        self.unknown = self.archives = self.snapshots = self.size = 0
        self._directory(self.base)
        for path in self.base.iterdir():
            name = path.name
            if name in _FILES or re.fullmatch(r"\.ipv6-(?:primary|[1-8])\.json", name) or re.fullmatch(
                    r"wan-geo-[a-f0-9]{16}\.json", name):
                self._file(path)
            elif name == "app":
                self._kit(path)
            elif purge and name == "backups":
                self._backups(path)
            elif name == "router-reports":
                self._select(path, lambda p: bool(re.fullmatch(r"(?:[0-2][0-9]|30)\.json", p.name)))
            elif name == "ssh":
                self._select(path, lambda p: p.name in _SSH)
            elif name == "web-ipv4":
                self._select(path, lambda p: p.name in _PANEL_V4)
            elif name == "nexus-module":
                from vless import nexus_module
                self._directory(path)
                for entry in path.iterdir():
                    if entry.name in nexus_module.SLOTS:
                        self._select(entry,lambda p:p.name in nexus_module.FILES)
                    elif entry.name in (nexus_module.STATE,nexus_module.LOCK):
                        self._file(entry)
                    else:
                        self.unknown+=1
            elif purge and name == core.BACKUP:
                self._select(path, lambda p: bool(package.SHA.fullmatch(p.name)))
            else:
                self.unknown += 1

    def _directory(self, path):
        if not boot.trusted(path) or path.lstat().st_dev != self.device or path.is_mount():
            raise ValueError(_UNSAFE)
        self.dirs[path] = path.lstat().st_ino

    def _file(self, path):
        meta = _regular(path, self.owner)
        if meta.st_dev != self.file_device:
            raise ValueError(_UNSAFE)
        self.files[path] = _identity(meta)
        self.size += meta.st_size

    def _select(self, directory, accepted):
        self._directory(directory)
        for path in directory.iterdir():
            if accepted(path):
                self._file(path)
            else:
                self.unknown += 1

    def _kit(self, root):
        for name in ("", "systemd", "vless", "vless/static"):
            self._directory(root / name)
        verified = package.verify(root)
        paths = set(package.entries(package.read(root / "SHA256SUMS"), verified["manifest"]))
        for relative in paths | {"SHA256SUMS", "install.sh"}:
            self._file(root / relative)
        for name in ("", "systemd", "vless", "vless/static"):
            self.unknown += sum(child not in self.files and child not in self.dirs for child in (root / name).iterdir())

    def _encrypted(self, folder):
        from . import archives
        self._directory(folder)
        items = set(folder.iterdir())
        remaining = items.copy()
        for item in items:
            if folder.name == "scheduled" and item.name in _SCHEDULE:
                self._file(item)
                remaining.discard(item)
            elif item.suffix in (".cms", ".udrbak"):
                self.archives += 1
                remaining.discard(item)
                if not self.include_archives:
                    continue
                try:
                    members = archives.managed_members(item)
                except (OSError, ValueError, RecursionError):
                    continue
                if not members.keys() <= items:
                    raise ValueError(_STALE)
                for member, sig in members.items():
                    self._file(member)
                    if self.files[member] != sig:
                        raise ValueError(_STALE)
                    self.archive_paths.add(member)
                    remaining.discard(member)
                self.archives -= 1
                self.selected_archives += 1
                self.archive_bytes += members[item][2]
        self.unknown += len(remaining)

    def _backups(self, directory):
        self._directory(directory)
        for folder in directory.iterdir():
            if folder.name in ("scheduled", "manual"):
                self._encrypted(folder)
                continue
            if not app_restore.FOLDER.fullmatch(folder.name):
                self.unknown += 1
                continue
            self._directory(folder)
            state = folder / "state"
            if state.is_symlink():
                raise ValueError(_UNSAFE)
            if not (state / "config.json").is_file():
                self.unknown += 1
                continue
            self._directory(state)
            self.snapshots += 1
            for path in state.iterdir():
                if path.name in _PRIVATE:
                    self._file(path)
                elif path.name == "web-ipv4":
                    self._select(path, lambda p: p.name in _PANEL_V4)
                elif path.name == "ssh":
                    self._select(path, lambda p: p.name in _SSH)
                else:
                    self.unknown += 1
            for entry in folder.iterdir():
                if entry.name == "kit":
                    self._kit(entry)
                elif entry != state:
                    self.unknown += 1

    def view(self):
        return dict(files=len(self.files), bytes=self.size, snapshots=self.snapshots,
                    delete_archives=self.selected_archives, archive_bytes=self.archive_bytes,
                    kept_archives=self.archives, other_entries=self.unknown)

    def proof(self):
        # Record exact names and identity for secrets. Do not bind a confirmation
        # to sizes of active journals or a report sampled in the meantime.
        secrets = _PRIVATE - {"route-lists.json", "route-exits.json", "geo-url-cn.json", "routes-refresh.json"}
        return sorted((str(path.relative_to(self.base)), sig if path.name in secrets or path.parent.name == "ssh"
                       or path in self.archive_paths or path.name in ("install.sh", "xray", "udr-vless") else None)
                      for path, sig in self.files.items())

    def _checked_dir(self, path):
        meta = path.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_ino != self.dirs[path] or meta.st_dev != self.device
                or meta.st_uid != self.owner or meta.st_mode & 0o022):
            raise ValueError(_STALE)

    def erase(self):
        for path in self.dirs:
            self._checked_dir(path)
        # Recheck the entire plan before the first unlink. Use directory FDs
        # and verify identity again after opening each parent without symlinks.
        grouped = {}
        for path, sig in self.files.items():
            grouped.setdefault(path.parent, []).append((path, sig))
            if _identity(_regular(path, self.owner)) != sig:
                raise ValueError(_STALE)
        for folder in sorted(self.dirs, key=lambda x: -len(x.parts)):
            self._checked_dir(folder)
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                meta = os.fstat(fd)
                if (meta.st_dev, meta.st_ino) != (self.device, self.dirs[folder]):
                    raise ValueError(_STALE)
                for path, sig in grouped.get(folder, ()):
                    item = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
                    if not stat.S_ISREG(item.st_mode) or item.st_nlink != 1 or _identity(item) != sig:
                        raise ValueError(_STALE)
                    os.unlink(path.name, dir_fd=fd)
                os.fsync(fd)
            finally:
                os.close(fd)
            self._checked_dir(folder)
            try:
                folder.rmdir()
            except OSError as exc:
                if exc.errno not in (errno.ENOTEMPTY, errno.EEXIST):
                    raise


def _check_path(base, units):
    if (not base.is_absolute() or base.resolve(strict=True) != base or base == Path("/") or
            not boot.trusted(base) or base.is_mount() or not units.is_absolute() or
            units.resolve(strict=True) != units or not boot.trusted(units)):
        raise ValueError(_UNSAFE)
    # Reject bind mounts as well as filesystem boundaries. A bind mount may
    # refer to the same device as the surrounding tree.
    for row in Path("/proc/self/mountinfo").read_text(errors="replace").splitlines():
        fields = row.split()
        if len(fields) >= 5:
            name = Path(re.sub(r"\\([0-7]{3})", lambda x: chr(int(x[1], 8)), fields[4]))
            if name == base or base in name.parents:
                raise ValueError(_UNSAFE)


def _want(units, name):
    return units / "multi-user.target.wants" / (name + ".service")


def _unit(base, units, name, service):
    state = boot.unit_state(base, units, name)
    unit = units / (name + ".service")
    if state not in ("missing", "match"):
        raise ValueError(_UNIT)
    if state == "match":
        _regular(unit, os.geteuid())
    prop = "--property=FragmentPath,DropInPaths,ActiveState,LoadState,NeedDaemonReload"
    reply = service("show", name + ".service", prop, check=False)
    view = dict(line.split("=", 1) for line in reply.stdout.decode().splitlines() if "=" in line)
    missing = (state == "missing" and reply.returncode in (0, 4)
               and view.get("LoadState") == "not-found" and view.get("ActiveState") == "inactive"
               and not view.get("DropInPaths") and not view.get("FragmentPath"))
    owned = (state == "match" and reply.returncode == 0 and view.get("LoadState") == "loaded"
             and view.get("FragmentPath") == str(unit) and view.get("NeedDaemonReload") == "no"
             and view.get("DropInPaths") == "" and view.get("ActiveState") in ("active", "inactive", "failed"))
    if not owned and not missing:
        raise ValueError(_UNIT)
    want = _want(units, name)
    if want.parent.is_symlink() or want.parent.exists() and not boot.trusted(want.parent):
        raise ValueError(_UNIT)
    if want.is_symlink():
        dest = want.parent / os.readlink(want)
        if (want.lstat().st_uid != os.geteuid() or os.path.abspath(dest) != str(unit)
                or dest.resolve() != unit):
            raise ValueError(_UNIT)
    elif want.exists():
        raise ValueError(_UNIT)
    return dict(file=state, active=view.get("ActiveState"), enabled=want.is_symlink())


def _cleanup(base):
    if base != Path("/data/udr-vless"):
        raise ValueError(_UNSAFE)
    try:
        subprocess.run(["/usr/bin/python3", "-X", "utf8", "-IB", str(base / "app/ctl.py"), "cleanup"],
                       stdin=subprocess.DEVNULL, check=True, timeout=180, cwd=base)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Не удалось снять сетевые правила. Данные сохранены.") from None


def _code(base, view, inventory, window):
    data = (str(base), base.lstat().st_ino, view["version"], view["services"], view["cli"], view["hook"],
            inventory.include_archives, inventory.proof(), window)
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:20]


def execute(base, units, hook, link, *, purge=False, preview=True, code="", include_archives=False, service=None, clean=None):
    if type(include_archives) is not bool or include_archives and not purge:
        raise ValueError("Для удаления архивов нужен отдельный просмотр с --purge --include-archives.")
    if service is None or clean is None:
        if (base, units, hook, link) != (Path("/data/udr-vless"), boot.UNITS, boot.HOOK, boot.LINK):
            raise ValueError(_UNSAFE)
        service, clean = upgrade.service, _cleanup
    _check_path(base, units)
    for name in (core.PENDING, maintenance.FILE, ".wan-security-pending.json"):
        if (base / name).exists() or (base / name).is_symlink():
            raise ValueError("Сначала завершите прерванную операцию обслуживания.")
    info = boot.validate_install(base)
    files = {name: _unit(base, units, name, service) for name in upgrade.SERVICES}
    public = dict(version=info["version"], services=files, **boot.status(base, hook, link),
                  purge=purge, preview=preview)
    if base == Path("/data/udr-vless") and (base / "ssh-login.json").is_file():
        from vless import login_screen
        public["ssh_login"] = login_screen.status(base)
    inventory = Inventory(base, purge=purge, include_archives=include_archives)
    if purge:
        public["include_archives"] = include_archives
        public["data"] = inventory.view()
        window = int(time.monotonic()) // 300
        if preview:
            public["code"] = _code(base, public, inventory, window)
        elif (not re.fullmatch(r"[a-f0-9]{20}", code) or not any(
                hmac.compare_digest(code, _code(base, public, inventory, w)) for w in (window, window - 1))):
            raise ValueError(_STALE)
    if preview:
        return public
    stopped = []
    try:
        for name in reversed(upgrade.SERVICES):
            if files[name]["active"] == "active":
                if _unit(base, units, name, service) != files[name]:
                    raise ValueError(_STALE)
                stopped.append(name)
                service("stop", name)
        for name in upgrade.SERVICES:
            status = _unit(base, units, name, service)
            if status["active"] not in ("inactive", "failed") or status["file"] != files[name]["file"]:
                raise ValueError(_STALE)
        clean(base)
        if purge:
            _check_path(base, units)
            fresh = Inventory(base, include_archives=include_archives)
            # Cleanup may retire generated files or close an audit journal.
            # Do not silently include new secrets or unrelated state.
            stable = dict(inventory.proof())
            if (inventory.archive_paths != fresh.archive_paths
                    or any(sig is not None and stable.get(name) != sig for name, sig in fresh.proof())):
                raise ValueError(_STALE)
            inventory = fresh
    except Exception:
        for name in reversed(stopped):
            try:
                if _unit(base, units, name, service)["file"] == "match":
                    service("start", name, check=False)
            except (OSError, ValueError, RuntimeError):
                print("Проверьте состояние службы " + name, file=sys.stderr)
        raise
    if "ssh_login" in public:
        login_screen.detach(base)
    if public["hook"] in ("enabled", "inactive"):
        boot.configure(False, base, hook)
    boot.cli(base, link, remove=True)
    for name in reversed(upgrade.SERVICES):
        current = _unit(base, units, name, service)
        if current["active"] == "active" or current["file"] != files[name]["file"]:
            raise ValueError(_STALE)
        if current["enabled"]:
            _want(units, name).unlink()
        if current["file"] == "match":
            (units / (name + ".service")).unlink()
    upgrade._sync_dir(units)
    service("daemon-reload")
    if purge:
        _check_path(base, units)
        inventory.erase()
        public["directory_kept"] = base.exists()
    return public


def main(args):
    if os.geteuid() != 0:
        raise ValueError("Запустите от root на UDR.")
    archives = args[:2] == ["--purge", "--include-archives"]
    if archives:
        args = ["--purge", *args[2:]]
    if args in (["--uninstall"], ["--uninstall", "--dry-run"]):
        options = dict(preview=len(args) == 2, purge=False)
    elif args in (["--purge"], ["--purge", "--dry-run"]):
        options = dict(preview=True, purge=True, include_archives=archives)
    elif len(args) == 3 and args[:2] == ["--purge", "--confirm"]:
        options = dict(preview=False, purge=True, code=args[2], include_archives=archives)
    else:
        raise ValueError("Используйте --uninstall [--dry-run] или --purge [--include-archives] [--dry-run | --confirm КОД].")
    result = execute(config.BASE, boot.UNITS, boot.HOOK, boot.LINK, **options)
    print(json.dumps(result, indent=2))
    if result["preview"]:
        print("Предварительная проверка завершена. Ничего не изменено.")
        if result["purge"]:
            print("Полное удаление затронет ключи, настройки и штатные незашифрованные снимки.")
            if archives:
                print("Локальные архивы из delete_archives будут удалены безвозвратно, даже если доставка не завершена.")
                print("Сохраните нужные копии вне роутера. Для подтверждения используйте --purge --include-archives --confirm и код из поля code.")
            else:
                print("Для подтверждения используйте --purge --confirm и код из поля code.")
    elif result["purge"]:
        print("Штатные файлы UDR-VLESS удалены. Проверьте оставшиеся пользовательские файлы и архивы.")
    else:
        print("Службы и правила UDR-VLESS сняты. Программа, ключи и настройки сохранены для --restore.")
    if not result["preview"]:
        print("Правило и профиль UniFi остаются под управлением владельца.")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, RecursionError) as error:
        sys.exit("Ошибка удаления UDR-VLESS. " + str(error))
