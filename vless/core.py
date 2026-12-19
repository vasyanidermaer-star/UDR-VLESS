"""Atomic Xray-only upgrades. All program and configuration changes remain separate."""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time

# install.sh also invokes this from a verified kit, before installing it.
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vless import config, core_release as release, selftest, storage, update_log, upgrade

SELECTED = "xray-selected.json"
PREVIOUS = "xray-previous.json"
PENDING = "xray-pending.json"
BACKUP = "xray-backup"
MUTATIONS = ("update", "rollback", "pinned", "recover")
ACTIONS = ("status", "version", "latest", "check", *MUTATIONS)


class LockBusy(ValueError):
    """A competing maintenance operation currently owns a local lock."""


@contextmanager
def _lock(path, exclusive=True):
    with path.open("a") as lock:
        try:
            fcntl.flock(lock, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy("Уже выполняется другая операция UDR-VLESS.") from None
        yield


def _read(base, name):
    return config.read_settings(base / name, limit=8192, default=None, error="Небезопасный файл состояния Xray.")


def _set(base, name, data):
    if data is None:
        (base / name).unlink(missing_ok=True)
    else:
        config.save(base / name, data)
    upgrade._sync_dir(base)


def record(data):
    if (not isinstance(data, dict) or set(data) != {"version", "sha256", "managed"}
            or not isinstance(data["sha256"], str) or not release.SHA.fullmatch(data["sha256"])
            or type(data["managed"]) is not bool):
        raise ValueError("Проверьте запись о версии Xray.")
    release.number(data["version"])
    return data


def _previous(base):
    item = _read(base, PREVIOUS)
    return record(item) if item is not None else None


def current(base):
    binary = base / "xray"
    selected = _read(base, SELECTED)
    checksum = release.digest(binary)
    if selected is not None and (not record(selected)["managed"] or checksum != selected["sha256"]):
        raise ValueError("Изменилась контрольная сумма выбранного вручную Xray.")
    item = dict(version=release.read_version(binary), sha256=checksum, managed=selected is not None)
    if selected is not None and item != selected:
        raise ValueError("Изменилась установленная версия Xray.")
    return item


def _copy(source, target, info):
    if release.digest(source) != info["sha256"]:
        raise ValueError("Повреждён исходный Xray.")
    with target.open("xb") as dst, source.open("rb") as src:
        shutil.copyfileobj(src, dst, 1024 * 1024)
        os.fchmod(dst.fileno(), 0o700)
        dst.flush()
        os.fsync(dst.fileno())
    if release.digest(target) != info["sha256"] or release.read_version(target) != info["version"]:
        raise ValueError("Ошибка проверки копии Xray.")


def stage_selected(base, stage):
    if _read(base, PENDING) is not None:
        raise ValueError("Сначала выполните udr-vless xray recover.")
    item = current(base)
    if not item["managed"]:
        raise ValueError("Нет выбранного вручную Xray.")
    _copy(base / "xray", stage / "xray", item)
    return item


def _path(base, item):
    folder = base / BACKUP
    if folder.is_symlink():
        raise ValueError("Небезопасный каталог резервных копий Xray.")
    return folder / record(item)["sha256"]


def _keep(base, stage, item):
    path = _path(base, item)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    path.parent.chmod(0o700)
    _copy(base / "xray", stage / "old", item)
    os.replace(stage / "old", path)
    upgrade._sync_dir(path.parent)
    upgrade._sync_dir(base)


def _trim(base, old, keep):
    if old and (not keep or old["sha256"] != keep["sha256"]):
        try:
            _path(base, old).unlink(missing_ok=True)
        except OSError:
            pass


def _up(view):
    return [role for role, result in view["diagnosis"]["channels"].items() if result["status"] == "up"]


def _baseline(active, base, runtime):
    if "udr-vless" not in active:
        return {}
    inspection = selftest.report(base, runtime)
    return {key: _up(view) for key, view in inspection["profiles"].items() if view["enabled"]}


def _healthy(base, runtime, expected):
    return health_matches(selftest.report(base, runtime), expected)


def health_matches(result, expected):
    if not result["ok"]:
        return False
    enabled = {k: v for k, v in result["profiles"].items() if v["enabled"]}
    if not enabled or enabled.keys() != expected.keys():
        return False
    for key, view in enabled.items():
        required = {view["active"], *expected[key]}
        if view["effective_route"] is not True or not required.issubset(_up(view)):
            return False
    return True


def _stop(active):
    for name in reversed(active):
        upgrade.service("stop", name)


def _start(active, base, runtime, expected=None, timeout=50):
    for name in active:
        upgrade.service("start", name)
    deadline = time.monotonic() + timeout
    while True:
        if any(upgrade.service_state(name) != "active" for name in active):
            raise RuntimeError("Не все службы запустились с Xray.")
        if expected is None or "udr-vless" not in active or _healthy(base, runtime, expected):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("Не восстановились маршруты и пробы VLESS после обновления Xray.")
        time.sleep(2)


def _restore(base, runtime, journal, stage):
    if (not isinstance(journal, dict) or set(journal) != {"old", "new", "previous", "active"}
            or not isinstance(journal["active"], list)
            or journal["active"] != [n for n in upgrade.SERVICES if n in journal["active"]]):
        raise ValueError("Неверный журнал восстановления Xray.")
    old, new, previous = record(journal["old"]), record(journal["new"]), journal["previous"]
    if previous is not None:
        record(previous)
    if release.digest(base / "xray") not in (old["sha256"], new["sha256"]):
        raise ValueError("Бинарник изменён посторонней операцией. Проверьте копию Xray.")
    restore = stage / "restore"
    restore.mkdir(mode=0o700)
    source = _path(base, old)
    if release.digest(source) != old["sha256"] or release.read_version(source) != old["version"]:
        raise ValueError("Повреждена прежняя версия Xray.")
    # Both files live on the same filesystem. Rollback must work even when
    # a failed download or restart has filled /data.
    os.link(source, restore / "xray", follow_symlinks=False)
    # A bad new setting must never keep the old binary from being put back.
    active = journal["active"]
    _stop(active)
    os.replace(restore / "xray", base / "xray")
    upgrade._sync_dir(base)
    _set(base, SELECTED, old if old["managed"] else None)
    _set(base, PREVIOUS, previous)
    _start(active, base, runtime)
    _set(base, PENDING, None)
    _trim(base, old, previous)
    return old


def _install(base, runtime, stage, old, new):
    update_log.step("check-config")
    upgrade.validate(base, stage)
    previous = _previous(base)
    if old["sha256"] == new["sha256"]:
        if old["version"] != new["version"]:
            raise ValueError("Несовместимые данные о версии Xray.")
        if old != new:
            _set(base, SELECTED, new if new["managed"] else None)
        update_log.step("unchanged")
        return {"changed": False, "current": new}
    active = [n for n in upgrade.SERVICES if upgrade.service_state(n) == "active"]
    expected = _baseline(active, base, runtime)
    critical = upgrade.signature(base, upgrade.CRITICAL)
    storage.backup(base, [(base / "xray", False)])
    update_log.step("snapshot")
    _keep(base, stage, old)
    storage.require(base, storage.MIB, storage.BACKUP)
    journal = dict(old=old, new=new, previous=previous, active=active)
    _set(base, PENDING, journal)
    try:
        update_log.step("stop")
        _stop(active)
        if upgrade.signature(base, upgrade.CRITICAL) != critical:
            raise RuntimeError("Настройки изменились при остановке служб.")
        if release.digest(stage / "xray") != new["sha256"]:
            raise ValueError("Подготовленный Xray изменился.")
        update_log.step("replace")
        os.replace(stage / "xray", base / "xray")
        upgrade._sync_dir(base)
        _set(base, SELECTED, new if new["managed"] else None)
        update_log.step("start")
        _start(active, base, runtime, expected)
        update_log.step("verify-state")
        if upgrade.signature(base, upgrade.CRITICAL) != critical:
            raise RuntimeError("Настройки изменились при запуске служб.")
        _set(base, PREVIOUS, old)
        _set(base, PENDING, None)
    except BaseException as exc:
        update_log.step("recover")
        try:
            _restore(base, runtime, journal, stage)
            update_log.step("restored")
        except BaseException:
            update_log.step("recovery-failed")
            raise RuntimeError("Автооткат не завершён. Выполните udr-vless xray recover.") from None
        raise RuntimeError("Новая версия не прошла проверку. Прежний Xray восстановлен.") from exc
    _trim(base, previous, old)
    return {"changed": True, "current": new, "previous": old}


def run(action="status", *, version=None, archive=None, via="auto", base=config.BASE,
        runtime=config.RUN, expected=None, target=None):
    if action not in ACTIONS or via not in ("auto", "tunnel", "direct"):
        raise ValueError("Неизвестная операция Xray.")
    if action not in ("update", "check") and version is not None:
        raise ValueError("Выберите версию для check или update.")
    if archive is not None and action not in ("update", "check", "pinned"):
        raise ValueError("Для этой операции архив не нужен.")
    if archive is not None and not version and action != "pinned":
        raise ValueError("Для локального архива укажите --version.")
    with _lock(base / "install.lock", action in MUTATIONS), update_log.operation(base, "xray", action):
        pending = _read(base, PENDING)
        if pending is not None and action not in ("status", "recover"):
            raise ValueError("Сначала выполните udr-vless xray recover.")
        if action == "recover":
            if pending is None:
                raise ValueError("Нет прерванного обновления Xray.")
            with _lock(base / ".config.lock"), tempfile.TemporaryDirectory(dir=base) as tmp:
                update_log.step("recover")
                recovered = _restore(base, runtime, pending, Path(tmp))
                update_log.step("restored", recovered)
                return {"recovered": recovered}
        if action == "status" and pending is not None:
            return dict(pending=True, pinned=release.PIN)
        old = current(base)
        update_log.step("current", old)
        if expected is not None and expected != old["sha256"]:
            raise ValueError("Версия Xray изменилась. Обновите страницу.")
        if action in ("version", "status"):
            return dict(current=old, previous=_previous(base), pending=False, pinned=release.PIN)
        storage.prepare(base, metadata=action == "latest")
        with tempfile.TemporaryDirectory(dir=base, prefix=".xray-stage-") as tmp:
            stage = Path(tmp)
            if action == "latest":
                update_log.step("metadata")
                info = release.describe(stage, None, release.interfaces(via, base, runtime))
                update_log.step("target", info)
                return dict(current=old, latest=info, newer=release.number(info["version"]) > release.number(old["version"]))
            if action == "rollback":
                new = _previous(base)
                if new is None:
                    raise ValueError("Предыдущая версия Xray не сохранена.")
                update_log.step("local-copy")
                _copy(_path(base, new), stage / "xray", new)
                if new["version"] != release.PIN:
                    new = dict(new, managed=True)
            else:
                if action == "pinned":
                    version = release.PIN
                update_log.step("local-copy" if archive is not None else "download-xray")
                info = release.stage(stage, version, archive, via, base, runtime)
                new = dict(info, managed=action != "pinned" and
                           (info["version"] != release.PIN or old["managed"] and old["sha256"] == info["sha256"]))
                if action == "update" and release.number(new["version"]) < release.number(old["version"]):
                    raise ValueError("Понижение версии возможно только через rollback или pinned.")
            update_log.step("target", new)
            if target is not None and new["version"] != target:
                raise ValueError("Целевая версия Xray изменилась.")
            with _lock(base / ".config.lock"):
                if action == "check":
                    update_log.step("check-config")
                    upgrade.validate(base, stage)
                    return dict(validated=True, current=old, candidate=new)
                return _install(base, runtime, stage, old, new)


def interrupt(*_):
    raise KeyboardInterrupt


def protect():
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupt)


if __name__ == "__main__":
    try:
        selected = stage_selected(Path(sys.argv[1]), Path(sys.argv[2]))
        print("Сохранена выбранная версия Xray " + selected["version"])
    except (ValueError, OSError, RuntimeError, RecursionError):
        sys.exit("Не удалось проверить выбранную версию Xray. Проверьте udr-vless xray status.")
