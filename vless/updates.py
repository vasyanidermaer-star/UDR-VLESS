"""Explicit, operator-confirmed release check, update and local rollback."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import re
import tempfile

from . import app_release, app_restore, boot, config, core, core_release, package, storage, update_log, upgrade, web_sessions

FILE = "update-channel.json"
CHANNELS = app_release.CHANNELS
ACTIONS = ("status", "channel", "check", "verify", "apply", "rollback")


def _selection(base, version):
    value = core._read(base, FILE)
    if value is None:
        return {"channel":"candidate" if "-rc." in version else "stable"}
    if set(value) != ({"channel", "branch"} if value.get("channel") == "branch" else {"channel"}):
        raise ValueError("Проверьте канал обновлений.")
    app_release.source(value["channel"], value.get("branch"))
    return value


def channel(base, version):
    return _selection(base, version)["channel"]


def status(base=config.BASE):
    current = package.verify(base / "app")
    previous = app_restore.previous(base)
    if previous:
        previous = {k: previous[k] for k in ("version", "sha256")}
    return dict(current=current["version"], installed=current["sha256"],
                previous=previous, **_selection(base, current["version"]))


def _prepare(base, runtime, root, info, via):
    """Reuse a verified installed core when possible, keeping rollback offline."""
    stage = root / "stage"
    stage.mkdir(mode=0o700)
    app = stage / "app"
    os.replace(root / "kit", app)
    update_log.step("package")
    package.verify(app, info["version"], info["sha256"])
    script = package.read(app / "install.sh")
    try:
        _, tail = script.split(b"<<'CMD'\n")
        wrapper, _ = tail.split(b"\nCMD\n")
        if not wrapper.startswith(b"#!/bin/bash\n") or b"BASE=/data/udr-vless\n" not in wrapper:
            raise ValueError
        version, = re.findall(rb"XTLS/Xray-core/releases/download/v([0-9.]+)/\$file", script)
        version = version.decode("ascii")
        core_release.number(version)
        arch = core_release.architecture()
        filename = core_release.FILES[arch].encode("ascii")
        archive_sum, = re.findall(rb"file=" + re.escape(filename) + rb"; hash=([a-f0-9]{64}) ", script)
        archive_sum = archive_sum.decode("ascii")
    except (ValueError, UnicodeError):
        raise ValueError("У этого выпуска другой формат установки. Используйте штатный установщик.") from None
    cli = stage / "udr-vless"
    cli.write_bytes(wrapper + b"\n")
    cli.chmod(0o700)
    (app / "install.sh").chmod(0o700)
    if (app / "vless" / ("connect-" + arch)).is_file():
        (app / "vless" / ("connect-" + arch)).chmod(0o700)
    if (app / "vless" / ("nexus-" + arch)).exists():
        (app / "vless" / ("nexus-" + arch)).chmod(0o700)
    else:
        app_restore.check_nexus(base)
    update_log.step("verify-xray")
    old = boot.validate_binary(base)
    if old["managed"] or (old["version"] == version
                          and core_release.PINNED.get(version, {}).get(arch) == archive_sum):
        update_log.step("local-copy", old)
        core._copy(base / "xray", stage / "xray", old)
    else:
        if via is None:
            raise ValueError("Для этого отката нужен другой Xray. Используйте локальный архив установщика.")
        update_log.step("download-xray", {"version": version, "sha256": archive_sum})
        core_release.stage(stage, version, None, via, base, runtime)
        if core_release.digest(stage / "archive.zip") != archive_sum:
            raise ValueError("Версия Xray отличается от закреплённой в комплекте.")
    return stage


def _apply(base, stage, units):
    # Keep stdout JSON-only even when the shared upgrade engine logs its progress.
    with redirect_stdout(io.StringIO()):
        backup = upgrade.install_update(base, stage, units, health=True)
    boot.cli(base)
    return backup.name


def run(action="status", *, selected=None, version=None, sha256=None, via="auto", expected=None, branch=None, commit=None,
        expected_ref=None, base=config.BASE, runtime=config.RUN, units=boot.UNITS):
    if (action not in ACTIONS or selected is not None and selected not in CHANNELS
            or via not in ("auto", "tunnel", "direct")):
        raise ValueError("Проверьте операцию и канал обновлений.")
    if action in ("apply", "rollback") and (not isinstance(sha256, str) or not package.SHA.fullmatch(sha256)):
        raise ValueError("Укажите подтверждённый SHA-256 установщика выпуска.")
    if commit is not None and (not isinstance(commit, str) or not app_release.COMMIT.fullmatch(commit)):
        raise ValueError("Проверьте полный идентификатор коммита обновления.")
    if selected is not None:
        app_release.source(selected, branch)
    elif branch is not None:
        raise ValueError("Для явного выбора ветки укажите канал branch.")
    mutation = action in ("apply", "rollback", "channel")
    with core._lock(base / "install.lock", mutation), update_log.operation(base, "app", action):
        state = status(base)
        update_log.step("current", {"version": state["current"], "sha256": state["installed"]})
        if expected is not None and expected != state["installed"]:
            raise ValueError("Приложение уже обновлено. Сверьте версии заново.")
        if action == "status":
            return state
        if core._read(base, core.PENDING) is not None:
            raise ValueError("Сначала выполните udr-vless xray recover.")
        if action == "channel":
            if selected not in CHANNELS:
                raise ValueError("Проверьте канал обновлений.")
            update_log.step(selected)
            core._set(base, FILE, {"channel": selected, **({"branch":branch} if branch else {})})
            return status(base)
        storage.prepare(base, metadata=action == "check")
        with tempfile.TemporaryDirectory(prefix=".release-", dir=base) as tmp:
            root = Path(tmp)
            if action == "rollback":
                update_log.step("local-copy")
                info = app_restore.stage(base, root / "kit", sha256)
                update_log.step("target", info)
                if info["sha256"] == state["installed"]:
                    raise ValueError("Эта версия уже установлена.")
                via = None
            else:
                selected_channel = selected or state["channel"]
                branch = state.get("branch") if selected is None else branch
                if (selected_channel not in app_release.RELEASES and action in ("verify", "apply")
                        and (commit is None or sha256 is None)):
                    raise ValueError("Для проверки ветки укажите полный коммит и SHA-256 из сверки.")
                update_log.step(selected_channel)
                update_log.step("metadata")
                devices = core_release.interfaces(via, base, runtime)
                info = app_release.describe(root, state["current"], selected_channel, devices, version, branch=branch,
                                            installed=state["installed"], expected_commit=commit)
                if expected_ref is not None and info.get("ref") != expected_ref:
                    raise ValueError("Источник обновления изменился. Повторите проверку выпуска.")
                update_log.step("target", info)
                if action == "check":
                    if info.get("newer"):
                        info["notes"] = app_release.release_notes(root, info, devices)
                    update_log.step("ready" if info.get("newer") and info.get("ci") == "success" else "unchanged")
                    return dict(state, release=info)
                if sha256 is not None and info["sha256"] != sha256:
                    raise ValueError("SHA-256 установщика изменился. Повторите проверку выпуска.")
                if action == "apply" and not info["newer"]:
                    raise ValueError("В выбранном канале нет более новой версии.")
                if package.number(info["version"]) < package.number(app_restore.MINIMUM):
                    raise ValueError("Комплект слишком стар для встроенной проверки конфигураций.")
                update_log.step("fetch")
                app_release.fetch(root, info, devices)
            stage = _prepare(base, runtime, root, info, via)
            update_log.step("check-config")
            with core._lock(base / ".config.lock"):
                app_restore.compatible(base, info["version"])
                upgrade.validate(base, stage)
            if action == "verify":
                return dict(state, release=info, validated=True)
            saved = _apply(base, stage, units)
            if action == "rollback" and not (base / "app/vless/web_sessions.py").is_file():
                web_sessions.invalidate(base)
            return dict(version=info["version"], backup=saved, applied=True)
