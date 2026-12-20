"""Verify stable server builds locally without running a VPS binary on the UDR."""
import hashlib
from pathlib import Path
import stat
import tempfile
import zipfile

from . import config, core_release, storage

INVALID = "Проверьте версию и SHA-256 стабильного выпуска Xray для VPS."
STALE = "Версия или SHA-256 изменились. Повторите проверку выпуска VPS."


def validate(build):
    if (not isinstance(build, dict) or set(build) != {"version", "arch", "sha256", "binary"}
            or build["arch"] not in ("amd64", "arm64")
            or core_release.number(build["version"]) <= core_release.number(core_release.PIN)
            or any(not isinstance(build[k], str) or not core_release.SHA.fullmatch(build[k]) for k in ("sha256", "binary"))):
        raise ValueError(INVALID)
    return dict(build)


def accepted(spec):
    result = set(core_release.PINNED)
    for field in ("build", "candidate"):
        if field in spec:
            result.add(validate(spec[field])["version"])
    return result


def _binary(archive, expected, arch):
    if (not 0 < archive.stat().st_size <= core_release.LIMIT or core_release.digest(archive) != expected):
        raise ValueError(STALE)
    digest = hashlib.sha256()
    try:
        with zipfile.ZipFile(archive) as source:
            entry, = [item for item in source.infolist() if item.filename == "xray"]
            if (not 0 < entry.file_size <= 2 * core_release.LIMIT or entry.flag_bits & 1
                    or stat.S_ISLNK(entry.external_attr >> 16)):
                raise ValueError
            total = 0
            with source.open(entry) as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    if total == 0:
                        # ELF64, little endian, current version, ET_EXEC or ET_DYN.
                        machines = {"amd64": 62, "arm64": 183}
                        if (len(chunk) < 64 or chunk[:7] != b"\x7fELF\x02\x01\x01"
                                or int.from_bytes(chunk[16:18], "little") not in (2, 3)
                                or int.from_bytes(chunk[18:20], "little") != machines.get(arch)
                                or chunk[20:24] != b"\x01\x00\x00\x00" or chunk[52:54] != b"\x40\x00"):
                            raise ValueError
                    total += len(chunk)
                    if total > entry.file_size:
                        raise ValueError
                    digest.update(chunk)
            if total != entry.file_size:
                raise ValueError
    except (zipfile.BadZipFile, ValueError, RuntimeError, EOFError):
        raise ValueError(INVALID) from None
    return digest.hexdigest()


def _inspect_file(root, info, devices):
    from . import remote
    version, arch, sha = info["version"], info["arch"], info["sha256"]
    archive = root / "release.zip"
    url = core_release.DOWNLOAD + "v" + version + "/" + core_release.FILES[arch]
    core_release._fetch(url, archive, core_release.LIMIT, devices)
    binary = _binary(archive, sha, arch)
    machine = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
    if version == remote.VERSION:
        if remote.BUILDS[machine] != (core_release.FILES[arch], sha, binary):
            raise ValueError(STALE)
    elif version == "26.10.31" and remote.PREVIOUS[machine] != binary:
        raise ValueError(STALE)
    return binary


def _verified(root, info, devices, arch, version, sha256):
    if (info["version"] != version or info["sha256"] != sha256 or info["arch"] != arch
            or core_release.number(version) < core_release.number(core_release.PIN)):
        raise ValueError(STALE)
    if version == core_release.PIN:
        return None  # The packaged executable and archive digests are authoritative.
    return validate(dict(arch=arch, version=version, sha256=sha256, binary=_inspect_file(root, info, devices)))


def reattach(base, runtime, *, version, arch, sha256):
    """Reconstruct approval from a known release. The VPS never supplies the expected hash."""
    if (arch not in ("amd64", "arm64") or not isinstance(sha256, str) or not core_release.SHA.fullmatch(sha256)
            or core_release.number(version) <= core_release.number(core_release.PIN)):
        raise ValueError(INVALID)
    devices = core_release.interfaces("tunnel", base, runtime)
    storage.prepare(base, metadata=False)
    with tempfile.TemporaryDirectory(prefix=".vps-release-", dir=base) as tmp:
        root = Path(tmp)
        info = core_release.describe(root, version, devices, arch=arch)
        return _verified(root, info, devices, arch, version, sha256)


def inspect(status, base, runtime, *, version=None, sha256=None, verify=False):
    """Report metadata on review. On apply, recompute both digests before touching the server."""
    arch = status.get("arch")
    if arch not in ("amd64", "arm64") or not status.get("healthy"):
        raise ValueError("Сначала устраните замечания аудита и проверьте привязки.")
    if type(verify) is not bool or verify and sha256 is not None:
        raise ValueError(INVALID)
    if version is not None:
        core_release.number(version)
    if sha256 is not None and (not version or not isinstance(sha256, str) or not core_release.SHA.fullmatch(sha256)):
        raise ValueError(INVALID)
    devices = core_release.interfaces("tunnel", base, runtime)
    storage.prepare(base, metadata=sha256 is None and not verify)
    with tempfile.TemporaryDirectory(prefix=".vps-release-", dir=base) as tmp:
        root = Path(tmp)
        info = core_release.describe(root, version, devices, arch=arch)
        current, new = status["version"], info["version"]
        newer = core_release.number(new) > core_release.number(current)
        if sha256 is None:
            if verify:
                info = dict(info, binary=_inspect_file(root, info, devices))
            return dict(info, current=current, pinned=core_release.PIN, newer=newer,
                        available=newer and core_release.number(new) >= core_release.number(core_release.PIN))
        if not newer:
            raise ValueError(STALE)
        return _verified(root, info, devices, arch, version, sha256)


def check(fields, record, base):
    from . import fleet
    if (set(fields) - {"version", "verify"} != {"operation", "id", "ssh_password"}
            or "version" in fields and not fields["version"] or type(fields.get("verify", False)) is not bool):
        raise ValueError(INVALID)
    if "version" in fields:
        core_release.number(fields["version"])
    spec = fleet._spec(record, fields["ssh_password"])
    status = fleet.audit(spec, base)
    return dict(id=fields["id"], release=inspect(status, base, config.RUN, version=fields.get("version"),
                                                 verify=fields.get("verify", False)))
