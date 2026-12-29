"""Offline, bounded multi-format reader. No network access or file extraction."""

import base64
import collections
import copy
import io
import json
import os
import re
import secrets
import stat
import subprocess
import zipfile
from pathlib import Path, PurePosixPath

from . import adapters as codec

MAX_FILES = 128
MAX_FILE = 256 * 1024
MAX_TOTAL = 2 * 1024 * 1024
MAX_RECORDS = 192
EXT = (".txt", ".conf", ".json", ".yaml", ".yml", ".ini", ".pem", ".crt", ".bundle", ".b64")
LINK = re.compile(r"(?:vless|hy2|hysteria2|socks5h?|https?|nexus)://", re.I)
BAD_ZIP = "Проверьте размер, состав и пути в архиве."
BAD_FORMAT = "Формат, параметры безопасности или содержимое профиля не прошли проверку."
NO_PROFILES = "Поддерживаемые подключения не найдены."
BAD_YAML = "Не удалось безопасно прочитать YAML. Проверьте модуль подключений."
LABEL = re.compile(r"[\w .()+-]{1,70}", re.UNICODE)
SECRETISH = re.compile(r"[a-zA-Z0-9_+=-]{24,}|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}", re.I)


def _path(name):
    codec.require(
        isinstance(name, str)
        and 0 < len(name) <= 235
        and not codec.CONTROL.search(name)
        and all(0 < len(x) <= 128 and x not in (".", "..") for x in name.split("/"))
        and not re.search(r'[\\:*?"<>|]', name),
        BAD_ZIP,
    )
    return PurePosixPath(name)


def _expanded(files):
    seen = set()
    total = inputs = 0
    expanded = []

    def add(name, payload):
        nonlocal total
        p = _path(name)
        total += len(payload)
        codec.require(
            name.casefold() not in seen
            and len(seen) < MAX_FILES
            and len(payload) <= MAX_FILE
            and total <= MAX_TOTAL
            and p.suffix.lower() not in (".zip", ".7z", ".rar", ".tgz", ".tar", ".gz", ".xz", ".bz2")
            and not payload.startswith((b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"7z\xbc", b"Rar!"))
            and b"ustar" != payload[257:262]
            and not zipfile.is_zipfile(io.BytesIO(payload)),
            BAD_ZIP,
        )
        seen.add(name.casefold())
        if p.suffix.lower() in EXT or not p.suffix:
            expanded.append((p, payload))

    for name, blob in files:
        p = _path(name)
        codec.require(type(blob) is bytes, BAD_ZIP)
        inputs += len(blob)
        codec.require(inputs <= MAX_TOTAL, BAD_ZIP)
        if p.suffix.lower() != ".zip":
            add(name, blob)
            continue
        codec.require(blob.startswith(b"PK\x03\x04"), BAD_ZIP)
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            entries = archive.infolist()
            codec.require(0 < len(entries) <= MAX_FILES + 24, BAD_ZIP)
            for meta in entries:
                raw = meta.orig_filename
                directory = meta.is_dir()
                _path(raw[:-1] if directory else raw)
                mode = stat.S_IFMT(meta.external_attr >> 16)
                codec.require(
                    mode in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                    and not meta.flag_bits & 1
                    and meta.file_size <= MAX_FILE
                    and meta.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and (not meta.file_size or meta.file_size <= max(meta.compress_size, 1) * 200)
                    and raw == meta.filename
                    and total + meta.file_size <= MAX_TOTAL,
                    BAD_ZIP,
                )
                if directory:
                    continue
                with archive.open(meta) as stream:
                    chunk = stream.read(MAX_FILE + 1)
                    codec.require(len(chunk) == meta.file_size, BAD_ZIP)
                    add(raw, chunk)
    return expanded


def files_from_folder(paths):
    """For the authenticated local CLI, never used with a path from Web UI."""
    files = []
    total = 0
    for start in paths:
        path = Path(start)
        codec.require(not path.is_symlink(), BAD_ZIP)
        folder = path.is_dir()
        for p in path.rglob("*") if folder else [path]:
            info = p.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            codec.require(stat.S_ISREG(info.st_mode), BAD_ZIP)
            if folder and p.suffix.lower() not in EXT + (".zip",):
                continue
            total += info.st_size
            codec.require(len(files) < MAX_FILES and total <= MAX_TOTAL, BAD_ZIP)
            with open(p, "rb", opener=lambda file, flags: os.open(file, flags | getattr(os, "O_NOFOLLOW", 0))) as f:
                files.append(((p.relative_to(path.parent).as_posix() if folder else p.name), f.read(MAX_TOTAL + 1)))
    return files


def _unique(items):
    result = {}
    for key, value in items:
        codec.require(key not in result)
        result[key] = value
    return result


def _yaml(raw, binary):
    try:
        if binary is not None:
            result = subprocess.run(
                [str(binary), "yaml"], input=raw.encode(), capture_output=True, check=True, timeout=4
            )
            return json.loads(result.stdout, object_pairs_hook=_unique)
        # Hosts that import profiles offline without the Linux worker.
        import yaml

        tree = list(yaml.scan(raw, Loader=yaml.SafeLoader))
        codec.require(
            not any(
                isinstance(t, (yaml.tokens.AliasToken, yaml.tokens.AnchorToken, yaml.tokens.TagToken)) for t in tree
            )
        )

        class Strict(yaml.SafeLoader):
            pass

        def mapping(loader, node):
            return _unique(loader.construct_pairs(node, deep=True))

        Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
        return yaml.load(raw, Loader=Strict)
    except Exception:
        raise ValueError(BAD_YAML) from None


def _parse(raw, name, cas, worker):
    raw = raw.strip()
    if not raw:
        return []
    if re.match(r"(?im)^\s*\[interface\]\s*(?:#.*)?$", raw):
        return [codec.wireguard(raw)]
    if raw.startswith(("{", "[")):
        obj = json.loads(raw, object_pairs_hook=_unique, parse_constant=lambda x: codec.require(False))
        return codec.document(obj, cas)
    if name.suffix.lower() in (".yaml", ".yml") or re.match(r"(?im)^(?:server|auth|tls):", raw):
        return codec.document(_yaml(raw, worker), cas)
    if "://" not in raw and re.fullmatch(r"[a-zA-Z0-9+/_=\s-]{12,}", raw):
        encoded = "".join(raw.split())
        try:
            decoded = base64.b64decode(encoded + "=" * (-len(encoded) % 4), altchars=b"-_", validate=True)
            raw = decoded.decode("utf-8-sig").strip()
        except (ValueError, UnicodeError):
            return []
    lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.lstrip().startswith(("#", ";"))]
    if not lines or not any(LINK.match(x) for x in lines):
        return []
    codec.require(len(lines) <= MAX_RECORDS and all(LINK.match(line) and " " not in line for line in lines))
    return [codec.uri(line) for line in lines]


def _safe(value, fallback):
    return value if LABEL.fullmatch(value) and not SECRETISH.search(value) else fallback


def _describe(p, remark, proto):
    stem = re.sub(r"(?i)[_. -]+(?:hy2|hysteria2|xray|vless|wireguard|amneziawg)$", "", p.stem)
    options = [remark, stem, p.parent.name]
    route = next(
        (
            m[1].upper()
            for part in options
            if (m := re.search(r"(?i)(?:^|[^\w]|_)((?:wg|eth)\d{1,5})(?:$|[^\w]|_)", part))
        ),
        None,
    )
    device = next(
        (m[1] for part in (p.parent.name, stem, remark) if (m := re.search(r"(?:^|[-_ .])(\d{1,8})$", part))), ""
    )
    if route is None:
        route = _safe(remark, _safe(stem, proto)).strip() or proto
    name = _safe(remark, _safe(stem, route))
    return device, route, name


def _append(target, values):
    for val in values:
        if val not in target:
            target.append(val)


def _conflicts(items):
    for row in items:
        row["warnings"] = [s for s in row["warnings"] if s not in ("conflict", "key_reuse")]
    for i, a in enumerate(items):
        for b in items[:i]:
            messages = []
            if (
                (a["type"], a["server"], a["port"]) == (b["type"], b["server"], b["port"])
                and a["server"]
                and codec.identity(a) != codec.identity(b)
            ):
                messages.append("conflict")
            if (
                a["type"] in ("amneziawg", "wireguard")
                and b["type"] in ("amneziawg", "wireguard")
                and a["config"]["interface"]["privatekey"] == b["config"]["interface"]["privatekey"]
            ):
                messages.append("key_reuse")
            _append(a["warnings"], messages)
            _append(b["warnings"], messages)


def merge(existing, records):
    result = copy.deepcopy(existing)
    seen = {codec.identity(item): item for item in result}
    count = 0
    for item in records:
        key = codec.identity(item)
        if key in seen:
            row = seen[key]
            _append(row["sources"], item["sources"])
            _append(row["local"], item["local"])
            codec.require(len(row["sources"]) <= MAX_FILES and len(row["local"]) <= MAX_FILES)
        else:
            row = copy.deepcopy(item)
            seen[key] = row
            result.append(row)
            count += 1
    codec.require(len(result) <= MAX_RECORDS)
    _conflicts(result)
    return result, count


def read(files, worker=None):
    """Return private records and a safe count, without persisting or starting anything."""
    try:
        expanded = _expanded(files)
        certs = {}
        for path, data in expanded:
            if path.suffix.lower() in (".crt", ".pem"):
                codec.require(path.name not in certs and b"PRIVATE KEY" not in data)
                certs[path.name] = data.decode("ascii")
        files_used, rows, skipped = 0, [], 0
        for path, data in expanded:
            if path.suffix.lower() in (".crt", ".pem"):
                continue
            batch = _parse(data.decode("utf-8-sig"), path, certs, worker)
            if not batch:
                if path.suffix.lower() in (".conf", ".ini", ".json", ".yaml", ".yml", ".bundle"):
                    raise ValueError(BAD_FORMAT)
                skipped += 1
                continue
            files_used += 1
            for item in batch:
                device, route, name = _describe(path, item.pop("remark", ""), item["type"])
                gid = (device + "-" if device else "") + route.lower()
                item.update(
                    id=secrets.token_hex(10),
                    group=gid,
                    name=name,
                    direction=route,
                    device=device,
                    sources=[_safe(path.name, "file-" + str(files_used))],
                )
                rows.append(item)
                codec.require(len(rows) <= MAX_RECORDS * 2)
        codec.require(rows, NO_PROFILES)
        items, _ = merge([], rows)
        codec.require(len(json.dumps(items, ensure_ascii=False).encode()) <= MAX_TOTAL)
        return items, dict(
            files=files_used,
            skipped=skipped,
            records=len(rows),
            unique=len(items),
            joined=len(rows) - len(items),
            groups=len({item["group"] for item in items}),
            types=dict(collections.Counter(item["type"] for item in items)),
        )
    except Exception as exc:
        # Never include paths, tracebacks, fragments, keys, URLs or YAML snippets.
        allowed = {
            BAD_ZIP,
            BAD_FORMAT,
            NO_PROFILES,
            BAD_YAML,
            "Для самоподписанного сертификата Hysteria 2 нужен pinSHA256.",
            "Неверный отпечаток сертификата Hysteria 2.",
            "Добавьте сертификат CA к импорту.",
            "Команды PreUp/PostUp/PreDown/PostDown в профиле запрещены.",
        }
        raise ValueError(str(exc) if isinstance(exc, ValueError) and str(exc) in allowed else BAD_FORMAT) from None
