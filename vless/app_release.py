"""Read the public project release branches, their CI and the exact verified kit."""
import gzip
import json
import re
import tarfile

from . import core_release, package, storage

REPO = "vasyanidermaer-star/UDR-VLESS"
API = "https://api.github.com/repos/" + REPO + "/"
RAW = "https://raw.githubusercontent.com/" + REPO + "/"
ARCHIVE = "https://codeload.github.com/" + REPO + "/tar.gz/"
REF = "refs/heads/release-"
COMMIT = re.compile("[a-f0-9]{40}")
CHANNELS = ("stable", "candidate")
MIB = 2**20


def _fetch(root, file, url, devices, limit=4 * MIB):
    path = root / file
    if path.exists() or path.is_symlink():
        raise ValueError("Каталог загрузки должен быть пустым.")
    core_release.download(url, path, limit, devices, (API, RAW, ARCHIVE), "UDR-VLESS")
    return path


def _json(root, file, url, devices):
    try:
        return json.loads(_fetch(root, file, url, devices).read_bytes())
    except storage.LocalError:
        raise
    except (ValueError, RecursionError):
        raise ValueError("Не удалось получить сведения о выпуске UDR-VLESS.") from None


def select(refs, channel, version=None):
    if channel not in CHANNELS or not isinstance(refs, list):
        raise ValueError("Неверный канал или список выпусков UDR-VLESS.")
    if version is not None:
        package.number(version)
    choices = {}
    for item in refs:
        try:
            name = item["ref"]
            if not isinstance(name, str) or not name.startswith(REF):
                continue
            value = name[len(REF):]
            if not package.SEMVER.fullmatch(value) or (version is not None and value != version):
                continue
            if channel == "stable" and "-rc." in value:
                continue
            commit = item["object"]
            if value in choices or commit["type"] != "commit" or not COMMIT.fullmatch(commit["sha"]):
                raise ValueError
            choices[value] = commit["sha"]
        except (KeyError, TypeError, ValueError):
            raise ValueError("Неоднозначная ссылка на выпуск UDR-VLESS.") from None
    if not choices:
        raise ValueError("В выбранном канале нет подходящего выпуска.")
    newest = max(choices, key=package.number)
    return newest, choices[newest]


def conclusion(data, version, commit):
    try:
        for run in data["workflow_runs"]:
            if (run["head_sha"] == commit and run["head_branch"] == "release-" + version
                    and run["path"] == ".github/workflows/checks.yml" and run["event"] == "push"
                    and run["repository"]["full_name"] == REPO and run["head_repository"]["full_name"] == REPO):
                if run["status"] != "completed":
                    return "pending"
                return "success" if run["conclusion"] == "success" else "failed"
    except (TypeError, KeyError):
        raise ValueError("Неполные сведения о проверке выпуска.") from None
    return "unknown"


def describe(root, current, channel, devices, version=None):
    refs = _json(root, "releases.json", API + "git/matching-refs/heads/release-", devices)
    value, commit = select(refs, channel, version)
    runs = API + "actions/workflows/checks.yml/runs?event=push&head_sha=" + commit + "&per_page=5"
    ci = conclusion(_json(root, "ci.json", runs, devices), value, commit)
    script = package.read(_fetch(root, "installer.sh", RAW + commit + "/install.sh", devices))
    parsed, manifest = package.header(script)
    if parsed != value:
        raise ValueError("Версия из установщика расходится с именем выпуска.")
    return dict(channel=channel, version=value, commit=commit, sha256=package.digest(script),
                manifest=manifest, ci=ci, newer=package.number(value) > package.number(current))


def unpack(archive, kit, info):
    """Never use extractall, trust tar permissions or execute a checkout's Python imports."""
    root = kit.parent
    kit.mkdir(mode=0o700)
    tar = root / "archive.tar"
    try:
        with gzip.open(archive, "rb") as stream, tar.open("xb") as out:
            size = 0
            while True:
                data = stream.read(MIB)
                if not data:
                    break
                size += len(data)
                if size > 96 * MIB:
                    raise ValueError("Распакованный архив слишком велик.")
                out.write(data)
        with tarfile.open(tar, mode="r:") as source:
            names = {}
            prefix = "UDR-VLESS-" + info["commit"]
            for i, member in enumerate(source):
                parts = member.name.split("/")
                if (i > 4096 or not parts or parts[0] != prefix or any(x in (".", "..", "") for x in parts)
                        or not (member.isdir() or member.isreg()) or member.issparse()):
                    raise ValueError("Неожиданный элемент в архиве UDR-VLESS.")
                if member.isdir():
                    continue
                path = "/".join(parts[1:])
                if not path or path in names:
                    raise ValueError("Повторяющийся файл в архиве.")
                names[path] = member

            def read(name, limit=MIB):
                item = names.get(name)
                if not item or not 0 <= item.size <= limit:
                    raise ValueError("В архиве отсутствует допустимый файл " + name)
                with source.extractfile(item) as src:
                    data = src.read(limit + 1)
                if len(data) != item.size:
                    raise ValueError("Файл в архиве повреждён.")
                return data

            script = read("install.sh")
            if (package.digest(script) != info["sha256"]
                    or package.header(script) != (info["version"], info["manifest"])):
                raise ValueError("SHA-256 установщика или версия не совпали с выбранным выпуском.")
            sums = read("SHA256SUMS")
            entries = package.entries(sums, info["manifest"])
            (kit / "install.sh").write_bytes(script)
            (kit / "SHA256SUMS").write_bytes(sums)
            for name, checksum in entries.items():
                target = kit / name
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                data = read(name, 8 * MIB)
                if package.digest(data) != checksum:
                    raise ValueError("Проверка SHA-256 не пройдена для файла " + name)
                target.write_bytes(data)
        return package.verify(kit, info["version"], info["sha256"])
    except (EOFError, tarfile.TarError, gzip.BadGzipFile):
        raise ValueError("Не удалось прочитать архив UDR-VLESS.") from None
    finally:
        tar.unlink(missing_ok=True)


def fetch(root, info, devices):
    if info["ci"] != "success" or not COMMIT.fullmatch(info["commit"]):
        raise ValueError("Для этого коммита ещё нет успешной проверки GitHub Actions.")
    archive = _fetch(root, "kit.tar.gz", ARCHIVE + info["commit"], devices, 32 * MIB)
    return unpack(archive, root / "kit", info)
