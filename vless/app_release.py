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
RELEASES = ("stable", "candidate")
CHANNELS = (*RELEASES, "beta", "branch")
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
    except (storage.LocalError, core_release.MissingRelease):
        raise
    except (ValueError, RecursionError):
        raise ValueError("Не удалось получить сведения о выпуске UDR-VLESS.") from None


def source(channel, branch=None):
    if channel == "branch":
        if (not isinstance(branch, str) or not 1 <= len(branch) <= 96 or ".." in branch
                or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9._-]*", part)
                       or part.endswith((".", ".lock")) for part in branch.split("/"))):
            raise ValueError("Укажите имя ветки проекта без адреса, пробелов и служебных символов.")
        return branch
    if branch is not None or channel not in CHANNELS:
        raise ValueError("Проверьте канал обновлений.")
    return "main" if channel == "beta" else None


def select(refs, channel, version=None):
    if channel not in RELEASES or not isinstance(refs, list):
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


def published(root, devices, version=None):
    """Resolve the official stable tag to a commit. Never follow URLs supplied by a release."""
    try:
        release = _json(root, "latest.json", API + "releases/latest", devices)
    except core_release.MissingRelease:
        return None
    try:
        tag = release["tag_name"]
        if (release["draft"] is not False or release["prerelease"] is not False or not isinstance(tag, str)
                or release["html_url"] != "https://github.com/" + REPO + "/releases/tag/" + tag):
            raise ValueError
        value = tag[1:] if tag.startswith("v") else tag[8:] if tag.startswith("release-") else tag
        if not package.SEMVER.fullmatch(value) or "-rc." in value:
            raise ValueError
        if version is not None and version != value:
            # Keep explicit checks of older, versioned release branches available.
            if package.number(version) >= package.number(value):
                raise ValueError
            return None
        ref = _json(root, "tag-ref.json", API + "git/ref/tags/" + tag, devices)
        obj = ref["object"]
        if ref["ref"] != "refs/tags/" + tag or not COMMIT.fullmatch(obj["sha"]):
            raise ValueError
        if obj["type"] == "tag":
            detail = _json(root, "tag.json", API + "git/tags/" + obj["sha"], devices)
            if detail["sha"] != obj["sha"] or detail["tag"] != tag:
                raise ValueError
            obj = detail["object"]
        if obj["type"] != "commit" or not COMMIT.fullmatch(obj["sha"]):
            raise ValueError
        return value, obj["sha"], tag
    except storage.LocalError:
        raise
    except (KeyError, TypeError, ValueError):
        raise ValueError("Не удалось подтвердить тег стабильного выпуска UDR-VLESS.") from None


def conclusion(data, version, commit, *, branch=None, tag=None):
    names = {branch or "release-" + version}
    if tag:
        names.update((tag, "main"))
    try:
        for run in data["workflow_runs"]:
            if (run["head_sha"] == commit and run["head_branch"] in names
                    and run["path"] == ".github/workflows/checks.yml"
                    and (run["event"] == "push" or branch and run["event"] == "workflow_dispatch")
                    and run["repository"]["full_name"] == REPO and run["head_repository"]["full_name"] == REPO):
                if run["status"] != "completed":
                    return "pending"
                return "success" if run["conclusion"] == "success" else "failed"
    except (TypeError, KeyError):
        raise ValueError("Неполные сведения о проверке выпуска.") from None
    return "unknown"


def release_notes(root, info, devices):
    """Optional plain text only. Never use release prose in an installation decision."""
    try:
        body = ""
        if info["ref"].startswith("refs/tags/"):
            body = json.loads((root / "latest.json").read_bytes()).get("body", "")
        if not isinstance(body, str) or not body.strip():
            path = _fetch(root, "notes.md", RAW + info["commit"] + "/docs/CHANGELOG.md", devices, MIB)
            data = package.read(path).decode("utf-8-sig")
            for section in re.split(r"(?m)^##[ \t]+", data)[1:]:
                if re.match(re.escape(info["version"]) + r"(?:\s|$)", section):
                    body = section
                    break
            else:
                return ""
        return "".join(c for c in body[:3000] if c.isprintable() or c == "\n").strip()
    except (OSError, ValueError, RecursionError, storage.LocalError):
        return ""


def describe(root, current, channel, devices, version=None, *, branch=None, installed=None, expected_commit=None):
    name = source(channel, branch)
    tag = None
    release = published(root, devices, version) if channel == "stable" else None
    if release:
        value, commit, tag = release
    elif not name:
        refs = _json(root, "releases.json", API + "git/matching-refs/heads/release-", devices)
        value, commit = select(refs, channel, version)
    else:
        reference = _json(root, "branch.json", API + "git/ref/heads/" + name, devices)
        try:
            commit = reference["object"]["sha"]
            if (reference["ref"] != "refs/heads/" + name or reference["object"]["type"] != "commit"
                    or not COMMIT.fullmatch(commit)):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise ValueError("Не удалось подтвердить коммит выбранной ветки.") from None
        value = version
    if expected_commit is not None and commit != expected_commit:
        raise ValueError("Ветка изменилась. Снова проверьте коммит и комплект.")
    prefix = "branch=" + name + "&" if name else "event=push&"
    runs = API + "actions/workflows/checks.yml/runs?" + prefix + "head_sha=" + commit + "&per_page=5"
    ci = conclusion(_json(root, "ci.json", runs, devices), value, commit, branch=name, tag=tag)
    script = package.read(_fetch(root, "installer.sh", RAW + commit + "/install.sh", devices))
    parsed, manifest = package.header(script)
    if value is not None and parsed != value:
        raise ValueError("Версия из установщика расходится с именем выпуска.")
    digest = package.digest(script)
    newer = package.number(parsed) > package.number(current)
    if name and installed and parsed == current:
        newer = digest != installed
    ref = "refs/tags/" + tag if tag else "refs/heads/" + name if name else REF + parsed
    return dict(channel=channel, version=parsed, commit=commit, sha256=digest, manifest=manifest, ref=ref,
                ci=ci, newer=newer, **({"branch":name} if name else {}))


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
                data = read(name, package.file_limit(name))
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
