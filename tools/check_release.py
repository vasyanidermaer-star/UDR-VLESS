#!/usr/bin/env python3
"""Read the release and parse documented commands. Never execute examples."""
import argparse
import contextlib
import io
from pathlib import Path
import re
import shlex
import subprocess
import sys
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ctl
from vless import app_release, core_release, package, remote


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_readme(text, release, repo, *, ref=None):
    """Check each installation example, including the offline one, without running it."""
    ref = ref or "release-" + release["version"]
    raw = f"https://raw.githubusercontent.com/{repo}/{ref}/install.sh"
    archive = f"https://github.com/{repo}/archive/refs/heads/{ref}.tar.gz"
    pin = "echo '" + release["sha256"] + "  install.sh' | sha256sum -c -"
    examples = 0
    for block in re.findall(r"^```(?:sh|bash)\n(.*?)^```", text, re.S | re.M):
        command = re.search(r"^\s*bash install\.sh\b", block, re.M)
        if not command:
            continue
        examples += 1
        require(pin in block[:command.start()], "Missing or stale README installer checksum")
        urls = re.findall(r"https?://\S+/install\.sh\b", block)
        if "curl " in block:
            require(urls == [raw] and block.index(raw) < block.index(pin), "Unexpected README installer URL")
        else:
            require(archive in text and "tar -x" in block, "Unexpected README archive")
    require(examples and raw in text and archive in text, "README lacks current installation examples")


def verify_kit(root, lint):
    release = package.verify(root)
    script = (root / "install.sh").read_text(encoding="utf-8")
    checksum = release["sha256"] + "  install.sh\n"
    require((root / "install.sh.sha256").read_bytes() == checksum.encode(), "Stale install.sh.sha256")
    entries = package.entries((root / "SHA256SUMS").read_bytes(), release["manifest"])
    files = {"VERSION", "ctl.py", *package.CONNECTION_BINARIES}
    if package.NEXUS_BINARIES.intersection(entries):
        files.update(package.NEXUS_BINARIES)
    for pattern in ("systemd/*.service", "vless/*.py", "vless/static/*"):
        files.update(path.relative_to(root).as_posix() for path in root.glob(pattern))
    require(entries.keys() == files, "Unlisted or obsolete kit files: " + repr(files ^ entries.keys()))
    if lint:
        wrapper = script.split("<<'CMD'\n", 1)[1].split("\nCMD\n", 1)[0] + "\n"
        subprocess.run(["bash", "-n"], input=wrapper.encode(), check=True)
        subprocess.run(["shellcheck", "-"], input=wrapper.encode(), check=True)

    repo = "vasyanidermaer-star/UDR-VLESS"
    repo_url = "https://github.com/XTLS/Xray-core/releases/download/"
    require(app_release.REPO == repo and "REPO=" + repo + "\n" in script, "Unexpected kit source")
    require(app_release.ARCHIVE == "https://codeload.github.com/" + repo + "/tar.gz/", "Unexpected kit archive")
    require(core_release.API == "https://api.github.com/repos/XTLS/Xray-core/releases/" and
            core_release.DOWNLOAD == repo_url, "Unexpected Xray repository")
    require(remote.VERSION == core_release.PIN, "Router and VPS do not pin the same release")
    downloads = re.findall(r'^\s*download\s+"([^"]+)"', script, re.M)
    require(downloads == ["https://codeload.github.com/$REPO/tar.gz/refs/heads/main",
                          repo_url + "v" + core_release.PIN + "/$file"],
            "Unexpected installer download")
    remote_urls = re.findall(r'https?://[^\s"\x27]+', (root / "vless/remote.py").read_text(encoding="utf-8"))
    require(remote_urls == [repo_url + "v%s/%s"], "Unexpected VPS binary source")
    workflow = (root / ".github/workflows/checks.yml").read_text(encoding="utf-8")
    for machine, arch in (("x86_64", "amd64"), ("aarch64", "arm64")):
        filename, digest, binary = remote.BUILDS[machine]
        require(filename == core_release.FILES[arch] and package.SHA.fullmatch(binary) and
                digest == core_release.PINNED[core_release.PIN][arch], "Inconsistent Xray pin for " + arch)
        require("file=" + filename + "; hash=" + digest + " ;;" in script, "Unexpected installer hash " + arch)
        if arch == "amd64":
            require(repo_url + "v" + core_release.PIN + "/" + filename in workflow and
                    digest + "  $RUNNER_TEMP/xray.zip" in workflow, "Wrong CI Xray pin")
    verify_readme((root / "README.md").read_text(encoding="utf-8"), release, repo, ref="main")
    return release


def check_command(command, parser, installer_options):
    # shlex has no shell expansion, program execution or file redirection.
    words = shlex.split(command, comments=True)
    if words and words[0].startswith("XRAY_ZIP="):
        words.pop(0)
    if words and words[-1] == "&&":
        words.pop()
    if not words:
        return False
    if words[0] == "bash" and len(words) > 1 and words[1] in ("install.sh", "./install.sh",
                                                              "/data/udr-vless/app/install.sh"):
        words = words[2:]
        mode = words[0] if words else None
        if mode in ("--uninstall", "--purge", "--restore", "--verify", "--update", "--rail-file"):
            require(mode in installer_options, "Unknown installer action")
            if mode != "--update":
                if mode == "--purge" and words[1:2] == ["--include-archives"]:
                    words = [mode, *words[2:]]
                require(not words[1:] or (mode in ("--uninstall", "--purge") and words[1:] == ["--dry-run"])
                        or (mode == "--purge" and len(words) == 3 and words[1] == "--confirm"),
                        "Invalid maintenance arguments")
                return True
        if mode == "--self-update":
            words = ["update", "apply"] + words[1:]
        else:
            cleaned = []
            remaining = iter(words)
            for word in remaining:
                if word in ("--proxy", "--socks5"):
                    require(next(remaining, None), "Missing installer proxy")
                elif not word.startswith(("--proxy=", "--socks5=")):
                    cleaned.append(word)
            if mode == "--update":
                require(cleaned == ["--update"], "Invalid update arguments")
                return True
            words = ["setup", *cleaned]
    elif words[0] in ("udr-vless", "/data/udr-vless/udr-vless", "./udr-vless"):
        words = words[1:]
        if words and words[0] in ("restore", "uninstall", "purge"):
            return check_command("bash install.sh --" + shlex.join(words), parser, installer_options)
    else:
        return False
    with contextlib.redirect_stderr(io.StringIO()) as fail, contextlib.redirect_stdout(io.StringIO()):
        try:
            parser.parse_args(words)
        except SystemExit as error:
            if error.code:
                raise ValueError(fail.getvalue().strip().splitlines()[-1]) from None
    return True


def anchors(page):
    body = page.read_text(encoding="utf-8")
    headings = re.findall(r"^#{1,6}\s+(.+)$", body, re.M)
    return (set(re.findall(r'<a id="([^"]+)"></a>', body)) |
            {re.sub(r"[^\w -]", "", text.lower()).replace(" ", "-") for text in headings})


def check_docs(root):
    parser = ctl.argument_parser()
    usage = (root / "install.sh").read_text(encoding="utf-8").split("--help|-h)", 1)[1].split("exit 0 ;;", 1)[0]
    options = set(re.findall(r"--[a-z][a-z-]+", usage))
    failures, checked = [], 0
    for page in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
        body = page.read_text(encoding="utf-8")
        for match in re.finditer(r"!?\[[^\]\n]*\]\(([^)\n ]+)\)", body):
            path = urllib.parse.urlsplit(match[1])
            if not path.scheme:
                where = (page.parent / urllib.parse.unquote(path.path)).resolve() if path.path else page
                if root not in where.parents or not where.exists():
                    failures.append(f"{page.name}: broken link {match[1]}")
                elif where.suffix == ".md" and path.fragment and urllib.parse.unquote(path.fragment) not in anchors(where):
                    failures.append(f"{page.name}: missing heading {match[1]}")
        shell, pending = False, ""
        for number, line in enumerate(body.splitlines(), 1):
            if line.startswith("```"):
                shell = line[3:].strip() in {"bash", "sh", "shell", "console"}
                pending = ""
            elif shell and line.strip():
                if line.endswith("\\"):
                    pending += line[:-1]
                    continue
                command = pending + line.strip()
                pending = ""
                try:
                    checked += int(check_command(command, parser, options))
                except ValueError as exc:
                    failures.append(f"{page.name}:{number}: {exc}")
    require(not failures, "\n".join(failures))
    require(checked >= 50, "Missing CLI examples in documentation")
    return checked


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--shellcheck", action="store_true", help="Also lint the installed wrapper")
    try:
        version = verify_kit(ROOT, args.parse_args().shellcheck)
        count = check_docs(ROOT)
    except ValueError as exc:
        sys.exit(str(exc))
    print("Release", version["version"], "verified with", version["count"], "files and", count, "documented commands.")
