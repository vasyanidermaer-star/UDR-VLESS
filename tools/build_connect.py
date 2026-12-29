#!/usr/bin/env python3
"""Build a verified pair of UDR-VLESS connection workers without local credentials."""

import argparse
import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "connect"


def build():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--tests", type=Path)
    args = parser.parse_args()
    go = shutil.which(args.go)
    if not go:
        parser.error("Go 1.27.5 is required")
    if args.tests and args.tests.resolve().is_relative_to(ROOT):
        parser.error("tests must be outside the release")
    env = dict(
        os.environ,
        GOOS="linux",
        CGO_ENABLED="0",
        GOFLAGS="-mod=readonly -tags=http2legacy",
        GOEXPERIMENT="",
        GOWORK="off",
        GOTOOLCHAIN="local",
    )

    def run(*cmd):
        subprocess.run([go, *cmd], cwd=MODULE, env=env, check=True)

    env["GOARCH"] = "amd64"
    run("version")
    run("mod", "verify")
    options = ["-buildvcs=false", "-trimpath", "-ldflags=-s -w -buildid="]
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        for arch in ("amd64", "arm64"):
            env["GOARCH"] = arch
            run("vet", "./...")
            out = Path(folder) / ("connect-" + arch)
            run("build", *options, "-o", str(out), ".")
            if args.check and out.read_bytes() != (ROOT / "vless" / out.name).read_bytes():
                raise SystemExit("rebuild mismatch for " + arch)
            print(hashlib.sha256(out.read_bytes()).hexdigest(), out.name, flush=True)
            if args.tests:
                dest = args.tests.resolve() / arch
                dest.mkdir(parents=True, exist_ok=True)
                run("test", "-c", *options, "-o", str(dest / "connect.test"), ".")
        if not args.check:
            for binary in Path(folder).iterdir():
                binary.chmod(0o755)
                os.replace(binary, ROOT / "vless" / binary.name)


if __name__ == "__main__":
    build()
