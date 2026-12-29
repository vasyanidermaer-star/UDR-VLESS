#!/usr/bin/env python3
"""Build the two private Linux workers and optional isolated test fixtures."""
import argparse
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "nexus"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--check", action="store_true", help="compare rebuilt workers byte for byte")
    parser.add_argument("--fixtures", type=Path, help="directory outside the release for test binaries")
    args = parser.parse_args()
    go = shutil.which(args.go)
    if not go:
        parser.error("Go 1.27.5 is required")
    if args.fixtures and args.fixtures.resolve().is_relative_to(ROOT):
        parser.error("choose a fixture directory outside the release")
    env = dict(os.environ, GOOS="linux", CGO_ENABLED="0", GOTOOLCHAIN="local",
               GOFLAGS="-mod=readonly -tags=http2legacy", GOWORK="off", GOEXPERIMENT="")
    def run(*cmd):
        subprocess.run([go, *cmd], cwd=MODULE, env=env, check=True)
    env["GOARCH"] = "arm64"
    run("version")
    run("mod", "verify")
    options = ["-buildvcs=false", "-trimpath", "-ldflags=-s -w -buildid="]
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        for arch in ("arm64", "amd64"):
            env["GOARCH"] = arch
            run("vet", "./...")
            name = "nexus-" + arch
            worker = Path(folder) / name
            run("build", *options, "-o",worker,"./cmd/udr-nexus")
            print(sha256(worker.read_bytes()).hexdigest(), name, flush=True)
            if args.check and worker.read_bytes() != (ROOT / "vless" / name).read_bytes():
                raise SystemExit(name + " differs from the checked-in worker")
            if args.fixtures:
                out = args.fixtures.resolve() / arch
                out.mkdir(parents=True, exist_ok=True)
                run("build", *options, "-o", out / "lab","./cmd/udr-lab")
                run("test", "-c", *options, "-o", str(out) + os.sep, "./cmd/udr-nexus",
                    "./internal/config", "./internal/transport", "./internal/lab", "./internal/ipstack", "./internal/egress")
        if not args.check:
            for worker in Path(folder).iterdir():
                worker.chmod(0o755)
                os.replace(worker, ROOT / "vless" / worker.name)
            print("Run bash tools/checksums.sh and python3 tools/sync_guide.py before packaging.")


if __name__ == "__main__":
    main()
