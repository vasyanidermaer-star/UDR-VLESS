#!/usr/bin/env python3
"""Build a signed, offline client module from a release whose manifest already matches.

The publisher supplies its own Ed25519 key. Nothing is written into the checkout.
"""

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from vless import nexus_module


def package(arch, sequence, source, key, out):
    name = "nexus-" + arch
    binary = source / "vless" / name
    if binary.is_symlink() or not binary.is_file() or binary.stat().st_size > nexus_module.LIMIT:
        raise ValueError("Invalid source client")
    data = binary.read_bytes()
    signature = hashlib.sha256(data).hexdigest() + "  vless/" + name
    if signature not in (source / "SHA256SUMS").read_text("ascii").splitlines():
        raise ValueError("Client does not match the release")
    manifest = nexus_module.manifest(arch, sequence, data)
    publisher = subprocess.check_output(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], timeout=45)
    if len(publisher) != 44 or not publisher.startswith(nexus_module.DER):
        raise ValueError("Expected an Ed25519 signing key")
    out.mkdir(mode=0o700, parents=True, exist_ok=False)
    (out / "publisher.der").write_bytes(publisher)
    (out / name).write_bytes(data)
    (out / "module.json").write_bytes(manifest)
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            key,
            "-in",
            out / "module.json",
            "-out",
            out / "module.sig",
        ],
        check=True,
        timeout=45,
    )
    return hashlib.sha256(publisher).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--arch", choices=("arm64", "amd64"), required=True)
    parser.add_argument("--sequence", type=int, required=True)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.out.resolve().is_relative_to(ROOT):
        parser.error("Provide an external output directory")
    print("Publisher SHA256", package(args.arch, args.sequence, ROOT, args.key, args.out))


if __name__ == "__main__":
    main()
