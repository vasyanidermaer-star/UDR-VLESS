#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"/..
export LC_ALL=C
# The installer authenticates SHA256SUMS. Hash the resulting installer last.
files=(VERSION ctl.py systemd/*.service vless/*.py vless/static/*)
if grep -UIl $'\r' install.sh "${files[@]}" >&2; then
    echo "Expected LF line endings in the files listed above. Check .gitattributes before packaging." >&2
    exit 1
fi

# Git Bash defaults to binary-mode markers. The archive parser accepts
# exactly two spaces after the digest on every platform.
hash_files() {
    sha256sum --binary "$@" | sed 's/ \*/  /'
}
hash_files "${files[@]}" > SHA256SUMS
sed -i "s/^MANIFEST=.*/MANIFEST=$(sha256sum SHA256SUMS | cut -d ' ' -f1)/" install.sh
hash_files install.sh > install.sh.sha256
