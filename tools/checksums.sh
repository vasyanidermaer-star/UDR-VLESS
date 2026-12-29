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
workers=(vless/connect-arm64 vless/connect-amd64)
if [[ "${UDR_WITHOUT_NEXUS:-0}" != 1 ]]; then
    workers+=(vless/nexus-arm64 vless/nexus-amd64)
fi
hash_files "${files[@]}" "${workers[@]}" > SHA256SUMS
sed -i "s/^MANIFEST=.*/MANIFEST=$(sha256sum SHA256SUMS | cut -d ' ' -f1)/" install.sh
hash_files install.sh > install.sh.sha256
# Keep the checksum in every installation example consistent with the reviewed script.
if [[ -f README.md ]]; then
    read -r installer _ < install.sh.sha256
    sed -E -i "s/^([[:space:]]*echo ')[0-9a-f]{64}(  install\\.sh' \\| sha256sum -c -)/\\1$installer\\2/" README.md
fi
