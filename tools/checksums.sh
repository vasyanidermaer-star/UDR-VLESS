#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"/..
export LC_ALL=C
sha256sum VERSION ctl.py systemd/*.service vless/*.py vless/static/* > SHA256SUMS
sed -i "s/^MANIFEST=.*/MANIFEST=$(sha256sum SHA256SUMS | cut -d ' ' -f1)/" install.sh
