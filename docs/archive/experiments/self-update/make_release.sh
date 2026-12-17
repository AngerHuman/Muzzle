#!/usr/bin/env bash
# Builds release binaries repo/server-vN (N = 1..4).
# The version is embedded into the binary at build time via -DSERVER_VERSION=N —
# analogous to "embedding version into the binary" for Muzzle clients.
set -euo pipefail
cd "$(dirname "$0")"

mkdir -p repo

for v in 1 2 3 4; do
  gcc -O2 -Wno-format-truncation -D "SERVER_VERSION=\"$v\"" server.c -o "repo/server-v$v"
  chmod 755 "repo/server-v$v"
done

echo "built:"
sha256sum repo/server-v1 repo/server-v2 repo/server-v3 repo/server-v4
