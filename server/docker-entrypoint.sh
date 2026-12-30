#!/bin/sh
# Hub entrypoint (0.10.9 T25): root phase ONLY to migrate /app/data ownership,
# then drop to the non-root `bun` user (UID/GID 1000, shipped in the base
# image) and exec the server.
#
# Why a root phase at all: existing production installs bind-mount ./data
# from a host directory that the PREVIOUS root-run container filled with
# root-owned files (muzzle.db, -wal/-shm, server-key.pem, sudo signing keys,
# artifacts — all 0600/0700 root-owned). The server now runs as uid 1000 and
# could neither open the database (0600 root-owned) nor read previously
# built artifacts (they embed the exclave's client key and are served back
# to the exclave). The entrypoint therefore chowns the data tree to bun
# BEFORE dropping privileges — existing root-owned bind mounts keep working
# with no manual migration. See docs/ops/docker-deployment.md.
#
# The fix-up is a fast no-op on an already-migrated volume: a single `find`
# that matches nothing (no chown, no writes). It runs ONLY when this script
# starts as root (plain `docker run` without --user); a deployment that
# already runs as uid 1000 skips it entirely.
#
# FAIL-CLOSED: `set -e` — if the chown fails (e.g. a read-only bind mount)
# the container exits non-zero instead of starting a server that cannot
# open its own database. The compose service grants the root phase exactly
# CHOWN/SETUID/SETGID on top of cap_drop: ALL; setpriv below drops every
# capability before the server starts (the exec'd bun binary carries no file
# capabilities and --no-new-privs makes any regain impossible), so the
# server itself runs with an empty capability set.
#
# setpriv syntax (util-linux, always present on the Debian-based oven/bun
# image):
#   --reuid=bun --regid=bun   drop to the bun user/group (needs CAP_SETUID/
#                             CAP_SETGID, granted to the root phase)
#   --clear-groups            drop all supplementary groups (incl. root group)
#   --no-new-privs            set the no_new_privs bit (one-way; no setuid or
#                             file-capability privilege gain anywhere)
set -e

DB_PATH="${MUZZLE_DB_PATH:-/app/data/muzzle.db}"
ARTIFACT_DIR="${MUZZLE_ARTIFACT_DIR:-/app/data/artifacts}"
DATA_DIR=$(dirname "$DB_PATH")

# fix_ownership <dir>: recursively chown <dir> to bun:bun, but ONLY when
# something in the tree is not already owned by bun — an already-migrated
# volume is a fast no-op (one find that prints nothing). Missing directories
# are skipped: the server creates them itself (0700) on first write.
fix_ownership() {
  dir="$1"
  [ -d "$dir" ] || return 0
  if [ -z "$(find "$dir" ! -user bun -print -quit 2>/dev/null)" ]; then
    return 0
  fi
  echo "[muzzle-entrypoint] $dir contains files not owned by bun; chowning to bun:bun (one-time 0.10.9 non-root migration)"
  chown -R bun:bun "$dir"
}

if [ "$(id -u)" = "0" ]; then
  if ! command -v setpriv >/dev/null 2>&1; then
    echo "FATAL: setpriv not found; cannot drop privileges to the bun user" >&2
    exit 1
  fi
  fix_ownership "$DATA_DIR"
  # The artifact dir usually lives INSIDE the data dir (covered by the
  # recursive chown above); only fix it separately when it points elsewhere.
  case "$ARTIFACT_DIR" in
    "$DATA_DIR" | "$DATA_DIR"/*) ;;
    *) fix_ownership "$ARTIFACT_DIR" ;;
  esac
  exec setpriv \
    --reuid=bun \
    --regid=bun \
    --clear-groups \
    --no-new-privs \
    "$@"
fi

# Already running as a non-root user (e.g. `docker run --user 1000`): no
# fix-up is possible or needed — exec the server directly.
exec "$@"
