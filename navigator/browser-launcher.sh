#!/bin/sh
# Browser child launcher (browser/supervisor isolation).
#
# The Camoucat launcher execs THIS script as the browser executable
# (NAVIGATOR_BROWSER_EXECUTABLE_PATH points at the copy of this file in
# /opt/browser-runtime, prepared by docker-entrypoint.sh with the real
# binary path baked in). The script setpriv-drops the child to the dedicated
# browser uid (1001) with all capabilities cleared before exec'ing the real
# Camoucat binary, so the browser process:
#   - cannot read the supervisor's environment (/proc/<pid>/environ is
#     uid-0400) or the TLS key material (root:bun 0640),
#   - cannot write /app (root-owned, read-only rootfs),
#   - runs with CapEff/CapPrm/CapInh/CapAmb all 0 and NoNewPrivs 1.
#
# The supervisor holds only ambient CAP_SETUID/CAP_SETGID to make this drop
# possible; this script clears inheritable+ambient before the final exec.
# NoNewPrivs (set on the supervisor) additionally prevents the browser from
# regaining privileges via setuid binaries or file capabilities.
#
# @REAL_BIN@ is replaced by docker-entrypoint.sh with the resolved path of
# the real camoucat-bin from the pre-provisioned browser cache.
set -e

# Playwright (running as the supervisor uid) creates the profile dir
# via mkdtemp — mode 0700, owned by the supervisor. The browser uid (1001)
# must write into it (prefs.js, session store), so open it up BEFORE the
# drop. The path comes from the trusted supervisor's own launch args and
# this script runs as the supervisor uid, so this grants nothing the
# supervisor could not already do. Recursive because Playwright pre-writes
# user.js into the dir (default umask could make it 0600).
#
# Round-5 finding 6 review note: this is NOT a fix for sibling-staging
# isolation. True per-session isolation between browser sessions (all run as
# uid 1001) is not achievable with POSIX modes alone and would need separate
# per-session UIDs or mount namespaces (an architectural change outside this
# wrapper). Changing a+rwX to o+rwX removes unnecessary supervisor-GROUP
# access (mkdtemp already creates 0700 with no group bits) while keeping the
# browser ("other") access it needs; the .staging parent stays 0711
# (traverse-only, no listing) and saved profile dirs stay 0700. The residual
# same-UID sibling path-knowledge risk is reclassified as an accepted/deferred
# architectural residual risk, not claimed fixed here.
profile_dir=
prev=
for arg in "$@"; do
  if [ "$prev" = "-profile" ]; then
    profile_dir=$arg
  fi
  prev=$arg
done
if [ -n "$profile_dir" ] && [ -d "$profile_dir" ]; then
  chmod -R o+rwX "$profile_dir" 2>/dev/null || true
fi

# Fail-closed env guard: the child env must be the buildBrowserEnv()
# allowlist (HOME/PATH/TMPDIR/LANG/LC_ALL/TZ — the single owner is
# navigator/src/browser-env.ts, unit-tested in sessions.test.ts) — no
# supervisor var may reach the browser process. The guard refuses on ANY
# NAVIGATOR_* var (the scrubbed child env never carries one), not just the
# four best-known secrets, so a newly added supervisor var cannot leak
# through an outdated denylist. Refuse to launch if one did; the browser
# failing to start is fail-closed, a leaked control token is not.
if env | grep -qE "^NAVIGATOR_[A-Z0-9_]*="; then
  echo "browser-launcher: REFUSING to start: supervisor secret in child env" >&2
  exit 1
fi

# NOTE on profile cleanup: no umask trick here can help — Firefox force-sets
# umask 077 at startup, so the profile subdirs it creates during the session
# are 0700 owned by the browser uid. Playwright's cleanup runs in the
# SUPERVISOR process (uid 1000), which is why the supervisor keeps ambient
# CAP_DAC_OVERRIDE (see docker-entrypoint.sh): it can then remove the
# browser-uid-owned profile tree at close. This wrapper still clears all
# capabilities before the browser exec, so the browser itself keeps none.

exec setpriv \
  --reuid=1001 \
  --regid=1001 \
  --clear-groups \
  --no-new-privs \
  --inh-caps=-all \
  --ambient-caps=-all \
  "@REAL_BIN@" "$@"
