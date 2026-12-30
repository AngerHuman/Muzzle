#!/bin/sh
# Browser child launcher (browser/supervisor isolation).
#
# The Camoucat launcher execs THIS script as the browser executable
# (NAVIGATOR_BROWSER_EXECUTABLE_PATH points at the copy of this file in
# /opt/browser-runtime, prepared by docker-entrypoint.sh with the real
# binary path baked in). The script setpriv-drops the child before exec'ing
# the real Camoucat binary, so the browser process:
#   - cannot read the supervisor's environment (/proc/<pid>/environ is
#     uid-0400) or the TLS key material (root:bun 0640),
#   - cannot write /app (root-owned, read-only rootfs),
#   - runs with CapEff/CapPrm/CapInh/CapAmb all 0 and NoNewPrivs 1.
#
# The supervisor holds only ambient CAP_SETUID/CAP_SETGID/CAP_DAC_OVERRIDE to
# make the drop possible; this script clears inheritable+ambient before the
# final exec. NoNewPrivs (set on the supervisor) additionally prevents the
# browser from regaining privileges via setuid binaries or file capabilities.
#
# @REAL_BIN@ is replaced by docker-entrypoint.sh with the resolved path of
# the real camoucat-bin from the pre-provisioned browser cache.
# @PER_SESSION_UID@ is replaced by docker-entrypoint.sh with "1" when
# NAVIGATOR_BROWSER_PER_SESSION_UID=1 (opt-in, see below) and "0" otherwise.
# Any value other than exactly "1" (including an unbaked placeholder) selects
# the DEFAULT mode — the safe fallback.
#
# TWO MODES — what IS and IS NOT enforced, stated precisely:
#
# DEFAULT mode (@PER_SESSION_UID@ = "0", the compose default):
#   - The browser child runs as the SHARED dedicated uid 1001 (egid 1001).
#   - The profile dir grant is GROUP-SCOPED, not world-scoped: the wrapper
#     chgrps the supervisor-owned profile tree to gid 1001 and chmods
#     g+rwX,o-rwx, so NO world bits are granted (the old `chmod -R o+rwX`
#     approach is gone). The browser reaches its profile via its egid.
#   - NOT enforced: sibling-session isolation. All browser children share
#     uid 1001, and POSIX owner-bit precedence plus same-uid /proc/<pid>/fd,
#     ptrace and process_vm_readv access mean no directory mode can isolate
#     two same-uid processes from each other. Per-session GROUPS alone would
#     not change this (owner bits apply to every process with the owner uid,
#     regardless of group) — which is why the real fix is per-session UIDs.
#
# PER-SESSION-UID mode (@PER_SESSION_UID@ = "1", opt-in via
# NAVIGATOR_BROWSER_PER_SESSION_UID=1 / MUZZLE_NAVIGATOR_PER_SESSION_UID=1):
#   - The wrapper derives a unique uid+gid per session from the profile dir
#     path (cksum hash into the 20000..1019999 pool, avoiding all system
#     uids), chgrps the profile tree to that gid, chmods g+rwX,o-rwx, and
#     drops the child to that uid/gid. Browser-created files are then owned
#     by the SESSION uid (Firefox umask 077 => 0600/0700), so a sibling
#     session (different uid, different gid, other=0) is denied at the
#     top-level dir gate, by owner-bit mismatch, and by the kernel's
#     same-uid checks on /proc/<pid>/fd and ptrace. This IS real sibling
#     isolation, modulo the documented residuals below.
#   - Residuals, honestly stated:
#     - uid-pool collisions: two concurrent sessions whose profile paths
#       hash to the same pool id share a uid (probability ~1e-6 per pair;
#       the derivation is deterministic, so a colliding pair collides
#       consistently). The pool is 1,000,000 ids.
#     - The mode is OPT-IN and was not e2e-validated against the pinned
#       camoucat/Firefox build in the 0.10.9 batch environment (no Docker
#       available): Firefox running as a uid with no /etc/passwd entry and
#       the browser-home writes are the known unknowns. The entrypoint opens
#       the browser home (/home/browser, mode 1777 sticky) in this mode so
#       dynamic session uids can write their HOME state; validate with the
#       browser e2e suite before enabling in production.
#     - X11: Xvfb still runs with -ac (access control disabled) — that flag
#       is hardcoded in the upstream camoucore virtdisplay.js xvfbArgs and
#       cannot be removed without patching the pinned dependency. Any local
#       process (any session uid) can therefore connect to any session's X
#       display socket in /tmp/.X11-unix. Mitigations that DO hold: Xvfb
#       runs -nolisten tcp (unix socket only, loopback-only container), one
#       display per session, and the entrypoint's OUTPUT default-drop.
#       xauth-based isolation is moot while -ac is compiled in.
#
# Both modes fail CLOSED: if the top-level profile dir grant cannot be set
# up, the launcher refuses to start (exit 1) rather than falling back to
# world bits. The recursive grant below the top dir is best-effort on
# purpose: any file it cannot chgrp/chmod is owned by a previous browser uid
# (Firefox umask 077 => already 0600/0700, never world-accessible), and in
# per-session-uid mode the derivation is deterministic per path, so a
# re-launch on the same dir reaches those files via owner bits with the
# same uid.
set -e

per_session_uid="@PER_SESSION_UID@"

profile_dir=
prev=
for arg in "$@"; do
  if [ "$prev" = "-profile" ]; then
    profile_dir=$arg
  fi
  prev=$arg
done

# The drop target: shared uid 1001 by default, the derived per-session id in
# opt-in mode. Derived from the profile dir path when one is present; the
# no-profile case (e.g. a --version probe) keeps the shared uid in both
# modes — it holds no session state.
drop_uid=1001
drop_gid=1001
if [ "$per_session_uid" = "1" ] && [ -n "$profile_dir" ]; then
  crc=$(printf '%s' "$profile_dir" | cksum | cut -d' ' -f1)
  drop_uid=$((20000 + crc % 1000000))
  drop_gid=$drop_uid
fi

# Group-scoped profile dir grant (replaces the old world-bits chmod). Only
# attempted when this script's uid OWNS the dir (the supervisor created it);
# a dir owned by someone else is left to the kernel's own access checks.
if [ -n "$profile_dir" ] && [ -d "$profile_dir" ] && [ -O "$profile_dir" ]; then
  if ! setpriv --groups="$drop_gid" chgrp "$drop_gid" "$profile_dir" \
    || ! chmod g+rwX,o-rwx "$profile_dir"; then
    echo "browser-launcher: REFUSING to start: cannot set up group-scoped access on the profile dir" >&2
    exit 1
  fi
  # Recursive grant, best-effort (see the header: anything not owned by this
  # uid is already browser-private via umask 077).
  setpriv --groups="$drop_gid" chgrp -R "$drop_gid" "$profile_dir" 2>/dev/null || true
  chmod -R g+rwX,o-rwx "$profile_dir" 2>/dev/null || true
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
# are 0700 owned by the browser uid (the shared 1001 in default mode, the
# derived session uid in per-session-uid mode). Playwright's cleanup runs in
# the SUPERVISOR process (uid 1000), which is why the supervisor keeps
# ambient CAP_DAC_OVERRIDE (see docker-entrypoint.sh): it can then remove the
# browser-uid-owned profile tree at close. This wrapper still clears all
# capabilities before the browser exec, so the browser itself keeps none.

exec setpriv \
  --reuid="$drop_uid" \
  --regid="$drop_gid" \
  --clear-groups \
  --no-new-privs \
  --inh-caps=-all \
  --ambient-caps=-all \
  "@REAL_BIN@" "$@"
