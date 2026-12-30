#!/bin/sh
# Navigator entrypoint.
#
# Egress lockdown (fail-closed). The navigator's ONLY network paths are:
#   - INBOUND control API :9300 (Hub, navigator_net) and
#   - INBOUND egress ingress :9444 (exclave hosts; the exclave dials OUT to
#     the navigator, one TLS connection per browser stream).
# The navigator itself must NEVER initiate an outbound connection: the
# browser's traffic leaves through the exclave, not from this host. The
# OUTPUT chain therefore default-drops everything except loopback and
# replies on the two inbound service ports, and rejects all UDP outright
# (defense-in-depth against WebRTC/QUIC bypassing the per-session HTTP
# CONNECT proxy, which carries no UDP).
#
# Reply rules are SYN-guarded (`! --syn`): iptables' `--syn` matches only a
# bare SYN (SYN set, ACK/RST/FIN unset), so `! --syn` accepts the SYN-ACK
# and every later packet of an INBOUND connection while dropping an
# outbound SYN — a compromised browser can no longer bind [::]:9300 /
# 0.0.0.0:9444 and initiate direct TCP egress through the source-port
# match. The listeners bind IPv4 only, so ip6tables gets NO source-port
# rules at all: any IPv6 outbound TCP is dropped by the default policy.
#
# Control-channel isolation: the control API binds ONLY to
# NAVIGATOR_CONTROL_HOST (compose pins the navigator_net static address;
# default loopback), so egress_net peers have no listener to reach. When
# NAVIGATOR_CONTROL_SOURCE_CIDR is set (compose: the navigator_net subnet),
# the control port is additionally firewalled on INPUT (only that CIDR may
# connect) and its OUTPUT reply rule is destination-scoped to the same CIDR.
#
# Browser/supervisor isolation: before dropping root this script
#   - copies the TLS key/cert material into a root:bun 0640 tmpfs dir and
#     re-points the env at the copies, so the browser uid cannot read them;
#   - prepares /opt/browser-runtime with the camoucat-bin WRAPPER that
#     setpriv-drops the browser child (shared uid 1001 by default; a
#     derived per-session uid in the opt-in NAVIGATOR_BROWSER_PER_SESSION_UID=1
#     mode, 0.10.9 T31) with all capabilities cleared — the supervisor keeps
#     only ambient CAP_SETUID/CAP_SETGID so the wrapper can perform the drop
#     (NoNewPrivs is set, so the browser can never regain privileges via
#     setuid binaries or file capabilities).
#
# This needs the compose cap_add set (NET_ADMIN for the lockdown, DAC_OVERRIDE
# to read operator-mounted 0600 TLS keys, CHOWN for tmpfs ownership, SETUID/
# SETGID for the drop) on top of cap_drop: ALL — every one of them is dropped
# before the supervisor starts (see the setpriv block below).
#
# FAIL-CLOSED: if any rule cannot be applied or verified, the entrypoint
# exits non-zero. A navigator running without the egress lockdown is worse
# than no navigator at all — it would silently leak traffic past the tunnel.
set -e

CONTROL_PORT="${NAVIGATOR_PORT:-9300}"
INGRESS_PORT="${NAVIGATOR_EGRESS_INGRESS_PORT:-9444}"
CONTROL_CIDR="${NAVIGATOR_CONTROL_SOURCE_CIDR:-}"
SECURE_TLS_DIR=/run/navigator-tls-secure
BROWSER_RUNTIME_DIR=/opt/browser-runtime
BROWSER_HOME=/home/browser

if ! command -v iptables >/dev/null 2>&1; then
  echo "FATAL: iptables is not installed; cannot apply the egress lockdown" >&2
  exit 1
fi

# apply_rules <iptables|ip6tables> <ipv4|ipv6>
# Default-drop policy first: anything not explicitly allowed below dies.
apply_rules() {
  if ! "$1" -P OUTPUT DROP 2>/dev/null; then
    echo "FATAL: $1 OUTPUT DROP policy failed (grant cap_add NET_ADMIN)" >&2
    exit 1
  fi
  # Loopback: the per-session CONNECT proxy and the browser talk on lo.
  "$1" -A OUTPUT -o lo -j ACCEPT
  if [ "$2" = "ipv4" ]; then
    # Replies to the inbound control/ingress connections, recognized by
    # their source port AND guarded with ! --syn so only packets of an
    # already-initiated INBOUND connection match (the SYN-ACK and everything
    # after it carry ACK; a fresh outbound SYN does not). No conntrack
    # dependency.
    # When CONTROL_CIDR is set, control replies are additionally
    # destination-scoped to the control network.
    if [ -n "$CONTROL_CIDR" ]; then
      "$1" -A OUTPUT -p tcp --sport "$CONTROL_PORT" ! --syn -d "$CONTROL_CIDR" -j ACCEPT
    else
      "$1" -A OUTPUT -p tcp --sport "$CONTROL_PORT" ! --syn -j ACCEPT
    fi
    "$1" -A OUTPUT -p tcp --sport "$INGRESS_PORT" ! --syn -j ACCEPT
    # INPUT scoping for the control port — only the control network may
    # open connections to it (the bind address already limits exposure;
    # this is defense in depth). The ingress port stays reachable from
    # anywhere: exclave hosts live outside compose.
    # Local delivery never reaches the control port: a process inside the
    # container — including the browser uid (1001) — cannot hairpin to the
    # control API via the container's own address (local routes traverse
    # lo). Hub traffic arrives on the navigator_net interface, not lo.
    "$1" -A INPUT -i lo -p tcp --dport "$CONTROL_PORT" -j DROP
    if [ -n "$CONTROL_CIDR" ]; then
      "$1" -A INPUT -p tcp --dport "$CONTROL_PORT" -s "$CONTROL_CIDR" -j ACCEPT
      "$1" -A INPUT -p tcp --dport "$CONTROL_PORT" -j DROP
    fi
  fi
  # IPv6: the listeners bind IPv4 only, so there are NO source-port reply
  # rules on ip6tables — every outbound IPv6 TCP packet (including a SYN
  # from an attacker-bound [::]:9300/[::]:9444) dies on the default-drop
  # policy.
  # Explicit UDP reject on top of the drop policy (WebRTC/QUIC).
  "$1" -A OUTPUT -p udp -j REJECT
}

apply_rules iptables ipv4
apply_rules ip6tables ipv6

# Verify the rules are actually in place; fail closed otherwise.
# verify_rules <iptables|ip6tables> <ipv4|ipv6>
verify_rules() {
  if ! "$1" -S OUTPUT 2>/dev/null | grep -q -- "-P OUTPUT DROP"; then
    echo "FATAL: $1 OUTPUT DROP policy could not be verified" >&2
    exit 1
  fi
  # Rule specs WITHOUT the "-A OUTPUT" prefix: "-C OUTPUT" already names the
  # chain, and passing "-A" together with "-C" is rejected by iptables.
  if [ "$2" = "ipv4" ]; then
    if [ -n "$CONTROL_CIDR" ]; then
      CONTROL_REPLY_RULE="-p tcp --sport $CONTROL_PORT ! --syn -d $CONTROL_CIDR -j ACCEPT"
    else
      CONTROL_REPLY_RULE="-p tcp --sport $CONTROL_PORT ! --syn -j ACCEPT"
    fi
    for rule in \
      "-o lo -j ACCEPT" \
      "$CONTROL_REPLY_RULE" \
      "-p tcp --sport $INGRESS_PORT ! --syn -j ACCEPT" \
      "-p udp -j REJECT"; do
      if ! "$1" -C OUTPUT $rule 2>/dev/null; then
        echo "FATAL: $1 rule could not be verified: $rule" >&2
        exit 1
      fi
    done
    if ! "$1" -C INPUT -i lo -p tcp --dport "$CONTROL_PORT" -j DROP 2>/dev/null; then
      echo "FATAL: $1 INPUT lo drop for the control port could not be verified" >&2
      exit 1
    fi
    if [ -n "$CONTROL_CIDR" ]; then
      for rule in \
        "-p tcp --dport $CONTROL_PORT -s $CONTROL_CIDR -j ACCEPT" \
        "-p tcp --dport $CONTROL_PORT -j DROP"; do
        if ! "$1" -C INPUT $rule 2>/dev/null; then
          echo "FATAL: $1 INPUT rule could not be verified: $rule" >&2
          exit 1
        fi
      done
    fi
  else
    for rule in \
      "-o lo -j ACCEPT" \
      "-p udp -j REJECT"; do
      if ! "$1" -C OUTPUT $rule 2>/dev/null; then
        echo "FATAL: $1 rule could not be verified: $rule" >&2
        exit 1
      fi
    done
    # Fail-closed negative check: ip6tables must carry NO source-port based
    # rules at all (the listeners are IPv4-only; any sport match would
    # re-open the IPv6 egress bypass).
    if "$1" -S OUTPUT 2>/dev/null | grep -q -- "--sport"; then
      echo "FATAL: $1 OUTPUT must not contain source-port rules (IPv6 egress bypass)" >&2
      exit 1
    fi
  fi
}

verify_rules iptables ipv4
verify_rules ip6tables ipv6

# --- TLS material readable only by the supervisor ---------------------------
# Copy the configured key/cert files into a root-owned tmpfs with root:bun
# 0640 (key) / 0644 (cert) permissions and re-point the env at the copies.
# The browser child runs as the dedicated browser uid (1001), which is not in
# the bun group — it can no longer read the key material even when the
# operator's host-mounted files are world-readable. Fail closed when a
# configured file is missing or unreadable.
secure_tls_copy() {
  # $1 = env var name, $2 = target file name, $3 = mode
  eval "src=\${$1:-}"
  if [ -z "$src" ]; then
    return 0
  fi
  if [ ! -r "$src" ]; then
    echo "FATAL: $1 is set but '$src' is not readable" >&2
    exit 1
  fi
  # Private-key copies (0640) fail closed on a world-readable SOURCE: the
  # original bind-mount path stays in place next to the secure copy, so if
  # the browser uid (1001) can read the source, the copy isolates nothing.
  # Certs (0644) are public material and stay allowed.
  if [ "$3" = "0640" ]; then
    if setpriv --reuid=1001 --regid=1001 --clear-groups test -r "$src" 2>/dev/null; then
      echo "FATAL: $1 source '$src' is readable by the browser uid (1001); fix the bind-mount permissions — the secure copy would not isolate the key" >&2
      exit 1
    fi
  fi
  cp "$src" "$SECURE_TLS_DIR/$2"
  chown root:bun "$SECURE_TLS_DIR/$2"
  chmod "$3" "$SECURE_TLS_DIR/$2"
  eval "export $1=\"$SECURE_TLS_DIR/$2\""
}

if [ "$(id -u)" = "0" ]; then
  mkdir -p "$SECURE_TLS_DIR"
  chmod 0755 "$SECURE_TLS_DIR"
  secure_tls_copy NAVIGATOR_TLS_KEY control.key 0640
  secure_tls_copy NAVIGATOR_TLS_CERT control.crt 0644
  secure_tls_copy NAVIGATOR_EGRESS_TLS_KEY egress.key 0640
  secure_tls_copy NAVIGATOR_EGRESS_TLS_CERT egress.crt 0644
fi

# --- Browser runtime dir (uid-split wrapper) --------------------------------
# The Camoucat launcher reads fonts/ and version.json BESIDE the executable,
# so the wrapper lives in a prepared dir that symlinks those from the real
# build. The wrapper itself setpriv-drops the child before exec'ing the real
# binary (path baked in below). Fail closed when the pre-provisioned browser
# cache is missing.
#
# 0.10.9 (T31) wrapper modes: the wrapper's profile-dir grant is GROUP-SCOPED
# (chgrp to the drop gid + g+rwX,o-rwx) — the old world-bits `chmod -R o+rwX`
# is gone in both modes. DEFAULT mode keeps the shared browser uid 1001 (no
# sibling isolation — same-uid processes cannot be isolated by POSIX modes;
# see the wrapper's header comment). PER-SESSION-UID mode (opt-in,
# NAVIGATOR_BROWSER_PER_SESSION_UID=1) derives a unique uid+gid per session
# from the profile dir path and drops the child to it — real sibling
# isolation, with the residuals documented in navigator/browser-launcher.sh
# (uid-pool collisions; not e2e-validated against the pinned build in the
# 0.10.9 batch environment — validate with the browser e2e suite before
# enabling). The knob is baked into the wrapper here, exactly like
# @REAL_BIN@, because the wrapper's child env is the scrubbed allowlist and
# cannot carry a NAVIGATOR_* var (the wrapper refuses those).
if [ "$(id -u)" = "0" ]; then
  per_session_uid="${NAVIGATOR_BROWSER_PER_SESSION_UID:-0}"
  case "$per_session_uid" in
    ""|0|1) ;;
    *)
      echo "FATAL: NAVIGATOR_BROWSER_PER_SESSION_UID must be 0 or 1 (fail-closed on a junk security knob)" >&2
      exit 1
      ;;
  esac
  real_bin=$(find /home/bun/.cache/camoucat/browsers -type f -name camoucat-bin 2>/dev/null | head -n 1)
  if [ -z "$real_bin" ]; then
    echo "FATAL: no camoucat-bin found in the browser cache (mount CAMOUCAT_CACHE_DIR)" >&2
    exit 1
  fi
  real_dir=$(dirname "$real_bin")
  # Phase 1 persistent profiles: stamp saved profiles with the browser
  # version so a browser upgrade makes old profiles profile_unrestorable
  # instead of silently restoring an incompatible profile. Sourced from the
  # build's version.json ({"version":"159.0","build":"beta.48",...} becomes
  # "159.0-beta.48"). When unreadable, the navigator skips the version check
  # (local development) — availability risk, not a security one.
  if [ -r "$real_dir/version.json" ]; then
    v=$(sed -n 's/.*"version":"\([^"]*\)".*/\1/p' "$real_dir/version.json" | head -n 1)
    b=$(sed -n 's/.*"build":"\([^"]*\)".*/\1/p' "$real_dir/version.json" | head -n 1)
    if [ -n "$v" ]; then
      export NAVIGATOR_BROWSER_VERSION="$v${b:+-$b}"
    fi
  fi
  # NOTE: /home/bun is chmod 0711 in the IMAGE (Dockerfile) so the browser
  # uid (1001) can traverse it to exec the real binary and read sibling
  # files — the compose rootfs is read-only, so this cannot be fixed here.
  mkdir -p "$BROWSER_RUNTIME_DIR"
  sed -e "s|@REAL_BIN@|$real_bin|g" \
      -e "s|@PER_SESSION_UID@|$per_session_uid|g" \
      /app/navigator/browser-launcher.sh \
    > "$BROWSER_RUNTIME_DIR/camoucat-bin"
  chmod 0755 "$BROWSER_RUNTIME_DIR/camoucat-bin"
  # The launcher and Firefox read files BESIDE the executable (addons/,
  # application.ini, defaults/, fonts/, version.json, shared libraries) —
  # symlink every build-dir entry except the binary itself (the wrapper takes
  # that name) so the runtime dir mirrors the real build directory.
  for entry in "$real_dir"/*; do
    name=$(basename "$entry")
    if [ "$name" != "camoucat-bin" ]; then
      ln -sfn "$entry" "$BROWSER_RUNTIME_DIR/$name"
    fi
  done
  # The launcher (running as the supervisor uid) must not have to create the
  # browser profile dir inside the browser home: pre-create it owned by the
  # browser uid so the cross-uid launch works.
  mkdir -p "$BROWSER_HOME/.camoucat"
  chown -R 1001:1001 "$BROWSER_HOME"
  # 0.10.9 (T31) per-session-uid mode: the browser child runs as a DYNAMIC
  # session uid (derived per profile dir, no /etc/passwd entry), so the
  # fixed 1001-owned home would not be writable. Open the home the same way
  # the per-session downloads dir is opened (mode 1777 sticky, mirroring
  # createDownloadsDir in navigator/src/sessions.ts): any session uid can
  # create its own entries, the sticky bit stops cross-session
  # delete/rename, and Firefox's umask 077 keeps what each session creates
  # private (0600/0700). This widens the browser home to world-writable —
  # acceptable there because it holds only per-session tmpfs state, never
  # supervisor material — and is exactly why the mode is opt-in pending
  # e2e validation.
  if [ "$per_session_uid" = "1" ]; then
    chmod 1777 "$BROWSER_HOME"
    chmod -R a+rwX "$BROWSER_HOME/.camoucat" 2>/dev/null || true
  fi
  # Point the navigator at the wrapper and the browser home.
  export NAVIGATOR_BROWSER_EXECUTABLE_PATH="$BROWSER_RUNTIME_DIR/camoucat-bin"
  export NAVIGATOR_BROWSER_HOME="$BROWSER_HOME"
fi

# Fix ownership of the tmpfs overlays: Docker mounts tmpfs as root:root by
# default, but the browser (running as bun, uid 1000) must write its
# fontconfig cache and temp profiles there. Do this while still root, before
# dropping privileges. (The compose file also sets uid/gid on the tmpfs
# mounts directly; this is a belt-and-suspenders fallback.)
#
# /tmp/.X11-unix: the per-session Xvfb (headless: "virtual", started by the
# Camoucat launcher inside the supervisor process as uid 1000) creates its
# display socket here; the browser child (uid 1001) must traverse the dir
# and connect to the socket. Pre-create it with the standard X11 permissions
# (1777, sticky) so the mode does not depend on the supervisor's umask —
# Xvfb self-creates the dir as a fallback if this step is skipped.
if [ "$(id -u)" = "0" ]; then
  chown bun:bun /home/bun/.cache/camoucat/fontconfig 2>/dev/null || true
  chmod 1777 /tmp 2>/dev/null || true
  mkdir -p /tmp/.X11-unix 2>/dev/null && chmod 1777 /tmp/.X11-unix 2>/dev/null || true
fi

# --- Persistent profile volume (Phase 1) -------------------------------------
# Prepare the dedicated profile volume while still root: chown it to the
# supervisor uid (bun, 1000). The supervisor's ProfileStore then enforces the
# 0711 traverse-only mode itself as the directory owner (self-healing on
# every start), so this block deliberately does NOT chmod: the entrypoint
# root phase runs with cap_drop: ALL and no CAP_FOWNER, and chmod on a path
# that is already bun-owned (a fresh named volume inherits the image
# mountpoint's bun ownership) fails with EPERM — chmod must never be
# attempted after a chown here. chown -R does not traverse symlinks (GNU
# default -P), so a planted link inside the volume is never followed. Skipped
# entirely when NAVIGATOR_PROFILES_DIR is unset (profile opens then fail
# closed with profile_storage_disabled; ephemeral sessions are unaffected).
# Best-effort on purpose: the supervisor re-validates ownership/mode at store
# init and fails closed to profile_storage_disabled, so a volume permission
# oddity must never take down ephemeral browser sessions.
if [ "$(id -u)" = "0" ] && [ -n "${NAVIGATOR_PROFILES_DIR:-}" ]; then
  if ! mkdir -p "$NAVIGATOR_PROFILES_DIR/.staging" \
    || ! chown -R bun:bun "$NAVIGATOR_PROFILES_DIR"; then
    echo "WARNING: profile volume prep failed for $NAVIGATOR_PROFILES_DIR; persistent profiles will be disabled (fail-closed)" >&2
  fi
fi

# PID 1 reaping (round-2 finding): bun as PID 1 does not reap orphaned
# Firefox grandchildren reparented to it, so defunct (Z) processes
# accumulated across sessions until the cgroup pids_limit was exhausted and
# session opens began failing with 500. Wrap the supervisor in tini (installed
# in the image) when available: tini reaps adopted orphans and forwards
# signals to the child. compose also sets init: true (docker-init as PID 1) —
# either layer alone reaps; together they cover compose and plain
# docker run deployments. Missing tini is an availability risk, not a
# security one, so it warns instead of failing closed.
if command -v tini >/dev/null 2>&1; then
  set -- tini -- "$@"
else
  echo "WARNING: tini not found; orphaned browser processes may accumulate as zombies" >&2
fi

# Drop root: run the navigator supervisor as the non-root `bun` user (UID
# 1000, shipped in the base image — same as the typical host user, so
# bind-mounted host directories stay readable).
#
# The supervisor keeps ONLY ambient CAP_SETUID/CAP_SETGID/CAP_DAC_OVERRIDE
# (inherits nothing else: the exec'd bun binary carries no file capabilities,
# so its permitted set is exactly the ambient set). SETUID/SETGID let the
# browser wrapper setpriv-drop the browser child (uid 1001 by default, or the
# derived per-session uid in the opt-in per-session mode) and let the wrapper
# chgrp the profile tree to the drop gid (owner + group-membership chgrp via
# a setpriv --groups helper — no CAP_CHOWN needed). DAC_OVERRIDE
# lets the supervisor's Playwright driver delete the browser profile dir at
# close: Firefox force-sets umask 077, so the profile subdirs it creates are
# 0700 owned by the browser uid and a cap-less supervisor could not remove
# them (leftover profiles hold session cookies — cross-session contamination
# within one exclave). The wrapper clears inheritable+ambient before exec'ing
# the real browser binary, so the browser itself still runs with
# CapEff/CapPrm/CapInh/CapAmb all 0 (verified). NoNewPrivs is set, so neither
# process can gain privileges via setuid binaries or file capabilities (this
# also makes a bounding-set drop redundant — it would need CAP_SETPCAP, which
# we deliberately do not grant). Residual risk — a compromised SUPERVISOR can
# setuid and bypass file perms (e.g. read browser profile files) — is accepted
# and documented: the supervisor already sees all page content through the
# control ops (snapshot/screenshot/fill_secret); its attack surface is the
# token-authenticated control API on an isolated network, not the browser.
#
# setpriv syntax (util-linux >= 2.33, always present on Debian bookworm/
# trixie):
#   --reuid=bun --regid=bun   drop to the bun user/group (needs CAP_SETUID/
#                             CAP_SETGID, granted to the entrypoint root phase)
#   --clear-groups            drop all supplementary groups (incl. root group)
#   --inh-caps=+setuid,+setgid,+dac_override   keep only these inheritable
#   --ambient-caps=+setuid,+setgid,+dac_override  raise them ambient so they
#                             survive the exec into the navigator process and
#                             reach the browser wrapper (which clears them
#                             before the browser exec)
#   --no-new-privs            set the no_new_privs bit (one-way)
if [ "$(id -u)" = "0" ]; then
  exec setpriv \
    --reuid=bun \
    --regid=bun \
    --clear-groups \
    --inh-caps=+setuid,+setgid,+dac_override \
    --ambient-caps=+setuid,+setgid,+dac_override \
    --no-new-privs \
    "$@"
fi

exec "$@"
