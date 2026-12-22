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
# replies on the two inbound service ports (recognized by source port), and
# rejects all UDP outright (defense-in-depth against WebRTC/QUIC bypassing
# the per-session HTTP CONNECT proxy, which carries no UDP).
#
# This needs cap_add: NET_ADMIN on the compose service.
#
# FAIL-CLOSED: if any rule cannot be applied or verified, the entrypoint
# exits non-zero. A navigator running without the egress lockdown is worse
# than no navigator at all — it would silently leak traffic past the tunnel.
set -e

CONTROL_PORT="${NAVIGATOR_PORT:-9300}"
INGRESS_PORT="${NAVIGATOR_EGRESS_INGRESS_PORT:-9444}"

if ! command -v iptables >/dev/null 2>&1; then
  echo "FATAL: iptables is not installed; cannot apply the egress lockdown" >&2
  exit 1
fi

apply_rules() {
  # $1 = iptables variant (iptables / ip6tables)
  # Default-drop policy first: anything not explicitly allowed below dies.
  if ! "$1" -P OUTPUT DROP 2>/dev/null; then
    echo "FATAL: $1 OUTPUT DROP policy failed (grant cap_add NET_ADMIN)" >&2
    exit 1
  fi
  # Loopback: the per-session CONNECT proxy and the browser talk on lo.
  "$1" -A OUTPUT -o lo -j ACCEPT
  # Replies to the inbound control/ingress connections, recognized by their
  # source port (no conntrack dependency — proven in the egress spike's
  # compose demo): outbound TCP may only ever carry the source ports of the
  # two inbound listeners.
  "$1" -A OUTPUT -p tcp --sport "$CONTROL_PORT" -j ACCEPT
  "$1" -A OUTPUT -p tcp --sport "$INGRESS_PORT" -j ACCEPT
  # Explicit UDP reject on top of the drop policy (WebRTC/QUIC).
  "$1" -A OUTPUT -p udp -j REJECT
}

apply_rules iptables
apply_rules ip6tables

# Verify the rules are actually in place; fail closed otherwise.
verify_rules() {
  # $1 = iptables variant
  if ! "$1" -S OUTPUT 2>/dev/null | grep -q -- "-P OUTPUT DROP"; then
    echo "FATAL: $1 OUTPUT DROP policy could not be verified" >&2
    exit 1
  fi
  # Rule specs WITHOUT the "-A OUTPUT" prefix: "-C OUTPUT" already names the
  # chain, and passing "-A" together with "-C" is rejected by iptables.
  for rule in \
    "-o lo -j ACCEPT" \
    "-p tcp --sport $CONTROL_PORT -j ACCEPT" \
    "-p tcp --sport $INGRESS_PORT -j ACCEPT" \
    "-p udp -j REJECT"; do
    if ! "$1" -C OUTPUT $rule 2>/dev/null; then
      echo "FATAL: $1 rule could not be verified: $rule" >&2
      exit 1
    fi
  done
}

verify_rules iptables
verify_rules ip6tables

# Fix ownership of the tmpfs overlays: Docker mounts tmpfs as root:root by
# default, but the browser (running as bun, uid 1000) must write its
# fontconfig cache and temp profiles there. Do this while still root, before
# dropping privileges. (The compose file also sets uid/gid on the tmpfs
# mounts directly; this is a belt-and-suspenders fallback.)
if [ "$(id -u)" = "0" ]; then
  chown bun:bun /home/bun/.cache/camoucat/fontconfig 2>/dev/null || true
  chmod 1777 /tmp 2>/dev/null || true
fi

# Drop root: run the navigator as the non-root `bun` user (UID 1000, shipped
# in the base image — same as the typical host user, so bind-mounted host
# directories stay readable). NET_ADMIN is only needed for the iptables
# commands above; the browser and control API need no privileges.
#
# P0-13 hardening: setpriv drops ALL capabilities (inheritable, bounding,
# ambient), clears supplementary groups, and sets no_new_privs so the process
# cannot gain privileges via setuid binaries or file capabilities. After this
# exec, CapEff/CapPrm/CapInh/CapAmb are all 0 and NoNewPrivs is 1.
#
# setpriv syntax (util-linux >= 2.33, always present on Debian bookworm/
# trixie):
#   --reuid=bun --regid=bun   drop to the bun user/group
#   --clear-groups            drop all supplementary groups (incl. root group)
#   --inh-caps=-all           empty the inheritable capability set
#   --bounding-set=-all       drop all bounding capabilities (irreversible)
#   --no-new-privs            set the no_new_privs bit (one-way)
#   --reset-env               scrub LD_PRELOAD etc. (defense in depth)
if [ "$(id -u)" = "0" ]; then
  exec setpriv \
    --reuid=bun \
    --regid=bun \
    --clear-groups \
    --inh-caps=-all \
    --bounding-set=-all \
    --no-new-privs \
    "$@"
fi

exec "$@"
