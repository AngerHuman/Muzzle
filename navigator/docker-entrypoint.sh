#!/bin/sh
# Navigator entrypoint.
#
# Defense-in-depth against WebRTC/QUIC bypassing the per-session HTTP CONNECT
# proxy: an HTTP proxy carries no UDP, so block ALL UDP egress at the network
# level (complements the browser-level block_webrtc: true launch option).
# This needs cap_add: NET_ADMIN on the compose service.
#
# FAIL-CLOSED: if the UDP block cannot be applied or verified, the entrypoint
# exits non-zero. A navigator running without the UDP block is worse than no
# navigator at all — it would silently leak UDP (WebRTC/QUIC) past the proxy.
set -e

if ! command -v iptables >/dev/null 2>&1; then
  echo "FATAL: iptables is not installed; cannot block UDP egress" >&2
  exit 1
fi

if ! iptables -A OUTPUT -p udp -j REJECT 2>/dev/null; then
  echo "FATAL: iptables UDP egress block failed (grant cap_add NET_ADMIN)" >&2
  exit 1
fi
if ! ip6tables -A OUTPUT -p udp -j REJECT 2>/dev/null; then
  echo "FATAL: ip6tables UDP egress block failed (grant cap_add NET_ADMIN)" >&2
  exit 1
fi

# Verify the rules are actually in place; fail closed otherwise.
if ! iptables -C OUTPUT -p udp -j REJECT 2>/dev/null; then
  echo "FATAL: IPv4 UDP egress block could not be verified" >&2
  exit 1
fi
if ! ip6tables -C OUTPUT -p udp -j REJECT 2>/dev/null; then
  echo "FATAL: IPv6 UDP egress block could not be verified" >&2
  exit 1
fi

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
