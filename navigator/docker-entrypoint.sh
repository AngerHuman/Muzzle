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

# Fix ownership of the fontconfig tmpfs overlay: Docker mounts tmpfs as
# root:root mode 755, but the browser (running as bun) must write its
# fontconfig cache there. Do this while still root, before dropping privileges.
if [ "$(id -u)" = "0" ] && [ -d /home/bun/.cache/camoucat/fontconfig ]; then
  chown bun:bun /home/bun/.cache/camoucat/fontconfig 2>/dev/null || true
fi

# Drop root: run the navigator as the non-root `bun` user (UID 1000, shipped
# in the base image — same as the typical host user, so bind-mounted host
# directories stay readable). NET_ADMIN is only needed for the iptables
# commands above; the browser and control API need no privileges. setpriv
# (from util-linux, always present on Debian) drops uid/gid, capabilities and
# supplementary groups (including the container's initial root group) before
# exec.
if [ "$(id -u)" = "0" ]; then
  exec setpriv --reuid=bun --regid=bun --clear-groups "$@"
fi

exec "$@"
