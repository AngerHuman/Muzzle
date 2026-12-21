#!/bin/sh
# Browser worker entrypoint.
#
# Defense-in-depth against WebRTC/QUIC bypassing the per-session HTTP CONNECT
# proxy: an HTTP proxy carries no UDP, so block ALL UDP egress at the network
# level (complements the browser-level block_webrtc: true launch option).
# This needs cap_add: NET_ADMIN on the compose service. The block is verified
# after applying: a worker that starts without the UDP block says so loudly
# instead of silently running unprotected.
set -e

if ! command -v iptables >/dev/null 2>&1; then
  echo "WARNING: iptables is not installed; UDP egress is NOT blocked" >&2
else
  iptables -A OUTPUT -p udp -j REJECT 2>/dev/null || \
    echo "WARNING: iptables UDP egress block failed (grant cap_add NET_ADMIN)" >&2
  ip6tables -A OUTPUT -p udp -j REJECT 2>/dev/null || \
    echo "WARNING: ip6tables UDP egress block failed (grant cap_add NET_ADMIN)" >&2
  # Verify the rule is actually in place; fail loudly otherwise.
  if ! iptables -C OUTPUT -p udp -j REJECT 2>/dev/null; then
    echo "WARNING: UDP egress block could not be verified" >&2
  fi
fi

exec "$@"
