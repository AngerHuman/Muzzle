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
# match. The listeners bind IPv4 (0.0.0.0) only, so ip6tables gets NO
# source-port rules at all: any IPv6 outbound TCP is dropped by the
# default policy.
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
    # dependency — proven in the egress spike's compose demo.
    "$1" -A OUTPUT -p tcp --sport "$CONTROL_PORT" ! --syn -j ACCEPT
    "$1" -A OUTPUT -p tcp --sport "$INGRESS_PORT" ! --syn -j ACCEPT
  fi
  # IPv6: the listeners bind 0.0.0.0 (IPv4) only, so there are NO
  # source-port reply rules on ip6tables — every outbound IPv6 TCP packet
  # (including a SYN from an attacker-bound [::]:9300/[::]:9444) dies on
  # the default-drop policy.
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
    for rule in \
      "-o lo -j ACCEPT" \
      "-p tcp --sport $CONTROL_PORT ! --syn -j ACCEPT" \
      "-p tcp --sport $INGRESS_PORT ! --syn -j ACCEPT" \
      "-p udp -j REJECT"; do
      if ! "$1" -C OUTPUT $rule 2>/dev/null; then
        echo "FATAL: $1 rule could not be verified: $rule" >&2
        exit 1
      fi
    done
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
