# ADR: Navigator egress transport — per-stream TLS + READY pool

Ticket `bafyreicqrp6tnzmgo5danex6vmjb5f6grezoq4ahphk6qdunayf7p7ft54` — branch
`navigator`. Status: **adopted and implemented** (this change). Full spike
report with raw measurements lives in the `navigator-egress-transport-spike`
worktree (`docs/design/navigator-egress-transport-spike.md` +
`spikes/egress-transport/`); this ADR is the condensed decision record. The
throwaway spike workspace is deliberately **not** shipped in this repo.

## Context

The previous egress variant routed browser traffic
`navigator → Hub per-session CONNECT proxy → Hub EgressGateway mux →
clients/egress-connector → target`, with per-session mTLS channels, a
lease-directory handoff, and a custom mux wire (`packages/egress`, egress-v3).
It was half-PoC: per-stream flow control was punted on, the Hub terminated the
data path, and the connector was a separate deployable. The redesign
deliberately **discards** that variant — no dual legacy/new data path — and
replaces it with a direct, NAT-friendly channel **initiated by the exclave
host** to a dedicated navigator egress ingress (`navigator:9444`; the control
API `:9300` stays private on `navigator_net`).

Fixed requirements (unchanged by the transport choice):

- the Hub remains control plane and sole owner/resolver/injector of secrets
  (`fill_secret`/TOCTOU/field minimization stay Hub → navigator only;
  plaintext secrets never reach the exclave; the agent sees only `{sessionId}`);
- allowlist/443 enforced on **both** sides; the exclave resolves all A/AAAA,
  denies any non-public/special answer, and dials only the validated IP
  (DNS rebinding/SSRF protection);
- `browser.open` is fail-closed (tunnel READY before `{sessionId}`), with
  close/revoke, Hub/navigator restart, and orphan-cleanup semantics;
- no new production runtime dependencies.

## Decision

**Candidate 1 — per-stream TLS + READY pool.** The exclave host dials the
navigator ingress outbound over TLS, one connection per browser stream, plus a
small pool of pre-authenticated idle "READY" connections. Wire:

```
HELLO{v, sessionId, exclaveId, token, grantExpiresAt, hubBootId} → READY | ERR <code>
OPEN{host, port}                                                 → OK | ERR <code>
<raw bytes, native TCP backpressure + half-close>
```

The Hub issues a short-lived grant (session token + expiry + hub boot-id +
ingress host/port/SPKI pin + allowlist) inside the internal `browser.open` op
result; the exclave client's `TcpApi` consumes it, starts the `EgressManager`,
waits for the first READY fail-closed, and returns only `{sessionId}` to the
agent. The per-session CONNECT proxy moves from the Hub **into** the navigator
(loopback-only, per-session random Basic auth passed straight into the
Camoucat launch options).

## Candidates considered (spike measurements, loopback upper bounds)

| dimension                      | 1. per-stream TLS + READY pool | 2. OpenSSH `ssh -R`                                                 | 3. reverse WebSocket                           | 4. reverse HTTP/2 CONNECT     |
| ------------------------------ | ------------------------------ | ------------------------------------------------------------------- | ---------------------------------------------- | ----------------------------- |
| scenario checks                | 20/20                          | 19/20 (+1 expected skip)                                            | 20/20                                          | BLOCKED on Bun 1.4.5          |
| prototype LOC                  | ~700                           | ~960 + sshd config                                                  | ~2000                                          | probe only                    |
| new dependencies               | none                           | none (stock OpenSSH)                                                | hand-rolled WS client needed                   | n/a (Node.js would be needed) |
| per-stream flow control        | native TCP per stream          | SSH channel windows, one TCP conn                                   | app-level caps, shared buffer                  | RFC 9113 (broken in Bun)      |
| HOL / fairness                 | none (separate connections)    | +3.2 ms measured under loss                                         | shared-buffer HOL                              | per-stream (design)           |
| download 32 MiB / upload 8 MiB | 90.3 / 257 MiB/s               | 86.1 / 168 MiB/s                                                    | 37.8 / 206 MiB/s                               | n/a                           |
| outbound connections           | N (pool + streams)             | 1 (most NAT-friendly)                                               | 1                                              | 1                             |
| revoke granularity             | fine (in-process flag)         | coarse (`authorized_keys` rewrite + session-tree kill; orphans)     | fine                                           | fine (design)                 |
| pre-auth attack surface        | TLS + one JSON line            | pre-auth sshd (larger)                                              | wss + custom framing parser                    | h2 stack                      |
| ops burden                     | one bun process per side       | highest (sshd lifecycle, host keys, orphan reaping, penalty tuning) | one bun process, version-sensitive workarounds | n/a                           |

Why candidate 1 wins:

1. **Flow-control correctness**: native TCP backpressure and half-close per
   stream, zero head-of-line blocking — the requirement the old mux stack
   explicitly punted on.
2. **Measured performance**: best throughput, latency parity with the
   finalists.
3. **Smallest code and ops surface**: one bun process per side, fine-grained
   in-process revoke, no sshd lifecycle.
4. **Smaller pre-auth attack surface** on the ingress port.
5. The READY pool gives proven fail-closed open semantics: empty pool →
   CONNECT 502 → `browser.open` cannot return `{sessionId}` early.

Candidate 2 (`ssh -R`) is documented as the fallback if single-connection NAT
friendliness or stock-OpenSSH auditability ever outweighs the above — re-run
the comparison over a real internet path (RTT/loss) before locking pool sizing
for restrictive NATs or high-RTT links. Candidates 3 and 4 are rejected: 3 is
the most custom code of the four with the worst throughput and Bun-version-
sensitive workarounds; 4 is blocked on Bun 1.4.5 with evidence (`node:http2`
on an external `TLSSocket` silently drops payloads and breaks flow control).

## What was deleted (the discarded variant)

- `clients/egress-connector/` — entire package (connector, lease poller, mTLS
  channel client). Replaced by the `EgressManager` + policy dialer in
  `clients/basic/src/egress/`.
- `packages/egress/` — the Hub-gateway↔connector mux wire (frames,
  `MuxChannel`, egress-v3). `hostAllowed`/`isPublicIp` moved to
  `packages/protocol/src/egress-policy.ts` (shared by navigator, exclave and
  Hub).
- Hub side: `server/src/features/browser/gateway.ts` (in-process EgressGateway
  mux + Hub-side CONNECT proxy + mTLS channel listener), the lease-directory
  machinery, and the `MUZZLE_BROWSER_LEASE_DIR` /
  `MUZZLE_BROWSER_CHANNEL_CERTS_DIR` / `..._BIND` / `..._PORT` /
  `MUZZLE_BROWSER_PROXY_*` config. The CONNECT proxy itself is re-homed in the
  navigator, not deleted.
- The old connector cert scheme and per-session mTLS channel certs.

**Kept unchanged**: `packages/tunnel`/`wire`/`protocol` control plane, the
navigator control API `:9300`, fill policy/TOCTOU/field minimization, ops
handler, audit policy, MCP `browser_*` tools and their contracts.

## Consequences

- The target observes the **exclave host's** IP; the navigator initiates no
  outbound connection (entrypoint OUTPUT default-drop + UDP REJECT, verified
  in the compose e2e).
- One outbound TLS connection per browser stream plus the READY pool:
  connection churn/FD count on restrictive NATs is the known trade-off; pool
  sizing on high-RTT links is a production tuning item
  (`MUZZLE_EGRESS_POOL_SIZE`).
- The ingress must not be TLS-terminated at a load balancer: the exclave
  verifies the RFC 7469 SPKI pin from the grant; the pin IS the server
  identity.
- Grant refresh is deliberately not built (MVP): TTL ~1h + active revoke on
  close/idle/teardown + `hubBootId` invalidation on Hub restart.
- Known environment finding carried into the implementation: with
  `allowHalfOpen` sockets on Bun 1.4.5, a peer FIN/RST surfaces as `end`, not
  `close` — every liveness path listens to both.

## References

- Implementation: [navigator.md](navigator.md)
- Spike report (read-only reference worktree):
  `navigator-egress-transport-spike/docs/design/navigator-egress-transport-spike.md`
  with prototypes under `spikes/egress-transport/` and results under
  `spikes/egress-transport/results/`.
