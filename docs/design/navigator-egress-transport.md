# ADR: Navigator egress transport — per-stream TLS + READY pool

Ticket `bafyreicqrp6tnzmgo5danex6vmjb5f6grezoq4ahphk6qdunayf7p7ft54`. Status:
**adopted and implemented**. This ADR is the condensed decision record and the
canonical home for the wire contract and the Bun runtime notes.

Module ownership: which module owns which registry, timer and counter after
the 0.9.12 structural splits (navigator, exclave client, Hub browser) is
recorded in [module-ownership-adr.md](./module-ownership-adr.md). This
document remains the canonical home of the wire contract; the ownership ADR
only maps the implementing modules and the state they own.

## Context

Fixed requirements (unchanged by the transport choice):

- the Hub remains control plane and sole owner/resolver/injector of secrets
  (`fill_secret`/TOCTOU/field minimization stay Hub → navigator only;
  plaintext secrets never reach the exclave; the agent sees only `{sessionId}`);
- port 443 + the SSRF/public-IP rule enforced in the exclave policy dialer
  (the single owner of the egress target invariants — there is no domain
  allowlist anywhere; which sites the agent visits is the agent's decision);
  the exclave resolves all A/AAAA, denies any non-public/special answer, and
  dials only the validated IP (DNS rebinding/SSRF protection);
- `browser.open` is fail-closed (tunnel READY before `{sessionId}`), with
  close/revoke, Hub/navigator restart, and orphan-cleanup semantics;
- no new production runtime dependencies.

## Design history

Kept short and clearly marked; everything else in this document describes the
current design.

- An earlier egress variant routed browser traffic
  `navigator → Hub per-session CONNECT proxy → Hub EgressGateway mux →
  clients/egress-connector → target` over per-session mTLS channels with a
  custom mux wire (`packages/egress`, egress-v3) and a lease-directory handoff.
  It was discarded and deleted — no legacy data path remains; `isPublicIp`
  moved to `packages/protocol/src/egress-policy.ts` (its allowlist matcher
  `hostAllowed` was removed later, together with the domain allowlist).
- An early revision of the adopted design framed each per-stream TLS connection
  with custom NDJSON lines (`HELLO`/`READY`/`OPEN`/`OK`/`ERR` frames plus a
  handwritten `LineReader` and a control-to-raw transition). It was replaced
  with standard HTTP/1.1 parsed and serialized by `node:http` on both sides:
  standard parsing removes the handwritten framing parser from the pre-auth
  attack surface and deletes the duplicated transition code.
- Several Bun runtime behaviors in the notes below were first observed on
  Bun 1.4.5 (historical); the repo pins **Bun 1.5.0** and the notes describe
  1.5.0 behavior.

## Decision

The design is a **private Muzzle egress profile inspired by reverse HTTP /
PTTH / reverse CONNECT with idle reverse connection pools**: the exclave host
dials OUT to the navigator's dedicated egress ingress (`navigator:9444`), one
TLS connection per browser stream plus a small pool of pre-authenticated idle
connections, and the navigator later claims a parked connection to carry one
browser stream. Prior art: RFC 9110 (HTTP semantics — CONNECT and Upgrade),
RFC 8441 and RFC 9220 (bootstrapping WebSockets with HTTP/2 — related
reverse-connection work), draft-rosomakho-masque-reverse-connect,
draft-kazuho-ptth-ptth, HAProxy Reverse HTTP, Envoy reverse tunnels, frp and
chisel. Two scope notes: CONNECT carries TCP only (no UDP), and the browser
launch sets `block_webrtc: true` so no non-proxied UDP leaves the browser; the
navigator entrypoint additionally rejects all outbound UDP.

**Candidate 1 — per-stream TLS + READY pool (adopted).** The exclave host
dials the navigator ingress outbound over TLS, one connection per browser
stream, plus a small pool of pre-authenticated idle "READY" connections (wire
detail below). The Hub issues a short-lived grant (session token + expiry +
hub boot-id + ingress host/port/SPKI pins + allowedPorts — the exclave policy
dialer's port config, consumed only by the exclave client as its single-owner
enforcement input; no host list) inside the internal `browser.open` op
result; the exclave client's `TcpApi`
consumes it, starts the `EgressManager`, waits for the first READY fail-closed,
and returns only `{sessionId}` to the agent. The per-session CONNECT proxy
lives **in** the navigator (loopback-only, per-session random Basic auth
passed straight into the Camoucat launch options).

## Candidates considered (measured loopback upper bounds)

| dimension                      | 1. per-stream TLS + READY pool | 2. OpenSSH `ssh -R`                                                 | 3. reverse WebSocket                           | 4. reverse HTTP/2 CONNECT                |
| ------------------------------ | ------------------------------ | ------------------------------------------------------------------- | ---------------------------------------------- | ---------------------------------------- |
| scenario checks                | 20/20                          | 19/20 (+1 expected skip)                                            | 20/20                                          | blocked (historical, see below)          |
| prototype LOC                  | ~700                           | ~960 + sshd config                                                  | ~2000                                          | probe only                               |
| new dependencies               | none                           | none (stock OpenSSH)                                                | hand-rolled WS client needed                   | n/a (Node.js would be needed)            |
| per-stream flow control        | native TCP per stream          | SSH channel windows, one TCP conn                                   | app-level caps, shared buffer                  | RFC 9113 (broken in the then-pinned Bun) |
| HOL / fairness                 | none (separate connections)    | +3.2 ms measured under loss                                         | shared-buffer HOL                              | per-stream (design)                      |
| download 32 MiB / upload 8 MiB | 90.3 / 257 MiB/s               | 86.1 / 168 MiB/s                                                    | 37.8 / 206 MiB/s                               | n/a                                      |
| outbound connections           | N (pool + streams)             | 1 (most NAT-friendly)                                               | 1                                              | 1                                        |
| revoke granularity             | fine (in-process flag)         | coarse (`authorized_keys` rewrite + session-tree kill; orphans)     | fine                                           | fine (design)                            |
| pre-auth attack surface        | TLS + one HTTP upgrade request | pre-auth sshd (larger)                                              | wss + custom framing parser                    | h2 stack                                 |
| ops burden                     | one bun process per side       | highest (sshd lifecycle, host keys, orphan reaping, penalty tuning) | one bun process, version-sensitive workarounds | n/a                                      |

Why candidate 1 wins:

1. **Flow-control correctness**: native TCP backpressure and half-close per
   stream, zero head-of-line blocking — a fixed requirement.
2. **Measured performance**: best throughput, latency parity with the
   finalists.
3. **Smallest code and ops surface**: one bun process per side, fine-grained
   in-process revoke, no sshd lifecycle.
4. **Smaller pre-auth attack surface** on the ingress port.
5. The READY pool gives proven fail-closed open semantics: an empty pool means
   the open waits out the open timeout and the browser-facing proxy answers
   504, so `browser.open` cannot return `{sessionId}` early.

Candidate 2 (`ssh -R`) is documented as the fallback if single-connection NAT
friendliness or stock-OpenSSH auditability ever outweighs the above — re-run
the comparison over a real internet path (RTT/loss) before locking pool sizing
for restrictive NATs or high-RTT links. Candidates 3 and 4 are rejected: 3 is
the most custom code of the four with the worst throughput and Bun-version-
sensitive workarounds; 4 was blocked on the then-pinned Bun 1.4.5 (historical
observation: `node:http2` on an external `TLSSocket` silently dropped payloads
and broke flow control).

## Wire protocol (current)

Two phases per per-stream TLS connection; the exclave is always the TCP/TLS
client, the navigator the TCP/TLS server. All parsing/serialization is
`node:http`'s; the shared constants live in
`packages/protocol/src/egress-policy.ts`.

```
Phase 1 (exclave -> navigator):
  POST /egress/ready HTTP/1.1
  Connection: Upgrade / Upgrade: muzzle-egress-connect
  Authorization: Bearer <token>
  X-Muzzle-Session-Id / X-Muzzle-Exclave-Id / X-Muzzle-Hub-Boot-Id /
  X-Muzzle-Grant-Expires-At
  -> 101 Switching Protocols (parked in the session READY pool)
     | error status + X-Muzzle-Error + Connection: close
       400 bad_request | 401 auth (unknown session AND bad token collapsed)
       409 boot_id_mismatch | 410 revoked / grant_expired | 429 pool_full

Phase 2 (navigator -> exclave, over the claimed parked socket):
  CONNECT <authority> HTTP/1.1  (Host: <authority>; IPv6 bracketed)
  -> HTTP/1.1 200 Connection Established  -> raw pipe both ways
     | error status + X-Muzzle-Error: 400 bad_authority | 403 policy_denied
       | 502 dial_failed
```

Coalesced bytes after the 101/CONNECT/200 headers ride in node:http's `head`
buffers and are preserved exactly (unshift/write before resume) — the raw
payload is never parsed line-wise. Verified with newline-containing payloads
in both directions.

### Phase-1 body framing

Phase 1 is header-only. The navigator rejects any phase-1 request carrying
`Transfer-Encoding`, a non-zero `Content-Length`, or a malformed
`Content-Length` value, and rejects pipelined bytes coalesced after the
headers; it accepts `Content-Length: 0` because Bun's `node:http` client
auto-appends it to empty POSTs (it cannot be suppressed via headers), so a
zero Content-Length is a genuinely empty body. Violations are answered
`400 bad_request` with `X-Muzzle-Error` and `Connection: close`.

### Idle and liveness

Parked (idle, authenticated) READY sockets **do expire**: a socket idle beyond
`readyIdleMs` (10 min default) is destroyed and the exclave refills with
backoff. Active (CONNECT-negotiated) streams are **not** idle-killed — no
timer touches them; TCP keepalive (~30 s probe interval) handles dead peers. A
parked socket killed by NAT is detected when the CONNECT negotiation fails and
retried on the next READY connection (up to 2 retries within the open
timeout).

### Status mapping

- Ingress↔exclave wire statuses live in
  `packages/protocol/src/egress-policy.ts`: `EGRESS_READY_ERROR_STATUS`
  (400 bad_request, 401 auth, 409 boot_id_mismatch, 410 revoked/grant_expired,
  429 pool_full), `EGRESS_CONNECT_ERROR_STATUS` (400 bad_authority,
  403 policy_denied, 502 dial_failed), and the navigator-local open statuses
  `EGRESS_OPEN_STATUS_NO_READY` (503) / `EGRESS_OPEN_STATUS_TIMEOUT` (504).
- Browser-facing loopback proxy mapping (`navigator/src/connect-proxy.ts`),
  keyed by `EgressOpenError.code` — deliberately NOT by the wire `httpStatus`,
  which carries statuses (410/429/499) with no loopback meaning: policy denial
  → **403**, dial failure → **502**, active stream cap → **503**, no ready
  socket within the open timeout → **504**, any other `EgressOpenError` code
  (revoked, grant_expired, aborted, bad_response, unknown) → **503**, and a
  non-`EgressOpenError` rejection → **502**. There is no "no READY socket →
  502" mapping.

## Bun runtime notes (canonical)

The repo pins **Bun 1.5.0** (root `package.json` engines; `oven/bun:1.5.0`
images). These notes are load-bearing for the wire implementation:

- `http.request` honors `createConnection` **only when the `agent` option is
  omitted** — with `agent: false` or a custom Agent Bun dials its own socket
  and ignores the hook. Every wire request therefore passes a unique fake
  `host` (unique global-agent key, so a parked socket can never be reused by
  another request) and sets the real authority in the explicit `Host` header.
- Bun **ignores `server.headersTimeout`** (a slowloris connection stays open
  past the deadline), so the phase-1 header deadline is an explicit
  per-connection timer. `maxHeaderSize` **is** honored via
  `http.createServer({ maxHeaderSize })` (oversized headers → `clientError` →
  destroy).
- Bun's `node:http` client **auto-appends `Content-Length: 0` to empty POSTs**
  (cannot be suppressed via headers) — phase 1 therefore accepts a zero
  Content-Length as a genuinely empty body (see "Phase-1 body framing").
- A **paused socket stays paused until explicitly resumed**: the ingress
  pauses a claimed socket after pushing back coalesced head bytes (`unshift`
  then `pause`), and the proxy/manager call `resume()` only after the raw-pipe
  listeners are attached.
- With `allowHalfOpen`, a peer FIN/RST surfaces as `end`, not `close` — every
  liveness path (ingress, proxy, manager) listens to both.
- `http.Server.emit('connection', sock)` attaches the standard parser to an
  existing (TLS-wrapped) socket; `upgrade`/`connect` events deliver
  `(req, socket, head)`.
- `new tls.TLSSocket(rawSock, { isServer: true, secureContext, allowHalfOpen:
  true })` wraps an accepted raw socket as the TLS server (half-close
  propagation verified); `allowHalfOpen` is missing from Bun's
  `TLSSocketOptions` type, so the options object is cast.
- The control API sets `idleTimeout: 255` (Bun's maximum) so long ops (browser
  open up to 120 s, screenshot 60 s) are not killed by the 10 s default.

## Hardening

- Pre-TLS raw connection cap (64 globally) + explicit TLS handshake timeout
  (5 s); post-handshake pre-auth cap (64 globally) + explicit phase-1 header
  deadline (5 s, per-connection timer) with `maxHeaderSize` 8192; single
  terminal-reject helper (end + destroy with a 500 ms fallback, never a bare
  `end` under allowHalfOpen); phase-1 rejects body framing (see above), wrong
  method/path/upgrade headers; idle timer for parked READY sockets; error
  handlers on every socket.
- `grantExpiresAt` is the session lifetime bound on **both** sides (no
  renewal): per-session expiry timers revoke pool + active streams
  (navigator) and close the Hub session (reason `grant_expired`);
  `openStream` refuses expired claims even before the timer fires; Hub
  `requireSession`/idle-sweep mark expired sessions terminated.
- Hub startup calls `POST /admin/revoke-stale` with its fresh `hubBootId`;
  the navigator closes browser sessions + ingress registrations under older
  boot ids (and `registerSession` also revokes older-boot sessions it
  observes). **Accepted partition limitation**: if the Hub is unreachable,
  remaining session lifetime is bounded by `grantExpiresAt`.
- Loopback CONNECT proxy: tracks browser sockets, bounded `stop()` (no
  deadlock on active pipes), per-CONNECT AbortSignal cancelling in-flight
  claims, `EgressOpenError(code, httpStatus)` mapped to the browser-facing
  status (see "Status mapping"), error handlers everywhere.
- IPv6 policy is a global-unicast **allowlist** (2000::/3 minus special-use
  ranges — blocks ::ffff:0:0/96, NAT64, unallocated space); IPv4 octets
  validated strictly (no leading zeros/signs/coercions).
- Policy dialer: ONE shared deadline across all resolved IPs (no per-IP
  timeout compounding).

## Consequences

- The target observes the **exclave host's** IP; the navigator initiates no
  outbound connection (entrypoint OUTPUT default-drop + UDP REJECT, verified
  in the compose e2e).
- One outbound TLS connection per browser stream plus the READY pool:
  connection churn/FD count on restrictive NATs is the known trade-off; pool
  sizing on high-RTT links is a production tuning item
  (`MUZZLE_EGRESS_POOL_SIZE`, range 1..8 — aligned with the navigator's
  per-session READY cap of 8).
- The ingress must not be TLS-terminated at a load balancer: the exclave
  verifies the RFC 7469 SPKI pin from the grant; the pin IS the server
  identity.
- Grant refresh is deliberately not built (MVP): TTL ~1h + active revoke on
  close/idle/teardown + `hubBootId` invalidation on Hub restart.

## References

- Implementation: [navigator.md](navigator.md)
- Navigator env and runbook: [navigator/README.md](../../navigator/README.md)
- Hub configuration: [server/README.md](../../server/README.md) §4
