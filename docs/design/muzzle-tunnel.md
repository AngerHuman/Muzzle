# @muzzle/tunnel — design of the shared transport kernel for "exclave ↔ hub"

Step 0: design document and public types (`packages/tunnel`). Step 0.1 fixed the boundaries of **B-lite**: the kernel stays a pure per-connection transport, while the session and the listener/hub move into two separate entrypoints. Step 0.2 renamed the entrypoints to domain names: **`/exclave`** (client side) and **`/hub`** (server side of the exclave channel). **Step 0.3 makes the tunnel symmetric**: one `Tunnel` type for both sides, operations are message types, and the host owns the role. "Hub" here means only the hub side of the exclave TCP channel; the admin WS frontend belongs to the host and is unknown to this package. The domain connects through ports. The runtime is implemented and in production: the codec arrived in Step 1 (`@muzzle/wire`), the kernel and hosts in Steps 3–4, the Bun adapters in Steps 5a (plain TCP) and 5b (TLS/pinning), and the production cutover completed in Step 6 (see "Adoption plan" below).

## Verdict

We introduce `@muzzle/tunnel` as the kernel for a single connection: framing, atomic write, keepalive, close policy. The kernel knows neither the domain (identity, sessions, hub), nor the runtime (Bun, SQLite, admin bus), nor exclaveId, nor reconnect, nor slots, **nor which side it is running on**.

### Main invariant: one shape for both sides

**One `Tunnel`, both sides are identical, like WebSocket. Operations are message types, not methods. The role belongs to the host, not the tunnel.**

Three hard rules follow from this:

1. **No `role` and no two factories.** `Tunnel` has no `role` field, there is no `ExclaveTunnel`/`HubTunnel` and no `createExclaveTunnel`/`createHubTunnel`. There is one `createTunnel(options)`, identical for both sides.
2. **No `sendOp`/`sendResult`/`sendEvent`/`sendDrainAck` on the kernel.** The only outward `Tunnel` method is `send(message: WireMessage)`: `op`, `result`, `error`, `event`, `eventAck`, `drain`, `drainAck`, `enroll`, `renew`, `certNext`, `hello`, `welcome`, `attest`, `ready` are all messages of one union type. The kernel does not interpret their semantics: it encodes, frames, and delivers them. (This rule binds the kernel `Tunnel` only — the `HubServer` host additionally exposes the host-level protocol methods `drain()` and `sendEvent()`, which send through `send`; see "Public API" below.)
3. **No protocol phase in the tunnel.** `TunnelState` is only the transport state (`idle`/`open`/`closing`/`closed`). The phases `handshaking`/`ready`/`draining` (`ProtocolPhase`), the `hello → welcome → attest → ready` order, and inline validation of allowed messages per phase live in the hosts: `ExclaveSession` (handshake initiator) and `HubServer` (responder + admit).

The practical payoff: the kernel cannot be "confused about its side", there is one implementation and one test suite for framing/keepalive/close, and any domain asymmetry is visible where it belongs — in the two hosts.

Above the kernel sit two independent entrypoints, each with its own host:

- **`@muzzle/tunnel/exclave`** — `createExclaveSession(...)`. The exclave session owns dial, TLS pinning, `connectGen`, reconnect/backoff, and auto-renew; it creates a **new** `Tunnel` for every connection attempt, runs `for await (const msg of tunnel.listen())`, and dispatches messages to typed handlers. It does not know Bun: dialing goes through the `ExclaveDialer` port.
- **`@muzzle/tunnel/hub`** — `createHubServer(...)`. The hub-side exclave listener owns `listen` (through the `HubListener` port), mTLS auth (through `HubAuthPort`), the registry `Map<ExclaveId, Tunnel>`, slot arbitration (≤1 admitted per exclave), and hub notifications (through `HubNotifyPort`); for each accept it creates a `Tunnel`, reads it through `for await`, and dispatches messages to the ports. **It serves ONLY the exclave TCP channel** — the admin WS stays in the host (`server/src/features/hub/transport-ws-admin.ts`); `HubNotifyPort` only notifies the hub. It does not know Bun/SQLite/admin bus: everything external is behind ports.

The Bun adapters (`@muzzle/tunnel/bun`) are Step 5a (plain TCP) and Step 5b (TLS/pinning). At Step 0 only the ports are declared.

### Five invariants

1. **Atomic frame write or terminate.** A frame either goes into the socket completely or the connection is terminated. A partial write is never interleaved with the next frame: an unfinished buffer lives separately from the queue of complete frames.
2. **Layers: codec → kernel → hosts.** The codec (`@muzzle/wire`, Step 1) is responsible only for encoding/decoding messages; the kernel for delivery, keepalive, and close of one connection; the hosts (`ExclaveSession`, `HubServer`) for protocol phase, message semantics, and runtime over ports.
3. **Zero-state on a rejected handshake.** A rejected handshake leaves no state behind: no session records, no writers, no timers. An unknown/revoked certificate or a failed attest creates no session and does not evict a live slot — rejection happens before `admit()`.
4. **One close-code table.** All close codes come from one type, `TunnelCloseCode` (RFC 6455: 1000–1011, 4000–4999 are ours: 4401–4410); 1006 is local and never goes on the wire.
5. **Graceful FIN over backlog.** `close()` queues the BYE frame after the current partial buffer and all queued frames, then FIN waits for the backlog to drain — FIN never overtakes the last frame. After `closeTimeoutMs` expires, hard terminate.

## Boundaries & ownership

| Entity           | Where                     | Creates                | Owns                                                                                   | How many                         | Responsible for                 |
| ---------------- | ------------------------- | ---------------------- | -------------------------------------------------------------------------------------- | -------------------------------- | ------------------------------- |
| `Tunnel`         | `@muzzle/tunnel` (kernel) | `createTunnel`         | framing, atomic write, keepalive, close policy; **identical on both sides**            | one-shot: exactly one connection | bytes of one socket             |
| `ExclaveSession` | `@muzzle/tunnel/exclave`  | `createExclaveSession` | dial, TLS pin, `connectGen`, reconnect/backoff, auto-renew, **phase + handshake**      | 1 per exclave process            | logical "exclave ↔ hub" session |
| `HubServer`      | `@muzzle/tunnel/hub`      | `createHubServer`      | `listen`, auth/admit, `Map<ExclaveId, Tunnel>`, slot arbitration, **phase + dispatch** | 1 per hub                        | all incoming exclave tunnels    |

Multiplicity (unchanged — symmetry does not change it):

- **exclave:** 0..1 simultaneous `Tunnel` per session and unbounded over the session lifetime — one per attempt; the attempt generation is `connectGen` (incremented on every attempt and passed to callbacks).
- **hub:** N simultaneous `Tunnel`, but at most one **admitted** per `exclaveId`. A second live tunnel is resolved by `slotPolicy`: `"evict-old"` closes the old one with `4410 superseded` and admits the new one; `"reject-new"` closes the new one with `4409 session_conflict` (with `retryAfterMs`).
- **kernel:** always 1:1 with a socket. No kernel type stores `exclaveId`, counts generations, schedules reconnect timers, or knows about protocol phases.

One-line boundaries:

- the kernel **never** dials, listens, reconnects, arbitrates slots, reads identity, or filters messages by type or phase;
- the hosts **never** touch bytes: only `hooks`, `start()`, `send(message)`, `listen()`, `close()`.

## What is in the kernel, what is in the hosts

| Responsibility                                                           | Where                                                          |
| ------------------------------------------------------------------------ | -------------------------------------------------------------- |
| framing, message encode/decode                                           | kernel (over `@muzzle/wire`)                                   |
| atomic write: partial write, backlog, BYE over backlog                   | kernel                                                         |
| keepalive: ping/pong (`ack`/`window` — reserved), `deadWindowMs`         | kernel — **not exposed outward**                               |
| timeouts `closeTimeoutMs` / `deadWindowMs`                               | kernel                                                         |
| timeout `handshakeTimeoutMs`                                             | **host** (the kernel does not know the phase)                  |
| transport state `idle/open/closing/closed`                               | kernel                                                         |
| protocol phase `handshaking/ready/draining`                              | **host**                                                       |
| order `hello → welcome → attest → ready`                                 | **host** (`ExclaveSession` initiates, `HubServer` responds)    |
| message validation by phase                                              | **host**, inline over `ProtocolPhase` (normative matrix below) |
| dispatch messages to operations/events/ports                             | **host**                                                       |
| dial / TLS pin / connectGen / reconnect / auto-renew                     | exclave host                                                   |
| listen / fingerprint→exclaveId / auth / slot arbitration / notifications | hub host                                                       |

The kernel guarantees exactly three things: **framing**, **atomic write**, and **keepalive/close**. Everything about the meaning of a message lives in the hosts.

## Wire contract v2 (kernel view)

The full registry and body schemas live in `@muzzle/wire` (Step 1); the normative phase and direction matrix is below in this document (there is no separate TS table in code). Only what the kernel must know in order to frame and not confuse planes is here.

**The normative source of the contract is this document and `packages/wire/src/*`.** An earlier protocol document described a since-removed wire format and is not the transport contract; it was removed before publication. Do not cite it when describing the exclave channel.

The fixed header is 10 bytes, big-endian, in **every** frame:

| offset | size | field   | value                                                |
| ------ | ---- | ------- | ---------------------------------------------------- |
| 0      | 4    | magic   | `4D 5A 32 00` ("MZ2\0")                              |
| 4      | 1    | version | `0x02`                                               |
| 5      | 1    | type    | registry below                                       |
| 6      | 4    | bodyLen | ≤ 512 KiB globally and ≤ per-type `maxBody` registry |
| 10     | N    | body    | UTF-8 JSON                                           |

- **`bodyLen` is checked before reading and allocating the body** — first against the global cap, then against per-type `maxBody`. Exceeding it gives `too_large` → 1009, not `1002`: "too large" is semantically different from "corrupt".
- **No `seq` and no `flags`.** TCP+TLS already provide ordering, integrity, and no duplicates; the magic in every frame catches desynchronization. `seq` was the foundation for ACK/WINDOW/resume, and `flags` carried `ackRequested`/`compression`/`heartbeat`; all those features were cut, so the fields would be dead. The tracker, `bad_seq`, and wrap tests were removed with them.
- **No `corr` in the header.** `opId`/`eventId` live in the body: the kernel does not interpret message semantics, and correlation stays in one place — with no risk of header-vs-body drift.
- **The 20-byte layout from the `feat/channel-v2` branch was rejected.** That layout was never deployed, so the contract is defined by this package; `magic`/`version` stay the same.

One 8-bit type space, two planes:

| range       | messages                                                    | processed by |
| ----------- | ----------------------------------------------------------- | ------------ |
| `0x01–0x04` | `hello`, `welcome`, `attest`, `ready`                       | host         |
| `0x10–0x12` | `op`, `result`, `error`                                     | host         |
| `0x20–0x21` | `event`, `eventAck`                                         | host         |
| `0x30–0x31` | `ping`, `pong`                                              | **kernel**   |
| `0x32–0x33` | `ack`, `window` — **reserved**, not implemented in v2       | —            |
| `0x40–0x41` | `drain`, `drainAck`                                         | host         |
| `0x50–0x53` | `enroll`, `enrollResult`, `renew`, `certNext`               | host         |
| `0x54`      | `rotate` — **reserved**, not implemented in v2              | —            |
| `0x7F`      | `bye`                                                       | **kernel**   |
| `0x80–0xFF` | optional/experimental: an unknown type is skipped by length | —            |

`0x00–0x7F` is critical: an unknown type → `unknown_type` → 1002.

- **Body** is mandatory for all known types: an empty body → `bad_frame` (no schema defaults). Reserved ids (`ack`/`window`/`rotate`) have no entry and arrive as unknown; unknown types in `0x80+` are skipped by length and not parsed.
- **Kernel-plane bodies** are the same UTF-8 JSON: `ping {ts}`, `pong {ts, echo}`, `bye {code, reason, retryAfterMs?}`. `pong.ts` is the responder's own clock, `pong.echo` is the `ts` of the ping being answered: the sender matches the reply with it and can compute RTT using its own clock. The kernel parses `bye` strictly: `code` comes from `WireCloseCode` (the table of valid wire codes lives in `@muzzle/wire`; `TunnelCloseCode = WireCloseCode | 1006` is defined in `types.ts`, and 1006 never goes on the wire), `reason` is ≤ 1024 bytes of UTF-8, `retryAfterMs` is an optional non-negative u32.
- **Error-to-close-code mapping:** `bad_frame`, `bad_version`, `bad_schema`, `unknown_type` → **1002**; `too_large` → **1009**; inbound queue overflow → **1009** (`inbound_overflow`).

### Message model (`@muzzle/wire`)

All 18 message classes inherit from `WireMessageBase` and are the **single source of truth** for schema, discriminant, and registry metadata (`@WireMessage` + `messageFor` derive `type`, `name`, `maxBody`, `validate`, and `ctor` directly from the class):

- **Construction via `WireMessageBase.build`:** `static build<T extends WireMessageBase>(this: new () => T, fields: MessageFields<T>): T` performs `Object.assign(new this(), fields)`, where `MessageFields<T> = Omit<T, "type">`. No positional arguments, no parameterized constructors, no manual field lists — all required, optional, and nested fields are derived from the class itself.
- **Literal `type`:** each class declares `readonly type = MESSAGE_TYPE.X` without an annotation (no widening), preserving union narrowing.
- **Symmetry with `decodeFrame`:** `decodeFrame` returns **class instances** (`Object.assign(new entry.ctor(), value, { type: entry.type })`), symmetric with `build`. `encodeWireMessage` checks the body limit (`entry.maxBody`) but does not run full schema validation: fields are already typed, and the kernel truncates `BYE.reason` to 1024 UTF-8 bytes before sending.

Message construction examples:

```ts
Hello.build({
  tenant,
  agentId,
  instanceId,
  bootId,
  nonce,
  resume: null, // or { token }
  capabilities: [],
  clientTime,
});
Welcome.build({
  sessionId,
  serverNonce,
  heartbeatMs,
  ackEvery,
  trustEpoch,
  resume: false,
  limits: { maxBody, maxInflight, opsPerWindow, windowMs, sendWindowBytes, eventWindow },
  capabilities: [],
  serverTime,
});
ErrorMessage.build({ opId: null, code: "auth_failed", message: "denied", retryable: false });
EventAck.build({ eventId: 42 });
```

There is no ops-protocol version negotiation: `Hello` carries no `min`/`max` and `Welcome` carries no `version` (removed in `0.2.0` — every exclave is rebuilt and redeployed with the Hub, so there is nothing to negotiate). `0x02` in the header is the **wire format** version (`PROTOCOL_VERSION = 2`, `packages/wire/src/version.ts`): header, type registry, and codec. It is the only wire revision; changing it breaks frame parsing entirely.

### Normative phase and direction matrix (15 domain messages)

A separate TS phase table (`phases.ts` / `phases.test.ts`) was removed: a TS table is not a cross-language specification for future Go/Rust/Python exclaves. The table below is the normative specification (a starting point for a future language-agnostic JSON state machine when other languages appear). `ProtocolPhase` (`"handshaking" | "ready" | "draining"`) remains a host-owned connection state type; enforcement is inline in the hosts.

| `type`                   | `direction`   |    `handshaking`     | `ready` |     `draining`     |
| ------------------------ | ------------- | :------------------: | :-----: | :----------------: |
| `HELLO` (`0x01`)         | exclave → hub |        allow         |    —    |         —          |
| `WELCOME` (`0x02`)       | hub → exclave |        allow         |    —    |         —          |
| `ATTEST` (`0x03`)        | exclave → hub |        allow         |    —    |         —          |
| `READY` (`0x04`)         | hub → exclave |        allow         |    —    |         —          |
| `ENROLL` (`0x50`)        | exclave → hub |        allow         |    —    |         —          |
| `ENROLL_RESULT` (`0x51`) | hub → exclave |        allow         |    —    |         —          |
| `OP` (`0x10`)            | exclave → hub |          —           |  allow  | allow (tolerance*) |
| `RESULT` (`0x11`)        | hub → exclave |          —           |  allow  |       allow        |
| `ERROR` (`0x12`)         | hub → exclave | allow (`opId: null`) |  allow  |       allow        |
| `EVENT` (`0x20`)         | hub → exclave |          —           |  allow  |       allow        |
| `EVENT_ACK` (`0x21`)     | exclave → hub |          —           |  allow  |       allow        |
| `DRAIN` (`0x40`)         | hub → exclave |          —           |  allow  |       allow        |
| `DRAIN_ACK` (`0x41`)     | exclave → hub |          —           |    —    |       allow        |
| `RENEW` (`0x52`)         | exclave → hub |          —           |  allow  | allow (tolerance*) |
| `CERT_NEXT` (`0x53`)     | hub → exclave |          —           |  allow  |       allow        |

Notes:

- **`DRAIN_ACK`** is allowed **only in `draining`**; arriving in `ready` is a protocol violation (`1002`).
- **`OP` and `RENEW` in `draining` (tolerance\*):** allowed on the wire because of the TCP race with `DRAIN`; the hub does not close the connection with `1002` and instead replies with a retryable `ERROR { code: "draining", retryable: true }`.
- **`ERROR`** is allowed in all phases (`opId: null` in `handshaking` carries the rejection reason before `BYE`).
- **`EVENT`, `EVENT_ACK`, `RESULT`, `DRAIN`, `CERT_NEXT`** are allowed in `ready` and `draining`; **`ENROLL`, `ENROLL_RESULT`** only in `handshaking`.
- **Kernel-plane (`PING`, `PONG`, `BYE`)** is handled by the kernel before the queue and is not part of the matrix; **reserved (`ACK`, `WINDOW`, `ROTATE`)** is rejected by the kernel as `unknown_type` (`1002`), while `0x80–0xFF` is skipped by length.

## Four entrypoints (B-lite)

| Entrypoint               | File             | Exports                                                                                                                            |
| ------------------------ | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `@muzzle/tunnel`         | `src/index.ts`   | kernel types and runtime (`createTunnel`, `Tunnel`, `WireMessage`, `TunnelHandle`, `TunnelCloseCode`, …)                           |
| `@muzzle/tunnel/exclave` | `src/exclave.ts` | `createExclaveSession`, `ExclaveSession`, `ExclaveSessionOptions`, `ExclaveDialer`, `ReconnectPolicy`                              |
| `@muzzle/tunnel/hub`     | `src/hub.ts`     | `createHubServer`, `HubServer`, `HubListener`, `HubAuthPort`, `HubOpsPort`, `HubNotifyPort`                                        |
| `@muzzle/tunnel/bun`     | `src/bun.ts`     | `createBunDialer`, `createBunListener`, `BunListener` — the only place that knows `Bun.connect`/`Bun.listen`; TLS/mTLS and pinning |

Root does not import Node/Bun and does not pull in any host: client and server builds depend only on the entrypoint they need.

`@muzzle/tunnel/bun` implements both transport ports over plain TCP (Step 5a) and TLS/mTLS (Step 5b). The adapter must buffer incoming bytes until `attach(hooks)` (with an upper bound): Bun `open`/`data` events fire before the host has built the `Tunnel`. `write` returns the number of accepted bytes (Bun writes partially); the kernel writer queues the remainder and waits for `drain`. For TLS, the listener publishes `AcceptedSocket` from the `handshake` event, not `open`: only there is the client certificate available. When verification is enabled (`rejectUnauthorized !== false`), any `authorizationError`, including Bun's "success + error", is a rejection; with `rejectUnauthorized: false` (the ENROLL branch with a not-yet-known certificate), the peer is handed to the hub and `resolvePeer` decides. The dialer accepts `pins` (sha256 hex) and `spkiPins` (RFC 7469); a mismatch terminates the socket and throws `ExclavePinError`, which the session turns into `4402`.

`@muzzle/tunnel/hub` serves **only** the exclave TCP channel: listener, auth/admit, slots, and hub notifications. The admin WS frontend lives in the host (`server/src/features/hub/transport-ws-admin.ts`) and is not part of this package; `HubNotifyPort` only delivers hub notifications (`onAdmitted`/`onEvicted`/`onClosed`), not the admin bus.

The kernel was implemented in Step 3: `index.ts` re-exports both types and runtime, and `createTunnel` is an ordinary function. The API shape has not changed.

### Ports

| Port            | Declared in | Implemented by              | Hides                                                               |
| --------------- | ----------- | --------------------------- | ------------------------------------------------------------------- |
| `ExclaveDialer` | `./exclave` | `./bun` (Step 5a/5b), tests | TCP connect, TLS, hub certificate pinning                           |
| `HubListener`   | `./hub`     | `./bun` (Step 5a/5b)        | accept, socket ownership, mTLS handshake                            |
| `HubAuthPort`   | `./hub`     | host auth/hub modules       | fingerprint → `exclaveId`, `hello`/`attest` decisions, enroll/renew |
| `HubOpsPort`    | `./hub`     | hub/ops                     | handling `op`, event acks, drain ack                                |
| `HubNotifyPort` | `./hub`     | host hub                    | hub notifications: `admitted` / `evicted` / `closed` (NOT admin WS) |

Each port is the single point where the host touches the outside world: Bun can be replaced with an in-memory test transport without changing either the kernel or host logic.

## Public API

Signatures are not duplicated here — they live in the code:

- **Kernel** — [`types.ts`](../../packages/tunnel/src/types.ts) and [`tunnel.ts`](../../packages/tunnel/src/tunnel.ts): `createTunnel`, `Tunnel`, `TunnelOptions`, `TunnelHandle`, `ByteSocket`, `SocketHooks`, `TunnelCloseCode`, `TunnelCloseInfo`, `TunnelState`.
- **Exclave host** — [`exclave.ts`](../../packages/tunnel/src/exclave.ts): `createExclaveSession`, `ExclaveSession` (including `phase`), ports `ExclaveDialer` and `ReconnectPolicy`, `ExclavePinError`, `DEFAULT_RECONNECT_POLICY`.
- **Hub host** — [`hub.ts`](../../packages/tunnel/src/hub.ts): `createHubServer`, `HubServer` (including `drain`), ports `HubListener`, `HubAuthPort`, `HubOpsPort`, `HubNotifyPort`.

API-shape decisions — only what is not visible from the types:

- **Seven members in the outward API:** `send`, `listen`, `state`, `close` and `lastActivityAt` are functional; `start` and `closed` are auxiliary. There is no method per protocol operation: an operation is a message type, and the role belongs to the host.
- **Hosts have two protocol methods — `HubServer.drain()` and `HubServer.sendEvent()`.** Everything else (including `hello`/`welcome`/`attest`/`ready`, `renew`, acks) is sent by the host via `send` or automatically inside handshake/dispatch. `drain` exists because only the hub owns the phase and the deadline timer; `sendEvent` sends an `EVENT` on the admitted tunnel with a per-tunnel monotonic `eventId` (used by the sudo gate's `sudo.revoke`/`sudo.state` events).
- **The transport seam is symmetric.** `HubListener` yields `AcceptedSocket { socket, attach }`, and `ExclaveDialer.dial(signal)` returns `ConnectedSocket { socket, attach }`. The host creates the `Tunnel`, calls `attach(hooks)`, and only then `tunnel.start()`; the adapter must not deliver incoming bytes before `attach` (buffer them). There is no relay in the session.
- **`send(message)`, not a set of methods.** The sender — the host — knows which message it sends; the kernel must not have one method per protocol operation. In the exclave host the type is narrowed to `ExclaveOutboundMessage` (direction is checked by the compiler, without runtime `isOutboundAllowed`), while the runtime gate in `ExclaveSession.send()` is `state === "connected"`. `send` returns `boolean`, because "the socket is already dead / backlog overflowed" is the only thing the kernel can report synchronously.
- **`listen()` is an async iterator, not a callback.** One consumer, `for await`, natural completion on close, no `onMessage` registration, and no race where data arrives before subscription. A second simultaneous consumer is a programmer error.
- **Close info via `closed: Promise<TunnelCloseInfo>`.** Whoever wants the code and reason awaits the promise; whoever does not, does not subscribe. It used to be an `AbortSignal`, which carried only "closed" without a code.
- **`state` is transport-only.** There is no `handshaking`, `ready`, or `draining` in the kernel. A host that needs a phase stores it itself.
- **`close()` with `opts.hard` instead of a separate `hardClose`.** One method, two modes: `hard: true` terminates without waiting for backlog and peer.

## Symmetry: what actually differs

| Area                                                              | Lives in                                                                    |
| ----------------------------------------------------------------- | --------------------------------------------------------------------------- |
| codec / framing / atomic write / keepalive / close policy         | shared (kernel), **identical on both sides**                                |
| `send` / `listen` / `state` / `close`                             | shared (kernel), **identical on both sides**                                |
| protocol phase and inline message validation                      | hosts                                                                       |
| handshake order (who initiates, who responds)                     | hosts                                                                       |
| dispatch messages to operations/events/ports                      | hosts                                                                       |
| dial / TLS pin / connectGen / reconnect / auto-renew              | exclave host (`@muzzle/tunnel/exclave`)                                     |
| listen / fingerprint→exclaveId / auth / slot arbitration / notify | hub host (`@muzzle/tunnel/hub`)                                             |
| TCP/TLS accept, mTLS handshake, domain Telegram adapters          | ports (`@muzzle/tunnel/bun` — Step 5a/5b)                                   |
| admin WS frontend                                                 | host (`server/src/features/hub/transport-ws-admin.ts`), outside the package |

## Lifecycle (kernel, one connection)

```
idle → open → closing → closed
        │        │
        └────────┴── 1002 / 1009 / timeout ──→ closed (hard terminate)
```

`idle` — socket established, `hooks` attached, `start()` not called yet; `open` — kernel started, bytes flow both ways; `closing` — BYE sent or received (graceful) or terminate started; `closed` — terminal. The `closed` promise resolves exactly once — on transition to `closed`, together with fixing `TunnelCloseInfo`.

`start()` exists to eliminate the startup race: the factory sends no bytes and starts no timers until the host has attached `hooks` to the socket. The tunnel is one-shot — after `closed` it is not reused: a new connection attempt uses a new `Tunnel` (the session does this on the exclave side, accept on the hub side).

### Inbound async iterator

- **Single consumer.** `listen()` returns a stream for exactly one reader; a second simultaneous consumer is a programmer error.
- **Completion.** Iteration ends when the tunnel transitions to `closed` — without throwing on normal close; the code and reason are available via `closed`.
- **Bounded queue is an invariant.** The incoming buffer is bounded by the **kernel option** `TunnelOptions.inboundQueueBytes` (default ~8 MiB). Limits from `welcome` do not reach here: the kernel does not parse `welcome`, and `maxInflight` is host policy, not buffer size. A slow consumer must not balloon memory: filling the queue past the limit closes with `close(1009, "inbound_overflow", { hard: true })`.
- **`welcome.limits.maxBody` is advertised honestly.** The wire caps split by direction (0.9.15): an `Op` REQUEST body is capped at 128 KiB (`OP_REQUEST_MAX_BYTES`) and an `OpResult` RESULT body at 256 KiB (`OP_RESULT_MAX_BYTES`) in `@muzzle/wire` — the codec will not accept more regardless of any advertised limit, and both stay under the global 512 KiB `WIRE_MAX_BODY`. `welcome.limits.maxBody` advertises the REQUEST cap: the server host clamps `MUZZLE_OPS_FRAME_BYTES` per direction (`clampOpRequestBytes`/`clampOpResultBytes` in `server/src/core/ops.ts`), so the welcome never promises more than the codec accepts (a one-time `console.warn` when the knob exceeds the larger result cap); values below the caps are advertised as-is. The knob defaults to the result cap, so a stock Hub advertises 128 KiB requests and derives ~256 KiB result budgets; lowering it lowers both directions.
- **Risk we accept.** A host that forgets to read `listen()` gets 1009 after one dead window instead of unbounded memory growth. This is a deliberate trade: a clear failure instead of OOM. In Step 6 a test must cover this path.

## Dispatch policy (hosts)

The kernel yields messages one by one and does not decide for the host how many handlers may run concurrently. The policy must be chosen explicitly:

- **`op` — queue + a separate dispatcher under `maxInflight`** (from `welcome.limits`). The read loop does not await a slot: it puts `op` on the queue and keeps reading, so `eventAck`/`drainAck`/`renew` are not stuck behind a heavy handler. The queue is bounded by `maxQueuedOps` (default `max(16, maxInflight × 4)`); overflow yields a retryable `error { code: "overloaded" }` instead of memory growth. Responses are correlated by `opId`; response order is not guaranteed.
- **`eventAck`, `drain`, `drainAck` — inline.** These are cheap state updates; they must not sit in the queue behind a heavy `op` (for sudo, `event.revoke` must fire immediately).
- **`bye`, `ping`, `pong` — kernel, before the queue.** Keepalive and close are never blocked by the domain.

Why not `await handleOp` in the loop: that introduces head-of-line blocking within one tunnel — a heavy request delays subsequent `op` messages and events of the same exclave. Spawn + a limit removes HOL while preserving concurrency and memory limits. The fleet is never blocked anyway: each tunnel has its own loop, and a slow exclave affects only itself.

## Exclave session lifecycle

```
idle → connecting → connected → backoff → connecting → …
         │             │           │
         └─────────────┴───────────┴──→ stopped  (stop(), policy → null)
```

- `connecting` — the session called `dialer.dial`; `connectGen` is already incremented, `currentTunnel` is still `null`.
- `connected` — handshake reached `ready`; fires `onConnected(tunnel, ready, gen)`; auto-renew starts if `shouldRenew(ready)`.
- `backoff` — the tunnel closed; `onDisconnected(info, gen)`, then `reconnect.nextDelayMs(attempt, info)`. `null` means reconnect is forbidden, transition to `stopped`.
- `stopped` — the session will not start again; `stop()` is idempotent.
- The terminality of `4401`/`4402`/`4403` is decided by **policy**, not by the session: `DEFAULT_RECONNECT_POLICY` returns `null` for them, but a host could, for example, reconnect after a pin change. No policy means no reconnect.
- `4409 session_conflict` carries `retryAfterMs` structurally in `BYE`; the client no longer parses `stale_ms` from the reason text.
- A scheduled `BYE` from the server (`1001`) honestly puts the session into `backoff`, and all pending ops are rejected — there is no masking via `deferredRetry`/`gracefulPeer`.
- Cleanup runs after the read loop has drained the queue: the final `error`/`enrollResult` reaches the handler **before** `onDisconnected`, and attempts do not overlap.
- auto-renew lives within one attempt: `send(renew)` on the current tunnel, `onCertNext` saves the next certificate, no new connection is opened. Default delay is half the time remaining until `ready.expiresAt` (capped by the 32-bit timer), one renew per attempt.

## Hub slot arbitration

1. `listener.listen(onAccepted)` → `accepted.attach(hooks)`;
2. `auth.resolvePeer(peer)` → `exclaveId`; rejection — close before creating the tunnel (zero-state). `exclaveId: null` means "certificate not yet known": such a connection only serves `ENROLL` (if `onEnroll` exists), otherwise it is terminated before `createTunnel`;
3. `createTunnel({ socket, … })` → `tunnel.start()` → `for await` loop on the tunnel → `auth.onHello(exclaveId, hello, tunnel)` / `auth.onAttest`: `onHello` receives `tunnel` and generates `sessionId` once — the same `sessionId` goes into `WELCOME`, is written to the `sessions` row, and is used in `op_logs`;
4. `admit()`: if there is no live tunnel for `exclaveId`, record it in `tunnels` and call `notify.onAdmitted`; if there is one, apply `slotPolicy`:
   - `"evict-old"` — close the old one with `close(4410, "superseded")`, `notify.onEvicted(old, new)`, admit the new one;
   - `"reject-new"` — close the new one with `close(4409, …)` with `retryAfterMs`, leaving the live tunnel untouched.
5. **Presence / liveness:** kernel `ping`/`pong` is still not exposed outward; the v2 adapter updates `sessions.last_heartbeat_at` (and in-memory presence) on a heartbeat tick based on tunnel activity without an app-level `op`; `exclaves.last_seen_at` is written on `resolvePeer`/`onAttest`, and the API merges in-memory presence.
6. `tunnel.closed` resolves — remove from `tunnels` (only if this is still the admitted tunnel of this exclave) and call `notify.onClosed`. A rejected handshake before `admit()` never enters `tunnels`, eviction, or notifications.
7. **Graceful shutdown / `drain(exclaveId, …)`:** the transport sends `DRAIN` (moving the tunnel to `draining`), waits for tunnels to close or the 5s deadline to expire, and then calls `close(1001, "server_shutdown")`. After `DRAIN_ACK` the tunnel closes with `1000 "drained"` only when its own `inflight` and op queue are empty; the peer sees `1000 "drained"`, but the session row records `server_shutdown` via `closeReasonFor`. If no ack arrives before `deadlineMs`, hard close.

## Adoption plan (Step 6 complete)

**Cutover without dual-mode:** the previous transport is fully removed — there is no feature flag and no second port; deployment is one atomic cutover of server + clients. `contract-bench` speaks the native wire.

**Removed / absorbed by the kernel:**

- `@muzzle/protocol/frame`, `clients/basic/src/channel/{socket,heartbeat,wire,state}.ts` — replaced by `@muzzle/wire` + `@muzzle/tunnel`;
- `clients/basic/src/channel/heartbeat.ts` and the manual `FrameParser` — keepalive and framing live in the kernel (`deadWindowMs`); the server's `heartbeat.ts` remains for admin WS and stale-sweep, while the exclave timer is now kernel-side;
- `BoundedSocketWriter` — atomic write + graceful FIN in the kernel writer.

**Remains domain-owned:**

- identity (certificates, pins, fingerprint), domain close-reason semantics, reconnect/backoff, session state, protocol phase, host hub modules, admin WS (`server/src/features/hub/transport-ws-admin.ts`).

**Replaced by hosts (and YAGNI facade simplifications):**

- `clients/basic/src/channel/assemble.ts` → assembly of `createExclaveSession` + `createBunDialer`; the client facade exposes `onEvent` (needed by the sudo gate), but not `onDrain`, does not read `opsPerWindow`/`windowMs`, and has no `hasSecretsProtocol`;
- `server/src/features/hub/transport-tcp-exclave.ts` + `ports-v2.ts` → `createHubServer` (`createBunListener` + `HubAuthPort` + `HubOpsPort` + `HubNotifyPort`);
- `enroll`/`renew` in `@muzzle/tunnel` and placeholder fields in `@muzzle/wire` are kept as a library surface for future features (online rotation); the event plane is already used by the sudo gate.

## Sudo hooks (implemented)

**Status at `8e3d83c`:** the hooks are wired into the working sudo gate; this describes
the current wiring, not placeholders. For the historical plan and rationale see
`docs/design/sudo-gate.md` (the older phase-plan documents were removed before publication).

- `attest.posture` — a field of `Attest` (`packages/wire/src/messages/handshake.ts`); the hub
  stores it in `exclaves.last_posture_json`/`last_posture_at` (cap 8 KiB, empty `{}` does
  not overwrite the previous posture) and uses it for `Ready.sudoEnabled` and
  rotation status. Posture is not parsed only for a broken/oversized object —
  such a frame does not break the handshake.
- `ready.sudoEnabled` — computed from `sudo_enabled` + elevating posture
  (`resolveSudoEnabled` in `server/src/features/hub/ports-v2.ts`); `false` by default
  until the operator enables the gate.
- `event sudo.revoke { reason, killInFlight }` and `event sudo.state { enabled }` —
  travel via `HubServer.sendEvent`/`ExclaveEventPort`; `HubOpsPort.onEventAck`
  remains optional and is not wired in `app.ts`. The client facade
  (`clients/basic/src/channel/assemble.ts`) exposes `onEvent`, and `TcpApi`
  handles both event kinds.
- `op sudo.request` / `sudo.status` / `sudo.report` — present in `OPS_METHOD_NAMES`
  (`packages/protocol/src/vocabulary.ts`). The signed grant travels only in
  `OpResult` (envelope ≤ 16 KiB, frame ≤ 256 KiB since 0.9.15), `Event` carries only a nudge;
  `approve`/`lease` remain TODO and are not yet available.

## Prior art

- hashicorp/yamux, xtaci/smux — shared kernel + roles, multiplexing over one stream;
- snapview/tungstenite-rs — shared kernel with a `Role`, close semantics over WebSocket;
- uNetworking/uWebSockets, websockets/ws — one connection shape for both sides, backpressure and close-vs-terminate (graceful FIN must not break a partial write);
- grpc-go `Transport` vs `ClientConn`/`Server`, tonic `transport` vs `channel`/`server` — exactly B-lite: one connection in the kernel, reconnect and accept in the hosts;
- Go `net/http` `Conn` vs `Server`, ws `WebSocket` vs `WebSocketServer` — per-connection core and listener/hub as separate layers;
- tokio::io::duplex, Go `net.Pipe` — DI byte socket, the basis for the in-memory test socket;
- Web Streams `ReadableStream` (single consumer, backpressure, close) — model for `listen()` as an async iterator with a bounded queue;
- RFC 6455 (codes 4000–4999 for applications, 1009 for overflow); RFC 4253 (seq in SSH is needed for MAC — TLS plays that role here).

## Five mandatory fixes

**(a) Timeouts: kernel and host.** `closeTimeoutMs` (default 3–5s) and `deadWindowMs` are kernel timeouts (`TunnelTimingOptions`), and the kernel enforces them; `heartbeatMs` and `inboundQueueBytes` (kernel options) live there too and both hosts pass them to `createTunnel`. The kernel fallback is the shared matrix exported from `@muzzle/tunnel` (`DEFAULT_HEARTBEAT_MS` 30s, `DEFAULT_DEAD_WINDOW_MS` 90s = 3x the heartbeat, aligned with the Hub's `MUZZLE_SESSION_HEARTBEAT_MS`/`MUZZLE_SESSION_TIMEOUT_MS` defaults); a dead window must stay strictly above the heartbeat (`deriveDeadWindowMs` floors an explicit window at heartbeat + 1). The server transport passes `deadWindowMs = sessionTimeoutMs` (`MUZZLE_SESSION_TIMEOUT_MS`, floored at heartbeat + 1 in the config) so the kernel does not kill a silent tunnel on a mismatched default. The kernel never parses `welcome` itself: once the welcome is validated (exclave) or written (hub), the host calls `tunnel.reconfigureTiming({ heartbeatMs: welcome.heartbeatMs, deadWindowMs: deriveDeadWindowMs(...) })`, which re-arms the keepalive pair with the negotiated values without resetting `lastInboundAt`; a reconnect creates a fresh tunnel on the fallback until the new welcome arrives. The pre-TLS handshake on the listener side is bounded by `preTlsTimeoutMs` (default 10s, `@muzzle/tunnel/bun`). `handshakeTimeoutMs` (default 5–10s) is **host-owned** and covers the **whole attempt**, including dial: the kernel does not know the `ready` phase, so the deadline is held by the host (`ExclaveSession`, `HubServer`) which calls `tunnel.close(...)` itself on expiry; the session additionally aborts a hung dial and ignores its late result.

**(b) Partial-write invariant.** The current unfinished buffer is stored separately from the queue of complete frames. `close()` queues BYE **after** the current partial frame (and may cancel not-yet-started app frames from the queue), then FIN waits for the backlog to drain. BYE never slips inside a partially written frame.

**(c) Control frame over backlog.** If there is no room for BYE in the backlog, the kernel does not wait for `closeTimeoutMs` and terminates immediately: the promise "BYE will be sent" must not turn into a five-second hang.

**(d) Phases and inline enforcement — in the hosts, not the tunnel.** `ProtocolPhase` (`handshaking` / `ready` / `draining`) is a host-owned connection state type (moved to `types.ts`); there is no separate TS phase table. Each host checks the phase inline in its `switch`: each `case` checks the allowed phase, and a violation or `default` closes the connection with `1002` from the host, while handshake order remains in host flags (`handshakeStep`/`welcomeSent`/`enrollOnly`). The normative message matrix lives in this document. `@muzzle/wire` and the kernel remain phase-blind (the kernel still rejects malformed frames with `1002` without judging message semantics).

**(e) In-memory test ByteSocket.** It must deliver data **asynchronously** (via a microtask/queue, not synchronously inside `write`) and have a configurable `maxWindowBytes` (how many bytes the buffer can accept; beyond that `write` returns partial/false). We record this in the design and types now; implementation comes in the testing step.
