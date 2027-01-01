# HITP browser takeover — design (Phase 1)

**Status:** implemented (HITP Phase 1, PRs 1–5). This is the design record of
shipped behavior, not a plan.

HITP (Human-In-The-Loop Protocol) Phase 1 gives a human operator a live view
of an agent-driven browser session and an exclusive takeover channel: the
agent can hand control to the operator (e.g. to complete a CAPTCHA or MFA
challenge it cannot solve itself), the operator works in the web console's
`/browser` page (`BrowserPage` + `BrowserLiveModal`), and control returns to
the agent on release. Automated MFA/CAPTCHA solving remains out of scope —
the operator completes challenges manually in the live view.

Source of truth for every fact below: `packages/protocol/src/browser-dto.ts`
and `packages/protocol/src/browser-takeover.ts` (the shared contracts and
`BROWSER_TAKEOVER_LIMITS`), `server/src/features/browser/` (the Hub state
machine, REST routes, live relay and transport), `navigator/src/control-api.ts`
and `navigator/src/input-gate.ts` (the navigator endpoints and the shared
input gate), and `web/src/` (the console consumer). The navigator runtime
itself is documented in [navigator.md](navigator.md); the operation lifecycle
rides the unified operations plane — [operations.md](operations.md) — and the
policy decision that gates the agent op lives in [capability.md](capability.md).

## 1. Architecture

```text
agent --browser.request_takeover--> Hub (in-memory BrowserSession.takeover
                                       state machine: none|requested|active)
                                       │ creates a browser.takeover operations
                                       │ row (waiting_human, requires_approval=0)
                                       ▼
operator (web console /browser) --REST claim/release--> Hub
                                       │ navigator POST /sessions/:id/takeover-state
                                       ▼
                                       │ WS /ws/browser/sessions/:id/live
                                       │ (binary JPEG frames + JSON control)
                                       ▼
                                     navigator (live-frame / operator-input)
```

- **Agent side.** `browser.request_takeover` (MCP tool
  `browser_request_takeover`) asks the Hub to hand the session to a human. The
  Hub creates a `browser.takeover` operation through the generic operations
  plane (`waiting_human`, `requires_approval = 0`, so it never appears in
  `/api/approvals`; `expires_at = min(now + 5 min, grantExpiresAt)`). Duplicate
  requests while a takeover is requested or active are idempotent and return
  the same operation. While the takeover state is not `none`, every other
  agent browser op on the session fails fast with `takeover_active`
  (`browser.close` is exempt and always succeeds, cancelling the takeover).
- **Hub state machine.** `BrowserSession.takeover` (in-memory, no new table,
  no `DB_SCHEMA_VERSION` bump) is the single owner of the takeover states
  `none | requested | active` plus the lease and timers. The `operations` row
  uses only the generic lifecycle: `waiting_human` while requested/active →
  `ready` on operator release (via the standard `decideOperation` approve path,
  60 s claim window) → `consumed` when the agent claims it through
  `wait_for_operation`; `cancelled`/`expired`/`failed` on abort/timeout/crash.
  Claiming extends the row's `expires_at` (atomically, never reviving a
  terminal row) to cover the active-max deadline, clamped by
  `session.grantExpiresAt`.
- **Operator REST.** `GET /api/browser/sessions` lists sessions with a safe
  projection; `POST /api/browser/sessions/:id/live-ticket` mints a live-view
  ticket; `POST .../takeover/claim` and `POST .../takeover/release` drive the
  state machine (claim mints the exclusive `leaseId`, release returns control).
- **Live view.** The console's `/browser` page (`BrowserPage`) lists sessions
  and opens `BrowserLiveModal`, which connects to
  `WS /ws/browser/sessions/:id/live`. The Hub relay runs one capture loop per
  session (single-flight navigator `live-frame`), fans frames out to at most
  **1 controller + 2 viewers**, paces them adaptively (≤5 fps with an active
  visible controller, ≤1 fps idle-visible, 0 while hidden), and enforces
  credit-based backpressure: each subscriber holds one credit, spent by every
  outbound frame (binary or `frame_suppressed`) and returned by the client's
  `frame_ack`; while the credit is spent, newer frames are dropped for that
  subscriber (latest-frame-wins). Controller input is rate-limited to a 20 Hz
  token bucket with latest-wins coalescing of `mouse_move`/`wheel`.
- **Navigator endpoints.** `POST /sessions/:id/live-frame` returns
  `200 image/jpeg` (with `X-Frame-*` headers) for a new frame, or
  `200 application/json` `{kind:"unchanged"}` / `{kind:"suppressed", reason}`
  with zero pixel bytes; it runs under the same `withScreenshotProtection`
  mask/reveal-scan path as agent screenshots. `POST /sessions/:id/operator-input`
  dispatches the ten operator input events through the **shared low-level input
  gate** (`navigator/src/input-gate.ts`) also used by `browser_act`:
  `withSessionLock` + the `native-ui.ts` shortcut denylist with
  `heldModifiers`/`heldMouseButtons` tracking (so `key_down("Control")` +
  `key_down("w")` cannot bypass single-combo checks) and stuck-input release;
  blocked shortcuts answer `422 shortcut_blocked`. `POST /sessions/:id/takeover-state`
  `{active}` sets/clears the takeover flag: `active: true` suppresses recording
  fail-closed (see §4), `active: false` releases all held keys/buttons.
- **Admin events.** `/ws/admin` broadcasts `browser.takeover.updated` with the
  compact metadata payload `{sessionId, status, operationId, reason, claimedBy,
  expiresAt}` and includes an optional `activeTakeovers` count in the
  snapshot; the console uses these to keep the `/browser` rows live.

### Wire frames on `/ws/browser/sessions/:id/live`

- **Binary frames (Hub → client):** a fixed 12-byte big-endian header
  (`seq u32`, `width u16`, `height u16` in CSS pixels, `reserved u32 = 0`)
  followed by raw JPEG bytes (codec helpers in
  `packages/protocol/src/browser-dto.ts`). The client sets
  `binaryType = "arraybuffer"`, parses the header with `DataView`, and decodes
  the JPEG slice via `createImageBitmap`.
- **JSON control frames.** Client → Hub: `auth` (first frame, see §2),
  `frame_ack {seq}`, `visibility {hidden}`, `input {leaseId, event}`. Hub →
  client: `auth_ok {role, takeover, viewport}`, `frame_suppressed {seq, reason:
  "sensitive"|"unmaskable"}` (zero pixel bytes — the client clears the canvas
  and shows a redaction overlay), `takeover_state {takeover}`, `error {code,
  message}`.
- **Close codes:** `4001` auth/ticket failure or the 5 s auth-frame timeout,
  `4002` subscriber cap (1 controller + 2 viewers reached), `4004` the browser
  session ended, `4401` the admin session was revoked/expired. These are
  browser-live codes, separate from `@muzzle/wire` `WIRE_CLOSE_CODES`.
- **Disconnect grace:** when the controller's WS drops during an active
  takeover, the lease survives for 30 s (`disconnectGraceMs`); the same
  operator reconnecting with a fresh live ticket and the same `leaseId`
  resumes as controller, otherwise the takeover expires to `none`.

## 2. Auth model

- Every REST route and the WS upgrade require the **admin session**
  (`withAdmin`); mutations additionally pass the same-origin **Origin CSRF
  guard** (`originAbsentOrCross` — a cookie-carrying request with a missing or
  cross-origin `Origin` is refused) and the JSON Content-Type requirement, and
  every surface calls `authorizeSessionAccess()` after authentication.
- **Live tickets.** `POST /api/browser/sessions/:id/live-ticket` (body `{}`)
  mints a 256-bit single-use ticket, bound to one `sessionId` AND one operator
  identity, with a 30 s TTL (lazy expiry + periodic sweep; pending tickets are
  revoked with the session). The ticket is returned exactly once, in the
  response body — never in a URL, never in a log line.
- **WS auth.** The first frame on the socket must be
  `{type:"auth", ticket, leaseId?}` within 5 s, else the socket closes `4001`.
  The ticket is consumed atomically on use (replay, wrong-session, expired or
  URL-query tickets all fail `4001`). A presented `leaseId` that matches the
  live active lease (and the same operator) authenticates the socket as
  **controller**; everyone else is a **viewer** (view-only, no input channel).
- The transport mirrors the admin WS lifecycle: the socket is bound to the
  admin session token hash/expiry, `auth.onSessionRevoked` closes it `4401`,
  and expiry is re-checked per frame/pong plus a heartbeat sweep.

## 3. Threat model / zero-leak

The live view is a high-bandwidth window into a browser the agent drives, so
every surface is metadata-only by construction:

- **Projections, not raw state.** `GET /api/browser/sessions` returns a safe
  projection (`sessionId`, `exclaveId`, `status`, `urlHost`, `createdAt`,
  `grantExpiresAt`, `takeover:{status, operationId, reason, claimedBy,
  expiresAt, viewerCount}`) — the raw `BrowserSession` never leaves the
  service. `urlHost` is the **hostname only** of the last completed navigation
  (no path, query or credentials).
- **Never logged.** Pixels, keystrokes, typed text, coordinates and live
  tickets never appear in any log line, `ops_log` row, `operations` row or
  audit row — not on the Hub, the navigator, the exclave or the target. The
  one deliberate exception is the `leaseId`: it is whitelisted metadata on
  the Hub's `session.takeover` lifecycle log lines ONLY (pinned by
  `server/test/browser-takeover.test.ts`), and never appears in `ops_log`,
  `operations` rows, the agent audit trail, or navigator/exclave/target
  logs. The audit policy whitelists `{sessionId, operationId, reason}` for
  `browser.request_takeover`; service audit lines carry metadata only
  (sessionId, transition, reason — never input payloads). The
  `browser.takeover.updated` admin event is compact metadata, far below the
  64 KiB admin-event cap.
- **Fail-closed capture.** Live frames run through the same
  `withScreenshotProtection` path as agent screenshots (password masking,
  reveal scans). A page that cannot be verified safe yields
  `frame_suppressed` with **zero pixel bytes** (`reason: "sensitive"` when a
  filled password is revealed in plain text, `"unmaskable"` when a frame
  cannot be evaluated) — the client clears the canvas rather than keeping a
  stale image.
- **Recording suppressed fail-closed.** Once any takeover is claimed, the
  session's recording is suppressed irreversibly (see §4) and the video
  directory is wiped at close — the same fail-closed path as injected-password
  tracking.
- **Input confinement.** Operator input shares the agent's low-level input
  gate: browser-chrome shortcuts stay denied, held-modifier composition is
  tracked, and stuck keys/buttons are released when the takeover ends.

## 4. The recording-suppression tradeoff

Playwright's `recordVideo` is fixed at context launch and **cannot be paused
mid-session**. Suppressing recording during a takeover therefore cannot be
reversible: on the first claim the Hub calls `takeover-state {active: true}`
and the navigator sets `session.recordingSuppressed = true` **irreversibly**
for the rest of the session, discarding and wiping the video directory at
close (the capture then returns `null`). The tradeoff is deliberate: a
recording that captured an operator typing a password or solving a CAPTCHA
would be a secret leak, so the design fails closed — a claimed session simply
never produces a recording, even if the takeover is released seconds later.
Sessions that are never claimed keep their opt-in `recordVideo` behavior
unchanged.

## 5. Limits (`BROWSER_TAKEOVER_LIMITS`, `packages/protocol/src/browser-takeover.ts`)

| Limit               | Value            | Meaning                                                            |
| ------------------- | ---------------- | ------------------------------------------------------------------ |
| `requestTtlMs`      | 300 000 (5 min)  | how long a `requested` takeover waits for an operator claim        |
| `activeIdleMs`      | 300 000 (5 min)  | idle timeout of an `active` takeover without operator input        |
| `activeMaxMs`       | 900 000 (15 min) | hard cap of one `active` takeover                                  |
| `disconnectGraceMs` | 30 000 (30 s)    | grace after the controller WS disconnects before the lease expires |

All takeover deadlines and operation `expires_at` extensions are clamped by
`session.grantExpiresAt`; the grant expiry is never extended. Idle eviction of
the session itself is paused while a takeover is not `none` (the grant
expiry still applies). Relay-side caps: 1 controller + 2 viewers
(`LIVE_RELAY_MAX_VIEWERS`), adaptive FPS 5/1/0, a 20 Hz input token bucket
with latest-wins coalescing, and one in-flight frame credit per subscriber.
The live ticket TTL is 30 s (`LIVE_TICKET_TTL_MS`) with a 5 s auth-frame
window on the WS.
