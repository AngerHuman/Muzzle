/**
 * The per-method op deadline matrix and retry classification — the single
 * owner (SSOT) of how long one op may take at each layer and whether a
 * timed-out op may be retried. Every surface imports from here so the
 * layers cannot drift apart silently:
 *
 *   client/wire deadline  >  Hub-enforced deadline  >  navigator internal bound
 *
 * - The CLIENT deadline (`opClientDeadlineMs`) is the local wait an exclave
 *   client (clients/basic `TcpApi`, the e2e wire driver) arms for one op.
 * - The HUB deadline (`opHubDeadlineMs`) is the cap the Hub enforces on the
 *   caller's `op.deadlineMs` (server `tunnel-ports.ts`): the Hub aborts the
 *   in-flight work and answers one structured `op_timeout` error when it
 *   fires. It is strictly below the client deadline, so a well-behaved
 *   client always receives the structured `op_timeout` answer before its own
 *   local timer fires.
 * - The NAVIGATOR bound is the internal timeout the navigator
 *   (`navigator/src/sessions.ts`) arms per operation; the Hub deadline sits
 *   above it with an explicit margin so a slow-but-alive navigator answer
 *   is never cut off by the Hub while the navigator still completes it.
 *
 * Margins (documented, not magic):
 * - browser.open: navigator launch bound 120 s; the Hub's own openSession
 *   wait is config-driven (`browserOpenReadyTimeoutMs`, default 150 s) and
 *   must stay below the Hub op deadline; Hub op deadline 170 s (150 s
 *   default config wait + 20 s margin), client 180 s (Hub + 10 s transport
 *   margin). A client timeout below the Hub deadline would abandon an open
 *   the Hub still completes — an orphan browser session.
 * - browser.screenshot: navigator 60 s, Hub 65 s (+5 s), client 70 s (+5 s).
 * - the other browser ops (navigate/reload/act/snapshot/fill_secret/downloads/
 *   close/profiles): navigator 30 s, Hub 35 s (+5 s), client 40 s (+5 s).
 * - update.fetch: no navigator bound (a Hub-side chunk read); Hub 25 s,
 *   client 30 s (+5 s each side).
 * - browser.request_takeover (HITP Phase 1 PR 3): no navigator bound (a
 *   Hub-local synchronous dispatch + one operations-row insert); Hub 25 s,
 *   client 30 s — the update.fetch shape, pinned explicitly so it never
 *   falls back to the flat default.
 * - every other method: client 10 s (the historical flat default), Hub 9 s
 *   (+1 s margin).
 *
 * Retry classification (`isRetryableOp`): only safe idempotent/read-only
 * methods may be retried after a timeout. An `idempotencyKey` on the op makes
 * a safe retry EXPLICIT (the Hub can dedupe it); it never makes a
 * non-idempotent op safe — non-idempotent ops (browser.open, browser.act,
 * secrets.inject, ...) must never be auto-retried on timeout, because the
 * timed-out attempt may still complete server-side (a retried browser.open
 * would orphan the first session).
 */

import { OPS_METHOD_NAMES, type OpsMethodName } from "./vocabulary";

/** One method group's three-layer deadline contract, in milliseconds. */
export interface OpDeadlineSpec {
  /** The client/wire deadline: the local wait an exclave client arms. */
  readonly clientMs: number;
  /**
   * The Hub-enforced cap on the caller's `op.deadlineMs`; strictly below
   * `clientMs` so the structured `op_timeout` answer beats the client timer.
   */
  readonly hubMs: number;
  /**
   * The navigator internal bound this op's work is already bounded by, when
   * one exists (absent for Hub-local ops like update.fetch). The Hub deadline
   * sits above it with an explicit margin.
   */
  readonly navigatorMs?: number;
}

/** The default group: every method without an explicit entry. */
export const OP_DEADLINE_DEFAULT: OpDeadlineSpec = { clientMs: 10_000, hubMs: 9_000 };

/** browser.open: launch + context setup; see the module doc for the margins. */
export const OP_DEADLINE_BROWSER_OPEN: OpDeadlineSpec = {
  clientMs: 180_000,
  hubMs: 170_000,
  navigatorMs: 120_000,
};

/** browser.screenshot: a capture can approach the ops frame budget. */
export const OP_DEADLINE_BROWSER_SCREENSHOT: OpDeadlineSpec = {
  clientMs: 70_000,
  hubMs: 65_000,
  navigatorMs: 60_000,
};

/**
 * The other navigator-driven browser ops (navigate/reload/act/snapshot/
 * fill_secret/downloads/close/profiles): each is bounded navigator-side at
 * 30 s. 0.9.19: browser.reload joins this group; like navigate it is NOT in
 * RETRYABLE_OPS (a timeout may mean the reload already applied).
 */
export const OP_DEADLINE_BROWSER_OP: OpDeadlineSpec = {
  clientMs: 40_000,
  hubMs: 35_000,
  navigatorMs: 30_000,
};

/** update.fetch: a Hub-side artifact chunk read; no navigator bound. */
export const OP_DEADLINE_UPDATE_FETCH: OpDeadlineSpec = { clientMs: 30_000, hubMs: 25_000 };

/**
 * browser.request_takeover (HITP Phase 1 PR 3): a Hub-local op — the
 * synchronous takeover-state dispatch plus one operations-row insert, no
 * navigator I/O — so it takes the update.fetch shape (30 s client / 25 s
 * Hub, no navigator bound) instead of the navigator-driven browser-op
 * group. It is excluded from BROWSER_OP_GROUP below and pinned here
 * explicitly so it can never fall back to the accidental 10 s/9 s default.
 */
export const OP_DEADLINE_BROWSER_REQUEST_TAKEOVER: OpDeadlineSpec = {
  clientMs: 30_000,
  hubMs: 25_000,
};

/**
 * operations.wait (0.10.0 PR 1): a bounded long-poll slice. The Hub holds the
 * wait up to its 25 s cap and answers the current structured snapshot before
 * the deadline fires, so the client's 30 s timer is only a transport
 * backstop. Retryable: a wait reads state, it never mutates it.
 */
export const OP_DEADLINE_OPERATIONS_WAIT: OpDeadlineSpec = {
  clientMs: 30_000,
  hubMs: 25_000,
};

/**
 * operations.claim (0.10.0 PR 1): the one-shot atomic consume plus the
 * materializer's work (PR 2/3: grant signing, vault reveal, browser fill).
 * Sized with headroom above the browser-op group (40 s/35 s) for the
 * Hub-side fill. NOT retryable: the consume is one-shot — a timeout may mean
 * the operation was already consumed.
 */
export const OP_DEADLINE_OPERATIONS_CLAIM: OpDeadlineSpec = {
  clientMs: 40_000,
  hubMs: 35_000,
};

/**
 * The browser ops that share the 30 s navigator bound group — DERIVED from
 * the shared catalog (SSOT-15), never listed by hand: every `browser.*`
 * method except the ones with their own explicit specs below (open,
 * screenshot and the Hub-local request_takeover) belongs to this group, so
 * a newly cataloged browser method cannot silently fall back to the 10 s/9 s
 * default. The contract test pins the derivation at runtime.
 */
const BROWSER_OP_GROUP: readonly OpsMethodName[] = OPS_METHOD_NAMES.filter(
  (name) =>
    name.startsWith("browser.") &&
    name !== "browser.open" &&
    name !== "browser.screenshot" &&
    name !== "browser.request_takeover",
);

/**
 * The per-method matrix. Methods absent from it take `OP_DEADLINE_DEFAULT`.
 * Keyed by the shared `OPS_METHOD_NAMES` vocabulary so a renamed method
 * fails to compile here instead of drifting silently.
 */
export const OP_DEADLINE_MATRIX: Readonly<Partial<Record<OpsMethodName, OpDeadlineSpec>>> = {
  "browser.open": OP_DEADLINE_BROWSER_OPEN,
  "browser.screenshot": OP_DEADLINE_BROWSER_SCREENSHOT,
  "browser.request_takeover": OP_DEADLINE_BROWSER_REQUEST_TAKEOVER,
  ...Object.fromEntries(BROWSER_OP_GROUP.map((method) => [method, OP_DEADLINE_BROWSER_OP])),
  "update.fetch": OP_DEADLINE_UPDATE_FETCH,
  "operations.wait": OP_DEADLINE_OPERATIONS_WAIT,
  "operations.claim": OP_DEADLINE_OPERATIONS_CLAIM,
};

/** The deadline spec one method takes (the default group when unlisted). */
export function opDeadlineSpec(method: string): OpDeadlineSpec {
  return OP_DEADLINE_MATRIX[method as OpsMethodName] ?? OP_DEADLINE_DEFAULT;
}

/**
 * The client/wire deadline for one method: the local wait an exclave client
 * arms. Unknown methods take the default group (fail-closed: no method gets
 * an unbounded wait by omission).
 */
export function opClientDeadlineMs(method: string): number {
  return opDeadlineSpec(method).clientMs;
}

/**
 * The Hub-enforced deadline cap for one method: the maximum `op.deadlineMs`
 * the Hub honours. Strictly below the client deadline, so the Hub's
 * structured `op_timeout` answer always beats a well-behaved client's local
 * timer. The Hub clamps the caller's deadline to `min(caller, this cap)`.
 */
export function opHubDeadlineMs(method: string): number {
  return opDeadlineSpec(method).hubMs;
}

/**
 * Safe-to-retry methods: idempotent or read-only ops whose repeated
 * execution cannot corrupt state or orphan resources. A timeout on one of
 * these MAY be retried by the caller — explicitly, with the same
 * `idempotencyKey` when one is used.
 */
const RETRYABLE_OPS: ReadonlySet<string> = new Set<string>([
  "secrets.list",
  "secrets.get",
  // 0.10.0 PR 2: `sudo.status` retired; the operation state is read through
  // operations.get/wait below.
  "update.check",
  "update.fetch",
  "browser.snapshot",
  "browser.screenshot",
  "browser.downloads",
  "browser.profiles.list",
  "browser.close",
  // HITP Phase 1 PR 3: browser.request_takeover is idempotent by
  // construction — a duplicate request while a takeover is requested/active
  // returns the SAME operation instead of creating a second one, so a
  // timeout retry is safe (it re-reads the in-flight request rather than
  // duplicating it).
  "browser.request_takeover",
  // 0.10.0 PR 1: reads of the operation state. operations.claim (one-shot
  // consume) and operations.cancel (a mutation) are deliberately absent.
  "operations.get",
  "operations.wait",
]);

/**
 * Whether a timed-out op of this method may be retried. Unknown methods are
 * NOT retryable (fail-closed): an unlisted method's side effects are
 * unknown, so a blind retry is refused. Non-idempotent ops (browser.open,
 * browser.navigate, browser.reload, browser.act, browser.fill_secret,
 * browser.profile.delete, secrets.inject, sudo.request, sudo.report,
 * sudo.execdDownloadToken, operations.claim, operations.cancel) are
 * never auto-retried on timeout — the timed-out attempt may still complete
 * server-side. An `idempotencyKey` makes a safe retry explicit; it never
 * makes a non-idempotent op safe.
 */
export function isRetryableOp(method: string): boolean {
  return RETRYABLE_OPS.has(method);
}
