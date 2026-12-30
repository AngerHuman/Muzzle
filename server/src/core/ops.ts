/**
 * Transport-neutral ops contract shared by the hub domain and its ops adapter.
 *
 * It lives in `core/` so `features/hub` (which owns the port) and
 * `features/secrets` (which implements it) can both depend on it without
 * importing each other: hub already depends on stats, stats on secrets, so a
 * secrets → hub import would close a feature cycle.
 */

import type { OpLogStatus } from "@muzzle/protocol";
import { OPERATION_LIMITS, type OperationErrorCode } from "@muzzle/protocol/operations";
import { IsOptional, IsString, MaxLength, Validator } from "@muzzle/validator";
import { MAX_OP_ID, OP_REQUEST_MAX_BYTES, OP_RESULT_MAX_BYTES } from "@muzzle/wire";
import type { ServerConfig } from "./config";
import { recentInTable } from "./ratelimit";
import { isRecord } from "./validation";

/** The slice of a live connection an ops handler is allowed to touch. */
export interface OpsPeer {
  readonly identity: { readonly exclaveId: string };
  /**
   * Transport session id when the peer is session-based (e.g. a v2 tunnel
   * session); absent for peers without one. Declared here so feature op
   * handlers can read it without casting to hub-specific types.
   */
  readonly sessionId?: string;
  /**
   * Capabilities the peer advertised in its HELLO (client -> server
   * direction); absent/empty when it sent none. The only wire change for
   * feature gating: e.g. `browser_direct_media_v1` tells the Hub the
   * exclave fetches media artifacts itself over the navigator ingress
   * instead of receiving inline base64.
   */
  readonly helloCapabilities?: readonly string[];
  /**
   * Sends a JSON payload; false ⇒ the frame did not leave whole (the socket is gone
   * or its send window is full). Never throws. Not an ack: true means the transport
   * accepted the bytes, not that the exclave received them.
   */
  send(payload: unknown): boolean;
}

/** Limits the server advertises in `welcome.limits` (client mirrors them). */
export interface ExclaveOpsLimits {
  maxOpFrameBytes: number;
  maxConcurrentOps: number;
  opsPerWindow: number;
  windowMs: number;
  sessionStaleMs: number;
}

/** One method's isolated rate window: its own limit, on the shared window length unless overridden. */
export interface MethodRateLimit {
  limit: number;
  windowMs?: number;
}

/**
 * What the ops handler tells the hub to put in `welcome`: the advertised
 * capabilities and limits. There is no protocol version here — one product
 * version covers every peer, and the wire frame header carries the only wire
 * revision (see `docs/versioning.md`).
 */
export interface ExclaveOpsDescriptor {
  capabilities: readonly string[];
  limits: ExclaveOpsLimits;
  /**
   * Methods that run on their own per-(exclave, method) sliding window instead
   * of the shared `limits.opsPerWindow` budget — for high-volume methods whose
   * op count is not a tool-call count (e.g. a chunked file transfer). Absent
   * means every method spends the shared window.
   */
  methodRateLimits?: Record<string, MethodRateLimit>;
  /**
   * Feature-owned audit hooks keyed by method. The hub's recorder delegates a
   * method's audit row to its hook when one is declared (the hook may replace
   * the ordinary row with zero, one or more rows); methods without a hook
   * record exactly as before. Neutral: no feature method names here.
   */
  auditPolicies?: Record<string, OpAuditPolicy>;
}

/** Outcome of dispatching one `op` frame, used for audit logging. */
export interface OpOutcome {
  status: OpLogStatus;
  errorCode: string | null;
  /** Set when the op touched an external source; absent for local ops. */
  sourceId?: string;
  /**
   * Sanitized observation a feature handler attaches for its audit hook
   * (e.g. manifest or chunk metadata). Never raw payloads, secrets or
   * response data.
   */
  audit?: unknown;
  /** Milliseconds until a rate-limited caller may retry, set by the rate gate. */
  retryAfterMs?: number;
}

/**
 * One audit row a hook asks the recorder to persist and broadcast. Synthetic
 * rows (`opId` null) carry a versioned audit payload in `params`; ordinary
 * rows carry the raw request params exactly as the wire sent them.
 */
export interface OpAuditRow {
  readonly opId: number | null;
  readonly params: unknown;
  readonly status: OpLogStatus;
  readonly errorCode: string | null;
  readonly durationMs: number;
}

/** Everything a hook sees about one settled op. */
export interface OpAuditContext {
  readonly exclaveId: string;
  readonly sessionId: string | null;
  readonly method: string;
  readonly opId: number | null;
  /** The raw request params, exactly as the wire carried them. */
  readonly params: unknown;
  readonly outcome: OpOutcome;
  /** Monotonic op start (`performance.now()`), for duration math. */
  readonly startedAt: number;
  /**
   * The traffic tag the peer advertised in its HELLO (`traffic_tag:<value>`,
   * 0.9.13), null when the token was absent or not whitelisted. Recorded
   * alongside every row of this op; independent of `outcome.sourceId`
   * (external secret_sources provenance) — the two never overload each other.
   */
  readonly trafficTag?: string | null;
}

/** Session-end notification: close, supersede, evict or shutdown. */
export interface OpAuditTeardownContext {
  readonly exclaveId: string;
  readonly sessionId: string | null;
  /** The hub's close reason; hooks map it onto their own vocabulary. */
  readonly reason: string;
}

/**
 * Records one audit row outside the rows an op call returns (idle timers,
 * teardown finishes), through the recorder's shared insert+broadcast path.
 * `method` is feature-owned knowledge. Never throws.
 */
export type OpAuditEmit = (method: string, row: OpAuditRow) => void;

/**
 * A feature-owned audit hook, declared through
 * `ExclaveOpsDescriptor.auditPolicies`. The recorder calls `onOp` instead of
 * writing the ordinary audit row and catches any throw, falling back to the
 * ordinary row — a hook can never break or delay the op response. Neutral: no
 * feature method names here; all feature behavior (payload shapes, correlation
 * keys, timers) lives in the declaring feature. One hook object may be
 * registered under several method keys; its `onTeardown` is notified once.
 */
export interface OpAuditPolicy {
  /**
   * Called after the op settled, INSTEAD of the ordinary audit row. Returns
   * the rows to record (empty suppresses); they share the op's
   * exclaveId/sessionId/method, synthetic rows use `opId` null and a
   * versioned payload. `emit` records rows produced outside this call
   * (timers) through the same insert+broadcast path.
   */
  onOp(ctx: OpAuditContext, emit: OpAuditEmit): OpAuditRow[];
  /**
   * Session-end notification (close, supersede, evict, shutdown). Closes the
   * hook's in-memory state for the session and emits finish rows through
   * `emit`. Must be idempotent.
   */
  onTeardown?(ctx: OpAuditTeardownContext, emit: OpAuditEmit): void;
}

/** The ordinary audit row for a settled op: opId set, raw request params. */
export function ordinaryAuditRow(ctx: OpAuditContext): OpAuditRow {
  return {
    opId: ctx.opId,
    params: ctx.params,
    status: ctx.outcome.status,
    errorCode: ctx.outcome.errorCode,
    durationMs: Math.max(0, Math.round(performance.now() - ctx.startedAt)),
  };
}

/**
 * The hub routes op messages to this handler; it never closes sockets and
 * promises never to reject (any defect becomes a `server_error` frame).
 */
export interface ExclaveOpsHandler<Peer extends OpsPeer = OpsPeer> {
  describe(): ExclaveOpsDescriptor;
  handle(conn: Peer, payload: Record<string, unknown>): Promise<OpOutcome>;
  /**
   * Session-end notification (T15): the hub calls this once per ended session
   * (close, supersede, evict, shutdown) so a handler can drop the ended peer's
   * in-memory state — the composed handler clears that exclave's rate windows
   * instead of leaking one table entry per exclave ever seen. Optional:
   * handlers without per-peer state omit it.
   */
  onSessionEnd?(exclaveId: string): void;
}

/**
 * Narrow hub push port so downstream features (e.g. sudo) never import
 * `features/hub`. Returns the allocated `eventId`, or `null` when no admitted
 * tunnel was in an eligible phase or the write failed.
 */
export interface ExclaveEventPort {
  sendEvent(exclaveId: string, kind: string, payload: unknown): number | null;
}

/**
 * The single copy of the shared ops error texts: the composer raises them
 * itself and the feature handlers reuse them, so the wire wording cannot
 * drift between copies. Vault-specific codes (not_found, upstream_*, …)
 * stay in the vault handler's own table.
 */
export const COMPOSE_ERROR_MESSAGES = {
  unknown_op: "Unknown operation.",
  bad_request: "Malformed operation request.",
  rate_limited: "Operation rate limit exceeded.",
  server_error: "Internal server error.",
} as const;

type ComposeErrorCode = keyof typeof COMPOSE_ERROR_MESSAGES;

/**
 * Maps an operations-domain error code onto the wire vocabulary the ops
 * handlers answer with (0.10.14 T44). The browser and vault handlers each
 * kept an identical switch; this is the single copy. Codes both wire
 * vocabularies carry pass through unchanged; every other domain code
 * (`operation_expired`, `exclave_revoked`, …) fails closed to `server_error`
 * — the exclave is not trusted with a domain-code oracle. The return union
 * is a subset of both handlers' wire code unions, so call sites need no
 * cast.
 */
export function mapOperationErrorCode(
  code: OperationErrorCode,
):
  | "bad_request"
  | "not_found"
  | "rate_limited"
  | "operation_already_consumed"
  | "operation_already_terminal"
  | "server_error" {
  switch (code) {
    case "bad_request":
    case "not_found":
    case "rate_limited":
    case "operation_already_consumed":
    case "operation_already_terminal":
      return code;
    default:
      return "server_error";
  }
}

/**
 * Frame admission stays hand-written, like the feature handlers: `opId` echoes `null` when unusable.
 */
export function parseOpId(raw: unknown): number | null {
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 1 && raw <= MAX_OP_ID
    ? raw
    : null;
}

/**
 * The operator's configured ops frame budget (`MUZZLE_OPS_FRAME_BYTES`)
 * clamped to the wire cap on an `Op` REQUEST body (exclave -> Hub):
 * `OP_REQUEST_MAX_BYTES` (128 KiB). The inbound DoS boundary never exceeds
 * the request cap, no matter how high the operator raises the knob.
 */
export function clampOpRequestBytes(opsFrameBytes: number): number {
  return Math.min(opsFrameBytes, OP_REQUEST_MAX_BYTES);
}

/**
 * The operator's configured ops frame budget clamped to the wire cap on an
 * `OpResult` RESULT body (Hub -> exclave): `OP_RESULT_MAX_BYTES` (256 KiB).
 * Outbound answers (browser snapshots, vault values, update chunks) are
 * bounded by this cap; the per-feature budget math subtracts its own
 * envelope headroom on top.
 */
export function clampOpResultBytes(opsFrameBytes: number): number {
  return Math.min(opsFrameBytes, OP_RESULT_MAX_BYTES);
}

/** The limits every ops handler advertises: the shared wire-contract slice of the config. */
export function buildOpsLimits(config: ServerConfig): ExclaveOpsLimits {
  return {
    maxOpFrameBytes: clampOpRequestBytes(config.opsFrameBytes),
    maxConcurrentOps: config.opsMaxConcurrent,
    opsPerWindow: config.opsLimit,
    windowMs: config.opsWindowMs,
    sessionStaleMs: config.sessionStaleMs,
  };
}

/** Feature-specific metadata riding an ok/err outcome (vault's sourceId, update's audit). */
export interface OpOutcomeExtra {
  sourceId?: string;
  audit?: unknown;
}

function outcomeExtra(extra: OpOutcomeExtra | undefined): { sourceId?: string; audit?: unknown } {
  return {
    ...(extra?.sourceId ? { sourceId: extra.sourceId } : {}),
    ...(extra?.audit !== undefined ? { audit: extra.audit } : {}),
  };
}

/**
 * The audit code recorded when an op's answer frame never left the transport
 * (T20 honest send contract): the row must not read as a delivered ok/err
 * when the peer never got the frame. Hub-level code, like `op_timeout` — it
 * stays out of the vault's `OPS_ERROR_CODES` table.
 */
export const OP_SEND_FAILED_ERROR_CODE = "send_failed";

/** Sends an `ok` frame; returns the outcome the hub logs. */
export function sendOpsOk(
  conn: OpsPeer,
  opId: number,
  result: unknown,
  extra?: OpOutcomeExtra,
): OpOutcome {
  const delivered = conn.send({ type: "ok", opId, result });
  // T20: an ok that never left must not be audited as one.
  if (!delivered) {
    return { status: "err", errorCode: OP_SEND_FAILED_ERROR_CODE, ...outcomeExtra(extra) };
  }
  return { status: "ok", errorCode: null, ...outcomeExtra(extra) };
}

/**
 * Sends an `err` frame; `details` is omitted from the frame entirely when
 * absent. Returns the outcome the hub logs.
 */
export function sendOpsError(
  conn: OpsPeer,
  opId: number | null,
  code: string,
  message: string,
  details?: Record<string, unknown>,
  extra?: OpOutcomeExtra,
): OpOutcome {
  const frame: Record<string, unknown> = { type: "err", opId, code, message };
  if (details) frame.details = details;
  const delivered = conn.send(frame);
  // T20: same honest contract as sendOpsOk — an error frame that never left
  // is recorded as the delivery failure, not as the answer the peer got.
  if (!delivered) {
    return { status: "err", errorCode: OP_SEND_FAILED_ERROR_CODE, ...outcomeExtra(extra) };
  }
  return { status: "err", errorCode: code, ...outcomeExtra(extra) };
}

// --- the optional idempotencyKey frame field (0.10.0 PR 2) -------------------------

export const OP_IDEMPOTENCY_KEY_MESSAGE = `idempotencyKey must be a string of at most ${OPERATION_LIMITS.maxIdempotencyKeyLength} chars.`;

/**
 * The optional `idempotencyKey` frame field DTO (0.10.0 PR 2 review S5):
 * capability adapters (sudo.request, secrets.get/inject) read it off the op
 * frame payload to dedupe transport retries. Structured input goes through
 * @muzzle/validator (AGENTS.md) — this replaces the handwritten
 * typeof/trim/length checks. Default (non-strict) options: the payload
 * carries hub-internal frame fields (signal, deadlineMs) next to
 * idempotencyKey, so unknown keys are ignored rather than rejected.
 * Decorator order is bottom-up: @IsOptional sits below the checks it guards.
 */
export class OpIdempotencyKeyDto extends Validator {
  @MaxLength(OPERATION_LIMITS.maxIdempotencyKeyLength, OP_IDEMPOTENCY_KEY_MESSAGE)
  @IsString(OP_IDEMPOTENCY_KEY_MESSAGE)
  @IsOptional()
  idempotencyKey?: string;
}

/** Thrown by `readOpIdempotencyKey` on a malformed key; callers map it to their wire error shape. */
export class OpsIdempotencyKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OpsIdempotencyKeyError";
  }
}

/**
 * Reads the optional `idempotencyKey` off one op frame payload. Absent or
 * blank/whitespace-only reads as NO key (null) — `""` must not become the
 * replay bucket every keyless request of an exclave would share. A present
 * key that is not a string or exceeds the bound throws
 * `OpsIdempotencyKeyError` (the caller answers bad_request); a present key is
 * bounded because it is written into an indexed column and kept for the
 * retention window, so an unbounded one is a storage DoS.
 */
export function readOpIdempotencyKey(payload: Record<string, unknown>): string | null {
  const result = OpIdempotencyKeyDto.validate({ idempotencyKey: payload.idempotencyKey });
  if (!result.ok) {
    throw new OpsIdempotencyKeyError(result.issues[0]?.message ?? OP_IDEMPOTENCY_KEY_MESSAGE);
  }
  const key = result.value.idempotencyKey;
  if (key === undefined || key.trim() === "") return null;
  return key;
}

// --- shared op-frame admission + outcome responders -----------------------------
//
// Every ops handler used to re-implement the same shell: parse the opId,
// require a string method and record params, refuse unknown methods, wrap the
// frame senders in local sendOk/sendErr pairs that also built the OpOutcome
// the hub logs, and turn any defect into a server_error frame. `admitOpFrame`,
// `createOpsResponder` and `dispatchOpFrame` own that shell once; each surface
// keeps its own error-text table (through `refuse` / the responder's
// `messages`) and its extra outcome metadata (vault's sourceId, the update
// handler's audit record).

/** The admission refusal codes every ops surface shares. */
export type OpAdmissionErrorCode = "bad_request" | "unknown_op" | "server_error";

/** Sends a refusal frame over the surface's own error-text table. */
export type OpAdmissionRefuse = (
  conn: OpsPeer,
  opId: number | null,
  code: OpAdmissionErrorCode,
) => OpOutcome;

/** A frame that passed admission: usable opId, dispatched method, record params. */
export interface AdmittedOpFrame {
  ok: true;
  opId: number;
  method: string;
  params: Record<string, unknown>;
}

/**
 * The one op-frame admission: parse the opId, require a string `method` and
 * record `params` (`bad_request` otherwise), then check the method against
 * the surface's dispatch table (`unknown_op` otherwise).
 */
export function admitOpFrame(
  conn: OpsPeer,
  payload: Record<string, unknown>,
  hasMethod: (method: string) => boolean,
  refuse: OpAdmissionRefuse,
): AdmittedOpFrame | { ok: false; outcome: OpOutcome } {
  const opId = parseOpId(payload.opId);
  const method = payload.method;
  const params = payload.params;
  if (opId === null || typeof method !== "string" || !isRecord(params)) {
    return { ok: false, outcome: refuse(conn, opId, "bad_request") };
  }
  if (!hasMethod(method)) {
    return { ok: false, outcome: refuse(conn, opId, "unknown_op") };
  }
  return { ok: true, opId, method, params };
}

/** A feature's ok/err responders over its own error-text table. */
export function createOpsResponder<Code extends string>(messages: Readonly<Record<Code, string>>) {
  return {
    ok: sendOpsOk,
    err: (
      conn: OpsPeer,
      opId: number | null,
      code: Code,
      details?: Record<string, unknown>,
      extra?: OpOutcomeExtra,
    ): OpOutcome => sendOpsError(conn, opId, code, messages[code], details, extra),
  };
}

/**
 * The shared dispatch shell: admission over the method table, then the
 * looked-up handler inside a try/catch that refuses through the same table.
 * `mapError` lets a surface with its own defect mapping (sudo's SudoError
 * mapping) answer specific errors itself; anything unmapped — and any defect
 * in a surface without a mapper — becomes server_error.
 */
export async function dispatchOpFrame<Handler>(
  conn: OpsPeer,
  payload: Record<string, unknown>,
  methods: Readonly<Record<string, Handler>>,
  refuse: OpAdmissionRefuse,
  invoke: (handler: Handler, admitted: AdmittedOpFrame) => Promise<OpOutcome>,
  mapError?: (error: unknown, conn: OpsPeer, opId: number) => OpOutcome | undefined,
): Promise<OpOutcome> {
  const admitted = admitOpFrame(conn, payload, (m) => Object.hasOwn(methods, m), refuse);
  if (!admitted.ok) return admitted.outcome;
  const handler = methods[admitted.method];
  if (handler === undefined) {
    // Unreachable: admission checked membership against this same table.
    return refuse(conn, admitted.opId, "unknown_op");
  }
  try {
    return await invoke(handler, admitted);
  } catch (error) {
    const mapped = mapError?.(error, conn, admitted.opId);
    if (mapped !== undefined) return mapped;
    return refuse(conn, admitted.opId, "server_error");
  }
}

function sendComposeErr(
  conn: OpsPeer,
  opId: number | null,
  code: ComposeErrorCode,
  details?: Record<string, unknown>,
): OpOutcome {
  const outcome = sendOpsError(conn, opId, code, COMPOSE_ERROR_MESSAGES[code], details);
  // The rate gate's backoff rides the outcome too, so an audit policy can
  // keep it from cutting an active attempt short.
  const retryAfterMs =
    code === "rate_limited" && typeof details?.retryAfterMs === "number"
      ? details.retryAfterMs
      : undefined;
  return retryAfterMs === undefined ? outcome : { ...outcome, retryAfterMs };
}

/**
 * Composes several feature ops handlers (vault + sudo + update + browser, as
 * wired in app.ts) into one, so the hub sees a single handler again:
 *
 * - `describe()` advertises the **union** of the handlers' capabilities;
 *   `limits` come from the first handler (the composed features agree on the
 *   wire contract; the first one defines it).
 * - `handle()` admits the frame the same way the vault handler does: one
 *   shared sliding window (`opsLimit / opsWindowMs` per exclave) runs
 *   **before admission and dispatch** — every frame, even a malformed one,
 *   spends the same per-exclave budget — and then routes by method to the
 *   handler that advertises it. The shared window is what keeps `sudo.*` from
 *   doubling the op budget: `secrets.*` and `sudo.*` spend from the same
 *   window. A method a handler declares in `methodRateLimits` is the one
 *   exception: a well-formed frame for it spends that method's own
 *   per-(exclave, method) window instead, leaving the shared budget (and the
 *   other methods) untouched; malformed and unknown frames still spend the
 *   shared window.
 *
 * `auditPolicies` merge the same way as `methodRateLimits` — first handler
 * wins per method — and ride `describe()` out to the hub's audit recorder.
 * The composer itself never invokes a policy: recording stays the hub's job.
 *
 * The composed handler never rejects; a defect inside a sub-handler becomes a
 * `server_error` frame. `retryable` is not stamped here — the hub's error
 * matrix owns it.
 */
export function composeExclaveOps(
  handlers: ExclaveOpsHandler[],
  config: ServerConfig,
): ExclaveOpsHandler {
  /**
   * One shared sliding window across every composed handler, keyed by exclave
   * id. `Object.create(null)` (T15): the key is peer-supplied, so the table
   * must have no prototype chain — a `__proto__`/`constructor` exclave id can
   * neither pollute `Object.prototype` nor read inherited members. Entries are
   * dropped on session end (`onSessionEnd` below), so a disconnected peer
   * leaves nothing behind.
   */
  const opWindows: Record<string, number[]> = Object.create(null);
  /**
   * Isolated per-method windows: exclave id -> method -> timestamps. Same
   * null-prototype rule; the method key is peer-supplied too.
   */
  const methodWindows: Record<string, Record<string, number[]>> = Object.create(null);
  const dispatch: Record<string, ExclaveOpsHandler> = {};
  const capabilities: string[] = [];
  const methodRateLimits: Record<string, MethodRateLimit> = {};
  const auditPolicies: Record<string, OpAuditPolicy> = {};
  for (const handler of handlers) {
    const described = handler.describe();
    for (const capability of described.capabilities) {
      if (dispatch[capability] === undefined) {
        dispatch[capability] = handler;
        capabilities.push(capability);
      }
    }
    for (const [method, rule] of Object.entries(described.methodRateLimits ?? {})) {
      if (methodRateLimits[method] === undefined) {
        methodRateLimits[method] = rule;
      }
    }
    for (const [method, policy] of Object.entries(described.auditPolicies ?? {})) {
      if (auditPolicies[method] === undefined) {
        auditPolicies[method] = policy;
      }
    }
  }

  /** Records one op; returns the milliseconds until the window frees up, or `null` when admitted. */
  function rateGate(conn: OpsPeer, now: number): number | null {
    const exclaveId = conn.identity.exclaveId;
    const recent = recentInTable(opWindows, exclaveId, now, config.opsWindowMs);
    if (recent.length < config.opsLimit) {
      opWindows[exclaveId] = [...recent, now];
      return null;
    }
    const oldest = recent[0] ?? now;
    return Math.max(1, config.opsWindowMs - (now - oldest));
  }

  /** The isolated window of one method; same sliding math, own budget per exclave and method. */
  function methodRateGate(
    conn: OpsPeer,
    method: string,
    rule: MethodRateLimit,
    now: number,
  ): number | null {
    const windowMs = rule.windowMs ?? config.opsWindowMs;
    const exclaveId = conn.identity.exclaveId;
    let byMethod: Record<string, number[]> | undefined = Object.hasOwn(methodWindows, exclaveId)
      ? methodWindows[exclaveId]
      : undefined;
    if (byMethod === undefined) {
      const fresh: Record<string, number[]> = Object.create(null);
      methodWindows[exclaveId] = fresh;
      byMethod = fresh;
    }
    const recent = recentInTable(byMethod, method, now, windowMs);
    if (recent.length < rule.limit) {
      byMethod[method] = [...recent, now];
      return null;
    }
    const oldest = recent[0] ?? now;
    return Math.max(1, windowMs - (now - oldest));
  }

  return {
    describe(): ExclaveOpsDescriptor {
      const [first] = handlers;
      const base = first?.describe();
      const descriptor: ExclaveOpsDescriptor = {
        capabilities: [...capabilities],
        limits: base?.limits ?? buildOpsLimits(config),
      };
      if (Object.keys(methodRateLimits).length > 0) {
        descriptor.methodRateLimits = { ...methodRateLimits };
      }
      if (Object.keys(auditPolicies).length > 0) {
        descriptor.auditPolicies = { ...auditPolicies };
      }
      return descriptor;
    },
    async handle(conn, payload): Promise<OpOutcome> {
      const opId = parseOpId(payload.opId);
      try {
        const method = payload.method;
        const params = payload.params;
        // A well-formed frame for a dispatched method with an isolated limit
        // spends that method's own window; every other frame — malformed,
        // unknown, or an ordinary method — spends the shared window as before,
        // so a burst of `sudo.*` still cannot outrun `secrets.*`.
        const isolated =
          opId !== null &&
          typeof method === "string" &&
          isRecord(params) &&
          Object.hasOwn(dispatch, method)
            ? methodRateLimits[method]
            : undefined;
        const retryAfterMs =
          isolated !== undefined && typeof method === "string"
            ? methodRateGate(conn, method, isolated, Date.now())
            : rateGate(conn, Date.now());
        if (retryAfterMs !== null) {
          return sendComposeErr(conn, opId, "rate_limited", { retryAfterMs });
        }

        // The shared dispatch shell: bad_request for a malformed frame,
        // unknown_op for a method no composed handler owns, server_error for
        // any sub-handler defect.
        return await dispatchOpFrame(
          conn,
          payload,
          dispatch,
          (c, id, code) => sendComposeErr(c, id, code),
          (handler) => handler.handle(conn, payload),
        );
      } catch {
        return sendComposeErr(conn, opId, "server_error");
      }
    },
    /**
     * Session end (T15): drop the ended exclave's windows from BOTH tables so a
     * disconnected peer leaves no per-connection state behind. The hub holds at
     * most one live connection per exclave (SlotRegistry), so clearing on
     * session end cannot reset a still-live peer's budget.
     */
    onSessionEnd(exclaveId: string): void {
      delete opWindows[exclaveId];
      delete methodWindows[exclaveId];
    },
  };
}
