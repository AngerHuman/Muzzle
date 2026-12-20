/**
 * Transport-neutral ops contract shared by the hub domain and its ops adapter.
 *
 * It lives in `core/` so `features/hub` (which owns the port) and
 * `features/secrets` (which implements it) can both depend on it without
 * importing each other: hub already depends on stats, stats on secrets, so a
 * secrets → hub import would close a feature cycle.
 */

import type { OpLogStatus } from "@muzzle/protocol";
import { MAX_OP_ID, OP_FRAME_MAX_BYTES } from "@muzzle/wire";
import type { ServerConfig } from "./config";
import { recentInWindow } from "./ratelimit";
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
   * Feature-owned audit policies keyed by method. The hub's op audit recorder
   * delegates a method's audit row to its policy when one is declared (the
   * policy may replace the ordinary row with zero, one or more rows); methods
   * without a policy record exactly as before. Absent means no method has a
   * policy. The contract is neutral: no feature method names appear here.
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
   * Sanitized observation a feature handler attaches for its audit policy
   * (e.g. manifest or chunk metadata). Never raw payloads, secrets or
   * response data; the policy contract below is the only consumer.
   */
  audit?: unknown;
  /**
   * Milliseconds until a rate-limited caller may retry, set by the
   * composer's rate gate. Policies use it so backoff cannot cut an active
   * attempt short.
   */
  retryAfterMs?: number;
}

/**
 * One audit row a policy asks the recorder to persist and broadcast.
 * Synthetic rows (`opId` null) carry a versioned audit payload in `params`;
 * ordinary rows carry the raw request params exactly as the wire sent them.
 */
export interface OpAuditRow {
  readonly opId: number | null;
  readonly params: unknown;
  readonly status: OpLogStatus;
  readonly errorCode: string | null;
  readonly durationMs: number;
}

/** Everything a policy sees about one settled op. */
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
}

/** Session-end notification: close, supersede, evict or shutdown. */
export interface OpAuditTeardownContext {
  readonly exclaveId: string;
  readonly sessionId: string | null;
  /** The hub's close reason; policies map it onto their own vocabulary. */
  readonly reason: string;
}

/**
 * The recorder-owned logging callback a bound policy emits rows through, so
 * rows produced outside an op call (idle timers, teardown) are inserted and
 * broadcast exactly like op-time rows. Never throws.
 */
export interface OpAuditSink {
  record(entry: {
    readonly exclaveId: string;
    readonly sessionId: string | null;
    readonly method: string;
    readonly row: OpAuditRow;
  }): void;
}

/**
 * A feature-owned audit policy for one op method, declared through
 * `ExclaveOpsDescriptor.auditPolicies`. The hub's recorder calls `onOp`
 * instead of writing the ordinary audit row; a policy throws nowhere — the
 * recorder catches any throw and falls back to the ordinary row, so a policy
 * can never break or delay the op response or its wire result.
 *
 * The contract is deliberately neutral: it names no feature methods. All
 * feature-specific behavior (payload shapes, correlation keys, timers) lives
 * in the feature that declares the policy.
 */
export interface OpAuditPolicy {
  /**
   * Binds the recorder-owned sink once, at wiring time, so the policy can
   * emit rows outside an op call (idle timers, teardown finishes). Optional:
   * a policy that only filters per-op rows never needs it.
   */
  bind?(sink: OpAuditSink): void;
  /**
   * Called after the op settled, INSTEAD of the ordinary audit row. Returns
   * the rows to record; an empty array suppresses the row entirely. Rows
   * share the op's exclaveId/sessionId/method; synthetic rows use `opId`
   * null and a versioned audit payload.
   */
  onOp(ctx: OpAuditContext): OpAuditRow[];
  /**
   * Session-end notification (close, supersede, evict, shutdown). The policy
   * closes any in-memory state it holds for the session and emits finish
   * rows through the bound sink. Must be idempotent.
   */
  onTeardown?(ctx: OpAuditTeardownContext): void;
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
 * Generic in-memory dedupe for policies that suppress repeated identical
 * successful responses: key -> last successful fingerprint. A `null`
 * fingerprint is a valid value (e.g. a null manifest), distinct from
 * "nothing recorded yet". In-memory only: after a restart the map is empty
 * and one repeated success row is acceptable.
 */
export class AuditDedupe {
  private readonly lastSuccess = new Map<string, string | null>();

  /**
   * True when this success must be logged — the first for `key`, or a
   * fingerprint different from the last one recorded — and records it.
   */
  shouldLogSuccess(key: string, fingerprint: string | null): boolean {
    if (this.lastSuccess.has(key) && this.lastSuccess.get(key) === fingerprint) return false;
    this.lastSuccess.set(key, fingerprint);
    return true;
  }

  /** Errors always log and reset the fingerprint, so recovery is logged again. */
  noteError(key: string): void {
    this.lastSuccess.delete(key);
  }
}

/**
 * The hub routes op messages to this handler; it never closes sockets and
 * promises never to reject (any defect becomes a `server_error` frame).
 */
export interface ExclaveOpsHandler<Peer extends OpsPeer = OpsPeer> {
  describe(): ExclaveOpsDescriptor;
  handle(conn: Peer, payload: Record<string, unknown>): Promise<OpOutcome>;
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
 * Frame admission stays hand-written, like the feature handlers: `opId` echoes `null` when unusable.
 */
export function parseOpId(raw: unknown): number | null {
  return typeof raw === "number" && Number.isInteger(raw) && raw >= 1 && raw <= MAX_OP_ID
    ? raw
    : null;
}

/** The limits every ops handler advertises: the shared wire-contract slice of the config. */
export function buildOpsLimits(config: ServerConfig): ExclaveOpsLimits {
  return {
    maxOpFrameBytes: Math.min(config.opsFrameBytes, OP_FRAME_MAX_BYTES),
    maxConcurrentOps: config.opsMaxConcurrent,
    opsPerWindow: config.opsLimit,
    windowMs: config.opsWindowMs,
    sessionStaleMs: config.sessionStaleMs,
  };
}

/** Sends an `ok` frame; the exact shape the ops wire contract expects. */
export function sendOpsOk(conn: OpsPeer, opId: number, result: unknown): void {
  conn.send({ type: "ok", opId, result });
}

/** Sends an `err` frame; `details` is omitted from the frame entirely when absent. */
export function sendOpsError(
  conn: OpsPeer,
  opId: number | null,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): void {
  const frame: Record<string, unknown> = { type: "err", opId, code, message };
  if (details) frame.details = details;
  conn.send(frame);
}

function sendComposeErr(
  conn: OpsPeer,
  opId: number | null,
  code: ComposeErrorCode,
  details?: Record<string, unknown>,
): OpOutcome {
  sendOpsError(conn, opId, code, COMPOSE_ERROR_MESSAGES[code], details);
  // The rate gate's backoff rides the outcome too, so an audit policy can
  // keep it from cutting an active attempt short.
  const retryAfterMs =
    code === "rate_limited" && typeof details?.retryAfterMs === "number"
      ? details.retryAfterMs
      : undefined;
  return {
    status: "err",
    errorCode: code,
    ...(retryAfterMs === undefined ? {} : { retryAfterMs }),
  };
}

/**
 * Composes several feature ops handlers (vault + sudo) into one, so the hub
 * sees a single handler again:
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
  /** One shared sliding window across every composed handler, keyed by exclave id. */
  const opWindows: Map<string, number[]> = new Map();
  /** Isolated per-method windows: exclave id -> method -> timestamps. */
  const methodWindows: Map<string, Map<string, number[]>> = new Map();
  const dispatch = new Map<string, ExclaveOpsHandler>();
  const capabilities: string[] = [];
  const methodRateLimits: Record<string, MethodRateLimit> = {};
  const auditPolicies: Record<string, OpAuditPolicy> = {};
  for (const handler of handlers) {
    const described = handler.describe();
    for (const capability of described.capabilities) {
      if (!dispatch.has(capability)) {
        dispatch.set(capability, handler);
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
    const recent = recentInWindow(opWindows, exclaveId, now, config.opsWindowMs);
    if (recent.length < config.opsLimit) {
      opWindows.set(exclaveId, [...recent, now]);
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
    let byMethod = methodWindows.get(exclaveId);
    if (byMethod === undefined) {
      byMethod = new Map();
      methodWindows.set(exclaveId, byMethod);
    }
    const recent = recentInWindow(byMethod, method, now, windowMs);
    if (recent.length < rule.limit) {
      byMethod.set(method, [...recent, now]);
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
          opId !== null && typeof method === "string" && isRecord(params) && dispatch.has(method)
            ? methodRateLimits[method]
            : undefined;
        const retryAfterMs =
          isolated !== undefined && typeof method === "string"
            ? methodRateGate(conn, method, isolated, Date.now())
            : rateGate(conn, Date.now());
        if (retryAfterMs !== null) {
          return sendComposeErr(conn, opId, "rate_limited", { retryAfterMs });
        }

        if (opId === null || typeof method !== "string" || !isRecord(params)) {
          return sendComposeErr(conn, opId, "bad_request");
        }

        const handler = dispatch.get(method);
        if (handler === undefined) {
          return sendComposeErr(conn, opId, "unknown_op");
        }
        return await handler.handle(conn, payload);
      } catch {
        return sendComposeErr(conn, opId, "server_error");
      }
    },
  };
}
