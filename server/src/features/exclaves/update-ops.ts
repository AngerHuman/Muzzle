/**
 * The `update.*` ops (`docs/design/self-update.md`).
 *
 * The artifact is fetched over the existing mTLS ops plane: the certificate
 * that opened the tunnel already names the exclave, so `update.fetch` takes
 * an offset and a length and nothing else — an exclave can only ever read the
 * artifact built for its own certificate. The transfer is chunked and
 * pull-based (48 KiB per op), so backpressure is the caller's natural pace.
 *
 * One artifact is thousands of chunk ops, so `update.fetch` runs on its own
 * per-exclave rate window (`UPDATE_FETCH_OPS_PER_WINDOW`); `update.check`
 * stays on the shared window.
 *
 * Audit (owned here; the hub's recorder only executes the hook): a chunked
 * download is one logical event, not thousands of rows. `update.fetch` writes
 * two rows per attempt — `start` on the first successful chunk, `finish` on
 * eof, terminal error, session teardown or idle timeout — both synthetic
 * (`opId` null) with a versioned `{ v: 1, ... }` payload. `update.check`
 * keeps ordinary rows but suppresses a repeated identical successful
 * manifest. All state is in-memory: a Hub restart loses it and the next
 * download starts a new attempt with a new `transferId` (an orphan `start`
 * is accepted; no finish is synthesized on startup).
 *
 * A revoked exclave never gets here (the handshake answers 4403), and every
 * answer re-reads the row: a fleet rollback mid-download changes what the
 * next chunk describes, never leaks bytes across exclaves.
 */

import type { Database } from "bun:sqlite";
import {
  MAX_UPDATE_ARTIFACT_BYTES,
  MAX_UPDATE_CHUNK_BYTES,
  type UpdateChunk,
  type UpdateManifest,
} from "@muzzle/protocol/update";
import { OPS_METHOD_NAMES, type OpsMethodName } from "@muzzle/protocol/vocabulary";
import { IsInt, Max, Min, Validator } from "@muzzle/validator";
import type { ServerConfig } from "../../core/config";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  createOpsResponder,
  dispatchOpFrame,
  type ExclaveOpsDescriptor,
  type ExclaveOpsHandler,
  type OpAuditContext,
  type OpAuditEmit,
  type OpAuditPolicy,
  type OpAuditRow,
  type OpAuditTeardownContext,
  type OpOutcome,
  type OpsPeer,
  ordinaryAuditRow,
} from "../../core/ops";
import { artifactFileFor, manifestFor } from "./update";

class FetchParamsDto extends Validator {
  @Max(MAX_UPDATE_ARTIFACT_BYTES)
  @Min(0)
  @IsInt()
  offset: number;

  @Max(MAX_UPDATE_CHUNK_BYTES)
  @Min(1)
  @IsInt()
  length: number;
}

/** The errors this handler can raise; the shared texts cover the generic three. */
const UPDATE_ERRORS = {
  ...COMPOSE_ERROR_MESSAGES,
  not_found: "No artifact is available for this exclave.",
} as const;

// The shared responders (core/ops createOpsResponder) over this handler's
// error table; the aliases keep the call-site signatures, and sendOpOk
// attaches the audit observation metadata.
const respond = createOpsResponder(UPDATE_ERRORS);
const sendOpErr = respond.err;

function sendOpOk(conn: OpsPeer, opId: number, result: unknown, audit?: unknown): OpOutcome {
  return respond.ok(conn, opId, result, audit === undefined ? undefined : { audit });
}

/**
 * The wire capability list: exactly the methods this handler dispatches —
 * DERIVED from the shared `OPS_METHOD_NAMES` catalog (SSOT-04), never listed
 * by hand, so the advertised capabilities cannot drift from the catalog the
 * console's ops-log method filter reads. The equality contract test pins the
 * derivation at runtime.
 */
export type UpdateOpsMethod = Extract<OpsMethodName, `update.${string}`>;
export const UPDATE_OPS_METHODS: readonly UpdateOpsMethod[] = OPS_METHOD_NAMES.filter(
  (name): name is UpdateOpsMethod => name.startsWith("update."),
);

/**
 * `update.fetch` ops per sliding window, on its own per-exclave window
 * (`methodRateLimits` in `describe()`) instead of the shared tool-ops budget.
 * A chunked artifact is thousands of ops — the current ~109 MiB artifact is
 * ~2229 chunks at `MAX_UPDATE_CHUNK_BYTES` — so the shared window (20 ops by
 * default) would rate-limit every real download. 4096 leaves enough headroom
 * for a client to pull a whole current artifact inside one window while still
 * bounding the method; the client honors `rate_limited`/`retryAfterMs` and
 * retries the same offset, so larger artifacts (up to
 * `MAX_UPDATE_ARTIFACT_BYTES`) still complete. `update.check` stays on the
 * shared window.
 */
export const UPDATE_FETCH_OPS_PER_WINDOW = 4096;

/**
 * Idle window for an active `update.fetch` attempt: a minute without a chunk
 * means the downloader is gone (`idle_timeout`). A `rate_limited` answer moves
 * the deadline to at least `now + retryAfterMs`, so backoff never cuts an
 * attempt short.
 */
export const UPDATE_FETCH_IDLE_TIMEOUT_MS = 60_000;

/** Injectable seams for the update audit hook (tests drive the idle timeout). */
export interface UpdateAuditOptions {
  idleTimeoutMs?: number;
  /** Monotonic clock; defaults to `performance.now()`. */
  now?: () => number;
  /** Timer injection; defaults to the global `setTimeout`/`clearTimeout`. */
  setTimer?: (callback: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

/**
 * The sanitized observations the handler attaches to successful outcomes.
 * Classes, not plain objects: the audit hook narrows with `instanceof` — one
 * typed path, and a malformed or foreign observation falls back to the
 * ordinary row. Chunk metadata only, never `dataBase64` or secrets.
 */
export class FetchChunkObservation {
  constructor(
    readonly offset: number,
    readonly eof: boolean,
    /** Bytes this response carried (retries can overlap earlier chunks). */
    readonly chunkBytes: number,
    readonly sizeBytes: number,
    readonly version: string | null,
    readonly sha256: string | null,
    /** Legacy correlation snapshot for artifacts with no sha256. */
    readonly path: string,
  ) {}
}

export class CheckObservation {
  constructor(readonly manifest: UpdateManifest | null) {}
}

/** Correlation key of one session; JSON keeps boundaries unambiguous and null distinct from "". */
function sessionKeyOf(exclaveId: string, sessionId: string | null): string {
  return JSON.stringify([exclaveId, sessionId]);
}

/** Finish statuses the `update.fetch` audit payloads carry. */
type FetchFinishStatus = "served" | "interrupted" | "failed";

interface ActiveFetchAttempt {
  readonly transferId: string;
  readonly exclaveId: string;
  readonly sessionId: string | null;
  /** Correlation key: the artifact sha256, or a legacy path/size snapshot. */
  readonly artifactKey: string;
  readonly version: string | null;
  readonly sha256: string | null;
  readonly sizeBytes: number;
  /** Monotonic start; the finish row's `durationMs` base. */
  readonly startedAt: number;
  /** Bytes the Hub returned; may exceed `sizeBytes` on retries — not coverage. */
  bytesServed: number;
  /** Monotonic idle deadline; chunks move it without touching the timer. */
  idleDeadlineAt: number;
  idleTimer: unknown;
  /** Bumped on every (re)arm and on finish; stale callbacks check it. */
  timerGeneration: number;
  finished: boolean;
  /** The recorder's emit, captured at the creating op; timer rows use it. */
  readonly emit: OpAuditEmit;
}

/**
 * The update audit hook, one object registered under both method keys.
 *
 * `update.fetch`: two rows per download attempt — `start` on the first
 * successful chunk (server-generated `transferId`), `finish` on eof
 * (`served`), terminal error (`failed`), offset=0 reset or artifact change
 * (`interrupted`), session teardown (the hub's close reason) or idle timeout
 * (`idle_timeout`). `served` means the Hub returned the eof response, not
 * that the exclave received, verified or installed the binary. Every download
 * starts at offset 0, so only an offset-0 chunk may open a new attempt: a
 * late chunk of a finished attempt (offset > 0) is suppressed. One active
 * attempt per session, correlated by the artifact sha256 (a legacy path/size
 * snapshot when it carries none). A `rate_limited` answer during an active
 * attempt is suppressed and moves the idle deadline to at least
 * `now + retryAfterMs`.
 *
 * `update.check`: ordinary rows, but a repeated identical successful manifest
 * is suppressed; every error is logged and resets the fingerprint, so the
 * first success after recovery is logged again.
 */
function createUpdateAudit(options: UpdateAuditOptions = {}): OpAuditPolicy {
  const idleTimeoutMs = options.idleTimeoutMs ?? UPDATE_FETCH_IDLE_TIMEOUT_MS;
  const now = options.now ?? (() => performance.now());
  const setTimer =
    options.setTimer ?? ((callback: () => void, ms: number) => setTimeout(callback, ms));
  const clearTimer =
    options.clearTimer ??
    ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>));

  /** One active transfer per session (the updater is sequential). */
  const active = new Map<string, ActiveFetchAttempt>();
  /**
   * Tombstoned sessions: a chunk completing after its session ended opens
   * nothing. Capped FIFO — the worst case after eviction is one spurious
   * start that the idle timeout finishes.
   */
  const dead = new Set<string>();
  const DEAD_CAP = 4096;
  /** `update.check` dedupe: exclaveId -> last successful manifest fingerprint. */
  const lastCheckSuccess = new Map<string, string | null>();

  function onFetch(ctx: OpAuditContext, emit: OpAuditEmit): OpAuditRow[] {
    const key = sessionKeyOf(ctx.exclaveId, ctx.sessionId);
    // A late in-flight chunk for a dead generation: ignore, never reopen.
    if (dead.has(key)) return [];

    const outcome = ctx.outcome;
    if (outcome.status === "ok") {
      const observation = outcome.audit;
      // Defensive: a success without its observation records ordinarily.
      if (!(observation instanceof FetchChunkObservation)) return [ordinaryAuditRow(ctx)];
      return onChunk(ctx, key, observation, emit);
    }

    const attempt = active.get(key);
    if (outcome.errorCode === "rate_limited" && attempt !== undefined) {
      // Suppressed entirely; the backoff must not cut the attempt short, but
      // neither may it accumulate blindly: the deadline moves to at least
      // now + retryAfterMs, never earlier than it already was.
      attempt.idleDeadlineAt = Math.max(
        attempt.idleDeadlineAt,
        now() + Math.max(0, outcome.retryAfterMs ?? 0),
      );
      return [];
    }
    if (attempt !== undefined) {
      // Terminal error mid-transfer: one finish row, no ordinary row for the
      // failed chunk (no double rows).
      const row = finishAttempt(attempt, "failed", outcome.errorCode ?? "error");
      return row === null ? [] : [row];
    }
    // Before the first successful chunk: the ordinary error row, nothing invented.
    return [ordinaryAuditRow(ctx)];
  }

  function onChunk(
    ctx: OpAuditContext,
    key: string,
    observation: FetchChunkObservation,
    emit: OpAuditEmit,
  ): OpAuditRow[] {
    const rows: OpAuditRow[] = [];
    // Legacy artifacts carry no sha256: the path/size snapshot is the
    // correlation key (never undefined as a map key).
    const artifactKey = observation.sha256 ?? `legacy:${observation.path}:${observation.sizeBytes}`;
    let attempt = active.get(key);

    if (attempt !== undefined && attempt.artifactKey !== artifactKey) {
      const row = finishAttempt(attempt, "interrupted", "artifact_changed");
      if (row !== null) rows.push(row);
      attempt = undefined;
    }
    if (attempt !== undefined && observation.offset === 0) {
      // The client restarted the download: close the previous attempt first.
      const row = finishAttempt(attempt, "interrupted", "retry_offset_zero");
      if (row !== null) rows.push(row);
      attempt = undefined;
    }
    if (attempt === undefined) {
      // Every download starts at offset 0, so only a first chunk may open a
      // new attempt; a late chunk of a finished attempt (offset > 0) is
      // suppressed instead of starting a spurious one.
      if (observation.offset !== 0) return rows;
      attempt = startAttempt(ctx, key, observation, artifactKey, emit);
      rows.push({
        opId: null,
        params: {
          v: 1,
          event: "start",
          transferId: attempt.transferId,
          version: attempt.version,
          sha256: attempt.sha256,
          sizeBytes: attempt.sizeBytes,
        },
        status: "ok",
        errorCode: null,
        durationMs: Math.max(0, Math.round(now() - ctx.startedAt)),
      });
    }

    // Subsequent successful chunks produce no rows; bytes accumulate and the
    // idle deadline moves — the armed timer re-checks it when it fires.
    attempt.bytesServed += observation.chunkBytes;
    attempt.idleDeadlineAt = now() + idleTimeoutMs;

    if (observation.eof) {
      const row = finishAttempt(attempt, "served", "eof");
      if (row !== null) rows.push(row);
    }
    return rows;
  }

  function startAttempt(
    ctx: OpAuditContext,
    key: string,
    observation: FetchChunkObservation,
    artifactKey: string,
    emit: OpAuditEmit,
  ): ActiveFetchAttempt {
    const attempt: ActiveFetchAttempt = {
      transferId: crypto.randomUUID(),
      exclaveId: ctx.exclaveId,
      sessionId: ctx.sessionId,
      artifactKey,
      version: observation.version,
      sha256: observation.sha256,
      sizeBytes: observation.sizeBytes,
      startedAt: now(),
      bytesServed: 0,
      idleDeadlineAt: now() + idleTimeoutMs,
      idleTimer: undefined,
      timerGeneration: 0,
      finished: false,
      emit,
    };
    active.set(key, attempt);
    armIdleTimer(attempt);
    return attempt;
  }

  /**
   * Closes an attempt and builds its finish row. Idempotent: a second call on
   * the same attempt returns null (teardown after eof, a double close).
   */
  function finishAttempt(
    attempt: ActiveFetchAttempt,
    status: FetchFinishStatus,
    reason: string,
  ): OpAuditRow | null {
    if (attempt.finished) return null;
    attempt.finished = true;
    attempt.timerGeneration += 1; // invalidate any queued timer callback
    if (attempt.idleTimer !== undefined) {
      clearTimer(attempt.idleTimer);
      attempt.idleTimer = undefined;
    }
    active.delete(sessionKeyOf(attempt.exclaveId, attempt.sessionId));
    return {
      opId: null,
      params: {
        v: 1,
        event: "finish",
        transferId: attempt.transferId,
        status,
        reason,
        bytesServed: attempt.bytesServed,
      },
      status: status === "served" ? "ok" : "err",
      errorCode: status === "served" ? null : reason,
      durationMs: Math.max(0, Math.round(now() - attempt.startedAt)),
    };
  }

  /**
   * One timer per attempt, armed at start and re-armed only from its own
   * callback: chunks move `idleDeadlineAt` without touching the timer, so a
   * ~2229-chunk download does not churn setTimeout per chunk. When the timer
   * fires early (activity moved the deadline out) it re-arms for the
   * remaining interval; a stale callback (finished attempt, superseded
   * generation, replaced attempt) does nothing.
   */
  function armIdleTimer(attempt: ActiveFetchAttempt): void {
    const generation = ++attempt.timerGeneration;
    const delay = Math.max(1, Math.round(attempt.idleDeadlineAt - now()));
    attempt.idleTimer = setTimer(() => onIdleTimer(attempt, generation), delay);
  }

  function onIdleTimer(attempt: ActiveFetchAttempt, generation: number): void {
    if (attempt.finished || generation !== attempt.timerGeneration) return;
    if (active.get(sessionKeyOf(attempt.exclaveId, attempt.sessionId)) !== attempt) return;
    const remaining = attempt.idleDeadlineAt - now();
    if (remaining > 0) {
      armIdleTimer(attempt);
      return;
    }
    const row = finishAttempt(attempt, "interrupted", "idle_timeout");
    if (row !== null) attempt.emit("update.fetch", row);
  }

  function onCheck(ctx: OpAuditContext): OpAuditRow[] {
    if (ctx.outcome.status !== "ok") {
      // Every error is logged and resets the fingerprint, so the first success
      // after recovery is logged again.
      lastCheckSuccess.delete(ctx.exclaveId);
      return [ordinaryAuditRow(ctx)];
    }
    const observation = ctx.outcome.audit;
    // Defensive: a success without its observation records ordinarily.
    if (!(observation instanceof CheckObservation)) return [ordinaryAuditRow(ctx)];
    const manifest = observation.manifest;
    const fingerprint =
      manifest === null
        ? null
        : JSON.stringify([
            manifest.version,
            manifest.sha256,
            manifest.sizeBytes,
            manifest.allowDowngrade,
          ]);
    // Suppress a repeated identical success; log the first or a changed one.
    // In-memory only: after a Hub restart one repeated success row is acceptable.
    if (
      lastCheckSuccess.has(ctx.exclaveId) &&
      lastCheckSuccess.get(ctx.exclaveId) === fingerprint
    ) {
      return [];
    }
    lastCheckSuccess.set(ctx.exclaveId, fingerprint);
    return [ordinaryAuditRow(ctx)];
  }

  return {
    onOp(ctx, emit) {
      return ctx.method === "update.check" ? onCheck(ctx) : onFetch(ctx, emit);
    },
    onTeardown(ctx: OpAuditTeardownContext, emit: OpAuditEmit) {
      const key = sessionKeyOf(ctx.exclaveId, ctx.sessionId);
      dead.add(key);
      if (dead.size > DEAD_CAP) {
        const oldest = dead.values().next().value;
        if (oldest !== undefined) dead.delete(oldest);
      }
      const attempt = active.get(key);
      if (attempt === undefined) return;
      const row = finishAttempt(attempt, "interrupted", ctx.reason);
      if (row !== null) emit("update.fetch", row);
    },
  };
}

function describe(config: ServerConfig): ExclaveOpsDescriptor {
  return {
    capabilities: [...UPDATE_OPS_METHODS],
    limits: buildOpsLimits(config),
    methodRateLimits: {
      "update.fetch": { limit: UPDATE_FETCH_OPS_PER_WINDOW },
    },
  };
}

async function readChunk(
  path: string,
  sizeBytes: number,
  offset: number,
  length: number,
): Promise<{ chunk: UpdateChunk; chunkBytes: number }> {
  const end = Math.min(offset + length, sizeBytes);
  const bytes = new Uint8Array(await Bun.file(path).slice(offset, end).arrayBuffer());
  return {
    chunk: {
      offset,
      dataBase64: Buffer.from(bytes).toString("base64"),
      eof: end >= sizeBytes,
      sizeBytes,
    },
    chunkBytes: end - offset,
  };
}

export function createExclaveUpdateOpsHandler(
  db: Database,
  config: ServerConfig,
  auditOptions: UpdateAuditOptions = {},
): ExclaveOpsHandler {
  // One audit object per handler, registered under both method keys:
  // `describe()` hands the same object to the composer (and through it to the
  // hub's audit recorder), so the in-memory state is shared, never recreated.
  const audit = createUpdateAudit(auditOptions);

  // The tunnel identity is the only authorization input: an exclave can ask
  // for its own release and nothing else. The Record keying makes the
  // dispatch table exhaustive over the derived catalog: a new `update.*`
  // method fails to compile here until it is dispatched (SSOT-04).
  const methods: Record<
    UpdateOpsMethod,
    (conn: OpsPeer, opId: number, params: Record<string, unknown>) => Promise<OpOutcome>
  > = {
    "update.check": async (
      conn: OpsPeer,
      opId: number,
      _params: Record<string, unknown>,
    ): Promise<OpOutcome> => {
      const manifest: UpdateManifest | null = await manifestFor({ db }, conn.identity.exclaveId);
      return sendOpOk(conn, opId, { manifest }, new CheckObservation(manifest));
    },
    "update.fetch": async (
      conn: OpsPeer,
      opId: number,
      params: Record<string, unknown>,
    ): Promise<OpOutcome> => {
      const exclaveId = conn.identity.exclaveId;
      const parsed = FetchParamsDto.validate(params);
      if (!parsed.ok) return sendOpErr(conn, opId, "bad_request");

      const artifact = artifactFileFor(db, exclaveId);
      if (!artifact) return sendOpErr(conn, opId, "not_found");

      // An offset past the end is not a chunk: it is a client that lost its
      // place, and answering an empty `eof` chunk would hide that.
      if (parsed.value.offset >= artifact.sizeBytes) {
        return sendOpErr(conn, opId, "bad_request");
      }

      const { chunk, chunkBytes } = await readChunk(
        artifact.path,
        artifact.sizeBytes,
        parsed.value.offset,
        parsed.value.length,
      );
      return sendOpOk(
        conn,
        opId,
        chunk,
        new FetchChunkObservation(
          parsed.value.offset,
          chunk.eof,
          chunkBytes,
          artifact.sizeBytes,
          artifact.version,
          artifact.sha256,
          artifact.path,
        ),
      );
    },
  };

  return {
    describe: () => ({
      ...describe(config),
      auditPolicies: {
        "update.fetch": audit,
        "update.check": audit,
      },
    }),

    async handle(conn, payload): Promise<OpOutcome> {
      // The shared dispatch shell (core/ops dispatchOpFrame) over the two
      // methods this handler dispatches; any defect becomes server_error.
      return dispatchOpFrame(
        conn,
        payload,
        methods,
        (c, id, code) => sendOpErr(c, id, code),
        (handler, admitted) => handler(conn, admitted.opId, admitted.params),
      );
    },
  };
}
