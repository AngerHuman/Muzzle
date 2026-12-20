/**
 * The `update.*` ops (`docs/design/self-update.md`).
 *
 * The artifact is fetched over the existing mTLS ops plane rather than a new
 * HTTP endpoint: the certificate that opened the tunnel already names the
 * exclave, so `update.fetch` takes an offset and a length and nothing else —
 * there is no id parameter to tamper with, and an exclave can only ever read
 * the artifact built for its own certificate.
 *
 * The transfer is chunked and pull-based: the exclave asks for the next 48 KiB
 * only after it has written the previous one, so backpressure is the caller's
 * natural pace and the Hub never buffers a whole binary per request.
 *
 * One artifact is thousands of chunk ops, so `update.fetch` runs on its own
 * per-exclave rate window (`UPDATE_FETCH_OPS_PER_WINDOW`) instead of spending
 * the shared tool-ops budget; `update.check` stays on the shared window.
 *
 * Audit policy (this module owns it; the hub's recorder only executes it):
 * a chunked download is one logical event, not thousands of rows.
 * `update.fetch` writes two rows per download attempt — a `start` row on the
 * first successful chunk and a `finish` row on eof, terminal error, session
 * teardown or idle timeout — both synthetic (`opId` null) with a versioned
 * audit payload. `update.check` keeps ordinary rows but suppresses a repeated
 * identical successful manifest via the generic `AuditDedupe` helper. All
 * state is in-memory: a Hub restart loses it, and the next download simply
 * starts a new attempt with a new `transferId` (an orphan `start` row is
 * accepted; no finish is synthesized on startup).
 *
 * A revoked exclave never gets here (the handshake answers 4403), and every
 * answer re-reads the row: a fleet rollback mid-download changes what the next
 * chunk describes, never leaks bytes across exclaves.
 */

import type { Database } from "bun:sqlite";
import {
  MAX_UPDATE_ARTIFACT_BYTES,
  MAX_UPDATE_CHUNK_BYTES,
  type UpdateChunk,
  type UpdateManifest,
} from "@muzzle/protocol/update";
import { IsInt, Max, Min, Validator } from "@muzzle/validator";
import type { ServerConfig } from "../../core/config";
import {
  AuditDedupe,
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  type ExclaveOpsDescriptor,
  type ExclaveOpsHandler,
  type OpAuditContext,
  type OpAuditPolicy,
  type OpAuditRow,
  type OpAuditSink,
  type OpAuditTeardownContext,
  type OpOutcome,
  type OpsPeer,
  ordinaryAuditRow,
  parseOpId,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import { isRecord } from "../../core/validation";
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

type UpdateErrorCode = keyof typeof UPDATE_ERRORS;

function sendOpOk(conn: OpsPeer, opId: number, result: unknown, audit?: unknown): OpOutcome {
  sendOpsOk(conn, opId, result);
  return { status: "ok", errorCode: null, ...(audit === undefined ? {} : { audit }) };
}

function sendOpErr(conn: OpsPeer, opId: number | null, code: UpdateErrorCode): OpOutcome {
  sendOpsError(conn, opId, code, UPDATE_ERRORS[code]);
  return { status: "err", errorCode: code };
}

/** The wire capability list: exactly the methods this handler dispatches. */
export const UPDATE_OPS_METHODS = ["update.check", "update.fetch"] as const;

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
 * Default idle window for an active `update.fetch` attempt: a minute without
 * a chunk means the downloader is gone, and the attempt is finished as
 * `idle_timeout`. Well above the default 10 s rate window and any single
 * chunk round-trip; a `rate_limited` answer extends the deadline by its
 * `retryAfterMs`, so backoff never cuts an attempt short.
 */
export const UPDATE_FETCH_IDLE_TIMEOUT_MS = 60_000;

/** Injectable seams for the `update.fetch` audit policy (tests drive the idle timeout). */
export interface UpdateFetchAuditOptions {
  /** Idle window without a chunk before an active attempt is finished; see {@link UPDATE_FETCH_IDLE_TIMEOUT_MS}. */
  idleTimeoutMs?: number;
  /** Monotonic clock; defaults to `performance.now()`. */
  now?: () => number;
  /** Timer injection; defaults to the global `setTimeout`/`clearTimeout`. */
  setTimer?: (callback: () => void, ms: number) => unknown;
  clearTimer?: (handle: unknown) => void;
}

/**
 * The sanitized observation a successful `update.fetch` attaches to its
 * outcome for the audit policy: chunk metadata only, never `dataBase64`.
 */
interface FetchChunkObservation {
  readonly offset: number;
  readonly eof: boolean;
  /** Bytes this response carried (retries can overlap earlier chunks). */
  readonly chunkBytes: number;
  readonly sizeBytes: number;
  readonly version: string | null;
  readonly sha256: string | null;
  /** Legacy correlation snapshot for artifacts with no sha256. */
  readonly path: string;
}

/** The sanitized observation a successful `update.check` attaches to its outcome. */
interface CheckObservation {
  readonly manifest: UpdateManifest | null;
}

/**
 * Shape guards for the feature-internal observations above. Exception to the
 * DTO rule: these are in-memory objects this module's own handler builds and
 * its own policy reads (typed at both ends), not wire or config input — the
 * same handwritten narrowing `ports-v2`'s frame translation uses.
 */
function asFetchChunkObservation(audit: unknown): FetchChunkObservation | null {
  if (!isRecord(audit)) return null;
  if (typeof audit.offset !== "number" || typeof audit.eof !== "boolean") return null;
  if (typeof audit.chunkBytes !== "number" || typeof audit.sizeBytes !== "number") return null;
  if (typeof audit.path !== "string") return null;
  if (audit.version !== null && typeof audit.version !== "string") return null;
  if (audit.sha256 !== null && typeof audit.sha256 !== "string") return null;
  return audit as unknown as FetchChunkObservation;
}

function asCheckObservation(audit: unknown): CheckObservation | null {
  if (!isRecord(audit)) return null;
  const manifest = audit.manifest;
  if (manifest === null) return { manifest: null };
  if (!isRecord(manifest)) return null;
  if (typeof manifest.version !== "string" || typeof manifest.sha256 !== "string") return null;
  if (typeof manifest.sizeBytes !== "number" || typeof manifest.allowDowngrade !== "boolean") {
    return null;
  }
  return { manifest: manifest as unknown as UpdateManifest };
}

/**
 * Correlation key of one session (one active transfer per session; the
 * updater is sequential). JSON encoding keeps key boundaries unambiguous and
 * distinguishes a null session id (ephemeral op) from an empty one.
 */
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
  /** Sum of bytes the Hub returned; may exceed `sizeBytes` on retries — not coverage. */
  bytesServed: number;
  /** Monotonic deadline the idle timer is scheduled against. */
  idleDeadlineAt: number;
  idleTimer: unknown;
  finished: boolean;
}

/**
 * The `update.fetch` audit policy: two rows per download attempt instead of
 * one per chunk. `start` on the first successful chunk (server-generated
 * `transferId`), `finish` on eof (`served`), terminal error (`failed`),
 * offset=0 reset or artifact change (`interrupted`), session teardown
 * (`interrupted`, the hub's close reason) or idle timeout (`interrupted`,
 * `idle_timeout`). `served` means the Hub returned the eof response — not
 * that the exclave received, verified or installed the binary.
 *
 * In-memory correlation: one active attempt per (exclaveId, sessionId) — the
 * updater is sequential — keyed by the artifact sha256 (a legacy path/size
 * snapshot when the artifact carries none, never `undefined` as a map key).
 * Errors without a sha (e.g. `rate_limited`) resolve through the same session
 * key. A `rate_limited` answer during an active transfer is suppressed
 * entirely and extends the idle deadline by its `retryAfterMs`.
 */
class UpdateFetchAuditPolicy implements OpAuditPolicy {
  /** One active transfer per session. */
  private readonly active = new Map<string, ActiveFetchAttempt>();
  /**
   * Tombstoned sessions: a chunk that completes after its session ended must
   * not open a new attempt. Capped FIFO — a late chunk arriving after this
   * many further session ends is vanishingly unlikely, and the worst case is
   * one spurious start that the idle timeout finishes.
   */
  private readonly dead = new Set<string>();
  private static readonly DEAD_CAP = 4096;
  private sink: OpAuditSink | null = null;
  private readonly now: () => number;
  private readonly setTimer: (callback: () => void, ms: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;
  private readonly idleTimeoutMs: number;

  constructor(options: UpdateFetchAuditOptions = {}) {
    this.idleTimeoutMs = options.idleTimeoutMs ?? UPDATE_FETCH_IDLE_TIMEOUT_MS;
    this.now = options.now ?? (() => performance.now());
    this.setTimer = options.setTimer ?? ((callback, ms) => setTimeout(callback, ms));
    this.clearTimer =
      options.clearTimer ?? ((handle) => clearTimeout(handle as ReturnType<typeof setTimeout>));
  }

  bind(sink: OpAuditSink): void {
    this.sink = sink;
  }

  onOp(ctx: OpAuditContext): OpAuditRow[] {
    const key = sessionKeyOf(ctx.exclaveId, ctx.sessionId);
    // A late in-flight chunk for a dead generation: ignore, never reopen.
    if (this.dead.has(key)) return [];

    const outcome = ctx.outcome;
    if (outcome.status === "ok") {
      const observation = asFetchChunkObservation(outcome.audit);
      // Defensive: a success without its observation records ordinarily.
      if (observation === null) return [ordinaryAuditRow(ctx)];
      return this.onChunk(ctx, key, observation);
    }

    const attempt = this.active.get(key);
    if (outcome.errorCode === "rate_limited" && attempt !== undefined) {
      // Suppress the row, keep the attempt, and extend the idle deadline by
      // the backoff so a rate-limited retry cannot cut the transfer short.
      this.extendIdleDeadline(attempt, outcome.retryAfterMs ?? 0);
      return [];
    }
    if (attempt !== undefined) {
      // Terminal error mid-transfer: one finish row, and no ordinary row for
      // the failed chunk (no double rows).
      const row = this.finishAttempt(attempt, "failed", outcome.errorCode ?? "error");
      return row === null ? [] : [row];
    }
    // Before the first successful chunk: the ordinary error row, nothing invented.
    return [ordinaryAuditRow(ctx)];
  }

  onTeardown(ctx: OpAuditTeardownContext): void {
    const key = sessionKeyOf(ctx.exclaveId, ctx.sessionId);
    this.dead.add(key);
    if (this.dead.size > UpdateFetchAuditPolicy.DEAD_CAP) {
      const oldest = this.dead.values().next().value;
      if (oldest !== undefined) this.dead.delete(oldest);
    }
    const attempt = this.active.get(key);
    if (attempt === undefined) return;
    const row = this.finishAttempt(attempt, "interrupted", ctx.reason);
    if (row !== null) this.emit(attempt, row);
  }

  private onChunk(
    ctx: OpAuditContext,
    key: string,
    observation: FetchChunkObservation,
  ): OpAuditRow[] {
    const rows: OpAuditRow[] = [];
    // Legacy artifacts carry no sha256: the path/size snapshot is the
    // correlation key (never undefined as a map key).
    const artifactKey = observation.sha256 ?? `legacy:${observation.path}:${observation.sizeBytes}`;
    let attempt = this.active.get(key);

    if (attempt !== undefined && attempt.artifactKey !== artifactKey) {
      const row = this.finishAttempt(attempt, "interrupted", "artifact_changed");
      if (row !== null) rows.push(row);
      attempt = undefined;
    }
    if (attempt !== undefined && observation.offset === 0) {
      // The client restarted the download: close the previous attempt first.
      const row = this.finishAttempt(attempt, "interrupted", "retry_offset_zero");
      if (row !== null) rows.push(row);
      attempt = undefined;
    }
    if (attempt === undefined) {
      attempt = this.startAttempt(ctx, key, observation, artifactKey);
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
        durationMs: Math.max(0, Math.round(this.now() - ctx.startedAt)),
      });
    }

    // Subsequent successful chunks produce no rows; bytes accumulate.
    attempt.bytesServed += observation.chunkBytes;
    this.noteChunkActivity(attempt);

    if (observation.eof) {
      const row = this.finishAttempt(attempt, "served", "eof");
      if (row !== null) rows.push(row);
    }
    return rows;
  }

  private startAttempt(
    ctx: OpAuditContext,
    key: string,
    observation: FetchChunkObservation,
    artifactKey: string,
  ): ActiveFetchAttempt {
    const attempt: ActiveFetchAttempt = {
      transferId: crypto.randomUUID(),
      exclaveId: ctx.exclaveId,
      sessionId: ctx.sessionId,
      artifactKey,
      version: observation.version,
      sha256: observation.sha256,
      sizeBytes: observation.sizeBytes,
      startedAt: this.now(),
      bytesServed: 0,
      idleDeadlineAt: 0,
      idleTimer: undefined,
      finished: false,
    };
    this.active.set(key, attempt);
    // The idle timer is scheduled by the caller (onChunk) once the chunk's
    // bytes are accounted, exactly once per attempt.
    return attempt;
  }

  /**
   * Closes an attempt and builds its finish row. Idempotent: a second call
   * on the same attempt returns null (teardown after eof, a double close).
   */
  private finishAttempt(
    attempt: ActiveFetchAttempt,
    status: FetchFinishStatus,
    reason: string,
  ): OpAuditRow | null {
    if (attempt.finished) return null;
    attempt.finished = true;
    this.clearIdleTimer(attempt);
    this.active.delete(sessionKeyOf(attempt.exclaveId, attempt.sessionId));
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
      durationMs: Math.max(0, Math.round(this.now() - attempt.startedAt)),
    };
  }

  /** A successful chunk moved the idle deadline to now + the idle window. */
  private noteChunkActivity(attempt: ActiveFetchAttempt): void {
    attempt.idleDeadlineAt = this.now() + this.idleTimeoutMs;
    this.scheduleIdleTimer(attempt);
  }

  /** `rate_limited` backoff extends the deadline so it cannot cut the attempt. */
  private extendIdleDeadline(attempt: ActiveFetchAttempt, retryAfterMs: number): void {
    attempt.idleDeadlineAt += Math.max(0, retryAfterMs);
    this.scheduleIdleTimer(attempt);
  }

  private scheduleIdleTimer(attempt: ActiveFetchAttempt): void {
    this.clearIdleTimer(attempt);
    const delay = Math.max(1, Math.round(attempt.idleDeadlineAt - this.now()));
    attempt.idleTimer = this.setTimer(() => this.onIdleTimeout(attempt), delay);
  }

  private clearIdleTimer(attempt: ActiveFetchAttempt): void {
    if (attempt.idleTimer !== undefined) {
      this.clearTimer(attempt.idleTimer);
      attempt.idleTimer = undefined;
    }
  }

  private onIdleTimeout(attempt: ActiveFetchAttempt): void {
    // A stale timer (the attempt moved on or already finished): nothing to do.
    if (attempt.finished) return;
    if (this.active.get(sessionKeyOf(attempt.exclaveId, attempt.sessionId)) !== attempt) return;
    const row = this.finishAttempt(attempt, "interrupted", "idle_timeout");
    if (row !== null) this.emit(attempt, row);
  }

  /** Emits a row outside an op call through the recorder-owned sink. */
  private emit(attempt: ActiveFetchAttempt, row: OpAuditRow): void {
    this.sink?.record({
      exclaveId: attempt.exclaveId,
      sessionId: attempt.sessionId,
      method: "update.fetch",
      row,
    });
  }
}

/**
 * The `update.check` summary policy: suppress a repeated identical successful
 * manifest (same fingerprint); log when the fingerprint changes. Every error
 * is logged and resets the fingerprint, so the first success after recovery is
 * logged again. Rows stay ordinary (opId set, raw request params), and the
 * dedupe map is in-memory — after a Hub restart one repeated success row is
 * acceptable.
 */
class UpdateCheckAuditPolicy implements OpAuditPolicy {
  private readonly dedupe = new AuditDedupe();

  onOp(ctx: OpAuditContext): OpAuditRow[] {
    if (ctx.outcome.status !== "ok") {
      this.dedupe.noteError(ctx.exclaveId);
      return [ordinaryAuditRow(ctx)];
    }
    const observation = asCheckObservation(ctx.outcome.audit);
    // Defensive: a success without its observation records ordinarily.
    if (observation === null) return [ordinaryAuditRow(ctx)];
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
    return this.dedupe.shouldLogSuccess(ctx.exclaveId, fingerprint) ? [ordinaryAuditRow(ctx)] : [];
  }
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
  auditOptions: UpdateFetchAuditOptions = {},
): ExclaveOpsHandler {
  // One policy instance per handler: `describe()` hands the same objects to
  // the composer (and through it to the hub's audit recorder), so the
  // in-memory attempt state is shared, never recreated per call.
  const fetchPolicy = new UpdateFetchAuditPolicy(auditOptions);
  const checkPolicy = new UpdateCheckAuditPolicy();

  return {
    describe: () => ({
      ...describe(config),
      auditPolicies: {
        "update.fetch": fetchPolicy,
        "update.check": checkPolicy,
      },
    }),

    async handle(conn, payload): Promise<OpOutcome> {
      const opId = parseOpId(payload.opId);
      try {
        const method = payload.method;
        const params = payload.params;
        if (opId === null || typeof method !== "string" || !isRecord(params)) {
          return sendOpErr(conn, opId, "bad_request");
        }

        // The tunnel identity is the only authorization input: an exclave can
        // ask for its own release and nothing else.
        const exclaveId = conn.identity.exclaveId;

        if (method === "update.check") {
          const manifest: UpdateManifest | null = await manifestFor({ db }, exclaveId);
          const observation: CheckObservation = { manifest };
          return sendOpOk(conn, opId, { manifest }, observation);
        }

        if (method !== "update.fetch") return sendOpErr(conn, opId, "unknown_op");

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
        const observation: FetchChunkObservation = {
          offset: parsed.value.offset,
          eof: chunk.eof,
          chunkBytes,
          sizeBytes: artifact.sizeBytes,
          version: artifact.version,
          sha256: artifact.sha256,
          path: artifact.path,
        };
        return sendOpOk(conn, opId, chunk, observation);
      } catch {
        return sendOpErr(conn, opId, "server_error");
      }
    },
  };
}
