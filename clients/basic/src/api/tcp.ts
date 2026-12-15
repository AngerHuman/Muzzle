import type {
  SudoGrantEnvelope,
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
  SudoStatusResult,
} from "@muzzle/protocol/sudo";
import { SUDO_REQUEST_STATUSES, SUDO_REVOKE_REASONS } from "@muzzle/protocol/sudo";
import { SECRET_TYPES } from "@muzzle/protocol/vocabulary";
import type { ErrorMessage } from "@muzzle/wire";
import { encodeWireMessage, HEADER_BYTES, MAX_OP_ID, MESSAGE_TYPE, Op } from "@muzzle/wire";
import type { Config } from "../config";
import type { ExclaveEvent, ExclaveOpAnswer, ExclaveSession } from "../exclave/session";
import {
  Api,
  ApiTransportError,
  assertValidField,
  assertValidInjectEnvMap,
  assertValidInjectEnvVar,
  type InjectEnvResult,
  type SecretListPaging,
  type SecretSummary,
  type SecretSummaryList,
} from ".";

/**
 * Secrets ops over the live exclave TCP session (`docs/design/muzzle-tunnel.md`,
 * the v2 ops plane).
 *
 * One OP message per call, exactly one RESULT/ERROR back, matched by `opId`.
 * No caching: every tool call pays a fresh round-trip, and every failure mode
 * (session down, close, timeout) rejects the MCP call instead of queueing.
 */

const DEFAULT_OP_TIMEOUT_MS = 10_000;

/** Close codes that end the session for good (bad/revoked identity, session conflict). */
const TERMINAL_CLOSE_CODES = new Set([4401, 4402, 4403, 4409]);

interface PendingOp {
  resolve(result: Record<string, unknown>): void;
  reject(error: Error): void;
  timer: ReturnType<typeof setTimeout>;
}

export interface TcpApiOptions {
  /** Per-op deadline; flat 10 s by default. */
  timeoutMs?: number;
}

export class TcpApi extends Api {
  private nextOpId = 1;
  private readonly pending = new Map<number, PendingOp>();
  /** Waiters registered by `waitForReady`, driven by the single state listener. */
  private readonly readyWaiters = new Set<(ready: boolean) => void>();
  private readonly timeoutMs: number;
  private readonly revokeListeners = new Set<(event: SudoRevokeEventPayload) => void>();
  /**
   * The gate state the hub pushed over the live session (`sudo.state` events),
   * overriding the READY-fixed flag until the next state transition resets it.
   * An override, not a session mutation: the `ExclaveSession` façade exposes
   * `sudoEnabled()` as read-only (the flag is the tunnel's own), and the
   * interface is not extended for a mid-session gate flip.
   */
  private sudoStateOverride: boolean | null = null;

  constructor(
    config: Config,
    private readonly session: ExclaveSession,
    options: TcpApiOptions = {},
  ) {
    super(config);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_OP_TIMEOUT_MS;

    session.onMessage((answer) => this.handleOpAnswer(answer));
    session.onEvent((event) => this.handleEvent(event));
    session.onStateChange((change) => {
      // Every transition — `ready` included, because READY carries the fresh
      // flag itself — makes the session's flag authoritative again: a pushed
      // `sudo.state` override describes the tunnel it arrived on and dies
      // with it.
      this.sudoStateOverride = null;
      if (change.state === "ready") {
        for (const waiter of Array.from(this.readyWaiters)) waiter(true);
        this.readyWaiters.clear();
        return;
      }
      const reason =
        change.closeCode !== undefined ? `close ${change.closeCode}` : `state=${change.state}`;
      // 4401/4402/4403/4409 are terminal verdicts for this session: retrying
      // `sudo.status` on a reconnect that will never come only delays the
      // real diagnosis.
      const terminalCode = TERMINAL_CLOSE_CODES.has(change.closeCode ?? -1);
      this.rejectAll(`muzzle: exclave session lost (${reason})`, !terminalCode);
      if (change.state === "terminal" || change.state === "closed") {
        for (const waiter of Array.from(this.readyWaiters)) waiter(false);
        this.readyWaiters.clear();
      }
      // A transient drop is not a revoke: revokeListeners stay silent (no
      // revokeEpoch here either) — the running execd command is governed by
      // its timeout/cancel, and `sudo.status` recovery re-reads the grant
      // after the reconnect. Only the pending ops die, fail-closed.
    });
  }

  async get(key: string, field?: string): Promise<string> {
    if (field !== undefined) assertValidField(field);
    // An old server ignores the unknown `field` param and answers as if the
    // secret were a text secret; only new servers honour it on typed secrets.
    const params: Record<string, unknown> = { key };
    if (field !== undefined) params.field = field;
    const result = await this.request("secrets.get", params);
    return readValue(result, "secrets.get");
  }

  async list(paging?: SecretListPaging): Promise<SecretSummaryList> {
    const params: Record<string, unknown> = {};
    if (paging?.limit !== undefined) params.limit = paging.limit;
    if (paging?.offset !== undefined) params.offset = paging.offset;
    const result = await this.request("secrets.list", params);
    const secrets = result.secrets;
    if (!Array.isArray(secrets)) {
      throw new Error("muzzle: secrets.list returned a malformed result");
    }
    // `truncated` false-y on a pre-paging server means exactly one page — the
    // whole vault — so the default is derived from the count instead.
    const total = typeof result.total === "number" ? result.total : secrets.length;
    const truncated =
      typeof result.truncated === "boolean" ? result.truncated : total > secrets.length;
    return { secrets: secrets.filter(isSecretSummary), total, truncated };
  }

  async getForInject(
    key: string,
    envVar: string,
    command: string,
    args?: string[],
    field?: string,
  ): Promise<string> {
    if (field !== undefined) assertValidField(field);
    assertValidInjectEnvVar(envVar);
    const params: Record<string, unknown> = { key, envVar, command };
    if (args !== undefined) params.args = args;
    if (field !== undefined) params.field = field;
    const result = await this.request("secrets.inject", params);
    return readValue(result, "secrets.inject");
  }

  async getForInjectMany(
    key: string,
    env: Record<string, string>,
    command: string,
    args?: string[],
  ): Promise<InjectEnvResult> {
    // Validated before the op is sent, so a name the Hub would refuse never
    // reaches the wire (the same policy the Hub's DTO applies).
    assertValidInjectEnvMap(env);
    const params: Record<string, unknown> = { key, env, command };
    if (args !== undefined) params.args = args;
    const result = await this.request("secrets.inject", params);
    return readInjectEnvResult(result, env);
  }

  // --- sudo gate ----------------------------------------------------------------

  sudoEnabled(): boolean {
    return this.sudoStateOverride ?? this.session.sudoEnabled();
  }

  onSudoRevoke(listener: (event: SudoRevokeEventPayload) => void): () => void {
    this.revokeListeners.add(listener);
    return () => {
      this.revokeListeners.delete(listener);
    };
  }

  async sudoRequest(params: SudoRequestParams, idempotencyKey: string): Promise<SudoRequestResult> {
    // Fast local refuse: the gate is closed — the live READY flag or a
    // pushed `sudo.state` both count (the override is the gate truth until
    // the next transition). The server validates the strict limits; this is
    // a cheap trip.
    if (!this.sudoEnabled()) {
      throw new Error("muzzle: sudo_disabled: sudo is not enabled for this exclave");
    }
    if (!isValidSudoRequestParams(params)) {
      throw new Error("muzzle: bad_request: invalid sudo.request params");
    }
    const result = await this.request("sudo.request", { ...params }, { idempotencyKey });
    return parseSudoRequestResult(result);
  }

  async sudoStatus(requestId: string): Promise<SudoStatusResult> {
    const result = await this.request("sudo.status", { requestId });
    return parseSudoStatusResult(result);
  }

  /**
   * The audit half of the lifecycle. The result is irrelevant (void); errors
   * propagate verbatim — the tool catches and logs them so a broken report
   * never breaks the command answer.
   */
  async sudoReport(params: SudoReportParams): Promise<void> {
    await this.request("sudo.report", { ...params });
  }

  async waitForReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
    const state = this.session.state();
    if (state === "ready") return true;
    // F30: a terminal/closed session will never come back — answer now instead
    // of making the caller wait out the full timeout to learn what the state
    // already says (the sudo recovery path would otherwise stall the whole
    // 10 s to deliver a verdict the state machine had already handed it).
    if (state === "terminal" || state === "closed") return false;
    if (signal?.aborted === true) return false;
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const waiter = (ready: boolean): void => finish(ready);
      const finish = (ready: boolean): void => {
        if (settled) return;
        settled = true;
        this.readyWaiters.delete(waiter);
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve(ready);
      };
      const onAbort = (): void => finish(false);
      const timer = setTimeout(() => finish(false), timeoutMs);
      // Never keep the process alive just to time a reconnect wait.
      timer.unref?.();
      // The single constructor listener dispatches `ready`/terminal to this
      // set; no per-call subscription is ever left behind in the session.
      this.readyWaiters.add(waiter);
      signal?.addEventListener("abort", onAbort, { once: true });
      // Close the window between the early check and listener registration.
      if (signal?.aborted === true) finish(false);
    });
  }

  private request(
    method: string,
    params: Record<string, unknown>,
    options?: { idempotencyKey?: string },
  ): Promise<Record<string, unknown>> {
    const state = this.session.state();
    if (state !== "ready") {
      return Promise.reject(new ApiTransportError(`muzzle: exclave session down (state=${state})`));
    }

    // The catalog is static; the advertised capabilities gate each call. An
    // empty list means a welcome that already passed the protocol gate.
    const capabilities = this.session.capabilities();
    if (capabilities.length > 0 && !capabilities.includes(method)) {
      return Promise.reject(new Error(`muzzle: server does not support ${method}`));
    }

    const limits = this.session.limits();
    if (this.pending.size >= limits.maxConcurrentOps) {
      return Promise.reject(
        new Error(`muzzle: too many concurrent ops (max ${limits.maxConcurrentOps})`),
      );
    }

    const opId = this.nextOpId;
    this.nextOpId = opId >= MAX_OP_ID ? 1 : opId + 1;

    const op = Op.build({
      opId,
      method,
      params,
      deadlineMs: this.timeoutMs,
      ...(options?.idempotencyKey ? { idempotencyKey: options.idempotencyKey } : {}),
    });
    // Encode once here: the wire bytes prove the op is schema-valid before it
    // ever reaches the tunnel (the tunnel re-encodes on send), and the frame
    // size is measured from them so an oversized op is denied with the
    // advertised limit — exactly the v1 client's message.
    let encoded: Uint8Array;
    try {
      encoded = encodeWireMessage(op);
    } catch (error) {
      return Promise.reject(
        new Error(
          `muzzle: op ${method} could not be encoded ` +
            `(${error instanceof Error ? error.message : String(error)})`,
        ),
      );
    }
    const bodyBytes = encoded.length - HEADER_BYTES;
    if (bodyBytes > limits.maxOpFrameBytes) {
      return Promise.reject(
        new Error(`muzzle: op ${method} exceeds ${limits.maxOpFrameBytes} bytes`),
      );
    }

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(opId);
        reject(new ApiTransportError(`muzzle: op ${method} timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);
      timer.unref?.();

      this.pending.set(opId, { resolve, reject, timer });

      if (!this.session.send(op)) {
        clearTimeout(timer);
        this.pending.delete(opId);
        reject(new ApiTransportError("muzzle: exclave session lost (send failed)"));
      }
    });
  }

  private handleOpAnswer(answer: ExclaveOpAnswer): void {
    if (answer.type === MESSAGE_TYPE.RESULT) {
      const op = this.pending.get(answer.opId);
      if (!op) return; // unknown opId: a stale or foreign answer, ignore it.
      this.pending.delete(answer.opId);
      clearTimeout(op.timer);
      op.resolve(isRecord(answer.result) ? answer.result : {});
      return;
    }

    // `opId: null` is a protocol-level failure, not an op-local answer: every
    // pending op is already doomed, so fail them now instead of waiting out
    // their individual deadlines.
    if (answer.opId === null) {
      this.rejectAll(formatServerError(answer));
      return;
    }

    const op = this.pending.get(answer.opId);
    if (!op) return; // unknown opId: a stale or foreign answer, ignore it.
    this.pending.delete(answer.opId);
    clearTimeout(op.timer);

    // Unknown error codes are rendered verbatim — never branched on locally.
    op.reject(new Error(formatServerError(answer)));
  }

  /**
   * The hub's event plane (Phase 0): `sudo.state` flips the gate on the live
   * session (the operator toggle without a reconnect) and `sudo.revoke` wipes
   * the grants (and may kill the in-flight run) and closes the gate. A
   * malformed payload or an unknown kind is ignored — deny-by-default.
   */
  private handleEvent(event: ExclaveEvent): void {
    if (event.kind === "sudo.state") {
      // The gate's live truth: adopt it without waiting for the next READY.
      // A payload that is not `{ enabled: boolean }` is ignored like every
      // other malformed event.
      if (!isStatePayload(event.payload)) return;
      this.sudoStateOverride = event.payload.enabled;
      return;
    }

    if (event.kind === "sudo.revoke") {
      if (!isRevokePayload(event.payload)) return;
      // The gate is closed: the override must not keep the flag open past
      // the revoke (the next READY will carry the authoritative flag).
      this.sudoStateOverride = false;
      // Snapshot the set: a listener may unsubscribe itself mid-walk.
      for (const listener of Array.from(this.revokeListeners)) {
        listener(event.payload);
      }
      return;
    }
  }

  private rejectAll(reason: string, recoverable = true): void {
    for (const [opId, op] of Array.from(this.pending)) {
      this.pending.delete(opId);
      clearTimeout(op.timer);
      op.reject(new ApiTransportError(reason, recoverable));
    }
  }
}

function readValue(result: Record<string, unknown>, method: string): string {
  const value = result.value;
  if (typeof value !== "string") {
    throw new Error(`muzzle: ${method} returned a malformed result`);
  }
  return value;
}

/**
 * Validates the multi-field `secrets.inject` answer (`{values, type,
 * sensitiveFields}`) against what was asked: every requested field must come
 * back as a string. Sensitivity is the Hub's call — never derived from agent
 * input — and a Hub that omits the metadata fails closed: every field is
 * reported sensitive so the tool redacts all of them.
 */
function readInjectEnvResult(
  result: Record<string, unknown>,
  env: Record<string, string>,
): InjectEnvResult {
  const malformed = new Error("muzzle: secrets.inject returned a malformed result");
  const values = result.values;
  if (!isRecord(values)) throw malformed;
  const requested = [...new Set(Object.values(env))];
  // Null prototype: a field name like `__proto__` must never shape this object.
  const picked: Record<string, string> = Object.create(null);
  for (const field of requested) {
    const value = values[field];
    if (typeof value !== "string") throw malformed;
    picked[field] = value;
  }
  // No unexpected extra values ride along unredacted.
  for (const key of Object.keys(values)) {
    if (!Object.hasOwn(picked, key)) throw malformed;
  }
  const type = result.type;
  if (typeof type !== "string" || !(SECRET_TYPES as readonly string[]).includes(type)) {
    throw malformed;
  }
  const sensitiveFields = result.sensitiveFields;
  if (sensitiveFields === undefined) {
    // Fail closed: no sensitivity metadata means redact everything.
    return { values: picked, type: type as InjectEnvResult["type"], sensitiveFields: requested };
  }
  if (!Array.isArray(sensitiveFields) || !sensitiveFields.every((f) => typeof f === "string")) {
    throw malformed;
  }
  return {
    values: picked,
    type: type as InjectEnvResult["type"],
    sensitiveFields: [...new Set(sensitiveFields)],
  };
}

/**
 * The server registry is additive; unknown codes render verbatim. An error
 * without a code is malformed, never a real server code.
 */
function formatServerError(error: ErrorMessage): string {
  const code =
    typeof error.code === "string" && error.code !== "" ? error.code : "malformed_response";
  const text =
    typeof error.message === "string" && error.message !== "" ? error.message : "operation failed";
  return `muzzle: ${code}: ${text}`;
}

function isSecretSummary(value: unknown): value is SecretSummary {
  if (!isRecord(value) || typeof value.key !== "string" || !isRecord(value.modes)) return false;
  const modes = value.modes;
  return (
    typeof modes.plain === "boolean" &&
    typeof modes.inject === "boolean" &&
    typeof modes.rest === "boolean"
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const isOneOf = <T extends string>(values: readonly T[], value: unknown): value is T =>
  typeof value === "string" && (values as readonly string[]).includes(value);

const isNullableString = (value: unknown): value is string | null =>
  value === null || typeof value === "string";

// --- sudo param and result validation -----------------------------------------

function isGrantEnvelope(value: unknown): value is SudoGrantEnvelope {
  return (
    isRecord(value) && typeof value.payloadB64 === "string" && typeof value.sigB64 === "string"
  );
}

/**
 * The light pre-flight trip on `sudo.request` params: wrong shapes and empty
 * strings die here, the strict limits (`SUDO_REQUEST_LIMITS`) stay the
 * server's job.
 */
function isValidSudoRequestParams(params: SudoRequestParams): boolean {
  const nonEmpty = (value: string): boolean => value.length > 0;
  return (
    nonEmpty(params.command) &&
    nonEmpty(params.execPath) &&
    nonEmpty(params.binarySha256) &&
    nonEmpty(params.hostId) &&
    nonEmpty(params.cwd) &&
    nonEmpty(params.reason) &&
    Number.isSafeInteger(params.callerUid) &&
    params.callerUid >= 1 &&
    (params.args === undefined ||
      (Array.isArray(params.args) && params.args.every((arg) => typeof arg === "string"))) &&
    (params.timeoutMs === undefined ||
      (Number.isInteger(params.timeoutMs) && params.timeoutMs > 0)) &&
    (params.requestId === undefined || typeof params.requestId === "string")
  );
}

function parseSudoRequestResult(result: Record<string, unknown>): SudoRequestResult {
  if (result.status === "approved") {
    const grant = result.grant;
    if (
      typeof result.requestId !== "string" ||
      !isGrantEnvelope(grant) ||
      !(typeof result.timeoutMs === "number" && result.timeoutMs > 0) ||
      typeof result.grantExpiresAt !== "string"
    ) {
      throw new Error("muzzle: sudo.request returned a malformed result");
    }
    return {
      status: "approved",
      requestId: result.requestId,
      grant,
      timeoutMs: result.timeoutMs,
      grantExpiresAt: result.grantExpiresAt,
    };
  }
  if (result.status === "pending") {
    if (typeof result.requestId !== "string" || typeof result.expiresAt !== "string") {
      throw new Error("muzzle: sudo.request returned a malformed result");
    }
    return { status: "pending", requestId: result.requestId, expiresAt: result.expiresAt };
  }
  throw new Error("muzzle: sudo.request returned a malformed result");
}

function parseSudoStatusResult(result: Record<string, unknown>): SudoStatusResult {
  const { requestId, status, grant, timeoutMs, grantExpiresAt, expiresAt, reported } = result;
  const malformed = new Error("muzzle: sudo.status returned a malformed result");
  if (typeof requestId !== "string") throw malformed;
  if (!isOneOf(SUDO_REQUEST_STATUSES, status)) throw malformed;
  if (grant !== null && !isGrantEnvelope(grant)) throw malformed;
  if (timeoutMs !== null && !(typeof timeoutMs === "number" && timeoutMs > 0)) throw malformed;
  if (!isNullableString(grantExpiresAt)) throw malformed;
  if (!isNullableString(expiresAt)) throw malformed;
  if (typeof reported !== "boolean") throw malformed;
  return { requestId, status, grant, timeoutMs, grantExpiresAt, expiresAt, reported };
}

// --- event payload guards --------------------------------------------------------

/** The `sudo.state` push: `{ enabled: boolean }`, nothing else counts. */
function isStatePayload(value: unknown): value is { enabled: boolean } {
  return isRecord(value) && typeof value.enabled === "boolean";
}

function isRevokePayload(value: unknown): value is SudoRevokeEventPayload {
  return (
    isRecord(value) &&
    isOneOf(SUDO_REVOKE_REASONS, value.reason) &&
    typeof value.killInFlight === "boolean"
  );
}
