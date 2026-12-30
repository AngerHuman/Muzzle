/**
 * Hub ports for the server domain layer, bridging `@muzzle/tunnel/hub` to the
 * hub/auth/vault domain objects.
 *
 * The transport adapter (`transport-tcp-exclave.ts`) owns sockets and caps;
 * this module owns the translation between the tunnel kernel ports and the
 * domain.
 *
 * Wiring notes:
 * - Enrollment/renewal stay off the tunnel kernel: since 0.10.10 T24b they
 *   ride HTTPS (features/exclaves/enrollment.ts) with the artifact's
 *   enrollment token, so `onEnroll`/`onRenew` are simply not provided and
 *   `resolvePeer` never answers `{ ok: true, exclaveId: null }`. Issued
 *   identities reach this admission through the same fingerprint columns.
 * - The domain is reused as-is: `notifyPort.onAdmitted` calls `hub.admit()`,
 *   which creates the session row, installs the slot and broadcasts
 *   `exclave.connected`. Ops go through `deps.ops.handle()` with the audit
 *   row recorded by the shared `OpAuditRecorder` below — the single place
 *   for live ops recording, delegating to feature-owned audit policies when
 *   the composed descriptor declares one for the method.
 * - Enroll/drain ports stay unwired: the kernel-plane traffic has no domain
 *   counterpart yet. The event-ack port IS wired: an `EventAck` refreshes
 *   the live connection's liveness and reaches `deps.onEventAck`.
 */

import type { Database } from "bun:sqlite";
import { TRAFFIC_TAG_CAPABILITY_PREFIX, TRAFFIC_TAG_VALUES } from "@muzzle/protocol/admin";
import { opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";
import {
  MAX_PRODUCT_VERSION_LENGTH,
  OP_CANCEL_CAPABILITY,
  PRODUCT_VERSION_RE,
} from "@muzzle/protocol/vocabulary";
import { pinsHashOfFingerprints } from "@muzzle/protocol/x509";
import type { EventAck, Hello, Tunnel } from "@muzzle/tunnel";
import type {
  ExclaveId,
  HubAuthPort,
  HubNotifyPort,
  HubOpsPort,
  HubServerOptions,
  PeerIdentity,
} from "@muzzle/tunnel/hub";
import {
  IsBlankAsAbsent,
  IsIn,
  IsString,
  Matches,
  MaxLength,
  Trim,
  Validator,
} from "@muzzle/validator";
import {
  encodeCappedErrorFrame,
  encodeWireMessage,
  HEADER_BYTES,
  OP_REQUEST_MAX_BYTES,
  OP_RESULT_MAX_BYTES,
  OpResult,
  Ready,
  Welcome,
} from "@muzzle/wire";
import type { ServerConfig } from "../../core/config";
import type { AppContext } from "../../core/context";
import { appContext, newRequestId } from "../../core/context";
import type {
  ExclaveOpsDescriptor,
  OpAuditContext,
  OpAuditEmit,
  OpAuditPolicy,
  OpAuditRow,
  OpOutcome,
  OpsPeer,
} from "../../core/ops";
import {
  clampOpRequestBytes,
  clampOpResultBytes,
  OP_SEND_FAILED_ERROR_CODE,
  ordinaryAuditRow,
} from "../../core/ops";
import { isRecord } from "../../core/validation";
import type { Auth } from "../auth";
import {
  getExclaveRecord,
  getExclaveRow,
  promoteNextCertFingerprint,
  recordConflict,
  resolveExclaveByCertFingerprint,
  SHA256_HEX_RE,
  touchExclaveSeen,
  updateExclaveBinaryVersion,
  updateExclavePosture,
} from "../exclaves";
import { insertOpLog } from "../logs";
import { OPS_ERROR_CODES } from "../vault";
import { CLOSE_CODES, closeReasonFor } from "./close";
import type { ExclaveConnection, ExclaveIdentity, ExclaveOpsHandler } from "./ports";
import type { Hub } from "./service";
import type { CloseReason } from "./types";

export interface HubPortsV2Deps {
  auth: Auth;
  db: Database;
  hub: Hub;
  config: ServerConfig;
  /** The ops handler built in `app.ts`; its `handle()` is reused as-is. */
  ops: ExclaveOpsHandler;
  /**
   * Computes `Ready.sudoEnabled` from persisted state + the attested posture.
   * Production wires the sudo-domain resolver in app.ts (`isExclaveSudoReady`);
   * absent, every exclave answers `false`.
   */
  resolveSudoEnabled?: (exclaveId: string, posture: Record<string, unknown>) => boolean;
  /** Notified inline when an exclave acknowledges a hub `Event`. */
  onEventAck?: (exclaveId: string, eventId: number) => void;
}

/** Cap on the persisted `Attest.posture` JSON (the wire `Attest` frame caps at 16 KiB). */
const MAX_POSTURE_BYTES = 8 * 1024;

/**
 * The `Attest.binaryVersion` this Hub is willing to persist: a trimmed product
 * SemVer, exactly the shape `version.txt` holds. The messages read as the tail
 * of the warning below, because an invalid value is reported and dropped — a
 * blank one is dropped silently. Nothing here ever fails the handshake.
 */
class AttestBinaryVersionDto extends Validator {
  @Matches(PRODUCT_VERSION_RE, {
    message: (args) => `is not a product SemVer (${JSON.stringify(args.value)})`,
  })
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH, {
    message: (args) =>
      `is ${String(args.value).length} characters (cap ${MAX_PRODUCT_VERSION_LENGTH})`,
  })
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  binaryVersion?: string;
}

/**
 * One `traffic_tag:<value>` HELLO capability token (0.9.13): the value must be
 * in the shared closed whitelist (`TRAFFIC_TAG_VALUES`). An unknown value is
 * dropped to null — reported nowhere, never emitted into ops_log — so a
 * hand-edited or future token cannot smuggle arbitrary text into the audit
 * rows. Nothing here ever fails the handshake.
 */
class TrafficTagCapabilityDto extends Validator {
  @IsIn(TRAFFIC_TAG_VALUES, {
    message: (args) => `is not a whitelisted traffic tag (${JSON.stringify(args.value)})`,
  })
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

/**
 * Parses the whitelisted `traffic_tag:<value>` token out of the HELLO
 * capabilities, once per connection. Returns null when no token was
 * advertised or the value is not whitelisted; the first token wins.
 */
function parseTrafficTag(capabilities: readonly string[]): string | null {
  for (const capability of capabilities) {
    if (!capability.startsWith(TRAFFIC_TAG_CAPABILITY_PREFIX)) continue;
    const raw = capability.slice(TRAFFIC_TAG_CAPABILITY_PREFIX.length);
    const result = TrafficTagCapabilityDto.validate({ value: raw });
    return result.ok && result.value.value !== undefined ? result.value.value : null;
  }
  return null;
}

export interface HubPortsV2 {
  authPort: HubAuthPort;
  opsPort: HubOpsPort;
  notifyPort: HubNotifyPort;
  slotPolicy: NonNullable<HubServerOptions["slotPolicy"]>;
}

/** The exported op error vocabulary the retryable list is checked against. */
type OpErrorCode = (typeof OPS_ERROR_CODES)[number];

/**
 * Op error codes a peer may legitimately retry. The list is checked at compile
 * time against the exported op error vocabulary (`OPS_ERROR_CODES`, the union
 * every feature's error table draws the shared upstream/busy/rate-limit slice
 * from); the set itself stays `ReadonlySet<string>` because `has()` receives
 * an untrusted wire string, not a known code.
 */
const RETRYABLE_OP_ERROR_CODES = [
  "busy",
  "rate_limited",
  "server_error",
  "upstream_unavailable",
  "upstream_timeout",
  "upstream_rate_limited",
] as const satisfies readonly OpErrorCode[];

const RETRYABLE_OP_ERRORS: ReadonlySet<string> = new Set(RETRYABLE_OP_ERROR_CODES);

/** READY lifetime: the attestation expires an hour after it was taken. */
const READY_TTL_MS = 60 * 60 * 1000;

/**
 * The structured error code the Hub answers when its enforced per-method
 * deadline (`opHubDeadlineMs`, `@muzzle/protocol/op-deadlines`) fires before
 * the handler settles. A Hub-level code, not a vault one: it is raised here
 * in the ports, so it stays out of the vault's `OPS_ERROR_CODES` table. It is
 * deliberately NOT in the retryable set below — whether a retry is safe
 * depends on the METHOD (`isRetryableOp`), not on the code, and a blind
 * retry of a non-idempotent op (e.g. browser.open) would orphan the
 * still-completing first attempt.
 */
const OP_TIMEOUT_ERROR_CODE = "op_timeout";

/**
 * T20: the structured code answered when an op's result overflows the frame
 * budget (`clampOpResultBytes(config.opsFrameBytes)`). A Hub-level code like
 * `op_timeout` — deliberately NOT in the retryable set: the result may have
 * been partially produced server-side, and a blind retry of a non-idempotent
 * op would orphan the first attempt. The peer renders the unknown code
 * verbatim; the audit row records it via `takeSubstitution`.
 */
const OP_TOO_LARGE_ERROR_CODE = "too_large";

/**
 * T21: the structured code answered when a peer's OP_CANCEL cancels an
 * in-flight op. Hub-level like `op_timeout`; the cancelling client has
 * already rejected locally and drops the late answer through its timed-out
 * ring, so the frame mainly keeps the exactly-one-answer invariant and
 * gives the audit row its code.
 */
const OP_CANCELLED_ERROR_CODE = "cancelled";

/** The op_timeout error text (metadata only: a duration, never params). */
function opTimeoutMessage(deadlineMs: number): string {
  return `Operation timed out after ${deadlineMs}ms.`;
}

/**
 * The domain-side connection over a tunnel. The hub domain only ever sees
 * the `ExclaveConnection` port surface; this object translates the JSON
 * frames the ops handler emits into wire messages, and maps domain close
 * reasons back onto wire close codes.
 */
/**
 * T17: one in-flight op invocation. Every dispatch gets its own invocation
 * object and the handler answers through a responder bound to THIS
 * invocation, so a reused opId can never miscorrelate an earlier
 * invocation's late frame with the new op's answer.
 */
interface OpInvocation {
  readonly opId: number;
  readonly method: string;
  /** Monotonic start (`performance.now()`); fills the RESULT `durationMs`. */
  readonly startedAt: number;
  /**
   * The Hub deadline already answered this invocation (`op_timeout`); the
   * still-running handler's late frame is dropped, never a double answer.
   */
  muted: boolean;
  /** This invocation already sent its one answer (handler, crash or deadline). */
  answered: boolean;
  /** T20: the structured code substituted for the requested frame, if any. */
  substitutedCode: string | undefined;
  /**
   * T21: set by `runOpUnderDeadline` while the handler runs — aborts the
   * work and resolves the deadline race as `cancelled`. Cleared when the
   * dispatch settles; undefined afterwards, so a late OP_CANCEL is ignored.
   */
  cancel: (() => void) | undefined;
}

/**
 * The domain-side connection over a tunnel. The hub domain only ever sees
 * the `ExclaveConnection` port surface; this object translates the JSON
 * frames the ops handler emits into wire messages, and maps domain close
 * reasons back onto wire close codes.
 */
class TunnelExclaveConnection implements ExclaveConnection {
  sessionId = "";
  /**
   * Capabilities the peer advertised in its HELLO (assigned in
   * `connectionFor` from `helloCapabilitiesByTunnel`). Feature handlers read
   * this to gate behavior (e.g. direct media fetch over the navigator
   * ingress vs inline base64).
   */
  helloCapabilities: readonly string[] = [];
  closeReason: CloseReason | undefined;
  /**
   * T17: the live op invocations, keyed by opId — at most ONE invocation per
   * opId (a duplicate in-flight opId is rejected at {@link beginOp}). An
   * invocation stays registered until its handler actually settles, so a
   * reused opId is rejected while the old handler still runs and the old
   * handler's late frame is dropped through its own responder. Bounded
   * lingering: a handler that never settles must not grow the registry
   * without limit — the oldest invocation is evicted past the cap (its
   * responder still drops late frames through its own reference).
   */
  private readonly invocations = new Map<number, OpInvocation>();
  private static readonly INVOCATIONS_CAP = 128;
  private domainLastActivity = Date.now();
  /** The tunnel's `lastActivityAt` as of the last presence write; see {@link ping}. */
  private lastSyncedAt: number;

  constructor(
    private readonly tunnel: Tunnel,
    readonly identity: ExclaveIdentity,
    private readonly hub: Hub,
    /**
     * T20: the outbound RESULT budget — `clampOpResultBytes(config.opsFrameBytes)`.
     * Every ok frame is pre-encoded and measured against it before the
     * kernel sees it; an overflow is answered with one structured
     * `too_large` error, never a 1011 tunnel kill.
     */
    private readonly resultBudgetBytes: number,
  ) {
    // Start from the admission frame, not zero: the first heartbeat tick must
    // not rejuvenate a tunnel that has sent nothing since it was admitted.
    this.lastSyncedAt = tunnel.lastActivityAt;
  }

  /**
   * Liveness is the newer of the domain activity and the kernel's own
   * last-inbound frame (any plane, including the kernel ping/pong the domain
   * never sees): a healthy idle tunnel must not look stale to the slot policy
   * or the heartbeat sweep.
   */
  get lastActivity(): number {
    return Math.max(this.domainLastActivity, this.tunnel.lastActivityAt);
  }

  set lastActivity(value: number) {
    this.domainLastActivity = value;
  }

  /**
   * T17: begins one invocation. Returns undefined when the opId is already
   * in flight — the caller rejects the duplicate WITHOUT dispatching a
   * second handler; the first invocation keeps sole ownership of the opId
   * until it settles.
   */
  beginOp(opId: number, method: string): OpInvocation | undefined {
    if (this.invocations.has(opId)) return undefined;
    const invocation: OpInvocation = {
      opId,
      method,
      startedAt: performance.now(),
      muted: false,
      answered: false,
      substitutedCode: undefined,
      cancel: undefined,
    };
    this.invocations.set(opId, invocation);
    if (this.invocations.size > TunnelExclaveConnection.INVOCATIONS_CAP) {
      const oldest = this.invocations.keys().next().value;
      if (oldest !== undefined) this.invocations.delete(oldest);
    }
    return invocation;
  }

  /**
   * T17: releases an invocation once its handler settled. No-op when the
   * registry no longer maps the opId to this invocation (cap eviction).
   */
  endOp(invocation: OpInvocation): void {
    if (this.invocations.get(invocation.opId) === invocation) {
      this.invocations.delete(invocation.opId);
    }
  }

  /**
   * T17: claims the live invocation for an opId that is still unanswered.
   * Returns the invocation exactly when it exists and has not answered —
   * the single-threaded check-and-claim makes the deadline callback, a
   * crash answer and a handler response mutually exclusive, so exactly one
   * answer per op ever leaves. Returns undefined when the op already
   * settled (answered or released) — the caller then sends nothing.
   */
  claimInvocation(opId: number): OpInvocation | undefined {
    const invocation = this.invocations.get(opId);
    if (invocation === undefined || invocation.answered) return undefined;
    return invocation;
  }

  /**
   * T17: the `OpsPeer` facade a handler answers through — bound to ONE
   * invocation. The responder owns the correlation: frames are answered
   * for this invocation's opId, and a late frame of a deadline-answered
   * invocation is dropped here instead of being miscorrelated with a
   * reused opId's new invocation.
   */
  responderFor(invocation: OpInvocation): OpsPeer {
    const connection = this;
    return {
      identity: this.identity,
      sessionId: this.sessionId,
      helloCapabilities: this.helloCapabilities,
      send(payload: unknown): boolean {
        return connection.sendForInvocation(invocation, payload);
      },
    };
  }

  /**
   * T17: answers a duplicate in-flight opId with one structured error —
   * the duplicate is never dispatched, so no invocation exists to answer
   * through.
   */
  sendDuplicateOpError(opId: number): boolean {
    const capped = encodeCappedErrorFrame({
      opId,
      code: "bad_request",
      message: "Duplicate in-flight opId.",
      retryable: false,
    });
    if (capped === null) return false;
    return this.tunnel.send(capped.message, capped.encoded);
  }

  /**
   * Interface-compat send routed by opId: frames for an opId with no live
   * invocation cannot be correlated and are not sent (false). Handlers
   * answer through {@link responderFor}; the deadline and crash paths use
   * {@link sendForInvocation} directly.
   */
  send(payload: unknown): boolean {
    if (typeof payload !== "object" || payload === null) return false;
    const frame = payload as Record<string, unknown>;
    const opId = typeof frame.opId === "number" ? frame.opId : null;
    if (opId === null) return false;
    const invocation = this.invocations.get(opId);
    if (invocation === undefined) return false;
    return this.sendForInvocation(invocation, frame);
  }

  /**
   * Answers one frame for one invocation. Exactly one answer per
   * invocation ever leaves: a muted (deadline-answered) invocation drops
   * the handler's late frame reading as delivered (the op WAS answered by
   * the timeout frame), and an already-answered invocation refuses a
   * second frame outright.
   */
  sendForInvocation(invocation: OpInvocation, payload: unknown): boolean {
    if (typeof payload !== "object" || payload === null) return false;
    const frame = payload as Record<string, unknown>;

    if (frame.type === "ok") {
      // F05/T17: a late frame for an invocation that already got its
      // op_timeout answer is dropped — exactly one response per op, never
      // a double send. The op WAS answered (by the timeout frame), so this
      // reads as delivered.
      if (invocation.muted) return true;
      if (invocation.answered) return false;
      invocation.answered = true;
      const delivered = this.sendCappedResult(
        OpResult.build({
          opId: invocation.opId,
          result: frame.result,
          durationMs: Math.max(0, Math.round(performance.now() - invocation.startedAt)),
        }),
        invocation,
      );
      // T20: any undelivered answer is remembered for the audit path — a
      // handler that ignores the boolean is still never audited as ok.
      if (!delivered) this.rememberFailedAnswer(invocation);
      return delivered;
    }

    if (frame.type === "err") {
      if (invocation.muted) return true;
      if (invocation.answered) return false;
      invocation.answered = true;
      const code = typeof frame.code === "string" ? frame.code : "server_error";
      // T20: the error frame is built inside its 16 KiB wire cap — an
      // oversized message/details is clipped to the largest shape that
      // still encodes, so the peer learns the machine code instead of the
      // kernel hard-closing the tunnel (1011) on the encode.
      const capped = encodeCappedErrorFrame({
        opId: invocation.opId,
        code,
        message: typeof frame.message === "string" ? frame.message : code,
        retryable: RETRYABLE_OP_ERRORS.has(code),
        ...(frame.details === undefined ? {} : { details: frame.details }),
      });
      // No shape fits (a hostile code string): send nothing rather than let
      // the kernel kill the tunnel on an unencodable frame.
      if (capped === null) {
        this.rememberFailedAnswer(invocation);
        return false;
      }
      const delivered = this.tunnel.send(capped.message, capped.encoded);
      if (!delivered) this.rememberFailedAnswer(invocation);
      return delivered;
    }

    // Domain handshake frames (`welcome`/`pong`) have no wire counterpart:
    // the tunnel handshake already answered them, so deny-by-default — and
    // nothing was delivered, so this reads false.
    return false;
  }

  /**
   * T20: remembers that this invocation's answer frame did NOT leave (a
   * failed write, or no encodable shape at all) — unless a more specific
   * substitution (e.g. `too_large`) was already recorded. The audit path
   * reads `substitutedCode`, so even a handler that ignores the send
   * boolean is never audited as a delivered ok.
   */
  private rememberFailedAnswer(invocation: OpInvocation): void {
    if (invocation.substitutedCode === undefined) {
      invocation.substitutedCode = OP_SEND_FAILED_ERROR_CODE;
    }
  }

  /**
   * T20 frame budget: pre-encodes the RESULT and measures it against the
   * operator's ops frame budget BEFORE the kernel sees it. An overflow (or
   * an unencodable result) is answered with one structured `too_large`
   * error — never a 1011 tunnel kill — and reads as NOT delivered (false),
   * so the audit row cannot record an ok that never left.
   */
  private sendCappedResult(message: OpResult, invocation: OpInvocation): boolean {
    let encoded: Uint8Array;
    try {
      encoded = encodeWireMessage(message);
    } catch {
      return this.substituteTooLarge(invocation);
    }
    if (encoded.length - HEADER_BYTES > this.resultBudgetBytes) {
      return this.substituteTooLarge(invocation);
    }
    return this.tunnel.send(message, encoded);
  }

  /**
   * T20: answers an overflowing result with the one structured `too_large`
   * error and returns false — the requested ok frame was not delivered.
   * The error frame itself always fits its 16 KiB cap (fixed short text).
   */
  private substituteTooLarge(invocation: OpInvocation): false {
    invocation.substitutedCode = OP_TOO_LARGE_ERROR_CODE;
    const capped = encodeCappedErrorFrame({
      opId: invocation.opId,
      code: OP_TOO_LARGE_ERROR_CODE,
      message: `Operation result exceeds the ${this.resultBudgetBytes}-byte frame budget.`,
      retryable: false,
    });
    if (capped !== null) this.tunnel.send(capped.message, capped.encoded);
    return false;
  }

  close(reason: CloseReason): void {
    const { code, reason: text } = CLOSE_CODES[reason];
    this.tunnel.close(code, text);
  }

  ping(): void {
    // The kernel owns keepalive on its own ping/pong plane, so no frame is
    // sent here. Presence is refreshed only when the kernel saw a NEW
    // inbound frame (any plane, including the kernel PONG): our own ping
    // must not rejuvenate a dead tunnel, because the slot policy and
    // Heartbeat.sweep read `lastActivity` and a silent peer has to age out.
    // `hub.heartbeat` never calls `ping` back: no recursion.
    const inboundAt = this.tunnel.lastActivityAt;
    if (inboundAt <= this.lastSyncedAt) return;
    this.lastSyncedAt = inboundAt;
    this.hub.heartbeat(this, inboundAt);
  }
}

/**
 * The single place every op audit row is inserted and broadcast — shared by
 * `onOp` and `onEphemeralOp` and by feature-owned audit hooks, which the
 * recorder delegates to when the composed descriptor declares one for the
 * op's method. Neutral: it names no feature methods. A hook replaces the
 * ordinary row with the rows its `onOp` returns (zero suppresses); a throw
 * falls back to the ordinary row and never breaks the op response. Rows a
 * hook emits outside an op call (timers, teardown) go through the same path
 * via the `emit` handed to every hook call.
 */
class OpAuditRecorder {
  private readonly policies: Readonly<Record<string, OpAuditPolicy>>;

  constructor(
    private readonly db: Database,
    private readonly hub: Hub,
    descriptor: ExclaveOpsDescriptor,
  ) {
    this.policies = descriptor.auditPolicies ?? {};
  }

  /** The one insert + broadcast every audit row goes through; never throws. */
  private insert(entry: {
    ts: string;
    exclaveId: string;
    sessionId: string | null;
    method: string;
    row: OpAuditRow;
    sourceId?: string | null;
    trafficTag?: string | null;
  }): void {
    try {
      const record = insertOpLog(this.db, {
        ts: entry.ts,
        exclaveId: entry.exclaveId,
        sessionId: entry.sessionId,
        opId: entry.row.opId,
        method: entry.method,
        params: entry.row.params,
        status: entry.row.status,
        errorCode: entry.row.errorCode,
        durationMs: entry.row.durationMs,
        sourceId: entry.sourceId ?? null,
        trafficTag: entry.trafficTag ?? null,
      });
      this.hub.broadcastLogEntry(record);
    } catch (error) {
      console.warn("[ops-log] failed to record op:", (error as Error).message);
    }
  }

  /**
   * Records one settled op. Methods with no hook record exactly as before; a
   * method with a hook records the rows the hook returns instead.
   */
  recordOp(ctx: OpAuditContext, ts: string): void {
    const policy = this.policies[ctx.method];
    let rows: OpAuditRow[];
    if (policy === undefined) {
      rows = [ordinaryAuditRow(ctx)];
    } else {
      // Rows the hook emits later (its timers) land in this op's session.
      const emit: OpAuditEmit = (method, row) =>
        this.insert({
          ts: new Date().toISOString(),
          exclaveId: ctx.exclaveId,
          sessionId: ctx.sessionId,
          method,
          row,
          sourceId: ctx.outcome.sourceId,
          trafficTag: ctx.trafficTag ?? null,
        });
      try {
        rows = policy.onOp(ctx, emit);
      } catch (error) {
        console.warn(
          `[ops-log] audit hook for ${ctx.method} threw; recording the ordinary row:`,
          (error as Error).message,
        );
        rows = [ordinaryAuditRow(ctx)];
      }
    }
    for (const row of rows) {
      this.insert({
        ts,
        exclaveId: ctx.exclaveId,
        sessionId: ctx.sessionId,
        method: ctx.method,
        row,
        sourceId: ctx.outcome.sourceId,
        trafficTag: ctx.trafficTag ?? null,
      });
    }
  }

  /**
   * Session-end notification (close, supersede, evict, shutdown). One hook
   * object may be registered under several method keys; each distinct hook is
   * notified once. A throwing hook never breaks teardown.
   */
  notifySessionEnd(exclaveId: string, sessionId: string | null, reason: string): void {
    const emit: OpAuditEmit = (method, row) =>
      this.insert({ ts: new Date().toISOString(), exclaveId, sessionId, method, row });
    const seen = new Set<OpAuditPolicy>();
    for (const policy of Object.values(this.policies)) {
      if (policy.onTeardown === undefined || seen.has(policy)) continue;
      seen.add(policy);
      try {
        policy.onTeardown({ exclaveId, sessionId, reason }, emit);
      } catch (error) {
        console.warn("[ops-log] audit hook threw on session end:", (error as Error).message);
      }
    }
  }
}

export function createHubPortsV2(deps: HubPortsV2Deps): HubPortsV2 {
  const { config, db, hub, ops } = deps;

  // The shared audit recorder: one insert + broadcast path for every op row,
  // delegating to feature-owned hooks the composed descriptor declares.
  const recorder = new OpAuditRecorder(db, hub, ops.describe());
  // T20: the single outbound RESULT budget every connection enforces —
  // the operator's knob clamped to the OpResult wire cap.
  const resultBudgetBytes = clampOpResultBytes(config.opsFrameBytes);
  // Feature-owned hooks learn about session ends through the hub's common
  // teardown paths (close, supersede, evict, shutdown) — exactly once each.
  hub.setSessionEndHandler((exclaveId, sessionId, reason) => {
    recorder.notifySessionEnd(exclaveId, sessionId, reason);
    // T15: the ops handler drops the ended peer's rate windows, so a
    // disconnected exclave leaves no per-connection table entries behind.
    ops.onSessionEnd?.(exclaveId);
  });

  // The welcome must not advertise more than the wire carries: the `Op`
  // REQUEST body cap is a codec constant (`OP_REQUEST_MAX_BYTES`); an
  // operator-raised MUZZLE_OPS_FRAME_BYTES above it is clamped for the
  // welcome. The knob defaults to the RESULT cap (256 KiB), which the
  // request direction clamps back to 128 KiB — that is the intended stock
  // behavior, not a misconfiguration, so the warning fires only above the
  // larger (result) cap.
  if (config.opsFrameBytes > OP_RESULT_MAX_BYTES) {
    console.warn(
      `[muzzle-server] MUZZLE_OPS_FRAME_BYTES=${config.opsFrameBytes} exceeds the ` +
        `${OP_RESULT_MAX_BYTES}-byte OpResult wire cap; requests are advertised at ` +
        `${Math.min(config.opsFrameBytes, OP_REQUEST_MAX_BYTES)} and results clamp to ` +
        `${OP_RESULT_MAX_BYTES}`,
    );
  }

  /** Live domain connections, keyed by the tunnel they ride on. */
  const connections = new Map<Tunnel, TunnelExclaveConnection>();
  /**
   * Reverse index `exclaveId -> tunnel` for the notify port's admissions.
   * `HubOpsPort.onEventAck` arrives keyed by exclave id only (no tunnel), so
   * the event-ack handler needs this to find the live connection whose
   * liveness the ack confirms. Maintained by `onAdmitted` (the admitted
   * tunnel owns the slot) and pruned by `onClosed` only when the closing
   * tunnel is still the indexed one (a superseded tunnel's late close must
   * not drop the replacement).
   */
  const tunnelsByExclave = new Map<ExclaveId, Tunnel>();
  /**
   * The session id minted per tunnel in `onHello` — the WELCOME carries it,
   * so the client only ever knows this id. `onAdmitted` hands it to the
   * session row (via the connection), keeping the client's id and the domain
   * id one and the same. Cleaned up on close and on a rejected conflict.
   * Weak keys: a tunnel that closes between HELLO and admit() must not be
   * held alive by the map.
   */
  const sessionIdsByTunnel = new WeakMap<Tunnel, string>();
  /**
   * The HELLO `capabilities` each tunnel's peer advertised, captured in
   * `onHello` and handed to the connection in `connectionFor` so op handlers
   * can gate on them through `OpsPeer.helloCapabilities`. Weak keys: a
   * closing tunnel's entry dies with it.
   */
  const helloCapabilitiesByTunnel = new WeakMap<Tunnel, readonly string[]>();
  /**
   * The whitelisted `traffic_tag:<value>` token each tunnel's peer advertised
   * (0.9.13), parsed once in `onHello` and threaded into every audit row the
   * tunnel's ops produce. Null when absent or not whitelisted. Weak keys: a
   * closing tunnel's entry dies with it.
   */
  const trafficTagByTunnel = new WeakMap<Tunnel, string | null>();

  // ---------------------------------------------------------------------------
  // Staged admission state (F01: admission is a transaction)
  // ---------------------------------------------------------------------------
  //
  // DB mutations that the handshake used to apply inline (liveness stamps,
  // posture, binary version) are staged in per-tunnel memory and committed
  // only when the domain admission accepts the session (`onAdmitted` →
  // `hub.admit()` returns "accept"). A tunnel that never reaches admission
  // (`onAdmissionFailed`, `onConflict`, or a domain-level conflict) has its
  // staged state discarded: a failed handshake or an ephemeral pre-HELLO op
  // must not mutate live exclave identity, rotation or posture.
  //
  // Cert promotion is NOT staged: `resolvePeer` is truly read-only, and the
  // promotion runs at commit time against the admitted tunnel's own
  // `peer.fingerprint`. The SQL guard `WHERE id = ? AND next_cert_fingerprint
  // = ?` makes it a no-op unless that exact fingerprint is the pending next
  // cert — so a connection that resolved via the current or previous
  // fingerprint can never promote a different connection's next cert.

  /**
   * The DB mutations staged for one tunnel during the handshake. Committed
   * in `onAdmitted` after the domain accepts, discarded in
   * `onAdmissionFailed`/`onConflict`/`onClosed`.
   */
  interface StagedAdmission {
    /** Liveness stamp from `onAttest`, with the pins hash. */
    touchSeen?: { pinsHash?: string };
    /** Posture JSON from `onAttest` (already size-checked). */
    postureJson?: string;
    /** Product version from `onAttest` (already validated). */
    binaryVersion?: string;
  }

  /** Staged mutations keyed by the tunnel they belong to. */
  const stagedByTunnel = new Map<Tunnel, StagedAdmission>();

  function stageFor(tunnel: Tunnel): StagedAdmission {
    let staged = stagedByTunnel.get(tunnel);
    if (staged === undefined) {
      staged = {};
      stagedByTunnel.set(tunnel, staged);
    }
    return staged;
  }

  /** Discards every staged mutation for a tunnel that will never be admitted. */
  function discardStaged(tunnel: Tunnel): void {
    stagedByTunnel.delete(tunnel);
    sessionIdsByTunnel.delete(tunnel);
    helloCapabilitiesByTunnel.delete(tunnel);
    trafficTagByTunnel.delete(tunnel);
  }

  /**
   * Commits every staged mutation for an admitted tunnel, atomically. Runs
   * inside `onAdmitted` only AFTER `hub.admit()` returned "accept" — the
   * kernel already wrote READY successfully and the domain slot accepted the
   * session, so the transaction commits. The cert promotion rides the
   * admitted tunnel's own `peer.fingerprint`, guarded by
   * `next_cert_fingerprint = ?` in the SQL UPDATE: a no-op unless this
   * connection presented the pending next cert.
   */
  function commitStaged(exclaveId: ExclaveId, tunnel: Tunnel, peer: PeerIdentity): void {
    const staged = stagedByTunnel.get(tunnel);
    stagedByTunnel.delete(tunnel);
    db.transaction(() => {
      if (peer.fingerprint) {
        promoteNextCertFingerprint(db, exclaveId, peer.fingerprint, config.updateCertGraceMs);
      }
      if (staged?.touchSeen !== undefined) {
        touchExclaveSeen(db, exclaveId, undefined, staged.touchSeen.pinsHash);
      }
      if (staged?.postureJson !== undefined) {
        updateExclavePosture(db, exclaveId, staged.postureJson);
      }
      if (staged?.binaryVersion !== undefined) {
        updateExclaveBinaryVersion(db, exclaveId, staged.binaryVersion);
      }
    })();
  }

  function connectionFor(
    exclaveId: ExclaveId,
    tunnel: Tunnel,
    remoteAddr: string | null,
  ): TunnelExclaveConnection {
    const existing = connections.get(tunnel);
    if (existing) return existing;

    // Empty when the tunnel was admitted without a hello (a test rig does
    // exactly that): `SessionLifecycle.accept` then mints the row id itself.
    const sessionId = sessionIdsByTunnel.get(tunnel) ?? "";
    const ctx: AppContext = {
      kind: "ws",
      requestId: newRequestId(),
      exclaveId,
      ...(sessionId ? { sessionId } : {}),
    };
    const connection = new TunnelExclaveConnection(
      tunnel,
      { exclaveId, remoteAddr, userAgent: null, ctx },
      hub,
      resultBudgetBytes,
    );
    connection.sessionId = sessionId;
    connection.helloCapabilities = helloCapabilitiesByTunnel.get(tunnel) ?? [];
    connections.set(tunnel, connection);
    return connection;
  }

  // ---------------------------------------------------------------------------
  // Auth/admission port
  // ---------------------------------------------------------------------------

  const authPort: HubAuthPort = {
    async resolvePeer(peer: PeerIdentity) {
      // The fingerprint arrives normalized from the adapter; an empty one is
      // simply an unknown certificate. Three fingerprints can resolve one
      // exclave (`docs/design/self-update.md`): the current identity, the
      // rebuilt one waiting for its first handshake, and the previous one
      // inside its grace window (a host that fell back to `.prev`).
      //
      // F01: this port is truly READ-ONLY — it stages nothing. The cert
      // promotion runs at commit time in `commitStaged` against the admitted
      // tunnel's own `peer.fingerprint` (SQL-guarded by
      // `next_cert_fingerprint = ?`), and the liveness stamp is staged by
      // `onAttest`. A connection that fails the handshake, loses the slot
      // arbitration or takes the ephemeral pre-HELLO op path must not mutate
      // live exclave state.
      const resolved = peer.fingerprint
        ? resolveExclaveByCertFingerprint(db, peer.fingerprint)
        : undefined;
      const ip = peer.remoteAddress ?? "unknown";

      if (!resolved) {
        // mTLS failures budget in the dedicated exclave_mtls_auth domain
        // (0.10.5 RC-1): they must not burn the HTTP admin/login budgets.
        deps.auth.recordFailure(ip, "exclave_mtls_auth");
        return { ok: false, code: 4401, reason: "invalid_certificate" };
      }
      const exclave = resolved.row;
      if (exclave.revoked_at) {
        deps.auth.recordFailure(ip, "exclave_mtls_auth");
        return { ok: false, code: 4403, reason: "revoked" };
      }

      return { ok: true, exclaveId: exclave.id };
    },

    async onHello(_exclaveId: ExclaveId, hello: Hello, tunnel: Tunnel) {
      const descriptor = ops.describe();
      // One id per tunnel, minted exactly once: the WELCOME carries it and
      // `onAdmitted` reuses it for the session row.
      const sessionId = crypto.randomUUID();
      sessionIdsByTunnel.set(tunnel, sessionId);
      // The peer's advertised HELLO capabilities (feature gating input for
      // op handlers, e.g. browser_direct_media_v1).
      helloCapabilitiesByTunnel.set(tunnel, [...hello.capabilities]);
      // 0.9.13: the whitelisted traffic tag rides the same HELLO; unknown
      // values parse to null and are never emitted into ops_log.
      trafficTagByTunnel.set(tunnel, parseTrafficTag(hello.capabilities));
      // T20: the welcome is pre-encoded here so an over-budget frame is
      // refused in a controlled way instead of hard-closing the tunnel
      // inside the kernel's failEncode (1011) on the write.
      let welcome: Welcome;
      try {
        welcome = Welcome.build({
          sessionId,
          serverNonce: crypto.randomUUID(),
          heartbeatMs: config.heartbeatIntervalMs,
          ackEvery: 1,
          trustEpoch: 0,
          resume: false,
          limits: {
            maxBody: clampOpRequestBytes(config.opsFrameBytes),
            maxInflight: config.opsMaxConcurrent,
            opsPerWindow: config.opsLimit,
            windowMs: config.opsWindowMs,
            sendWindowBytes: 0,
            eventWindow: 0,
          },
          // T21: advertise OP_CANCEL support so capability-gated clients
          // may send it; old clients ignore the unknown token.
          capabilities: [...descriptor.capabilities, OP_CANCEL_CAPABILITY],
          serverTime: new Date().toISOString(),
        });
        encodeWireMessage(welcome);
      } catch {
        return {
          ok: false as const,
          code: 1011,
          errorCode: "server_error",
          reason: "welcome frame exceeded its wire budget",
        };
      }
      return {
        ok: true as const,
        welcome,
      };
    },

    async onAttest(exclaveId: ExclaveId, attest, tunnel: Tunnel) {
      // T3: revoked_at is re-checked mid-handshake — a revocation that
      // landed after resolvePeer must refuse the attest instead of staging
      // state for a revoked exclave.
      const row = getExclaveRow(db, exclaveId);
      if (row === undefined || row.revoked_at !== null) {
        return { ok: false as const, code: 4403, reason: "revoked" };
      }
      // F01: every DB mutation below is STAGED in per-tunnel memory and
      // committed only in `onAdmitted` after `hub.admit()` accepts — the
      // kernel's READY write succeeded and the domain admitted the session.
      // A rejected attest, a lost slot arbitration, a failed READY write or
      // a domain-level conflict discards the staged state via
      // `onAdmissionFailed`/`onConflict` without touching the DB.
      const staged = stageFor(tunnel);

      // Rotation-gate attestation: the binary reports the fingerprints of the
      // server-pin set baked into it. Malformed entries are dropped; a fully
      // valid set is hashed for the rotation gate.
      const pinsHash =
        attest.pins.length > 0 && attest.pins.every((pin) => SHA256_HEX_RE.test(pin))
          ? pinsHashOfFingerprints(attest.pins)
          : undefined;
      staged.touchSeen = { pinsHash };

      // Posture persistence (Step 0.3): a non-empty plain object is stored as
      // JSON when it fits the cap. An empty `{}` (what the current binaries
      // attest) leaves `last_posture_json` untouched — a posture-less
      // handshake must not wipe a posture an earlier one recorded. Oversize
      // postures warn and are dropped: telemetry must never break the
      // handshake.
      const posture = attest.posture;
      if (isRecord(posture) && Object.keys(posture).length > 0) {
        const postureJson = JSON.stringify(posture);
        const postureBytes = Buffer.byteLength(postureJson, "utf8");
        if (postureBytes <= MAX_POSTURE_BYTES) {
          staged.postureJson = postureJson;
        } else {
          console.warn(
            `[muzzle-server] attest posture for exclave ${exclaveId} is ${postureBytes} bytes ` +
              `(cap ${MAX_POSTURE_BYTES}); dropped without breaking the handshake`,
          );
        }
      }

      // The product version the binary was built with (`Attest.binaryVersion`).
      // Stored as software telemetry, never as a gate: a missing, malformed or
      // oversized value is reported and ignored (the previous one stays), and a
      // version older than this Hub only earns a soft badge in the console.
      // Mismatches must never break the handshake or the connection.
      const attestedVersion = AttestBinaryVersionDto.validate({
        binaryVersion: attest.binaryVersion,
      });
      if (!attestedVersion.ok) {
        console.warn(
          `[muzzle-server] attest binaryVersion for exclave ${exclaveId} ` +
            `${attestedVersion.issues[0]?.message ?? "is invalid"}; ignored`,
        );
      } else if (attestedVersion.value.binaryVersion !== undefined) {
        staged.binaryVersion = attestedVersion.value.binaryVersion;
      }

      // T20: same pre-encode guard as the welcome — an over-budget READY is
      // refused in a controlled way, never a kernel 1011 on the write.
      let ready: Ready;
      try {
        ready = Ready.build({
          capabilities: [...ops.describe().capabilities, OP_CANCEL_CAPABILITY],
          // Absent resolver (not wired): `Boolean(undefined)` keeps every
          // exclave at `sudoEnabled: false`; app.ts wires the sudo-domain one.
          sudoEnabled: Boolean(deps.resolveSudoEnabled?.(exclaveId, attest.posture)),
          expiresAt: new Date(Date.now() + READY_TTL_MS).toISOString(),
          trustEpoch: 0,
        });
        encodeWireMessage(ready);
      } catch {
        return {
          ok: false as const,
          code: 1011,
          reason: "ready frame exceeded its wire budget",
        };
      }
      return {
        ok: true as const,
        ready,
      };
    },
    // onEnroll/onRenew intentionally absent from the tunnel kernel: since
    // 0.10.10 T24b enrollment rides HTTPS (`POST /api/exclaves/:id/enroll`,
    // features/exclaves/enrollment.ts) with the artifact's enrollment token,
    // not the wire protocol — an unknown certificate is still a 4401 here,
    // never an in-band enroll. The issued fingerprints reach admission
    // through the same cert_fingerprint/next/previous columns.
  };

  // ---------------------------------------------------------------------------
  // Ops port
  // ---------------------------------------------------------------------------

  /**
   * The connection an ephemeral (pre-HELLO) op rides on: no session id, no
   * slot, no session row. Deliberately NOT cached in `connections` — an
   * ephemeral tunnel is never admitted, so `notifyPort.onClosed` never fires
   * for it and a cached entry would leak.
   */
  function ephemeralConnection(exclaveId: ExclaveId, tunnel: Tunnel): TunnelExclaveConnection {
    const ctx: AppContext = { kind: "ws", requestId: newRequestId(), exclaveId };
    const connection = new TunnelExclaveConnection(
      tunnel,
      { exclaveId, remoteAddr: null, userAgent: null, ctx },
      hub,
      resultBudgetBytes,
    );
    connection.sessionId = "";
    return connection;
  }

  /**
   * F05: dispatches one op under the Hub-enforced per-method deadline
   * (`@muzzle/protocol/op-deadlines`, the SSOT matrix).
   *
   * - The caller's `op.deadlineMs` is clamped to the method's Hub cap
   *   (`opHubDeadlineMs`): a caller cannot hold the Hub longer than the
   *   matrix allows, and a caller deadline below the cap is honoured as-is.
   * - An `AbortController` + timer arm the effective deadline. When the
   *   timer fires it CLAIMS the invocation atomically (only a
   *   still-unanswered op is claimable), aborts the in-flight work through
   *   the signal, sends the one structured `op_timeout` error and mutes the
   *   invocation so the handler's late frame is dropped — exactly one
   *   response per op, never a double send. The audit outcome is
   *   `status:"err", errorCode:"op_timeout"`.
   * - The signal rides the hub-internal payload (never the wire) so
   *   metadata-aware handlers can cancel in-flight work; the browser ops
   *   thread it through BrowserService to the NavigatorClient. T17: it is
   *   combined with the slot's generation signal, so a released slot
   *   cancels its in-flight work.
   * - The timer is always cleared in `finally`; a handler that settles
   *   early never sees the deadline fire.
   * - T17: the handler answers through the invocation-bound responder, and
   *   the invocation is released only when the handler actually settles
   *   (bounded lingering past a deadline win).
   *
   * `onHandlerCrash` maps a handler that threw before answering to the
   * path's own crash outcome; both paths answer the crash with one
   * structured server_error frame when no answer already went out (T3) —
   * a crashed op is never a silent hang.
   */
  async function runOpUnderDeadline(
    connection: TunnelExclaveConnection,
    invocation: OpInvocation,
    responder: OpsPeer,
    op: { opId: number; method: string; deadlineMs?: unknown },
    payload: Record<string, unknown>,
    onHandlerCrash: () => OpOutcome,
    slotSignal?: AbortSignal,
  ): Promise<OpOutcome> {
    const hubCapMs = opHubDeadlineMs(op.method);
    const callerMs =
      typeof op.deadlineMs === "number" && Number.isFinite(op.deadlineMs) && op.deadlineMs > 0
        ? op.deadlineMs
        : hubCapMs;
    const effectiveDeadlineMs = Math.min(callerMs, hubCapMs);
    // The handler sees the EFFECTIVE deadline, not the raw caller value.
    payload.deadlineMs = effectiveDeadlineMs;

    const controller = new AbortController();
    // T17: the op is also cancelled when the SLOT is released (evict,
    // supersede, close) — in-flight work must learn the session is gone
    // instead of writing into a slot that no longer exists. The slot
    // signal is the SlotRegistry generation signal (`Hub.slotSignal`).
    payload.signal =
      slotSignal === undefined
        ? controller.signal
        : AbortSignal.any([controller.signal, slotSignal]);
    let resolveDeadline!: () => void;
    const deadlineFired = new Promise<"timeout">((resolve) => {
      resolveDeadline = () => resolve("timeout");
    });
    // T21: a peer OP_CANCEL resolves the race as `cancelled` and aborts the
    // in-flight work through the same controller the deadline uses.
    let resolveCancel!: () => void;
    const cancelFired = new Promise<"cancelled">((resolve) => {
      resolveCancel = () => resolve("cancelled");
    });
    invocation.cancel = () => {
      controller.abort();
      resolveCancel();
    };
    const timer = setTimeout(() => {
      // Claim first: an op that already settled (answered or released) is
      // not claimable and gets no second answer.
      const claimed = connection.claimInvocation(invocation.opId);
      if (claimed === undefined) return;
      // The one structured answer. Sent BEFORE the mute so this frame
      // itself is not dropped by the late-frame guard, and BEFORE the
      // abort so no synchronous abort listener can race a second response
      // out ahead of the mute (review nit).
      connection.sendForInvocation(claimed, {
        type: "err",
        opId: claimed.opId,
        code: OP_TIMEOUT_ERROR_CODE,
        message: opTimeoutMessage(effectiveDeadlineMs),
      });
      claimed.muted = true;
      controller.abort();
      resolveDeadline();
    }, effectiveDeadlineMs);
    // Never keep the process alive just to time an op.
    timer.unref?.();

    // Deferred through a microtask so a handler that throws SYNCHRONOUSLY
    // (a non-async test double) becomes a rejection the crash branch maps —
    // exactly like the pre-F05 try/catch did. The handler answers through
    // the invocation-bound responder (T17).
    const handlerSettled = Promise.resolve()
      .then(() => ops.handle(responder, payload))
      .then(
        (outcome) => ({ kind: "settled" as const, outcome }),
        () => ({ kind: "crashed" as const }),
      );

    try {
      const settled = await Promise.race([handlerSettled, deadlineFired, cancelFired]);
      if (settled === "cancelled") {
        // T21: same lingering shape as a deadline win — the invocation stays
        // registered (muted) until the handler actually settles.
        void handlerSettled.finally(() => connection.endOp(invocation));
        return { status: "err", errorCode: OP_CANCELLED_ERROR_CODE };
      }
      if (settled === "timeout") {
        // T17 bounded lingering: the invocation stays registered (muted)
        // until the handler ACTUALLY settles — the race winning must not
        // free the opId while the old handler still runs, so a reused
        // opId is still rejected and the late frame is dropped through
        // its own responder. The registry cap bounds a handler that never
        // settles.
        void handlerSettled.finally(() => connection.endOp(invocation));
        return { status: "err", errorCode: OP_TIMEOUT_ERROR_CODE };
      }
      if (settled.kind === "crashed") {
        // The invocation is still registered here: the crash answer claims
        // it before it is released.
        const outcome = onHandlerCrash();
        connection.endOp(invocation);
        return outcome;
      }
      connection.endOp(invocation);
      return settled.outcome;
    } finally {
      clearTimeout(timer);
      invocation.cancel = undefined;
    }
  }

  const opsPort: HubOpsPort = {
    async onOp(exclaveId: ExclaveId, tunnel: Tunnel, op) {
      // The connection always exists here: the kernel dispatches ops only
      // after READY, and `onAdmitted` (which carries the peer identity) ran
      // first. The lookup is the defensive path only.
      const connection = connectionFor(
        exclaveId,
        tunnel,
        connections.get(tunnel)?.identity.remoteAddr ?? null,
      );
      const startedAt = performance.now();
      const ts = new Date().toISOString();
      // T17: one invocation per dispatch; a duplicate in-flight opId is
      // rejected WITHOUT dispatching a second handler — the first
      // invocation keeps sole ownership of the opId until it settles.
      const invocation = connection.beginOp(op.opId, op.method);
      if (invocation === undefined) {
        connection.sendDuplicateOpError(op.opId);
        recorder.recordOp(
          {
            exclaveId,
            sessionId: connection.sessionId,
            method: op.method,
            opId: op.opId,
            params: op.params,
            outcome: { status: "err", errorCode: "bad_request" },
            startedAt,
            trafficTag: trafficTagByTunnel.get(tunnel) ?? null,
          },
          ts,
        );
        return;
      }
      // The handler answers through the invocation-bound responder (T17).
      const responder = connection.responderFor(invocation);
      // The wire form the ops handler expects, plus the op metadata
      // (`deadlineMs`, `idempotencyKey`). F05: `deadlineMs` is the EFFECTIVE
      // (Hub-clamped) deadline and `signal` is the hub-internal cancellation
      // signal — both are consumed by metadata-aware handlers (the browser
      // ops thread the signal to the navigator); neither rides the wire.
      const payload: Record<string, unknown> = {
        type: "op",
        opId: op.opId,
        method: op.method,
        params: op.params,
        ...(op.idempotencyKey !== undefined ? { idempotencyKey: op.idempotencyKey } : {}),
      };

      await appContext.run(connection.identity.ctx, async () => {
        // Any sign of op life refreshes the slot. No-op when the connection
        // holds no slot.
        hub.heartbeat(connection);

        const outcome = await runOpUnderDeadline(
          connection,
          invocation,
          responder,
          op,
          payload,
          () => {
            // T3: a handler that crashed before answering still owes the
            // peer one structured server_error answer — but only when no
            // answer already went out (the invocation is claimed only when
            // it is still unanswered).
            const claimed = connection.claimInvocation(op.opId);
            if (claimed !== undefined) {
              connection.sendForInvocation(claimed, {
                type: "err",
                opId: claimed.opId,
                code: "server_error",
                message: "Internal server error.",
              });
            }
            return { status: "err", errorCode: "server_error" };
          },
          // T17: the slot's generation signal cancels in-flight work the
          // moment the slot is released (evict/supersede/close).
          hub.slotSignal(exclaveId),
        );
        // T20: an ok that overflowed the frame budget was answered with a
        // structured error instead — the audit row records the answer the
        // peer actually got, never a delivered ok.
        const substituted = invocation.substitutedCode;
        const recorded: OpOutcome =
          substituted === undefined
            ? outcome
            : { ...outcome, status: "err", errorCode: substituted };
        recorder.recordOp(
          {
            exclaveId,
            sessionId: connection.sessionId,
            method: op.method,
            opId: op.opId,
            params: op.params,
            outcome: recorded,
            startedAt,
            // 0.9.13: the tunnel's whitelisted HELLO traffic tag rides every
            // row of this op (null when absent/unknown). Ephemeral pre-HELLO
            // ops have no capabilities and stay untagged.
            trafficTag: trafficTagByTunnel.get(tunnel) ?? null,
          },
          ts,
        );
      });
    },

    /**
     * T21: one OP_CANCEL from the peer. Claims the still-unanswered
     * invocation, answers it once with `cancelled`, mutes it (the handler's
     * late frame is dropped) and fires the cancel hook (abort + race
     * release). Unknown or already-settled opIds are ignored — a cancel
     * never creates an answer out of nothing.
     */
    onOpCancel(exclaveId: ExclaveId, cancel: { opId: number }): void {
      const tunnel = tunnelsByExclave.get(exclaveId);
      const connection = tunnel === undefined ? undefined : connections.get(tunnel);
      if (connection === undefined) return;
      const invocation = connection.claimInvocation(cancel.opId);
      if (invocation === undefined) return;
      connection.sendForInvocation(invocation, {
        type: "err",
        opId: invocation.opId,
        code: OP_CANCELLED_ERROR_CODE,
        message: "Operation cancelled.",
      });
      invocation.muted = true;
      invocation.cancel?.();
    },

    onEventAck(exclaveId: ExclaveId, ack: EventAck): void {
      // An `EventAck` is a sign of life on the event plane: a peer that
      // answers an EVENT is alive, so refresh the slot exactly like an op
      // does — but only when the indexed tunnel is still live (a stale ack
      // for an evicted/disconnected exclave finds nothing to refresh).
      const tunnel = tunnelsByExclave.get(exclaveId);
      const connection = tunnel === undefined ? undefined : connections.get(tunnel);
      if (connection) hub.heartbeat(connection);
      deps.onEventAck?.(exclaveId, ack.eventId);
    },

    /**
     * The ephemeral pre-HELLO op (e.g. the installer's `sudo.execdDownloadToken`
     * mint): no session exists — null `sessionId` in ops_log, no slot, no
     * 4409 arbitration. The peer waits on one answer, so a handler crash
     * still gets an error frame rather than a silent hang.
     */
    async onEphemeralOp(exclaveId: ExclaveId, tunnel: Tunnel, op) {
      const connection = ephemeralConnection(exclaveId, tunnel);
      const startedAt = performance.now();
      const ts = new Date().toISOString();
      // T17: same per-invocation dispatch as onOp (an ephemeral connection
      // serves one op, but the invocation discipline is identical).
      const invocation = connection.beginOp(op.opId, op.method);
      if (invocation === undefined) {
        connection.sendDuplicateOpError(op.opId);
        recorder.recordOp(
          {
            exclaveId,
            sessionId: null,
            method: op.method,
            opId: op.opId,
            params: op.params,
            outcome: { status: "err", errorCode: "bad_request" },
            startedAt,
          },
          ts,
        );
        return;
      }
      const responder = connection.responderFor(invocation);
      const payload: Record<string, unknown> = {
        type: "op",
        opId: op.opId,
        method: op.method,
        params: op.params,
        ...(op.idempotencyKey !== undefined ? { idempotencyKey: op.idempotencyKey } : {}),
      };

      await appContext.run(connection.identity.ctx, async () => {
        const outcome = await runOpUnderDeadline(
          connection,
          invocation,
          responder,
          op,
          payload,
          () => {
            // The peer is blocked on this one answer: answer the crash with
            // a server_error frame instead of letting it time out silently
            // (T3) — claimed only when the invocation is still unanswered.
            const claimed = connection.claimInvocation(op.opId);
            if (claimed !== undefined) {
              connection.sendForInvocation(claimed, {
                type: "err",
                opId: claimed.opId,
                code: "server_error",
                message: "Internal server error.",
              });
            }
            return { status: "err", errorCode: "server_error" };
          },
        );
        // T20: same substitution refinement as onOp (see there).
        const substituted = invocation.substitutedCode;
        const recorded: OpOutcome =
          substituted === undefined
            ? outcome
            : { ...outcome, status: "err", errorCode: substituted };
        recorder.recordOp(
          {
            exclaveId,
            sessionId: null,
            method: op.method,
            opId: op.opId,
            params: op.params,
            outcome: recorded,
            startedAt,
          },
          ts,
        );
      });
    },
    // onDrainAck intentionally absent: no domain counterpart yet.
  };

  // ---------------------------------------------------------------------------
  // Notification port
  // ---------------------------------------------------------------------------

  const notifyPort: HubNotifyPort = {
    onAdmitted(exclaveId: ExclaveId, tunnel: Tunnel, _ready: Ready, peer: PeerIdentity) {
      // The address comes from the kernel's accepted-socket identity, not
      // from a resolvePeer side table: a concurrent peer resolution for the
      // same exclave cannot overwrite it before the admit lands.
      const connection = connectionFor(exclaveId, tunnel, peer.remoteAddress ?? null);
      appContext.run(connection.identity.ctx, () => {
        // T3: revoked_at is re-checked at the commit point — a revocation
        // that landed mid-handshake (after resolvePeer/onAttest) must not
        // install a slot or commit staged state.
        const row = getExclaveRow(db, exclaveId);
        if (row === undefined || row.revoked_at !== null) {
          discardStaged(tunnel);
          connection.close("revoked");
          return;
        }
        let decision = hub.admit(connection);
        if (decision.type === "conflict") {
          // slotPolicy called the live slot stale, but the domain still reads
          // it as fresh (a boundary race). The hub server already promised
          // READY on this tunnel, so displace the old session with full
          // supersede semantics (T3: NOT the hard-delete evict, which skips
          // the session-row close and would leave a zombie row behind) and
          // admit.
          hub.supersedeExclave(exclaveId);
          decision = hub.admit(connection);
        }
        if (decision.type !== "accept") {
          // T3: the domain refused admission even after the displace. The
          // kernel already sent READY, but the domain never accepted the
          // session — discard the staged handshake mutations and close the
          // zombie READY tunnel; commitStaged runs ONLY on accept.
          console.warn(
            `[muzzle-server] session admission refused after READY:` +
              ` exclave ${exclaveId} could not be admitted (${decision.type})`,
          );
          discardStaged(tunnel);
          connection.close("error");
          return;
        }
        // Review follow-up: index the tunnel for the exclave-id-only
        // lookups (`opsPort.onEventAck`, `opsPort.onOpCancel`) only NOW —
        // after the domain accepted. A refused admission (revoked_at
        // re-check, domain refusal) must never be reachable through the
        // index, even briefly; the kernel notifies `onAdmitted`
        // synchronously, so no exclave-id-only frame can arrive before
        // this point anyway.
        tunnelsByExclave.set(exclaveId, tunnel);
        // F01: the domain accepted the session — this is the transaction's
        // commit point. Apply every staged DB mutation atomically, including
        // the cert promotion guarded by the admitted peer's own fingerprint.
        commitStaged(exclaveId, tunnel, peer);
      });
    },

    onEvicted() {
      // The displaced tunnel is already closed (4410) by the hub server; its
      // domain teardown (session row, slot, presence, the `exclave.disconnected`
      // event) runs inside `onAdmitted`'s `hub.admit()`, which supersedes the
      // stale slot exactly like `SessionLifecycle.admit` does. Nothing to do.
    },

    onConflict(exclaveId: ExclaveId, _existing: Tunnel, challenger: Tunnel, peer: PeerIdentity) {
      const occurredAt = new Date().toISOString();
      recordConflict(db, exclaveId, occurredAt);
      // F01: the challenger lost the slot and never admitted a session.
      // Discard every staged handshake mutation (liveness, posture, binary
      // version) — a rejected duplicate must not mutate live exclave state
      // — and drop the welcome id it minted.
      discardStaged(challenger);

      const record = getExclaveRecord(db, exclaveId, hub);
      if (!record) return;
      hub.broadcast({
        type: "session.conflict",
        exclave: record,
        remoteAddr: peer.remoteAddress ?? null,
        occurredAt,
      });
    },

    onClosed(exclaveId: ExclaveId, tunnel: Tunnel, info) {
      const connection = connections.get(tunnel);
      connections.delete(tunnel);
      // Defensive: an admitted tunnel's staged state was already committed
      // and cleared by `onAdmitted`; this catches any leftover.
      discardStaged(tunnel);
      // Drop the reverse index only when the closing tunnel is still the
      // indexed one: a superseded tunnel's late close must not un-index the
      // replacement that already took the slot.
      if (tunnelsByExclave.get(exclaveId) === tunnel) tunnelsByExclave.delete(exclaveId);
      if (!connection) return;
      // `hub.closed` no-ops via `slotHolder` when the slot was already
      // released (supersede/evict), so a late close never double-closes.
      appContext.run(connection.identity.ctx, () => {
        hub.closed(connection, closeReasonFor(info.code, info.reason));
      });
    },

    onAdmissionFailed(_exclaveId: ExclaveId, tunnel: Tunnel, _peer: PeerIdentity) {
      // F01: the tunnel resolved an identity but never reached admission
      // (handshake timeout, phase violation, rejected attest, failed READY
      // write, ephemeral pre-HELLO op). Discard every staged handshake
      // mutation — nothing was committed to the domain.
      discardStaged(tunnel);
    },
  };

  // ---------------------------------------------------------------------------
  // Slot policy
  // ---------------------------------------------------------------------------

  /**
   * Replays `SessionLifecycle.admit`: a live slot with no activity for
   * `sessionStaleMs` is displaced (`evict-old`), a fresh one wins the slot
   * (`reject-new`). The liveness read goes through the same domain connection
   * `admit()` will consult, so the two decisions cannot disagree.
   */
  const slotPolicy: NonNullable<HubServerOptions["slotPolicy"]> = (_exclaveId, existing) => {
    const live = connections.get(existing);
    const lastActivity = live?.lastActivity ?? existing.lastActivityAt;
    return Date.now() - lastActivity < config.sessionStaleMs ? "reject-new" : "evict-old";
  };

  return { authPort, opsPort, notifyPort, slotPolicy };
}
