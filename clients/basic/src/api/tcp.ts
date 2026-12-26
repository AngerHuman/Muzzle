import { randomUUID } from "node:crypto";
import { linkSync, lstatSync, renameSync, rmSync, type Stats, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  BROWSER_PROFILE_NAME_RE,
  BROWSER_PROFILE_STATUSES,
  type BrowserProfileStatus,
  type BrowserSnapshotMode,
} from "@muzzle/protocol/browser-dto";
import {
  DownloadArtifactDescriptorDto,
  EgressGrantDto,
  MediaArtifactDescriptorDto,
} from "@muzzle/protocol/egress-dto";
import {
  type DownloadArtifactDescriptor,
  type EgressGrant,
  MEDIA_MAX_ARTIFACT_BYTES,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { isNullableString, isOneOf, isRecord } from "@muzzle/protocol/guards";
import { opClientDeadlineMs, opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";
import type {
  SudoGrantEnvelope,
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
  SudoStatusResult,
} from "@muzzle/protocol/sudo";
import { SUDO_REQUEST_STATUSES, SUDO_REVOKE_REASONS } from "@muzzle/protocol/sudo";
import type { UpdateChunk, UpdateManifest } from "@muzzle/protocol/update";
import { ID_SEGMENT_RE } from "@muzzle/protocol/wire-shapes";
import {
  IsArrayOf,
  IsBoolean,
  IsIn,
  IsInt,
  IsNullable,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  Type,
  ValidateNested,
  type ValidationIssue,
  Validator,
} from "@muzzle/validator";
import type { ErrorMessage } from "@muzzle/wire";
import {
  encodeWireMessage,
  HEADER_BYTES,
  MAX_OP_ID,
  MAX_U32,
  MESSAGE_TYPE,
  Op,
} from "@muzzle/wire";
import type { Config } from "../config";
import { EgressManager, egressOptionsFromEnv } from "../egress/manager";
import type { ExclaveEvent, ExclaveOpAnswer, ExclaveSession } from "../exclave/session";
import { parseUpdateChunk, parseUpdateManifest } from "../update/validate";
import {
  Api,
  ApiRateLimitedError,
  ApiTransportError,
  ApiUnsupportedMethodError,
  assertValidField,
  type BrowserActActionStatus,
  type BrowserAction,
  type BrowserActParams,
  type BrowserActResult,
  type BrowserChallengeState,
  type BrowserCloseResult,
  type BrowserDownloadSaveParams,
  type BrowserDownloadSaveResult,
  type BrowserFillSecretResult,
  type BrowserFillStatus,
  type BrowserInlineScreenshot,
  type BrowserNavigateResult,
  type BrowserOpenParams,
  type BrowserOpenResult,
  type BrowserProfileSummary,
  type BrowserProfilesListResult,
  type BrowserScreenshotOmittedReason,
  type BrowserScreenshotResult,
  type BrowserSnapshotOptions,
  type BrowserSnapshotResult,
  type InjectResult,
  type SecretListPaging,
  type SecretSummary,
  type SecretSummaryList,
  type UpdateTransport,
} from ".";

/**
 * Secrets ops over the live exclave TCP session (`docs/design/muzzle-tunnel.md`,
 * the v2 ops plane).
 *
 * One OP message per call, exactly one RESULT/ERROR back, matched by `opId`.
 * No caching: every tool call pays a fresh round-trip, and every failure mode
 * (session down, close, timeout) rejects the MCP call instead of queueing.
 *
 * F05 deadline/cancellation/retry contract (the SSOT matrix lives in
 * `@muzzle/protocol/op-deadlines`):
 * - Every op's local wait is the per-method client deadline
 *   (`opClientDeadlineMs`): browser.open 180 s, browser.screenshot 70 s, the
 *   other browser ops 40 s, update.fetch 30 s, everything else 10 s. A caller
 *   `timeoutMs` override (per-call, then the constructor-flat option) wins but
 *   is clamped to a sane range.
 * - The `deadlineMs` sent on the wire is Hub-safe: never above the Hub's
 *   enforced cap for the method (`opHubDeadlineMs`, strictly below the client
 *   deadline). The Hub answers one structured `op_timeout` error when its
 *   deadline fires, and that answer beats this client's local timer — a
 *   well-behaved client never hits its own blind timeout while the Hub is
 *   still holding the op.
 * - On a local timeout the pending op is removed and its opId is remembered
 *   in a bounded ring (cap 256, FIFO). A late RESULT/ERROR for a remembered
 *   opId is ignored safely and emits a metadata-only diagnostic (opId +
 *   method — never params, results or secrets). A late browser.open result
 *   carrying a sessionId gets a best-effort browser.close so a
 *   late-completing open cannot orphan a Hub-side browser session.
 * - NO op is ever auto-retried by this client. Retry is the caller's
 *   decision, guided by `isRetryableOp(method)`: only safe idempotent /
 *   read-only methods may be retried after a timeout. An `idempotencyKey`
 *   makes a safe retry EXPLICIT (the Hub can dedupe it); it never makes a
 *   non-idempotent op (browser.open, browser.act, secrets.inject, …) safe —
 *   the timed-out attempt may still complete server-side, and a retried
 *   browser.open would orphan the first session.
 */

/** Re-exported so callers classify retries without a second import path. */
export { isRetryableOp, opClientDeadlineMs, opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";

interface PendingOp {
  resolve(result: Record<string, unknown>): void;
  reject(error: Error): void;
  timer: ReturnType<typeof setTimeout>;
}

export interface TcpApiOptions {
  /**
   * Flat per-op deadline override for EVERY method, in ms. Absent (the
   * default): the per-method matrix deadline (`opClientDeadlineMs`) applies.
   * Clamped to 1..MAX_U32; a non-positive or non-finite value falls back to
   * the matrix deadline for the method.
   */
  timeoutMs?: number;
  /**
   * Egress tunnel options for browser.open. Defaults read from the
   * MUZZLE_EGRESS_* env (see egress/manager.ts). `createManager` is a test
   * seam: the real EgressManager dials the navigator ingress over TLS.
   */
  egress?: {
    poolSize?: number;
    readyTimeoutMs?: number;
    allowPrivateTargets?: boolean;
    createManager?: (grant: EgressGrant) => EgressManagerLike;
  };
}

/** The manager contract TcpApi relies on (EgressManager satisfies it). */
export interface EgressManagerLike {
  start(): void;
  waitReady(timeoutMs: number): Promise<boolean>;
  stop(reason?: string): void;
  /**
   * Download one media artifact over the direct :9444 ingress path
   * (Phase 0 binary streaming). Present on the real EgressManager; absent on
   * test doubles — a descriptor answer without it fails closed.
   */
  fetchArtifact?(artifact: MediaArtifactDescriptor, opts?: { maxBytes?: number }): Promise<Buffer>;
  /**
   * Download ONE single Range of a media artifact (Phase 1, RFC 9110) over
   * the direct :9444 path. Present on the real EgressManager.
   */
  fetchArtifactRange?(
    artifact: MediaArtifactDescriptor,
    range: { start?: number; end?: number; suffix?: number },
    opts?: { maxBytes?: number; timeoutMs?: number },
  ): Promise<{ data: Buffer; start: number; end: number; total: number }>;
}

/**
 * F05: clamps a caller deadline override to a sane range. A non-finite or
 * non-positive value falls back to the method's matrix deadline; a valid
 * value is floored to an integer and capped at the wire's u32 maximum.
 */
function clampClientTimeoutMs(requested: number, fallback: number): number {
  if (!Number.isFinite(requested) || requested <= 0) return fallback;
  return Math.min(Math.floor(requested), MAX_U32);
}

export class TcpApi extends Api implements UpdateTransport {
  private nextOpId = 1;
  private readonly pending = new Map<number, PendingOp>();
  /**
   * F05: opIds whose LOCAL timer fired, with the method for diagnostics and
   * the late-open cleanup. A late RESULT/ERROR for one of these is ignored
   * safely (the caller already got its timeout rejection). Bounded FIFO ring
   * (cap 256): a peer that answers late forever must not grow this without
   * limit; the entry is consumed when the late answer arrives.
   */
  private readonly timedOutOps = new Map<number, { method: string }>();
  private static readonly TIMED_OUT_OPS_CAP = 256;
  /** Waiters registered by `waitForReady`, driven by the single state listener. */
  private readonly readyWaiters = new Set<(ready: boolean) => void>();
  /**
   * The constructor-flat deadline override (absent → the per-method matrix
   * deadline applies per call). See TcpApiOptions.timeoutMs.
   */
  private readonly timeoutMs: number | undefined;
  private readonly revokeListeners = new Set<(event: SudoRevokeEventPayload) => void>();
  /** Live egress tunnel managers, one per open browser session. */
  private readonly egressManagers = new Map<string, EgressManagerLike>();
  /**
   * Per-session cache of download descriptors (navigator file download
   * support): sessionId -> (artifactId -> descriptor). Populated from the
   * `download` field of browser.navigate/browser.act results and from
   * browser.downloads answers; cleared on browser.close and when every
   * tunnel stops. Metadata only — the bytes are fetched over the direct
   * :9444 media path at save time.
   */
  private readonly downloadDescriptors = new Map<string, Map<string, DownloadArtifactDescriptor>>();
  private readonly egressPoolSize: number;
  private readonly egressReadyTimeoutMs: number;
  private readonly egressAllowPrivateTargets: boolean;
  private readonly createEgressManager: (grant: EgressGrant) => EgressManagerLike;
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
    this.timeoutMs = options.timeoutMs;
    const env = egressOptionsFromEnv();
    this.egressPoolSize = options.egress?.poolSize ?? env.poolSize;
    this.egressReadyTimeoutMs = options.egress?.readyTimeoutMs ?? env.readyTimeoutMs;
    this.egressAllowPrivateTargets = options.egress?.allowPrivateTargets ?? env.allowPrivateTargets;
    this.createEgressManager =
      options.egress?.createManager ??
      ((grant: EgressGrant) =>
        new EgressManager({
          grant,
          poolSize: this.egressPoolSize,
          allowPrivateTargets: this.egressAllowPrivateTargets,
          // A manager that stops itself (fatal phase-1 rejection, pin
          // mismatch) evicts itself from the registry so a later
          // browserClose/browserOpen cannot act on a dead manager.
          onStop: () => {
            this.egressManagers.delete(grant.sessionId);
          },
        }));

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
      // One close-code policy on the whole client path: the channel state
      // machine has already run the shared `classifyClose` table
      // (channel/close.ts, via the reconnect policy) — "backoff"/
      // "connecting" mean a reconnect is coming (a transient close, or a
      // 4409 duplicate inside the stale-window budget; the third consecutive
      // conflict goes "terminal"), "terminal"/"closed" mean the session is
      // gone for good. Pending ops are recoverable exactly when a reconnect
      // follows, so a recovery read never waits on a session that will not
      // return and never gives up on one that will.
      const recoverable = change.state === "backoff" || change.state === "connecting";
      this.rejectAll(`muzzle: exclave session lost (${reason})`, recoverable);
      if (change.state === "terminal" || change.state === "closed") {
        for (const waiter of Array.from(this.readyWaiters)) waiter(false);
        this.readyWaiters.clear();
        // The Hub tunnel session is gone for good: every browser session
        // bound to it is torn down Hub-side, so the egress tunnels must not
        // outlive it. (A transient drop is NOT a stop: the egress TLS
        // connections to the navigator are independent of the Hub tunnel and
        // self-heal or self-stop via HELLO errors.)
        this.stopAllEgress(`session ${change.state}`);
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
    env: Record<string, string>,
    command: string,
    args?: string[],
  ): Promise<InjectResult> {
    const params: Record<string, unknown> = { key, env, command };
    if (args !== undefined) params.args = args;
    const result = await this.request("secrets.inject", params);
    return readInjectResult(result, env);
  }

  // --- browser (navigator) ops ---------------------------------------------------

  async browserOpen(params: BrowserOpenParams = {}): Promise<BrowserOpenResult> {
    // Browser launch can take many seconds on the navigator side; the open
    // wait is aligned above the Hub's open timeout. `recordVideo` (Phase 1)
    // and `profile` (persistent sessions, Phase 1) are the optional params;
    // absent keeps browser_open({}) unchanged.
    const opParams: Record<string, unknown> = {};
    if (params.recordVideo === true) opParams.recordVideo = true;
    if (params.profile !== undefined) opParams.profile = params.profile;
    // 0.9.3: explicit autoScreenshot rides the open op; absent lets the Hub
    // resolve its configured default.
    if (params.autoScreenshot !== undefined) opParams.autoScreenshot = params.autoScreenshot;
    // F05: the per-method matrix deadline (180 s for browser.open) applies.
    const result = await this.request("browser.open", opParams);
    const { sessionId, grant, profile, profileStatus } = readBrowserOpenResult(
      result,
      this.config.exclaveId,
    );

    // The grant arrives ONLY inside this internal op result — never in MCP
    // tool results, audit rows or logs. Start the egress tunnel and wait for
    // the first READY before answering: browser.open is fail-closed, the
    // agent never gets a sessionId whose egress path is not up.
    // A duplicate sessionId (Hub re-issue) stops the prior manager first
    // so two pools never serve one session id.
    this.stopEgress(sessionId, "duplicate_session");
    let manager: EgressManagerLike;
    try {
      manager = this.createEgressManager(grant);
    } catch (error) {
      // The manager could not even be constructed from the grant: the
      // Hub-side session is already open, so close it best-effort — no
      // orphan browser context outlives a tunnel that never came up.
      void this.browserClose(sessionId).catch(() => {});
      throw new Error(
        `muzzle: browser.open: egress tunnel failed to start (${
          error instanceof Error ? error.message : String(error)
        })`,
      );
    }
    this.egressManagers.set(sessionId, manager);
    try {
      manager.start();
    } catch (error) {
      // A manager whose start() throws synchronously (socket/bind failure
      // inside the dialer) must not stay registered: a later browserClose or
      // stopAllEgress would act on a half-started pool. Evict it, stop it
      // best-effort and fail the open cleanly — closing the Hub-side session
      // best-effort exactly like the ready-timeout path, so no orphan browser
      // context outlives a tunnel that never came up.
      this.egressManagers.delete(sessionId);
      try {
        manager.stop("start_failed");
      } catch {
        // Best-effort: the manager is already broken; nothing else to do.
      }
      void this.browserClose(sessionId).catch(() => {});
      throw new Error(
        `muzzle: browser.open: egress tunnel failed to start (${
          error instanceof Error ? error.message : String(error)
        })`,
      );
    }
    const ready = await manager.waitReady(this.egressReadyTimeoutMs);
    if (!ready) {
      this.egressManagers.delete(sessionId);
      manager.stop("ready_timeout");
      // Best-effort close of the Hub-side session so no orphan browser
      // context outlives a tunnel that never came up.
      void this.browserClose(sessionId).catch(() => {});
      throw new Error("muzzle: browser.open: egress tunnel did not become ready");
    }
    // The MCP-facing result carries the sessionId plus the profile echo —
    // never the grant.
    return {
      sessionId,
      ...(profile !== undefined ? { profile } : {}),
      ...(profileStatus !== undefined ? { profileStatus } : {}),
    };
  }

  async browserNavigate(
    sessionId: string,
    url: string,
    options: {
      waitUntil?: "load" | "domcontentloaded";
      includeSnapshot?: boolean;
      snapshotMode?: BrowserSnapshotMode;
      includeScreenshot?: boolean;
    } = {},
  ): Promise<BrowserNavigateResult> {
    const result = await this.request("browser.navigate", {
      sessionId,
      url,
      ...(options.waitUntil !== undefined ? { waitUntil: options.waitUntil } : {}),
      ...(options.includeSnapshot !== undefined
        ? { includeSnapshot: options.includeSnapshot }
        : {}),
      ...(options.snapshotMode !== undefined ? { snapshotMode: options.snapshotMode } : {}),
      ...(options.includeScreenshot !== undefined
        ? { includeScreenshot: options.includeScreenshot }
        : {}),
    });
    const parsed = readBrowserNavigateResult(result);
    // Navigator file download support: cache the metadata-only descriptor so
    // a later browser.download_save can fetch the bytes without a re-list.
    if (parsed.download !== undefined) {
      this.cacheDownloadDescriptor(sessionId, parsed.download);
    }
    return parsed;
  }

  async browserSnapshot(
    sessionId: string,
    options: BrowserSnapshotOptions = {},
  ): Promise<BrowserSnapshotResult> {
    const result = await this.request("browser.snapshot", {
      sessionId,
      // 0.9.2: optional compaction fields; absent keeps the "full" capture.
      ...(options.mode !== undefined ? { mode: options.mode } : {}),
      ...(options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {}),
    });
    return readBrowserSnapshotResult(result);
  }

  async browserAct(sessionId: string, params: BrowserActParams): Promise<BrowserActResult> {
    const opParams: Record<string, unknown> = { sessionId };
    if (params.action !== undefined) opParams.action = params.action;
    if (params.ref !== undefined) opParams.ref = params.ref;
    if (params.text !== undefined) opParams.text = params.text;
    if (params.key !== undefined) opParams.key = params.key;
    if (params.x !== undefined) opParams.x = params.x;
    if (params.y !== undefined) opParams.y = params.y;
    // SpeedUp Phase 2: batched actions[] and the opt-in includeSnapshot ride
    // the same op (one round-trip for many actions); 0.9.2: snapshotMode.
    if (params.actions !== undefined) opParams.actions = params.actions;
    if (params.includeSnapshot !== undefined) opParams.includeSnapshot = params.includeSnapshot;
    if (params.snapshotMode !== undefined) opParams.snapshotMode = params.snapshotMode;
    // 0.9.3: opt-in inline screenshot rides the same op.
    if (params.includeScreenshot !== undefined)
      opParams.includeScreenshot = params.includeScreenshot;
    const result = await this.request("browser.act", opParams);
    const parsed = readBrowserActResult(result);
    // Navigator file download support: same descriptor caching as navigate.
    if (parsed.download !== undefined) {
      this.cacheDownloadDescriptor(sessionId, parsed.download);
    }
    return parsed;
  }

  async browserFillSecret(
    sessionId: string,
    secretKey: string,
    ref?: string,
    field?: string,
  ): Promise<BrowserFillSecretResult> {
    const params: Record<string, unknown> = { sessionId, secretKey };
    if (ref !== undefined) params.ref = ref;
    if (field !== undefined) params.field = field;
    // Fill can block on an external provider reveal; the matrix's browser-op
    // deadline (40 s) covers it.
    const result = await this.request("browser.fill_secret", params);
    return readBrowserFillSecretResult(result);
  }

  async browserScreenshot(sessionId: string): Promise<BrowserScreenshotResult> {
    // Screenshots can approach the ops frame budget; the matrix's
    // browser.screenshot deadline (70 s) covers a large capture.
    const result = await this.request("browser.screenshot", { sessionId });
    const parsed = readBrowserScreenshotResult(result);
    // Descriptor answer (Hub saw our browser_direct_media_v1 HELLO
    // capability): fetch the raw bytes over the direct :9444 media path via
    // the session's egress manager, validate against the descriptor, and
    // base64 locally for the native MCP image block. No base64 ever rode
    // the ops frame.
    if (parsed.artifact !== undefined) {
      const manager = this.egressManagers.get(sessionId);
      if (manager === undefined || manager.fetchArtifact === undefined) {
        throw new Error(
          "muzzle: browser.screenshot: no egress tunnel available for the media artifact",
        );
      }
      const bytes = await manager.fetchArtifact(parsed.artifact, {
        maxBytes: MEDIA_MAX_ARTIFACT_BYTES,
      });
      return { imageBase64: bytes.toString("base64"), mimeType: parsed.artifact.mimeType };
    }
    return { imageBase64: parsed.imageBase64, mimeType: parsed.mimeType };
  }

  /**
   * `browser.downloads` (navigator file download support): the session's
   * recent download descriptors, chronological oldest first (the Hub's
   * bounded per-session ring buffer). Metadata only — every descriptor is
   * cached locally so a later browser.download_save can fetch the bytes over
   * the direct :9444 media path without a re-list.
   */
  async browserDownloads(sessionId: string): Promise<DownloadArtifactDescriptor[]> {
    const result = await this.request("browser.downloads", { sessionId });
    const parsed = BrowserDownloadsResultDto.validate(result);
    if (!parsed.ok) throw malformedBrowserResult("downloads", parsed.issues);
    const downloads = parsed.value.downloads;
    for (const descriptor of downloads) {
      this.cacheDownloadDescriptor(sessionId, descriptor);
    }
    return downloads;
  }

  /**
   * `browser.download_save` (navigator file download support; client-local,
   * no Hub op): look up the cached descriptor, fetch the bytes over the
   * direct :9444 media path via the session's egress manager (sha256-
   * verified, per-MIME 20 MiB cap enforced inside fetchArtifact) and write
   * them atomically to the validated absolute destination path.
   */
  async browserDownloadSave(params: BrowserDownloadSaveParams): Promise<BrowserDownloadSaveResult> {
    const descriptor = this.downloadDescriptors.get(params.sessionId)?.get(params.artifactId);
    if (descriptor === undefined) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.notFound}: no download descriptor cached for artifactId "${params.artifactId}" ` +
          `in session "${params.sessionId}" (list them with browser_downloads first)`,
      );
    }
    const manager = this.egressManagers.get(params.sessionId);
    if (manager === undefined || manager.fetchArtifact === undefined) {
      throw new Error(
        "muzzle: browser.download_save: no egress tunnel available for the download artifact",
      );
    }
    // The strict MediaArtifactDescriptorDto behind fetchArtifact does not
    // carry the download-only `filename` key, so the media descriptor is
    // rebuilt field-by-field (the same pattern as readBrowserOpenResult).
    const bytes = await manager.fetchArtifact({
      artifactId: descriptor.artifactId,
      mimeType: descriptor.mimeType,
      byteLength: descriptor.byteLength,
      sha256: descriptor.sha256,
      expiresAt: descriptor.expiresAt,
    });
    const path = writeDownloadFile(params.destPath, bytes, params.overwrite === true);
    return { path, byteLength: bytes.length, sha256: descriptor.sha256 };
  }

  /** Cache one download descriptor under its session (metadata only). */
  private cacheDownloadDescriptor(sessionId: string, descriptor: DownloadArtifactDescriptor): void {
    let perSession = this.downloadDescriptors.get(sessionId);
    if (perSession === undefined) {
      perSession = new Map<string, DownloadArtifactDescriptor>();
      this.downloadDescriptors.set(sessionId, perSession);
    }
    perSession.set(descriptor.artifactId, descriptor);
  }

  async browserClose(sessionId: string): Promise<BrowserCloseResult> {
    // The local tunnel stops only once the close op actually left this
    // client: a pre-send local rejection (concurrency cap, capability deny,
    // encode failure, session down) never reached the Hub, so the session
    // may still be alive and its egress tunnel — and the media artifact
    // path — must stay up. Once sent, any outcome (ack, Hub error answer,
    // timeout, transport loss) may have taken effect Hub-side, so the
    // tunnel stops and the egress manager cannot leak.
    let sent = false;
    try {
      const result = await this.request(
        "browser.close",
        { sessionId },
        {
          onSent: () => {
            sent = true;
          },
        },
      );
      return readBrowserCloseResult(result);
    } finally {
      if (sent) {
        // The Hub revoked the navigator session; the local tunnel dies with it.
        this.stopEgress(sessionId, "browser.close");
        // The session's download descriptors die with it too (the artifact
        // store is wiped Hub-side), so the cache must not outlive the session.
        this.downloadDescriptors.delete(sessionId);
      }
    }
  }

  async browserProfilesList(): Promise<BrowserProfilesListResult> {
    // A pure Hub-side registry read (no navigator round-trip); the matrix's
    // standard browser-op deadline applies.
    const result = await this.request("browser.profiles.list", {});
    return readBrowserProfilesListResult(result);
  }

  async browserProfileDelete(profile: string): Promise<{ ok: boolean }> {
    const result = await this.request("browser.profile.delete", { profile });
    return readBrowserProfileDeleteResult(result);
  }

  /** Stop one session's egress tunnel (idempotent). */
  private stopEgress(sessionId: string, reason: string): void {
    const manager = this.egressManagers.get(sessionId);
    if (manager === undefined) return;
    this.egressManagers.delete(sessionId);
    manager.stop(reason);
  }

  /**
   * Stop every egress tunnel. Called on session terminal/closed (state
   * listener), on exit and before a self-update exec.
   */
  override stopAllEgress(reason = "stop"): void {
    for (const [sessionId, manager] of [...this.egressManagers]) {
      this.egressManagers.delete(sessionId);
      manager.stop(reason);
    }
    // Every browser session bound to the tunnel is gone, so no cached
    // download descriptor can ever be fetched again — drop them all.
    this.downloadDescriptors.clear();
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

  // --- self-update ---------------------------------------------------------------

  async checkUpdate(): Promise<UpdateManifest | null> {
    const result = await this.request("update.check", {});
    return parseUpdateManifest(result);
  }

  async fetchUpdateChunk(offset: number, length: number): Promise<UpdateChunk> {
    // F05: the matrix's update.fetch deadline (30 s) applies.
    const result = await this.request("update.fetch", { offset, length });
    return parseUpdateChunk(result, { offset, length });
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
    options?: { idempotencyKey?: string; timeoutMs?: number; onSent?: () => void },
  ): Promise<Record<string, unknown>> {
    // F05: the per-method matrix owns the default deadline; a caller
    // override (per-call, then the constructor-flat option) wins but is
    // clamped to a sane range.
    const matrixClientMs = opClientDeadlineMs(method);
    const requestedMs = options?.timeoutMs ?? this.timeoutMs;
    const timeoutMs =
      requestedMs === undefined
        ? matrixClientMs
        : clampClientTimeoutMs(requestedMs, matrixClientMs);
    const state = this.session.state();
    if (state !== "ready") {
      return Promise.reject(new ApiTransportError(`muzzle: exclave session down (state=${state})`));
    }

    // The catalog is static; the advertised capabilities gate each call.
    // Fail-closed: the method must be IN the advertised list. An empty list
    // (a Hub that advertises no ops, or a pre-WELCOME state) denies every
    // call — the Hub answers unknown_op anyway, so a local deny is strictly
    // better (no round-trip, no ambiguity).
    const capabilities = this.session.capabilities();
    if (!capabilities.includes(method)) {
      return Promise.reject(new ApiUnsupportedMethodError(method));
    }

    const limits = this.session.limits();
    if (this.pending.size >= limits.maxConcurrentOps) {
      // The local mirror of the Hub's in-flight op cap answers with the same
      // rate_limited contract the Hub uses for its own cap rejections, so a
      // thundering herd sees one consistent transient-retry error whether
      // the rejection happens here or Hub-side (never a transport-style
      // wording an agent could misread as a dead tunnel).
      return Promise.reject(
        new ApiRateLimitedError(
          `muzzle: rate_limited: local concurrent-op cap reached (max ${limits.maxConcurrentOps} in flight); retry after in-flight ops settle`,
          DEFAULT_RETRY_AFTER_MS,
        ),
      );
    }

    const opId = this.nextOpId;
    this.nextOpId = opId >= MAX_OP_ID ? 1 : opId + 1;

    // F05: the wire deadline is Hub-safe — never above the Hub's enforced
    // cap for the method (`opHubDeadlineMs`, strictly below the client
    // deadline by matrix construction). The Hub clamps it again server-side
    // and answers one structured op_timeout error when its deadline fires,
    // which beats this client's local timer.
    const wireDeadlineMs = Math.min(timeoutMs, opHubDeadlineMs(method));
    const op = Op.build({
      opId,
      method,
      params,
      deadlineMs: wireDeadlineMs,
      ...(options?.idempotencyKey ? { idempotencyKey: options.idempotencyKey } : {}),
    });
    // Encode once here: the wire bytes prove the op is schema-valid before it
    // ever reaches the tunnel AND are handed to session.send below, so the
    // same op is never encoded twice (SpeedUp Phase 1 — the tunnel kernel
    // writes these bytes instead of re-encoding). The frame size is measured
    // from them so an oversized op is denied with the advertised limit.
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
        // F05: remember the timed-out opId so a late answer is dropped
        // safely (and a late browser.open sessionId gets closed best-effort).
        this.rememberTimedOutOp(opId, method);
        reject(new ApiTransportError(`muzzle: op ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      timer.unref?.();

      this.pending.set(opId, { resolve, reject, timer });

      // Hand the already-encoded bytes to the tunnel so the op is not
      // encoded a second time inside the kernel (SpeedUp Phase 1).
      if (!this.session.send(op, encoded)) {
        clearTimeout(timer);
        this.pending.delete(opId);
        reject(new ApiTransportError("muzzle: exclave session lost (send failed)"));
        return;
      }
      // The op is on the wire from here: notify the caller (browserClose
      // uses this to decide whether the egress tunnel may stop).
      options?.onSent?.();
    });
  }

  private handleOpAnswer(answer: ExclaveOpAnswer): void {
    if (answer.type === MESSAGE_TYPE.RESULT) {
      const op = this.pending.get(answer.opId);
      if (!op) {
        // F05: not pending — either a stale/foreign answer (ignored as
        // before) or a LATE answer for an op whose local timer fired.
        this.handleLateAnswer(answer);
        return;
      }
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
    if (!op) {
      // F05: same late-answer path as the RESULT branch.
      this.handleLateAnswer(answer);
      return;
    }
    this.pending.delete(answer.opId);
    clearTimeout(op.timer);

    // `rate_limited` is the one error with structured details: the caller
    // waits `retryAfterMs` and retries the same op, so it gets its own error
    // class instead of a plain Error. Every other code stays a plain Error.
    if (answer.code === "rate_limited") {
      op.reject(
        new ApiRateLimitedError(formatServerError(answer), readRetryAfterMs(answer.details)),
      );
      return;
    }

    // Unknown error codes are rendered verbatim — never branched on locally.
    op.reject(new Error(formatServerError(answer)));
  }

  /**
   * F05: remembers an op whose local timer fired (bounded FIFO ring, cap
   * 256 — see the field doc), so a late answer can be recognized and
   * dropped safely instead of being mistaken for a live op's answer.
   */
  private rememberTimedOutOp(opId: number, method: string): void {
    this.timedOutOps.set(opId, { method });
    if (this.timedOutOps.size > TcpApi.TIMED_OUT_OPS_CAP) {
      const oldest = this.timedOutOps.keys().next().value;
      if (oldest !== undefined) this.timedOutOps.delete(oldest);
    }
  }

  /**
   * F05: an answer that arrives for an opId that is no longer pending. A
   * stale/foreign opId (never seen) is ignored exactly as before. An opId in
   * the timed-out ring gets a metadata-only diagnostic (opId + method —
   * never params, results or secrets) and is then dropped: the caller
   * already rejected with the timeout, and the answer must not settle
   * anything or leak into logs.
   *
   * A late browser.open RESULT carrying a sessionId additionally gets a
   * best-effort browser.close, so a late-completing open cannot orphan a
   * Hub-side browser session. Safe against recursion: the close is a NEW op
   * with a fresh opId (never the timed-out one), it only fires when a
   * sessionId is present, and browserClose tolerates every failure mode
   * (unsupported method, session down, its own timeout) through its normal
   * error path — the catch here swallows the rest.
   */
  private handleLateAnswer(answer: ExclaveOpAnswer): void {
    if (answer.opId === null) return;
    const timedOut = this.timedOutOps.get(answer.opId);
    if (timedOut === undefined) return; // stale/foreign opId: ignore as before
    this.timedOutOps.delete(answer.opId);
    const kind = answer.type === MESSAGE_TYPE.RESULT ? "result" : "error";
    console.warn(
      `[muzzle] late ${kind} for timed-out op ${answer.opId} (${timedOut.method}); ignored`,
    );
    if (timedOut.method !== "browser.open" || answer.type !== MESSAGE_TYPE.RESULT) return;
    const result = answer.result;
    const sessionId =
      isRecord(result) && typeof result.sessionId === "string" ? result.sessionId : undefined;
    if (sessionId === undefined) return;
    void this.browserClose(sessionId).catch(() => {});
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
 * Validates the `secrets.inject` answer against what was asked: every requested
 * field must come back as a string, nothing else may ride along, and the Hub's
 * `sensitiveFields` list must be present — a Hub that omits the metadata is a
 * malformed answer, never a silent "redact nothing" (or "redact everything").
 */
function readInjectResult(
  result: Record<string, unknown>,
  env: Record<string, string>,
): InjectResult {
  const malformed = new Error("muzzle: secrets.inject returned a malformed result");
  const values = result.values;
  if (!isRecord(values)) throw malformed;
  // Null prototype: a field name like `__proto__` must never shape this object.
  const picked: Record<string, string> = Object.create(null);
  for (const field of new Set(Object.values(env))) {
    const value = values[field];
    if (typeof value !== "string") throw malformed;
    picked[field] = value;
  }
  // No unexpected extra values ride along.
  for (const key of Object.keys(values)) {
    if (!Object.hasOwn(picked, key)) throw malformed;
  }
  const sensitiveFields = result.sensitiveFields;
  if (!Array.isArray(sensitiveFields) || !sensitiveFields.every((f) => typeof f === "string")) {
    throw malformed;
  }
  return { values: picked, sensitiveFields: [...new Set<string>(sensitiveFields)] };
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

/** Fallback wait when a `rate_limited` answer carries no usable `retryAfterMs`. */
const DEFAULT_RETRY_AFTER_MS = 1000;

/**
 * `retryAfterMs` out of a `rate_limited` answer's `details`: a finite,
 * non-negative number, or the fallback when the details are absent or
 * malformed. Wire-answer parsing stays hand-written like the rest of this
 * file's answer guards.
 */
function readRetryAfterMs(details: unknown): number {
  if (isRecord(details)) {
    const value = details.retryAfterMs;
    if (typeof value === "number" && Number.isFinite(value) && value >= 0) {
      return value;
    }
  }
  return DEFAULT_RETRY_AFTER_MS;
}

// --- browser result guards ------------------------------------------------------
//
// The browser.open GRANT and every browser op RESULT are structured input, so
// they are validated with @muzzle/validator DTOs (AGENTS.md) — not handwritten
// typeof/Array.isArray checks. The result DTOs use the DEFAULT options
// (unknown keys stripped, not rejected): a newer Hub may add fields an older
// client does not know, and tolerating them is the version-skew contract.
// Optional fields stay optional for the same reason. The media artifact
// descriptor keeps its own STRICT DTO (shared, @muzzle/protocol/egress-dto) —
// a malformed descriptor fails the call closed. The egress GRANT keeps the
// shared STRICT @muzzle/protocol/egress-dto EgressGrantDto (SSOT F04) — the
// one grant parser every boundary uses; unknown keys inside the grant are
// rejected (version-skew tolerance lives at the outer result level only).

/** Session id shape of the outer open result — the shared ID_SEGMENT_RE. */
const GRANT_ID_RE = ID_SEGMENT_RE;

/**
 * The outer `browser.open` result: the sessionId plus the nested egress
 * grant. The grant rides only inside this internal result — never in MCP
 * tool results, audit rows or logs. `profile`/`profileStatus` (persistent
 * sessions, Phase 1) are optional for version skew: an older Hub answers
 * {sessionId, grant} only. The nested grant is the SHARED
 * @muzzle/protocol/egress-dto EgressGrantDto with unknown keys REJECTED —
 * identical accept/reject to calling EgressGrantDto.validate directly (the
 * e2e agent's grant-file parser), so the production client and the e2e
 * agent cannot drift (F04/F27 contract).
 */
class BrowserOpenResultDto extends Validator {
  @Matches(GRANT_ID_RE)
  @IsString()
  sessionId: string;

  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => EgressGrantDto)
  grant: EgressGrant;

  @Matches(BROWSER_PROFILE_NAME_RE)
  @IsString()
  @IsOptional()
  profile?: string;

  @IsIn(BROWSER_PROFILE_STATUSES)
  @IsOptional()
  profileStatus?: BrowserProfileStatus;
}

/**
 * Map a failed result-DTO validation to the existing error wording: a bad
 * nested challenge / recording / artifact descriptor keeps its specific
 * message, everything else is the op's generic "malformed result".
 */
function malformedBrowserResult(op: string, issues: readonly ValidationIssue[]): Error {
  const path = issues[0]?.path ?? "";
  if (path === "challenge" || path.startsWith("challenge.")) {
    return new Error("muzzle: browser op returned a malformed challenge state");
  }
  if (path === "recording" || path.startsWith("recording.")) {
    return new Error(`muzzle: browser.${op} returned a malformed recording descriptor`);
  }
  if (path === "artifact" || path.startsWith("artifact.")) {
    return new Error(`muzzle: browser.${op} returned a malformed artifact descriptor`);
  }
  if (path === "download" || path.startsWith("download.")) {
    return new Error(`muzzle: browser.${op} returned a malformed download descriptor`);
  }
  if (path === "downloads" || path.startsWith("downloads")) {
    return new Error("muzzle: browser.downloads returned a malformed download descriptor");
  }
  return new Error(`muzzle: browser.${op} returned a malformed result`);
}

function readBrowserOpenResult(
  result: Record<string, unknown>,
  configuredExclaveId: string,
): {
  sessionId: string;
  grant: EgressGrant;
  profile?: string;
  profileStatus?: BrowserProfileStatus;
} {
  const malformed = new Error("muzzle: browser.open returned a malformed result");
  const parsed = BrowserOpenResultDto.validate(result);
  if (!parsed.ok) throw malformed;
  const { sessionId, grant, profile, profileStatus } = parsed.value;
  // The grant must bind the session the outer result names — a mismatched
  // grant is a malformed answer, never a session to dial.
  if (grant.sessionId !== sessionId) throw malformed;
  // Exclave binding (F04): when the client config names an exclave id, the
  // grant must be minted for THAT exclave — a grant bound to a different
  // exclave fails the open closed. An EMPTY configured id keeps the
  // certificate-only compatibility rule: deployments that never set
  // MUZZLE_EMBED_EXCLAVE_ID/EXCLAVE_ID authenticate by mTLS client
  // certificate alone, so the exclave-id binding check is skipped. The
  // sessionId binding above is ALWAYS enforced, and the navigator ingress
  // re-checks the exclave id on every phase-1 READY (defense in depth).
  if (configuredExclaveId !== "" && grant.exclaveId !== configuredExclaveId) throw malformed;
  // Rebuild the grant field-by-field: nothing beyond the validated shape
  // rides into the EgressManager.
  return {
    sessionId,
    grant: {
      sessionId: grant.sessionId,
      exclaveId: grant.exclaveId,
      token: grant.token,
      grantExpiresAt: grant.grantExpiresAt,
      hubBootId: grant.hubBootId,
      ingressHost: grant.ingressHost,
      ingressPort: grant.ingressPort,
      ingressSpkiPins: [...grant.ingressSpkiPins],
      allowedPorts: [...grant.allowedPorts],
    },
    ...(profile !== undefined ? { profile } : {}),
    ...(profileStatus !== undefined ? { profileStatus } : {}),
  };
}

/**
 * Challenge/interstitial state nested in the navigate/snapshot/fill results.
 * `kind` is REQUIRED but nullable: `detected: true, kind: null` means
 * UNVERIFIABLE (the scan could not run) — fail-closed, never a false "clean";
 * an absent kind is malformed. Unknown extra keys are tolerated (version
 * skew): the default strip options apply.
 */
class BrowserChallengeStateDto extends Validator {
  @IsBoolean()
  detected: boolean;

  @IsIn(["cloudflare", "anubis", "generic"])
  @IsNullable()
  kind: "cloudflare" | "anubis" | "generic" | null;
}

/**
 * 0.9.3: the nested inline screenshot payload of a navigate/act result.
 * Optional for version skew — an older Hub never sends it; when present it
 * must be well-formed.
 */
class BrowserInlineScreenshotDto extends Validator {
  @IsString()
  imageBase64: string;

  @IsIn(["image/jpeg"])
  @IsString()
  mimeType: "image/jpeg";

  @Min(0)
  @IsInt()
  bytes: number;
}

/** The 0.9.3 screenshotOmitted reason vocabulary (shared wire shape). */
const BROWSER_SCREENSHOT_OMITTED_REASONS = [
  "too_large",
  "sensitive_page",
  "screenshot_blocked_sensitive",
  "screenshot_unmaskable",
  "screenshot_timeout",
  "screenshot_failed",
] as const;

class BrowserNavigateResultDto extends Validator {
  @IsString()
  url: string;

  @IsString()
  title: string;

  // Optional for version skew: an older Hub does not send the field.
  @ValidateNested()
  @Type(() => BrowserChallengeStateDto)
  @IsOptional()
  challenge?: BrowserChallengeState;

  // Optional HTTP status of the main-frame response (404/500 pages, etc.).
  @Max(599)
  @Min(100)
  @IsInt()
  @IsOptional()
  httpStatus?: number;

  // SpeedUp Phase 2 (includeSnapshot opt-in): optional for version skew.
  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.3 inline screenshot: optional for version skew.
  @ValidateNested()
  @Type(() => BrowserInlineScreenshotDto)
  @IsOptional()
  screenshot?: BrowserInlineScreenshot;

  @IsIn(BROWSER_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: BrowserScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  // Navigator file download support: optional metadata-only download
  // descriptor. Optional for version skew (an older Hub never sends it);
  // when present it keeps the shared STRICT descriptor DTO — a malformed
  // descriptor fails the call closed.
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;
}

function readBrowserNavigateResult(result: Record<string, unknown>): BrowserNavigateResult {
  const parsed = BrowserNavigateResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("navigate", parsed.issues);
  const {
    url,
    title,
    challenge,
    httpStatus,
    snapshot,
    snapshotOmitted,
    screenshot,
    screenshotOmitted,
    screenshotUnchanged,
    download,
  } = parsed.value;
  return {
    url,
    title,
    ...(challenge !== undefined ? { challenge } : {}),
    ...(httpStatus !== undefined ? { httpStatus } : {}),
    ...(snapshot !== undefined ? { snapshot } : {}),
    ...(snapshotOmitted !== undefined ? { snapshotOmitted } : {}),
    ...(screenshot !== undefined ? { screenshot } : {}),
    ...(screenshotOmitted !== undefined ? { screenshotOmitted } : {}),
    ...(screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
    ...(download !== undefined ? { download } : {}),
  };
}

class BrowserSnapshotResultDto extends Validator {
  @IsString()
  snapshot: string;

  // Optional for version skew: an older Hub does not send the field.
  @ValidateNested()
  @Type(() => BrowserChallengeStateDto)
  @IsOptional()
  challenge?: BrowserChallengeState;
}

function readBrowserSnapshotResult(result: Record<string, unknown>): BrowserSnapshotResult {
  const parsed = BrowserSnapshotResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("snapshot", parsed.issues);
  const { snapshot, challenge } = parsed.value;
  return {
    snapshot,
    ...(challenge !== undefined ? { challenge } : {}),
  };
}

/** One executed item of a batched act result (SpeedUp Phase 2). */
class BrowserActActionStatusDto extends Validator {
  @IsIn(["click", "fill", "type", "press", "click_at"])
  @IsString()
  action: BrowserAction;

  @IsBoolean()
  ok: boolean;

  @IsString()
  @IsOptional()
  code?: string;

  @IsString()
  @IsOptional()
  message?: string;
}

class BrowserActResultDto extends Validator {
  @IsBoolean()
  ok: boolean;

  // Post-action state is optional for version skew (older Hubs answer
  // {ok} only); when present it must be well-formed.
  @IsString()
  @IsOptional()
  url?: string;

  // string|null when present — a page can have no title.
  @IsString()
  @IsNullable()
  @IsOptional()
  title?: string | null;

  @IsBoolean()
  @IsOptional()
  urlChanged?: boolean;

  // SpeedUp Phase 2 batch mode: optional for version skew (single-action
  // answers never carry these); when present they must be well-formed.
  @IsArrayOf(() => BrowserActActionStatusDto)
  @IsOptional()
  actions?: BrowserActActionStatus[];

  @IsIn(["error", "dialog", "popup"])
  @IsString()
  @IsOptional()
  stoppedReason?: "error" | "dialog" | "popup";

  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.3 inline screenshot: optional for version skew.
  @ValidateNested()
  @Type(() => BrowserInlineScreenshotDto)
  @IsOptional()
  screenshot?: BrowserInlineScreenshot;

  @IsIn(BROWSER_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: BrowserScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  // Navigator file download support: optional metadata-only download
  // descriptor (same contract as the navigate result).
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;
}

function readBrowserActResult(result: Record<string, unknown>): BrowserActResult {
  const parsed = BrowserActResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("act", parsed.issues);
  const {
    ok,
    url,
    title,
    urlChanged,
    actions,
    stoppedReason,
    snapshot,
    snapshotOmitted,
    screenshot,
    screenshotOmitted,
    screenshotUnchanged,
    download,
  } = parsed.value;
  const out: BrowserActResult = { ok };
  if (url !== undefined) out.url = url;
  if (title !== undefined) out.title = title;
  if (urlChanged !== undefined) out.urlChanged = urlChanged;
  if (actions !== undefined) out.actions = actions;
  if (stoppedReason !== undefined) out.stoppedReason = stoppedReason;
  if (snapshot !== undefined) out.snapshot = snapshot;
  if (snapshotOmitted !== undefined) out.snapshotOmitted = snapshotOmitted;
  if (screenshot !== undefined) out.screenshot = screenshot;
  if (screenshotOmitted !== undefined) out.screenshotOmitted = screenshotOmitted;
  if (screenshotUnchanged === true) out.screenshotUnchanged = true;
  if (download !== undefined) out.download = download;
  return out;
}

/**
 * The `browser.downloads` answer: `{ downloads: [...] }`, chronological
 * oldest first. The outer shape keeps the DEFAULT tolerant options (version
 * skew); every descriptor item keeps the shared STRICT download-descriptor
 * DTO — a malformed item fails the call closed.
 */
class BrowserDownloadsResultDto extends Validator {
  @IsArrayOf(() => DownloadArtifactDescriptorDto, { unknownKeys: "reject" })
  downloads: DownloadArtifactDescriptor[];
}

class BrowserFillSecretResultDto extends Validator {
  @IsArrayOf("string")
  filled: string[];

  // Status/challenge are optional for version skew (older Hubs answer
  // {filled} only); when present they must be well-formed.
  @IsIn(["filled", "no_form", "challenge"])
  @IsOptional()
  status?: BrowserFillStatus;

  @ValidateNested()
  @Type(() => BrowserChallengeStateDto)
  @IsOptional()
  challenge?: BrowserChallengeState;
}

function readBrowserFillSecretResult(result: Record<string, unknown>): BrowserFillSecretResult {
  const parsed = BrowserFillSecretResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("fill_secret", parsed.issues);
  const { filled, status, challenge } = parsed.value;
  const out: BrowserFillSecretResult = { filled: [...new Set<string>(filled)] };
  if (status !== undefined) out.status = status;
  if (challenge !== undefined) out.challenge = challenge;
  return out;
}

interface ParsedScreenshotResult {
  imageBase64: string;
  mimeType: string;
  artifact?: MediaArtifactDescriptor;
}

/** The legacy inline screenshot answer (Hubs without the direct-media capability). */
class BrowserScreenshotInlineDto extends Validator {
  @IsString()
  imageBase64: string;

  @IsString()
  mimeType: string;
}

/**
 * The browser.screenshot answer is a two-shape union: the legacy inline
 * `{imageBase64, mimeType}` for Hubs/clients without the direct-media
 * capability, or an `{artifact: descriptor}` the client fetches over the
 * direct :9444 path. Both arms are DTO-validated; only the union
 * discrimination is handwritten. The descriptor keeps the shared STRICT DTO.
 */
function readBrowserScreenshotResult(result: Record<string, unknown>): ParsedScreenshotResult {
  // Union discrimination: a record `artifact` key selects the descriptor
  // answer; anything else falls back to the legacy inline shape.
  if (isRecord(result.artifact)) {
    const parsed = MediaArtifactDescriptorDto.validate(result.artifact);
    if (!parsed.ok) {
      throw new Error("muzzle: browser.screenshot returned a malformed artifact descriptor");
    }
    return {
      imageBase64: "",
      mimeType: "",
      artifact: parsed.value,
    };
  }
  const parsed = BrowserScreenshotInlineDto.validate(result);
  if (!parsed.ok) {
    throw new Error("muzzle: browser.screenshot returned a malformed result");
  }
  return { imageBase64: parsed.value.imageBase64, mimeType: parsed.value.mimeType };
}

class BrowserCloseResultDto extends Validator {
  @IsBoolean()
  ok: boolean;

  /**
   * Phase 1: an optional recording descriptor (metadata only) rides the
   * close answer when the session had recordVideo enabled. The nested
   * descriptor keeps its STRICT unknown-key policy (a malformed descriptor
   * fails closed), unlike the tolerant outer result shape.
   */
  @ValidateNested({ unknownKeys: "reject" })
  @Type(() => MediaArtifactDescriptorDto)
  @IsOptional()
  recording?: MediaArtifactDescriptor;

  /**
   * Phase 1 persistent profiles: true when the closed session was bound to
   * a named profile and its state was saved. Optional for version skew.
   */
  @IsBoolean()
  @IsOptional()
  profileSaved?: boolean;
}

function readBrowserCloseResult(result: Record<string, unknown>): BrowserCloseResult {
  const parsed = BrowserCloseResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("close", parsed.issues);
  const { ok, recording, profileSaved } = parsed.value;
  return {
    ok,
    ...(recording !== undefined ? { recording } : {}),
    ...(profileSaved !== undefined ? { profileSaved } : {}),
  };
}

/**
 * One saved profile inside the `browser.profiles.list` answer. The name
 * keeps the shared profile-name shape; the timestamps are epoch ms numbers.
 * Tolerant default options: a newer Hub may add fields per summary.
 */
class BrowserProfileSummaryDto extends Validator {
  @Matches(BROWSER_PROFILE_NAME_RE)
  @IsString()
  name: string;

  @Min(0)
  @IsInt()
  lastUsedAt: number;

  @Min(0)
  @IsInt()
  expiresAt: number;

  @IsBoolean()
  inUse: boolean;
}

/** The `browser.profiles.list` answer: `{ profiles: [...] }`. */
class BrowserProfilesListResultDto extends Validator {
  @IsArrayOf(() => BrowserProfileSummaryDto)
  profiles: BrowserProfileSummary[];
}

function readBrowserProfilesListResult(result: Record<string, unknown>): BrowserProfilesListResult {
  const parsed = BrowserProfilesListResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("profiles.list", parsed.issues);
  // Rebuild each summary field-by-field: nothing beyond the validated shape
  // rides into the MCP tool result.
  return {
    profiles: parsed.value.profiles.map((profile) => ({
      name: profile.name,
      lastUsedAt: profile.lastUsedAt,
      expiresAt: profile.expiresAt,
      inUse: profile.inUse,
    })),
  };
}

/** The `browser.profile.delete` answer: `{ ok: true }`. */
class BrowserProfileDeleteResultDto extends Validator {
  @IsBoolean()
  ok: boolean;
}

function readBrowserProfileDeleteResult(result: Record<string, unknown>): { ok: boolean } {
  const parsed = BrowserProfileDeleteResultDto.validate(result);
  if (!parsed.ok) throw malformedBrowserResult("profile.delete", parsed.issues);
  return { ok: parsed.value.ok };
}

/**
 * Client-local error codes for browser_download_save (the save is purely
 * exclave-local — no Hub op exists for it). Exported so callers can match on
 * the code instead of parsing message strings.
 */
export const DOWNLOAD_SAVE_ERROR_CODES = {
  notFound: "download_not_found",
  exists: "download_exists",
  saveRefused: "download_save_refused",
} as const;

/**
 * Atomic local write of one downloaded file (navigator file download
 * support). This is filesystem-state domain logic, not DTO shape validation
 * (AGENTS.md documented exception: live filesystem state cannot be declared
 * in a DTO) — the destPath SHAPE (absolute, `..`-free, no control chars) is
 * validated by the tool's params DTO before this runs.
 *
 * - a symbolic-link destination is refused ALWAYS, even with overwrite
 *   (lstat, never stat, so a link is seen as a link; the temp+rename below
 *   would replace the link itself rather than follow it, and this check
 *   makes the refusal explicit);
 * - an existing destination is refused unless overwrite is true, and must
 *   be a regular file;
 * - the bytes go to a unique temp file in the SAME directory (same
 *   filesystem, so the rename is atomic) which is then renamed over the
 *   destination; the temp file is removed on any failure.
 */
function writeDownloadFile(destPath: string, bytes: Buffer, overwrite: boolean): string {
  let existing: Stats | undefined;
  try {
    existing = lstatSync(destPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (existing !== undefined) {
    if (existing.isSymbolicLink()) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.saveRefused}: destination "${destPath}" is a symbolic link`,
      );
    }
    if (!existing.isFile()) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.saveRefused}: destination "${destPath}" is not a regular file`,
      );
    }
    if (!overwrite) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.exists}: destination "${destPath}" already exists ` +
          "(pass overwrite: true to replace it)",
      );
    }
  }
  const tempPath = join(dirname(destPath), `.muzzle-download-${randomUUID()}.tmp`);
  try {
    writeFileSync(tempPath, bytes, { mode: 0o600, flag: "wx" });
    if (overwrite) {
      // Atomic replace. rename(2) over a symlink replaces the LINK itself
      // (never the target), so the symlink refusal above cannot be bypassed
      // by a link planted between the lstat and the rename.
      renameSync(tempPath, destPath);
    } else {
      // Atomic no-clobber: link(2) fails with EEXIST if destPath appeared
      // between the lstat above and now — as a file OR a symlink — so the
      // OS enforces the refusal and the check-then-act race is closed. The
      // temp file is the same inode, so the mode (0600) is preserved.
      try {
        linkSync(tempPath, destPath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST") {
          throw new Error(
            `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.exists}: destination "${destPath}" already exists ` +
              "(pass overwrite: true to replace it)",
          );
        }
        throw error;
      }
      rmSync(tempPath, { force: true });
    }
  } catch (error) {
    try {
      rmSync(tempPath, { force: true });
    } catch {
      // Best-effort: the temp file may never have been created.
    }
    throw error;
  }
  return destPath;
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

// The shared @muzzle/protocol/guards predicates (isRecord / isOneOf /
// isNullableString) — imported above, one implementation for every consumer.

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
