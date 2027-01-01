import type { BrowserSnapshotMode } from "@muzzle/protocol/browser-dto";
import type { DownloadArtifactDescriptor } from "@muzzle/protocol/egress-policy";
import { isOneOf, isRecord } from "@muzzle/protocol/guards";
import {
  isOperationClaimResult,
  isOperationSnapshot,
  OPERATIONS_CAPABILITY,
  type OperationClaimResult,
  type OperationSnapshot,
  type OperationsCancelResult,
  type OperationsGetResult,
  type OperationsWaitResult,
} from "@muzzle/protocol/operations";
import type {
  SudoGrantEnvelope,
  SudoReportParams,
  SudoRequestParams,
  SudoRequestResult,
  SudoRevokeEventPayload,
} from "@muzzle/protocol/sudo";
import { SUDO_REVOKE_REASONS } from "@muzzle/protocol/sudo";
import type { UpdateChunk, UpdateManifest } from "@muzzle/protocol/update";
import type { Config } from "../config";
import type { ExclaveEvent, ExclaveSession } from "../exclave/session";
import { parseUpdateChunk, parseUpdateManifest } from "../update/validate";
import {
  Api,
  assertValidField,
  type BrowserActParams,
  type BrowserActResult,
  type BrowserCloseResult,
  type BrowserDownloadSaveParams,
  type BrowserDownloadSaveResult,
  type BrowserFillSecretResult,
  type BrowserNavigateResult,
  type BrowserOpenParams,
  type BrowserOpenResult,
  type BrowserProfilesListResult,
  type BrowserReloadParams,
  type BrowserRequestTakeoverResult,
  type BrowserScreenshotResult,
  type BrowserSnapshotOptions,
  type BrowserSnapshotResult,
  type InjectResult,
  isWaitingHumanResult,
  type SecretListPaging,
  type SecretSummary,
  type SecretSummaryList,
  type UpdateTransport,
  type WaitingHumanResult,
} from ".";
import {
  readBrowserActResult,
  readBrowserFillSecretResult,
  readBrowserNavigateResult,
  readBrowserProfileDeleteResult,
  readBrowserProfilesListResult,
  readBrowserReloadResult,
  readBrowserRequestTakeoverResult,
  readBrowserScreenshotResult,
  readBrowserSnapshotResult,
  readInjectResult,
} from "./tcp-browser-results";
import type { EgressIdentityProvider, EgressIdentityValue } from "./tcp-egress-lifecycle";
import { TcpEgressCoordinator, type TcpEgressCoordinatorOptions } from "./tcp-egress-lifecycle";
import { TcpOpsTransport } from "./tcp-ops-transport";

/**
 * The exclave TCP client (`docs/design/muzzle-tunnel.md`, the v2 ops plane) —
 * the public `Api`/`UpdateTransport` facade over the live `ExclaveSession`.
 *
 * One OP message per call, exactly one RESULT/ERROR back, matched by `opId`.
 * No caching: every tool call pays a fresh round-trip, and every failure mode
 * (session down, close, timeout) rejects the MCP call instead of queueing.
 *
 * The implementation is decomposed into internal modules; this class is the
 * composition root and keeps only the wiring plus the sudo gate state:
 * - `tcp-ops-transport.ts` — the op transport: opId sequence, pending ops,
 *   the F05 deadline/timeout/late-answer contract, READY waiters and the
 *   single-encode wire path (SpeedUp Phase 1);
 * - `tcp-browser-results.ts` — the browser/`secrets.inject` result DTOs and
 *   typed parsers (version-skew tolerant outer shapes, strict nested
 *   descriptors and grant);
 * - `tcp-egress-lifecycle.ts` — the egress coordinator: per-session
 *   EgressManager registry, fail-closed browser.open grant validation and
 *   tunnel startup, browser.close stop-on-sent coordination, and the
 *   artifact/download fetch delegation.
 *
 * The F05 deadline/cancellation/retry contract (the SSOT matrix lives in
 * `@muzzle/protocol/op-deadlines`) is owned by the ops transport; the grant
 * secrecy contract (the grant never appears in MCP tool results, audit rows
 * or logs) is owned by the egress coordinator. Public method signatures are
 * unchanged by the decomposition.
 */

/** Re-exported so callers classify retries without a second import path. */
export { isRetryableOp, opClientDeadlineMs, opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";
export type { EgressManagerLike } from "./tcp-egress-lifecycle";
export { DOWNLOAD_SAVE_ERROR_CODES } from "./tcp-egress-lifecycle";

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
  egress?: TcpEgressCoordinatorOptions;
  /**
   * 0.9.18 egress-identity provider (the background worker constructed in
   * getState()). Absent keeps the pre-0.9.18 behavior: no egressLocale /
   * egressTimezone fields on browser.open and no fallback warning. Test seam:
   * a fake provider drives the hybrid open semantics without any network.
   */
  egressIdentity?: EgressIdentityProvider;
}

/**
 * 0.9.18: the per-caller bound on the egress-identity wait inside
 * browser_open. Strictly above the worker's total probe budget (4 s) so a
 * healthy cold-start probe resolves inside the wait instead of deterministically
 * timing out into the fallback.
 */
export const EGRESS_IDENTITY_OPEN_WAIT_MS = 5_000;

/** The 0.9.18 fallback notice text (no raw IP, no secrets). */
const EGRESS_IDENTITY_WARNING_MESSAGE =
  "Egress locale/timezone could not be resolved (background probe failed, timed out or is backing off); " +
  "this session opened with the Camoucat geoip:false defaults (locale en-US, timezone UTC). " +
  "A later browser_open uses the resolved egress identity once the background probe succeeds.";

export class TcpApi extends Api implements UpdateTransport {
  private readonly transport: TcpOpsTransport;
  private readonly egress: TcpEgressCoordinator;
  private readonly egressIdentity: EgressIdentityProvider | undefined;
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
    this.transport = new TcpOpsTransport(session, {
      timeoutMs: options.timeoutMs,
      // F05 late-open cleanup: a late browser.open result carrying a
      // sessionId gets a best-effort browser.close (a NEW op with a fresh
      // opId), so a late-completing open cannot orphan a Hub-side session.
      onLateBrowserOpen: (sessionId) => {
        void this.browserClose(sessionId).catch(() => {});
      },
    });
    this.egress = new TcpEgressCoordinator(this.transport, options.egress);
    this.egressIdentity = options.egressIdentity;

    session.onMessage((answer) => this.transport.handleOpAnswer(answer));
    session.onEvent((event) => this.handleEvent(event));
    session.onStateChange((change) => {
      // Every transition — `ready` included, because READY carries the fresh
      // flag itself — makes the session's flag authoritative again: a pushed
      // `sudo.state` override describes the tunnel it arrived on and dies
      // with it.
      this.sudoStateOverride = null;
      if (change.state === "ready") {
        this.transport.notifyReady();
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
      this.transport.rejectAll(`muzzle: exclave session lost (${reason})`, recoverable);
      if (change.state === "terminal" || change.state === "closed") {
        this.transport.notifyTerminal();
        // The Hub tunnel session is gone for good: every browser session
        // bound to it is torn down Hub-side, so the egress tunnels must not
        // outlive it. (A transient drop is NOT a stop: the egress TLS
        // connections to the navigator are independent of the Hub tunnel and
        // self-heal or self-stop via HELLO errors.)
        this.stopAllEgress(`session ${change.state}`);
      }
      // A transient drop is not a revoke: revokeListeners stay silent (no
      // revokeEpoch here either) — the running execd command is governed by
      // its timeout/cancel. Only the pending ops die, fail-closed: since
      // 0.10.0 PR 2 there is no `sudo.status` recovery read — a lost grant
      // answer is one-shot and not recoverable, so the tool fails closed
      // with sudo_transport_lost instead of re-reading anything.
    });
  }

  async get(
    key: string,
    field?: string,
    signal?: AbortSignal,
  ): Promise<string | WaitingHumanResult> {
    if (field !== undefined) assertValidField(field);
    // An old server ignores the unknown `field` param and answers as if the
    // secret were a text secret; only new servers honour it on typed secrets.
    const params: Record<string, unknown> = { key };
    if (field !== undefined) params.field = field;
    // 0.10.0 PR 2: a fresh per-call idempotencyKey lets the Hub dedupe a
    // retried request into the SAME operation instead of creating a second
    // approval row.
    const result = await this.transport.request("secrets.get", params, {
      idempotencyKey: freshIdempotencyKey("get"),
      signal,
    });
    // Approval-gated secret (require_approval = 1): the value is revealed
    // only at operations.claim; the waiting_human branch rides back verbatim.
    const waiting = parseWaitingHumanResult(result, "secrets.get");
    if (waiting !== null) return waiting;
    return readValue(result, "secrets.get");
  }

  async list(paging?: SecretListPaging, signal?: AbortSignal): Promise<SecretSummaryList> {
    const params: Record<string, unknown> = {};
    if (paging?.limit !== undefined) params.limit = paging.limit;
    if (paging?.offset !== undefined) params.offset = paging.offset;
    const result = await this.transport.request("secrets.list", params, { signal });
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
    signal?: AbortSignal,
  ): Promise<InjectResult | WaitingHumanResult> {
    const params: Record<string, unknown> = { key, env, command };
    if (args !== undefined) params.args = args;
    // 0.10.0 PR 2: fresh per-call idempotencyKey, same contract as secrets.get.
    const result = await this.transport.request("secrets.inject", params, {
      idempotencyKey: freshIdempotencyKey("inject"),
      signal,
    });
    const waiting = parseWaitingHumanResult(result, "secrets.inject");
    if (waiting !== null) return waiting;
    return readInjectResult(result, env);
  }

  // --- browser (navigator) ops ---------------------------------------------------

  async browserOpen(
    params: BrowserOpenParams = {},
    signal?: AbortSignal,
  ): Promise<BrowserOpenResult> {
    // Browser launch can take many seconds on the navigator side; the open
    // wait is aligned above the Hub's open timeout. `recordVideo` (Phase 1)
    // and `profile` (persistent sessions, Phase 1) are the optional params;
    // absent keeps browser_open({}) unchanged.
    //
    // 0.9.18 hybrid egress identity (the fields are exclave infrastructure
    // assertions, attached HERE when building opParams — never via the
    // agent-facing input DTO):
    // - ready cache -> used immediately, zero wait (a background refresh,
    //   successful or failed, never blocks the open and never drops the
    //   last-known value);
    // - in-flight probe with no ready value -> await the ONE shared
    //   single-flight promise with this caller's bounded timeout (5 s) and
    //   AbortSignal; a timeout/abort never cancels the shared probe, and a
    //   late completion warms the cache for the NEXT open;
    // - failed/timeout/backoff (no in-flight probe) -> open WITHOUT the
    //   fields (Camoucat defaults en-US/UTC apply) and answer the structured
    //   egressIdentityWarning — suppressed on profileStatus "restored"
    //   (the profile launches with its own frozen identity);
    // - the open path NEVER starts a new probe.
    let identity: EgressIdentityValue | null = null;
    const provider = this.egressIdentity;
    if (provider !== undefined) {
      identity = provider.currentIdentity();
      if (identity === null) {
        identity = await provider.waitForIdentity(EGRESS_IDENTITY_OPEN_WAIT_MS, signal);
      }
    }
    const opParams: Record<string, unknown> = {};
    if (params.recordVideo === true) opParams.recordVideo = true;
    if (params.profile !== undefined) opParams.profile = params.profile;
    // 0.9.3: explicit autoScreenshot rides the open op; absent lets the Hub
    // resolve its configured default.
    if (params.autoScreenshot !== undefined) opParams.autoScreenshot = params.autoScreenshot;
    // 0.9.18: resolved egress identity (absent on fallback — the fields are
    // NOT sent as explicit en-US/UTC, so a profile created during an outage
    // does not freeze the fallback defaults into meta.json).
    if (identity?.locale !== undefined) opParams.egressLocale = identity.locale;
    if (identity?.timezone !== undefined) opParams.egressTimezone = identity.timezone;
    // F05: the per-method matrix deadline (180 s for browser.open) applies.
    // T21: the caller signal covers the FULL open wait — the op round-trip
    // here (OP_CANCEL on capable Hubs) and the egress ready wait below.
    const result = await this.transport.request("browser.open", opParams, { signal });
    // The egress half — grant validation, fail-closed tunnel startup and the
    // grant-secrecy boundary — lives in the coordinator.
    const openResult = await this.egress.open(result, this.config.exclaveId, signal);
    // 0.9.18: the fallback notice rides the MCP-facing result only when no
    // identity was attached AND the session did not restore a profile with
    // its own frozen identity.
    if (identity === null && provider !== undefined && openResult.profileStatus !== "restored") {
      return {
        ...openResult,
        egressIdentityWarning: {
          code: "egress_identity_unavailable",
          locale: "en-US",
          timezone: "UTC",
          message: EGRESS_IDENTITY_WARNING_MESSAGE,
        },
      };
    }
    return openResult;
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
    signal?: AbortSignal,
  ): Promise<BrowserNavigateResult> {
    const result = await this.transport.request(
      "browser.navigate",
      {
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
      },
      { signal },
    );
    const parsed = readBrowserNavigateResult(result);
    // Navigator file download support: cache the metadata-only descriptor so
    // a later browser.download_save can fetch the bytes without a re-list.
    if (parsed.download !== undefined) {
      this.egress.cacheDownloadDescriptor(sessionId, parsed.download);
    }
    return parsed;
  }

  /**
   * `browser.reload` (0.9.19): reload the CURRENT document (page.reload —
   * never goto(currentUrl)). Plain op like browser.navigate (NOT the
   * egress-coordinator pattern browser.close uses); the wire contract keeps
   * the capture fields opt-in — the MCP tool layer owns the defaults. The
   * matrix's browser-op deadline (40 s client / 35 s Hub) applies; NOT
   * retryable (a timeout may mean the reload applied).
   */
  async browserReload(
    sessionId: string,
    options: BrowserReloadParams = {},
    signal?: AbortSignal,
  ): Promise<BrowserNavigateResult> {
    const result = await this.transport.request(
      "browser.reload",
      {
        sessionId,
        ...(options.waitUntil !== undefined ? { waitUntil: options.waitUntil } : {}),
        ...(options.includeSnapshot !== undefined
          ? { includeSnapshot: options.includeSnapshot }
          : {}),
        ...(options.snapshotMode !== undefined ? { snapshotMode: options.snapshotMode } : {}),
        ...(options.includeScreenshot !== undefined
          ? { includeScreenshot: options.includeScreenshot }
          : {}),
      },
      { signal },
    );
    const parsed = readBrowserReloadResult(result);
    // Navigator file download support: same descriptor caching as navigate.
    if (parsed.download !== undefined) {
      this.egress.cacheDownloadDescriptor(sessionId, parsed.download);
    }
    return parsed;
  }

  async browserSnapshot(
    sessionId: string,
    options: BrowserSnapshotOptions = {},
    signal?: AbortSignal,
  ): Promise<BrowserSnapshotResult> {
    const result = await this.transport.request(
      "browser.snapshot",
      {
        sessionId,
        // 0.9.2: optional compaction fields; absent keeps the "full" capture.
        ...(options.mode !== undefined ? { mode: options.mode } : {}),
        ...(options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {}),
      },
      { signal },
    );
    return readBrowserSnapshotResult(result);
  }

  async browserAct(
    sessionId: string,
    params: BrowserActParams,
    signal?: AbortSignal,
  ): Promise<BrowserActResult> {
    const opParams: Record<string, unknown> = { sessionId };
    if (params.action !== undefined) opParams.action = params.action;
    if (params.ref !== undefined) opParams.ref = params.ref;
    if (params.text !== undefined) opParams.text = params.text;
    if (params.key !== undefined) opParams.key = params.key;
    if (params.x !== undefined) opParams.x = params.x;
    if (params.y !== undefined) opParams.y = params.y;
    // 0.9.19: drag endpoints + the optional steps hint ride the same op.
    if (params.from !== undefined) opParams.from = params.from;
    if (params.to !== undefined) opParams.to = params.to;
    if (params.steps !== undefined) opParams.steps = params.steps;
    // SpeedUp Phase 2: batched actions[] and the opt-in includeSnapshot ride
    // the same op (one round-trip for many actions); 0.9.2: snapshotMode.
    if (params.actions !== undefined) opParams.actions = params.actions;
    if (params.includeSnapshot !== undefined) opParams.includeSnapshot = params.includeSnapshot;
    if (params.snapshotMode !== undefined) opParams.snapshotMode = params.snapshotMode;
    // 0.9.3: opt-in inline screenshot rides the same op.
    if (params.includeScreenshot !== undefined)
      opParams.includeScreenshot = params.includeScreenshot;
    const result = await this.transport.request("browser.act", opParams, { signal });
    const parsed = readBrowserActResult(result);
    // Navigator file download support: same descriptor caching as navigate.
    if (parsed.download !== undefined) {
      this.egress.cacheDownloadDescriptor(sessionId, parsed.download);
    }
    return parsed;
  }

  async browserFillSecret(
    sessionId: string,
    secretKey: string,
    ref?: string,
    field?: string,
    signal?: AbortSignal,
  ): Promise<BrowserFillSecretResult> {
    const params: Record<string, unknown> = { sessionId, secretKey };
    if (ref !== undefined) params.ref = ref;
    if (field !== undefined) params.field = field;
    // Fill can block on an external provider reveal; the matrix's browser-op
    // deadline (40 s) covers it. 0.10.0 PR 3: a fresh per-call idempotencyKey
    // lets the Hub dedupe a retried request into the SAME secret.browser
    // operation instead of creating a second approval row.
    const result = await this.transport.request("browser.fill_secret", params, {
      idempotencyKey: freshIdempotencyKey("fill"),
      signal,
    });
    return readBrowserFillSecretResult(result);
  }

  async browserScreenshot(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<BrowserScreenshotResult> {
    // Screenshots can approach the ops frame budget; the matrix's
    // browser.screenshot deadline (70 s) covers a large capture.
    const result = await this.transport.request("browser.screenshot", { sessionId }, { signal });
    const parsed = readBrowserScreenshotResult(result);
    // Descriptor answer (Hub saw our browser_direct_media_v1 HELLO
    // capability): the raw bytes are fetched over the direct :9444 media path
    // via the session's egress manager (coordinator-owned delegation) and
    // base64'd locally for the native MCP image block. No base64 ever rode
    // the ops frame.
    if (parsed.artifact !== undefined) {
      const bytes = await this.egress.fetchScreenshotArtifact(sessionId, parsed.artifact, signal);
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
  async browserDownloads(
    sessionId: string,
    signal?: AbortSignal,
  ): Promise<DownloadArtifactDescriptor[]> {
    return this.egress.downloads(sessionId, signal);
  }

  /**
   * `browser.download_save` (navigator file download support; client-local,
   * no Hub op): look up the cached descriptor, fetch the bytes over the
   * direct :9444 media path via the session's egress manager (sha256-
   * verified, per-MIME 20 MiB cap enforced inside fetchArtifact) and write
   * them atomically to the validated absolute destination path.
   */
  async browserDownloadSave(
    params: BrowserDownloadSaveParams,
    signal?: AbortSignal,
  ): Promise<BrowserDownloadSaveResult> {
    return this.egress.downloadSave(params, signal);
  }

  async browserClose(sessionId: string, signal?: AbortSignal): Promise<BrowserCloseResult> {
    // The stop-on-sent coordination — the local tunnel stops only once the
    // close op actually left this client — lives in the coordinator.
    return this.egress.close(sessionId, signal);
  }

  async browserProfilesList(signal?: AbortSignal): Promise<BrowserProfilesListResult> {
    // A pure Hub-side registry read (no navigator round-trip); the matrix's
    // standard browser-op deadline applies.
    const result = await this.transport.request("browser.profiles.list", {}, { signal });
    return readBrowserProfilesListResult(result);
  }

  async browserProfileDelete(profile: string, signal?: AbortSignal): Promise<{ ok: boolean }> {
    const result = await this.transport.request("browser.profile.delete", { profile }, { signal });
    return readBrowserProfileDeleteResult(result);
  }

  /**
   * `browser.request_takeover` (HITP Phase 1 PR 3): ask a human operator to
   * take over the session. Mixed-version guard: a Hub that has the browser
   * feature but predates the takeover op (or the operations.v1 plane the
   * wait/claim ride on) fails fast with a clear hub_upgrade_required before
   * any round-trip; a Hub without the browser feature at all keeps the
   * transport's own typed deny (ApiUnsupportedMethodError).
   */
  async browserRequestTakeover(
    sessionId: string,
    reason?: string,
    signal?: AbortSignal,
  ): Promise<BrowserRequestTakeoverResult> {
    const capabilities = this.session.capabilities();
    if (capabilities.includes("browser.open")) {
      if (
        !capabilities.includes("browser.request_takeover") ||
        !this.session.hasCapability(OPERATIONS_CAPABILITY)
      ) {
        throw new Error(
          "muzzle: hub_upgrade_required: the Hub predates browser takeover support " +
            "(browser.request_takeover needs the operations.v1 plane); upgrade the Hub first, " +
            "then the exclave binaries and the local MCP",
        );
      }
    }
    const params: Record<string, unknown> = { sessionId };
    if (reason !== undefined) params.reason = reason;
    // A fresh per-call idempotencyKey (same pattern as browser.fill_secret):
    // the Hub dedupes a transport retry of this frame on the operations
    // plane's own matrix; the primary dedupe of duplicate calls is the
    // Hub's in-memory takeover state.
    const result = await this.transport.request("browser.request_takeover", params, {
      idempotencyKey: freshIdempotencyKey("takeover"),
      signal,
    });
    return readBrowserRequestTakeoverResult(result);
  }

  /**
   * Stop every egress tunnel. Called on session terminal/closed (state
   * listener), on exit and before a self-update exec.
   */
  override stopAllEgress(reason = "stop"): void {
    this.egress.stopAll(reason);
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

  async sudoRequest(
    params: SudoRequestParams,
    idempotencyKey: string,
    signal?: AbortSignal,
  ): Promise<SudoRequestResult> {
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
    // Mixed-version guard (0.10.x): a Hub that advertises sudo.request but
    // NOT the operations.v1 capability is a pre-0.10 Hub — its approved
    // answer carries no operationId, which the 0.10 contract requires (it
    // used to surface as a generic "malformed result"). Fail fast, before
    // any round-trip, and name the upgrade order: the Hub first, then the
    // exclave binaries and the local MCP. A Hub without sudo.request at all
    // keeps the transport's own typed deny (ApiUnsupportedMethodError).
    if (
      this.session.capabilities().includes("sudo.request") &&
      !this.session.hasCapability(OPERATIONS_CAPABILITY)
    ) {
      throw new Error(
        "muzzle: hub_upgrade_required: the Hub predates the operations plane " +
          "(no operations.v1 capability); upgrade the Hub first, then the exclave " +
          "binaries and the local MCP",
      );
    }
    const result = await this.transport.request(
      "sudo.request",
      { ...params },
      {
        idempotencyKey,
        signal,
      },
    );
    return parseSudoRequestResult(result);
  }

  /**
   * The audit half of the lifecycle. The result is irrelevant (void); errors
   * propagate verbatim — the tool catches and logs them so a broken report
   * never breaks the command answer. `requestId` carries the Hub-generated
   * operationId (0.10.0 PR 2).
   */
  async sudoReport(params: SudoReportParams): Promise<void> {
    await this.transport.request("sudo.report", { ...params });
  }

  // --- unified operations (0.10.0 PR 1) -------------------------------------

  async operationGet(operationId: string, signal?: AbortSignal): Promise<OperationsGetResult> {
    const result = await this.transport.request("operations.get", { operationId }, { signal });
    return parseOperationSnapshot(result, "operations.get");
  }

  async operationWait(
    operationId: string,
    waitMs?: number,
    signal?: AbortSignal,
  ): Promise<OperationsWaitResult> {
    const params: Record<string, unknown> = { operationId };
    if (waitMs !== undefined) params.waitMs = waitMs;
    // F05: the matrix's operations.wait deadline (30 s client / 25 s Hub)
    // applies; the Hub answers the structured snapshot before its cap fires.
    const result = await this.transport.request("operations.wait", params, { signal });
    return parseOperationSnapshot(result, "operations.wait");
  }

  async operationClaim(operationId: string, signal?: AbortSignal): Promise<OperationClaimResult> {
    // NOT retryable: the consume is one-shot (the matrix's 40 s/35 s claim
    // deadline applies). A repeat answers operation_already_consumed and
    // never re-mints or re-reveals the artifact.
    const result = await this.transport.request("operations.claim", { operationId }, { signal });
    return parseOperationClaimResult(result);
  }

  async operationCancel(
    operationId: string,
    signal?: AbortSignal,
  ): Promise<OperationsCancelResult> {
    const result = await this.transport.request("operations.cancel", { operationId }, { signal });
    return parseOperationSnapshot(result, "operations.cancel");
  }

  // --- self-update ---------------------------------------------------------------

  async checkUpdate(): Promise<UpdateManifest | null> {
    const result = await this.transport.request("update.check", {});
    return parseUpdateManifest(result);
  }

  async fetchUpdateChunk(offset: number, length: number): Promise<UpdateChunk> {
    // F05: the matrix's update.fetch deadline (30 s) applies.
    const result = await this.transport.request("update.fetch", { offset, length });
    return parseUpdateChunk(result, { offset, length });
  }

  async waitForReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
    // The READY waiters live in the ops transport, driven by the state
    // listener above (including the F30 terminal/closed fast answer).
    return this.transport.waitForReady(timeoutMs, signal);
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
}

function readValue(result: Record<string, unknown>, method: string): string {
  const value = result.value;
  if (typeof value !== "string") {
    throw new Error(`muzzle: ${method} returned a malformed result`);
  }
  return value;
}

/**
 * A fresh per-call idempotency key (0.10.0 PR 2): the Hub dedupes a retried
 * request on the `(exclave_id, idempotency_key)` index, so every call carries
 * its own key and a retry of the same logical call reuses it explicitly.
 */
function freshIdempotencyKey(prefix: string): string {
  return `${prefix}_${crypto.randomUUID()}`;
}

/**
 * Parses the approval-gated branch of a secrets answer (0.10.0 PR 2):
 * `null` for the sync fast-path, the validated waiting_human branch
 * otherwise. The branch carries metadata only — never a value.
 */
function parseWaitingHumanResult(
  result: Record<string, unknown>,
  method: string,
): WaitingHumanResult | null {
  if (!isWaitingHumanResult(result)) return null;
  if (typeof result.expiresAt !== "string" || typeof result.summary !== "string") {
    throw new Error(`muzzle: ${method} returned a malformed result`);
  }
  return {
    status: "waiting_human",
    operationId: result.operationId,
    expiresAt: result.expiresAt,
    summary: result.summary,
  };
}

function isSecretSummary(value: unknown): value is SecretSummary {
  if (!isRecord(value) || typeof value.key !== "string" || !isRecord(value.modes)) return false;
  const modes = value.modes;
  return (
    typeof modes.plain === "boolean" &&
    typeof modes.inject === "boolean" &&
    typeof modes.browser === "boolean"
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
    // The pre-0.10 answer shape — a grant but no operationId — names the
    // upgrade order instead of a generic malformed result. Defense in depth
    // behind the handshake guard in sudoRequest (a Hub that advertised the
    // operations.v1 token but omitted the field still gets the clear error).
    if (typeof result.operationId !== "string" && isGrantEnvelope(result.grant)) {
      throw new Error(
        "muzzle: hub_upgrade_required: the Hub's sudo.request answer carries no operationId; " +
          "upgrade the Hub first, then the exclave binaries and the local MCP",
      );
    }
    const grant = result.grant;
    if (
      typeof result.operationId !== "string" ||
      typeof result.requestId !== "string" ||
      !isGrantEnvelope(grant) ||
      !(typeof result.timeoutMs === "number" && result.timeoutMs > 0) ||
      typeof result.grantExpiresAt !== "string"
    ) {
      throw new Error("muzzle: sudo.request returned a malformed result");
    }
    return {
      status: "approved",
      operationId: result.operationId,
      requestId: result.requestId,
      grant,
      timeoutMs: result.timeoutMs,
      grantExpiresAt: result.grantExpiresAt,
    };
  }
  if (result.status === "waiting_human") {
    // The approval-gated branch (0.10.0 PR 2): the grant is minted only at
    // operations.claim; the caller waits on the operation id.
    if (
      typeof result.operationId !== "string" ||
      typeof result.expiresAt !== "string" ||
      typeof result.summary !== "string"
    ) {
      throw new Error("muzzle: sudo.request returned a malformed result");
    }
    return {
      status: "waiting_human",
      operationId: result.operationId,
      expiresAt: result.expiresAt,
      summary: result.summary,
    };
  }
  throw new Error("muzzle: sudo.request returned a malformed result");
}

// --- operations result parsing (0.10.0 PR 1) ------------------------------------
//
// Wire-answer parsing stays hand-written like the rest of this module's answer
// guards (the documented low-level wire exception); the shape predicates
// themselves are the shared @muzzle/protocol/operations guards.

/** Parses an operations.get/wait/cancel snapshot answer. */
function parseOperationSnapshot(
  result: Record<string, unknown>,
  method: string,
): OperationSnapshot {
  if (!isOperationSnapshot(result)) {
    throw new Error(`muzzle: ${method} returned a malformed result`);
  }
  return result;
}

/** Parses an operations.claim answer (the extensible discriminated union). */
function parseOperationClaimResult(result: Record<string, unknown>): OperationClaimResult {
  if (!isOperationClaimResult(result)) {
    throw new Error("muzzle: operations.claim returned a malformed result");
  }
  return result;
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
