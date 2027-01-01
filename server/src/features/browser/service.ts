/**
 * Browser feature: Hub-side browser session service.
 *
 * Owns the browser session registry (bound to the calling exclave AND the
 * Hub tunnel session), issues the per-session egress grant (256-bit token,
 * grant expiry, Hub boot id, navigator ingress endpoint + SPKI pin,
 * allowed ports) and drives the navigator control client. The data path is
 * per-stream TLS: the exclave dials OUT to the navigator egress ingress
 * (:9444) with the grant; the Hub never proxies browser traffic.
 *
 * Fail-closed lifecycle: idle TTL, navigator-health loss, Hub session
 * teardown, explicit close and forced termination on browser-relevant
 * policy/credential changes (terminateForPolicyChange) all destroy the
 * navigator context (which revokes the ingress session and its READY pool
 * navigator-side) together. A Hub restart mints a new hubBootId, invalidating
 * every outstanding grant at the next phase-1 READY request
 * (boot_id_mismatch).
 *
 * Lifecycle events go to a structured, redacted JSON log (never secret or
 * cookie values, never grant tokens); op-driven events additionally land in
 * the ops audit log through the audit policy in ops-audit.ts.
 */

import type { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import type { BrowserAutoScreenshotMode, BrowserProfileStatus } from "@muzzle/protocol/browser-dto";
import { BROWSER_TAKEOVER_LIMITS, type BrowserTakeoverStatus } from "@muzzle/protocol/browser-dto";
import {
  EGRESS_ALLOWED_PORTS,
  type EgressGrant,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { OPERATION_LIMITS, OPERATION_STAMPED_ERROR_CODES } from "@muzzle/protocol/operations";
import { MAX_OP_ID } from "@muzzle/wire";
import type { BrowserPolicyChangeScope } from "../../core/browser-policy";
import type { ServerConfig } from "../../core/config";
import { clampOpResultBytes } from "../../core/ops";
import {
  type CreateOperationOutcome,
  createOperation,
  decideOperation,
  emitOperationCreated,
  expireOperationNow,
  extendOperationExpiry,
  failOperation,
  handleOperationsCancel,
  OperationsError,
  type OperationsServiceDeps,
} from "../operations";
import {
  BROWSER_ERROR_MESSAGES,
  BROWSER_SESSION_CAP_MESSAGES,
  BrowserServiceError,
  type BrowserServiceErrorCode,
  type BrowserSessionCapKind,
  lookupNavigatorHubCode,
} from "./error-catalog";
import { type NavigatorChallengeState, NavigatorClient, NavigatorError } from "./navigator-client";
import { BrowserProfileCoordinator } from "./profile-coordinator";
import { linkProfileSecret } from "./repository";
import {
  CLOSE_RETRY_MAX_ATTEMPTS,
  REVOCATION_CLOSE_TIMEOUT_MS,
  RevocationCoordinator,
} from "./revocation-coordinator";

/**
 * Headroom subtracted from the `OpResult` wire cap when deriving the
 * per-result budget (`maxResultBytes`) the navigator enforces for
 * snapshot/screenshot results — derived from the actual wire envelope (F11)
 * instead of a fixed guess. The cap the codec enforces is the `OpResult`
 * wire message body (`packages/wire/src/messages/ops.ts`): the UTF-8 bytes
 * of `{"opId":<id>,"result":<R>,"durationMs":<ms>}` (the `type` discriminant
 * is stripped before encoding). The headroom is the fixed wrapper around the
 * result payload R:
 *
 * - the OpResult envelope: `{"opId":` + up to 10 digits (MAX_OP_ID) +
 *   `,"result":` + `,"durationMs":` + up to 10 digits + `}`;
 * - the largest result wrapper (browser.snapshot): `{"snapshot":` +
 *   `,"challenge":` + the largest challenge-state JSON + `}`.
 *
 * The snapshot text itself is measured by the navigator as
 * utf8ByteLength(JSON.stringify(raw)) against maxResultBytes, so its
 * JSON-escaping slope (quotes, backslashes, newlines) and multi-byte UTF-8
 * are already inside the budget — the headroom covers only the fixed
 * wrapper bytes. server/test/browser-result-budget.test.ts encodes the
 * worst-case frame and asserts it fits the cap exactly.
 */
export const RESULT_ENVELOPE_HEADROOM_BYTES = deriveResultEnvelopeHeadroomBytes();

function deriveResultEnvelopeHeadroomBytes(): number {
  // The OpResult wire body wrapper at the largest opId and a 10-digit duration.
  const opResultEnvelope =
    '{"opId":'.length +
    String(MAX_OP_ID).length +
    ',"result":'.length +
    ',"durationMs":'.length +
    10 +
    "}".length;
  // The largest result wrapper: browser.snapshot's keys plus the largest
  // challenge-state JSON ("cloudflare" is the longest challenge kind).
  const largestChallenge = JSON.stringify({
    detected: true,
    kind: "cloudflare",
  } satisfies NavigatorChallengeState).length;
  const snapshotResultWrapper =
    '{"snapshot":'.length + ',"challenge":'.length + largestChallenge + "}".length;
  return opResultEnvelope + snapshotResultWrapper;
}

/**
 * The per-result budget the Hub hands the navigator for one browser session:
 * the configured ops frame budget clamped to the `OpResult` wire cap
 * (`OP_RESULT_MAX_BYTES`, 256 KiB — clampOpResultBytes) minus the derived
 * envelope headroom, floored at 1 byte so a tiny cap fails closed — every
 * result refuses with its structured too-large code — instead of a floor
 * that could exceed the cap and hard-close the tunnel.
 */
export function browserMaxResultBytes(opsFrameBytes: number): number {
  return Math.max(1, clampOpResultBytes(opsFrameBytes) - RESULT_ENVELOPE_HEADROOM_BYTES);
}

export type BrowserSessionStatus = "active" | "terminated";

/**
 * HITP Phase 1 PR 3: the in-memory takeover state of one browser session —
 * the SINGLE authority for takeover states (`none | requested | active`).
 * The linked `operations` row keeps the generic lifecycle only
 * (`waiting_human` while requested/active → `ready` on operator release →
 * `consumed` via operations.claim + the registered materializer;
 * `cancelled`/`expired`/`failed` on the exit paths). No parallel state
 * machine rides the row.
 *
 * Every deadline is clamped to the session's `grantExpiresAt` at runtime;
 * the grant itself is never extended. All fields are metadata — never
 * input, pixels, coordinates, typed text, tickets or secrets.
 */
export interface BrowserTakeoverState {
  /** The takeover status; `none` is the default. */
  status: BrowserTakeoverStatus;
  /** The linked browser.takeover operation id, when one is attached. */
  operationId: string | null;
  /** The agent-supplied reason (bounded, control-char-free wire shape). */
  reason: string | null;
  /** Epoch ms when the takeover was requested. */
  requestedAt: number | null;
  /** Epoch ms deadline of the request TTL (clamped to grantExpiresAt). */
  requestExpiresAt: number | null;
  /** The exclusive operator lease id (`lse_<32hex>`) while active. */
  leaseId: string | null;
  /** The operator identity that holds the lease. */
  claimedBy: string | null;
  /** Epoch ms when the lease was claimed. */
  claimedAt: number | null;
  /** Epoch ms of the last operator input (idle-timeout baseline). */
  lastInputAt: number | null;
  /** Epoch ms hard cap of the active takeover (clamped to grantExpiresAt). */
  activeMaxExpiresAt: number | null;
  /** Epoch ms deadline of the controller-disconnect grace, when running. */
  disconnectGraceUntil: number | null;
  /** PR 4 placeholder: the controller socket correlation id. */
  controllerSocketId: string | null;
  /** Internal: a claim's navigator call is in flight (concurrency guard). */
  claimInFlight: boolean;
  /** Internal: the single armed deadline timer (earliest pending deadline). */
  timer: NodeJS.Timeout | null;
}

/** The fresh `none` takeover state every session is born with. */
export function freshBrowserTakeoverState(): BrowserTakeoverState {
  return {
    status: "none",
    operationId: null,
    reason: null,
    requestedAt: null,
    requestExpiresAt: null,
    leaseId: null,
    claimedBy: null,
    claimedAt: null,
    lastInputAt: null,
    activeMaxExpiresAt: null,
    disconnectGraceUntil: null,
    controllerSocketId: null,
    claimInFlight: false,
    timer: null,
  };
}

/** The uniform answer of `browser.request_takeover` (all four states). */
export interface BrowserTakeoverRequestResult {
  operationId: string;
  status: "waiting_human";
  /** ISO deadline of the current state (request TTL or active max). */
  expiresAt: string;
  sessionId: string;
}

/** The answer of a successful operator claim. */
export interface BrowserTakeoverClaimResult {
  leaseId: string;
  status: "active";
  operationId: string | null;
  /** Epoch ms hard cap of the active takeover (clamped to grantExpiresAt). */
  activeMaxExpiresAt: number;
  claimedBy: string;
}

/**
 * HITP Phase 1 PR 4: the compact, metadata-only takeover projection the
 * admin surfaces carry (sessions list, claim/release answers, the
 * browser.takeover.updated admin event). Never lease ids, input, pixels or
 * coordinates. `expiresAt` is the ISO deadline of the current state, null
 * when no deadline applies.
 */
export interface BrowserTakeoverAdminProjection {
  status: BrowserTakeoverStatus;
  operationId: string | null;
  reason: string | null;
  claimedBy: string | null;
  expiresAt: string | null;
}

/**
 * HITP Phase 1 PR 4: the safe admin projection of one live browser session
 * (`GET /api/browser/sessions`). Metadata only — `urlHost` is a hostname
 * (never a full URL, query, fragment, token or cookie); the raw
 * BrowserSession never leaves the service. The route layer adds the
 * relay-sourced viewerCount to the takeover projection.
 */
export interface BrowserSessionAdminProjection {
  sessionId: string;
  exclaveId: string;
  status: BrowserSessionStatus;
  /** Hostname of the last completed navigation; null when none completed. */
  urlHost: string | null;
  /** ISO creation timestamp. */
  createdAt: string;
  /** ISO grant expiry (the session lifetime bound). */
  grantExpiresAt: string;
  takeover: BrowserTakeoverAdminProjection;
}

export interface BrowserSession {
  sessionId: string;
  exclaveId: string;
  /** The Hub tunnel session the browser session is bound to. */
  hubSessionId: string;
  /** Host of the last completed navigation (redirect target included). */
  currentHost: string | null;
  createdAt: number;
  lastActivity: number;
  status: BrowserSessionStatus;
  /**
   * Grant expiry — the session lifetime bound (no renewal). requireSession
   * and the idle sweep treat a past expiry as terminated (reason
   * grant_expired); the navigator closes its side at the same instant.
   */
  grantExpiresAt: number;
  /** Phase 1: the session opted into recordVideo (.webm capture). */
  recordVideo: boolean;
  /**
   * HITP Phase 1 PR 3: the in-memory takeover state — the single authority
   * for `none | requested | active`, the lease and the deadline timers.
   */
  takeover: BrowserTakeoverState;
  /**
   * Phase 1 persistent profile: the Hub-minted profile id this session is
   * bound to (absent for ephemeral sessions). Locked in the profile
   * coordinator's activeProfileIds while the session is open; a normal agent
   * close saves the profile back, every forced path discards the staging dir
   * navigator-side.
   */
  profileId?: string;
  /** Phase 1: the agent-facing profile name (echoed in op results/audit). */
  profileName?: string;
}

/**
 * A closed session's recording kept fetchable through the admin relay for a
 * short bounded window (the navigator holds the same window on its media
 * paths). Metadata only — never bytes.
 */
export interface ClosedRecording {
  sessionId: string;
  exclaveId: string;
  hubSessionId: string;
  artifact: MediaArtifactDescriptor;
  expiresAt: number;
}

/**
 * Phase 1: the scope of a browser-relevant policy/credential change — the
 * shared core/browser-policy owner, re-exported here so the feature's public
 * path keeps working.
 */
export type { BrowserPolicyChangeScope } from "../../core/browser-policy";

export interface BrowserServiceDeps {
  config: ServerConfig;
  navigator: NavigatorClient;
  /**
   * Phase 1 persistent profiles: the Hub database (browser_profiles /
   * browser_profile_secrets registry). Optional so existing embedders and
   * tests that never use profiles keep working; any profile operation fails
   * closed with profile_storage_disabled when absent.
   */
  db?: Database;
  /**
   * HITP Phase 1 PR 3: the operations plane deps the takeover state machine
   * drives (operation creation, expiry extension, release decision, cancel,
   * expiry and failure transitions). Optional so embedders and tests that
   * never request a takeover keep working; a takeover request without the
   * plane wired fails closed with server_error.
   */
  operations?: OperationsServiceDeps;
  /** Structured lifecycle log sink; defaults to console.log. */
  log?: (entry: Record<string, unknown>) => void;
  /** Called after a session opened/closed so the audit hook can emit rows. */
  onLifecycle?: (event: string, session: BrowserSession, detail?: Record<string, unknown>) => void;
}

export class BrowserService {
  private sessions = new Map<string, BrowserSession>();
  /**
   * Random per-Hub-process id, minted once at construction. Every grant
   * carries it; a Hub restart invalidates all outstanding grants at the
   * next phase-1 READY request (boot_id_mismatch) without any revoke
   * round-trip.
   */
  private readonly hubBootId = crypto.randomUUID();
  /**
   * Phase 1 persistent profiles: the profile lock / revocation / GC / list /
   * delete / touch / sweep responsibilities live in the
   * BrowserProfileCoordinator (profile-coordinator.ts), extracted from this
   * class (ticket 8e4e5). BrowserService delegates to it and retains
   * session/health/timer ownership; the coordinator reaches sessions only
   * through the hooks injected at construction, so it never owns session
   * state.
   */
  private readonly profiles: BrowserProfileCoordinator;
  /**
   * T16: the fail-closed revocation coordinator — navigator-close tombstones
   * with bounded retry/reconcile, and the parallel close-with-timeout sweep
   * terminateForPolicyChange uses. Extracted to revocation-coordinator.ts
   * (same pattern as the profile coordinator); session ownership stays here.
   */
  private readonly revocations: RevocationCoordinator;
  /**
   * Canonical in-flight open reservations, tracked by sessionId with their
   * exclaveId, hubSessionId, a cancellation flag and the recordVideo
   * opt-in. The opening counts toward the session caps are DERIVED from
   * this map (global = size, per-exclave/recording = filtered scans) —
   * there are no parallel manual counters to drift. The cap check and the
   * reservation insert happen in the same synchronous block (before any
   * await), so concurrent opens cannot all pass the check before any of
   * them registers. teardownHubSession/stop can cancel an in-flight open
   * so a hub session that ends mid-open never leaves an orphan session.
   * Entries are removed exactly once on failure/success (idempotent
   * delete guarded by the reservation flag in open()).
   */
  private inFlightOpens = new Map<
    string,
    {
      exclaveId: string;
      hubSessionId: string;
      cancelled: boolean;
      recordVideo: boolean;
    }
  >();
  /**
   * Closed-session recordings (Phase 1), bounded (cap + per-entry TTL timer)
   * so the admin artifact relay can policy-check them after the session closed.
   */
  private readonly closedRecordings = new Map<
    string,
    ClosedRecording & { timer: NodeJS.Timeout }
  >();
  private idleTimer: NodeJS.Timeout | null = null;
  private healthTimer: NodeJS.Timeout | null = null;
  /**
   * F06: the last known navigator health, probed by checkNavigatorHealth
   * on the periodic health timer (start() arms the interval; there is
   * deliberately NO immediate probe at startup — an immediate probe races
   * the navigator boot in compose and fails closed before the navigator is
   * up). Initial state is OPTIMISTIC (true) so Hub boot races and embedders
   * that never call start() still open while the navigator is up; open()
   * gates on this flag and a failed periodic probe flips it false
   * (fail-closed) until a later probe succeeds. While a probe is in flight,
   * open() uses this last known state. Runtime health is deliberately NOT
   * part of ready() — that stays purely static configuration.
   */
  private navigatorHealthy = true;
  private readonly log: (entry: Record<string, unknown>) => void;

  constructor(private readonly deps: BrowserServiceDeps) {
    this.log = deps.log ?? ((entry) => console.log(JSON.stringify(entry)));
    this.revocations = new RevocationCoordinator({
      log: this.log,
      closeTimeoutMs: REVOCATION_CLOSE_TIMEOUT_MS,
      maxRetryAttempts: CLOSE_RETRY_MAX_ATTEMPTS,
    });
    this.profiles = new BrowserProfileCoordinator({
      config: deps.config,
      navigator: deps.navigator,
      db: deps.db,
      log: this.log,
      // Session-registry hooks: session ownership stays in this class; the
      // coordinator reaches sessions only through these closures.
      sessions: {
        sessionIdsBoundToProfile: (profileId) =>
          [...this.sessions.values()]
            .filter((session) => session.profileId === profileId)
            .map((session) => session.sessionId),
        closeSession: async (sessionId, reason) =>
          (await this.close(sessionId, reason, { saveProfile: false })) !== false,
        inFlightOpen: (sessionId) => {
          const inFlight = this.inFlightOpens.get(sessionId);
          return inFlight === undefined
            ? undefined
            : { exclaveId: inFlight.exclaveId, hubSessionId: inFlight.hubSessionId };
        },
        isRegisteredSession: (sessionId) => this.sessions.has(sessionId),
        sessionOwner: (sessionId) => {
          const session = this.sessions.get(sessionId);
          return session === undefined
            ? undefined
            : { exclaveId: session.exclaveId, hubSessionId: session.hubSessionId };
        },
        cancelInFlightOpen: (sessionId) => {
          const inFlight = this.inFlightOpens.get(sessionId);
          if (inFlight !== undefined) inFlight.cancelled = true;
        },
      },
    });
  }

  get config(): ServerConfig {
    return this.deps.config;
  }

  /** The navigator control client (used by the ops layer). */
  get navigator(): NavigatorClient {
    return this.deps.navigator;
  }

  /** The Hub process boot id carried in every grant (tests + introspection). */
  get bootId(): string {
    return this.hubBootId;
  }

  /** Fail-closed readiness: a configured navigator URL AND minimally configured. */
  ready(): { ok: true } | { ok: false; reason: string } {
    const c = this.deps.config;
    // A configured MUZZLE_NAVIGATOR_URL is itself the enable signal; an
    // absent URL keeps the browser runtime disabled (fail-closed).
    if (!c.navigatorUrl) return { ok: false, reason: "disabled" };
    if (!c.navigatorToken) {
      return { ok: false, reason: "navigator_not_configured" };
    }
    if (!c.browserEgressIngressHost) return { ok: false, reason: "egress_ingress_host_missing" };
    if (c.browserEgressIngressSpkiPins.length === 0) {
      return { ok: false, reason: "egress_ingress_spki_pin_missing" };
    }
    // Fail-closed: the control channel carries secret values
    // (fill_secret). Require HTTPS + CA cert unless explicitly opted into
    // plaintext for development.
    if (!c.browserAllowInsecureNavigator) {
      if (!c.navigatorUrl.startsWith("https://")) {
        return { ok: false, reason: "navigator_insecure_transport" };
      }
      if (!c.navigatorCaCert) {
        return { ok: false, reason: "navigator_ca_cert_missing" };
      }
    }
    return { ok: true };
  }

  start(): void {
    // Fail-closed transport policy, defense in depth behind the
    // NavigatorClient fetch choke point: with insecure mode off, never arm
    // the timers or send the bearer token (revoke-stale, health) to a
    // plaintext or unpinned navigator.
    const c = this.deps.config;
    if (
      !c.browserAllowInsecureNavigator &&
      (!c.navigatorUrl?.startsWith("https://") || !c.navigatorCaCert)
    ) {
      this.log({
        ts: new Date().toISOString(),
        event: "session.start_refused_insecure_transport",
      });
      return;
    }
    this.idleTimer = setInterval(
      () => this.sweepIdle(),
      Math.min(this.deps.config.browserSessionIdleMs, 30_000),
    );
    this.idleTimer.unref?.();
    this.healthTimer = setInterval(
      () => void this.checkNavigatorHealth(),
      this.deps.config.browserHealthMs,
    );
    this.healthTimer.unref?.();
    // This Hub process just minted its hubBootId (field initializer) —
    // tell the navigator to close every session registered under an older
    // boot id (a previous Hub process's grants are invalid now). Best-effort:
    // a navigator restart wipes its own registry, and per-session boot-id
    // checks fail closed regardless.
    void this.deps.navigator.revokeStale(this.hubBootId).catch((err: unknown) => {
      this.log({
        ts: new Date().toISOString(),
        event: "session.revoke_stale_failed",
        error: err instanceof Error ? err.message : String(err),
      });
    });
    // Phase 1: startup orphan GC for persistent profiles — sweep expired
    // rows, then tell the navigator which profile ids are live so it purges
    // orphaned saved profiles and .staging crash leftovers.
    void this.profiles.runStartupProfileGc();
  }

  async stop(): Promise<void> {
    if (this.idleTimer) clearInterval(this.idleTimer);
    if (this.healthTimer) clearInterval(this.healthTimer);
    this.idleTimer = null;
    this.healthTimer = null;
    // Cancel all in-flight opens before closing sessions.
    for (const inFlight of this.inFlightOpens.values()) {
      inFlight.cancelled = true;
    }
    for (const id of [...this.sessions.keys()]) {
      await this.close(id, "service shutdown");
    }
    // Closed-recording relay entries carry TTL timers — clear them all so no
    // timer outlives the service.
    for (const entry of this.closedRecordings.values()) {
      clearTimeout(entry.timer);
    }
    this.closedRecordings.clear();
    // T16: no close tombstone or retry may outlive the service either.
    this.revocations.clear();
  }

  listSessions(): BrowserSession[] {
    return [...this.sessions.values()];
  }

  /**
   * Looks up a session AND verifies the caller binding: the session belongs to
   * this exclave and this Hub tunnel session. A mismatch answers not-found so
   * existence does not leak across exclaves or tunnels.
   */
  getForCaller(sessionId: string, exclaveId: string, hubSessionId: string): BrowserSession | null {
    const session = this.sessions.get(sessionId);
    if (!session) return null;
    if (session.exclaveId !== exclaveId || session.hubSessionId !== hubSessionId) return null;
    return session;
  }

  touch(session: BrowserSession, currentHost?: string | null): void {
    session.lastActivity = Date.now();
    if (currentHost !== undefined) session.currentHost = currentHost;
  }

  /**
   * Opens a browser session: registers it with the navigator (which stands up
   * the per-session loopback CONNECT proxy and the ingress registration) and
   * issues the egress grant the exclave needs to dial the navigator ingress.
   * The grant travels ONLY inside the internal browser.open result.
   *
   * F06: the open is gated on the last known navigator health (probed by
   * the periodic health timer) — an unhealthy navigator rejects the open
   * with navigator_unavailable before any cap slot, profile lock or
   * navigator call is touched. The initial state is optimistic, so opens
   * still succeed before the first periodic probe settles.
   *
   * Phase 1: `opts.recordVideo` opts the session into a Playwright recordVideo
   * (.webm) capture, bounded by the recording-session cap
   * (MUZZLE_BROWSER_MAX_RECORDING_SESSIONS; 0 disables recording entirely).
   */
  async open(
    exclaveId: string,
    hubSessionId: string,
    opts: {
      recordVideo?: boolean;
      profile?: string;
      autoScreenshot?: BrowserAutoScreenshotMode;
      /**
       * 0.9.18: the exclave's resolved egress identity (BCP-47 locale /
       * IANA timezone), validated by the Hub's OpenParamsDto at the op
       * boundary. Forwarded per-session to the navigator as `locale` /
       * `timezone`; absent keeps the Camoucat geoip:false defaults.
       */
      egressLocale?: string;
      egressTimezone?: string;
      /**
       * F05: the Hub op-deadline cancellation signal (optional). Forwarded
       * to the navigator openSession call so a Hub-enforced browser.open
       * deadline aborts the in-flight launch instead of orphaning it.
       */
      signal?: AbortSignal;
    } = {},
  ): Promise<{
    session: BrowserSession;
    grant: EgressGrant;
    profileStatus?: BrowserProfileStatus;
  }> {
    const ready = this.ready();
    if (!ready.ok) throw new BrowserServiceError("browser_disabled", ready.reason);
    // F06: gate new opens on the last known navigator health (periodic
    // probe) — BEFORE any cap/profile reservation or navigator call, so a
    // rejected open consumes no cap slot, creates no profile lock and never
    // reaches navigator.openSession. The message comes from the single owned
    // catalog (dead-transport-safe). ready() above stays purely static
    // configuration; runtime health lives only in this gate.
    if (!this.navigatorHealthy) {
      throw new BrowserServiceError(
        "navigator_unavailable",
        BROWSER_ERROR_MESSAGES.navigator_unavailable,
      );
    }
    const c = this.deps.config;
    const recordVideo = opts.recordVideo === true;
    // 0.9.3: the session's automatic inline-screenshot mode — the explicit
    // browser_open value wins, otherwise the Hub default
    // (MUZZLE_BROWSER_AUTO_SCREENSHOT, "off" unless configured).
    const autoScreenshot = opts.autoScreenshot ?? c.browserAutoScreenshot;
    // Recording cap, enforced in the same synchronous block as the session
    // caps: 0 disables recording outright; beyond the cap the open fails
    // closed instead of silently opening an unrecorded session.
    if (recordVideo && c.browserMaxRecordingSessions <= 0) {
      throw new BrowserServiceError(
        "record_video_disabled",
        "Video recording is disabled (MUZZLE_BROWSER_MAX_RECORDING_SESSIONS=0).",
      );
    }

    // Round-4 finding 5: when a profile is named, a duplicate open of an
    // ALREADY-OPEN profile answers profile_in_use BEFORE the generic session
    // cap errors — the cap error must not mask the profile lock. Read-only,
    // same synchronous block as the cap checks below (no new race window).
    if (opts.profile !== undefined) {
      this.profiles.assertProfileNotInUse(exclaveId, hubSessionId, opts.profile);
    }

    // Cap check + reservation in one synchronous block (before any await).
    // The opening counts are derived from the canonical inFlightOpens map.
    // Concurrent opens cannot all pass the check — each one atomically
    // reserves a slot that counts toward both caps. The reservation is
    // released on failure (catch below) or converted to a real session on
    // success (the session itself then counts toward the caps).
    const active = [...this.sessions.values()].filter((s) => s.status === "active");
    const exclaveActive = active.filter((s) => s.exclaveId === exclaveId).length;
    const exclaveOpening = [...this.inFlightOpens.values()].filter(
      (f) => f.exclaveId === exclaveId,
    ).length;
    if (active.length + this.inFlightOpens.size >= c.browserMaxSessions) {
      throw new BrowserServiceError(
        "rate_limited",
        BROWSER_SESSION_CAP_MESSAGES.global(c.browserMaxSessions),
        sessionCapDetails("global", c.browserMaxSessions),
      );
    }
    if (exclaveActive + exclaveOpening >= c.browserMaxSessionsPerExclave) {
      throw new BrowserServiceError(
        "rate_limited",
        BROWSER_SESSION_CAP_MESSAGES.perExclave(c.browserMaxSessionsPerExclave),
        sessionCapDetails("per_exclave", c.browserMaxSessionsPerExclave),
      );
    }
    if (recordVideo) {
      const recordingActive = active.filter((s) => s.recordVideo).length;
      const recordingOpening = [...this.inFlightOpens.values()].filter((f) => f.recordVideo).length;
      if (recordingActive + recordingOpening >= c.browserMaxRecordingSessions) {
        throw new BrowserServiceError(
          "rate_limited",
          BROWSER_SESSION_CAP_MESSAGES.recording(c.browserMaxRecordingSessions),
          sessionCapDetails("recording", c.browserMaxRecordingSessions),
        );
      }
    }
    // Reserve the slot atomically with the cap checks: the sessionId is
    // allocated and the in-flight reservation inserted into the canonical
    // inFlightOpens map in this same synchronous turn (where the manual
    // counters previously incremented), still before any await.
    const sessionId = `bs_${crypto.randomUUID()}`;
    // Track this in-flight open so teardownHubSession/stop can cancel it.
    const inFlight = { exclaveId, hubSessionId, cancelled: false, recordVideo };
    this.inFlightOpens.set(sessionId, inFlight);

    // Phase 1 persistent profile: the profile lock is resolved INSIDE the
    // try below (its first synchronous statement, still before any await),
    // so a profile_in_use / profile_quota_exceeded / profile_storage_disabled
    // throw releases the session-cap reservation via the catch's
    // releaseReservation() instead of leaking a slot permanently. The lock
    // itself is still taken in the same synchronous block as the cap
    // reservation — two concurrent opens naming the same profile cannot both
    // pass (resolveProfileForOpen throws before taking the lock on every
    // error path, so the catch's profileLock cleanup is correct).
    let profileLock: { id: string; name: string; createdHere: boolean } | null = null;

    let reserved = true;
    const releaseReservation = () => {
      if (!reserved) return;
      reserved = false;
      this.inFlightOpens.delete(sessionId);
    };

    // After each await, check if this open was cancelled by teardown.
    const checkCancelled = () => {
      if (inFlight.cancelled) {
        throw new BrowserServiceError("session_terminated", "Hub session ended during open.");
      }
    };

    // Set once the navigator openSession call has been attempted. On ANY
    // subsequent failure (including a Hub-side timeout of the open wait) the
    // navigator may still complete the launch and register an orphan session,
    // so the catch below best-effort closes the navigator session — the
    // navigator cancels an in-flight open on close instead of answering
    // unknown_session.
    let navigatorOpenAttempted = false;
    /** Phase 1: the navigator's own created/restored answer for the profile. */
    let profileStatus: BrowserProfileStatus | undefined;

    try {
      // Phase 1 persistent profile: resolve the name to a registry row and
      // take the profile lock — the first synchronous statement of the try,
      // still in the same run-to-first-await block as the cap reservation
      // above, so concurrent opens naming the same profile cannot both pass.
      // Any throw here is caught below and releases the cap reservation.
      if (opts.profile !== undefined) {
        profileLock = this.profiles.resolveProfileForOpen(
          exclaveId,
          hubSessionId,
          opts.profile,
          sessionId,
        );
      }
      // Per-session 256-bit egress token (CSPRNG hex). Never logged, never in
      // MCP responses or audit rows — it travels only inside this grant and
      // the navigator control channel.
      const token = randomBytes(32).toString("hex");
      const grantExpiresAt = Date.now() + c.browserGrantTtlMs;
      const session: BrowserSession = {
        sessionId,
        exclaveId,
        hubSessionId,
        currentHost: null,
        createdAt: Date.now(),
        lastActivity: Date.now(),
        status: "active",
        grantExpiresAt,
        recordVideo,
        takeover: freshBrowserTakeoverState(),
        ...(profileLock !== null
          ? { profileId: profileLock.id, profileName: profileLock.name }
          : {}),
      };
      const grant: EgressGrant = {
        sessionId,
        exclaveId,
        token,
        grantExpiresAt,
        hubBootId: this.hubBootId,
        ingressHost: c.browserEgressIngressHost as string,
        ingressPort: c.browserEgressIngressPort,
        // Accepted-pin list (current+next during rotation); the exclave
        // accepts the handshake when the presented pin is any entry.
        ingressSpkiPins: [...c.browserEgressIngressSpkiPins],
        // Port config for the SINGLE owner of port enforcement — the exclave
        // policy dialer consumes this from the grant (HTTPS: [443]). Neither
        // the Hub ops layer nor the navigator proxy re-checks ports.
        allowedPorts: [...EGRESS_ALLOWED_PORTS],
      };
      try {
        navigatorOpenAttempted = true;
        const openResult = await this.deps.navigator.openSession(
          {
            sessionId,
            exclaveId,
            token,
            grantExpiresAt,
            hubBootId: this.hubBootId,
            // Per-result budget so a valid navigator response (snapshot,
            // screenshot) can never exceed the Hub->exclave ops frame cap:
            // the navigator refuses oversized results with a structured
            // snapshot_too_large/screenshot_too_large instead of the frame
            // encode failing and hard-closing the tunnel. The Hub passes
            // those structured codes through to the agent (see
            // asBrowserServiceError) instead of flattening them to
            // navigator_error.
            maxResultBytes: browserMaxResultBytes(c.opsFrameBytes),
            // Test-only knob for self-signed test targets; default false.
            ...(c.browserIgnoreHTTPSErrors ? { ignoreHTTPSErrors: true } : {}),
            // Phase 1: per-session opt-in recordVideo (.webm) capture.
            ...(recordVideo ? { recordVideo: true } : {}),
            // 0.9.3: the resolved automatic inline-screenshot mode. Only a
            // non-default value rides the wire — an older navigator's
            // STRICT open DTO would reject the unknown key, and "off" is
            // its default anyway (version-skew safe).
            ...(autoScreenshot !== "off" ? { autoScreenshot } : {}),
            // 0.9.18: the exclave's resolved egress identity, per session
            // (one navigator serves many exclaves in different regions, so
            // these are NEVER navigator-global defaults). Absent on fallback
            // — the navigator then launches with the Camoucat geoip:false
            // defaults and does not freeze anything into a profile.
            ...(opts.egressLocale !== undefined ? { locale: opts.egressLocale } : {}),
            ...(opts.egressTimezone !== undefined ? { timezone: opts.egressTimezone } : {}),
            // Phase 1: persistent profile binding (opaque id only — the
            // agent-facing name never leaves the Hub).
            ...(profileLock !== null ? { profileId: profileLock.id } : {}),
          },
          c.browserOpenReadyTimeoutMs,
          // F05: the trailing opts carry the Hub deadline signal only when
          // present — a signal-less open keeps the exact pre-F05 call shape.
          ...(opts.signal === undefined ? [] : [{ signal: opts.signal }]),
        );
        // Phase 1: the navigator is authoritative on created vs restored
        // (it alone knows whether saved profile bytes existed on disk).
        profileStatus = openResult.profileStatus;
      } catch (error) {
        // Navigator refused or the Hub-side wait timed out: no local state
        // was registered yet. The navigator side may still complete a late
        // launch — the outer catch best-effort closes the navigator session.
        this.log({
          ts: new Date().toISOString(),
          event: "session.open_failed",
          sessionId,
          exclaveId,
          error: error instanceof Error ? error.message : String(error),
        });
        throw error;
      }
      // Grant expiry is fail-closed on the Hub side too: the navigator launch
      // can take up to 120s, so the grant may expire while openSession is in
      // flight. Never register a session whose grant has already expired —
      // the outer catch best-effort closes the navigator session and releases
      // the reservation.
      if (grantExpiresAt <= Date.now()) {
        throw new BrowserServiceError("session_terminated", "Session grant expired during open.");
      }
      // Final cancellation check before registering the session.
      checkCancelled();
      // Round-4 finding 8: an EXISTING profile's idle TTL refreshes only
      // now — after the open actually succeeded. Refreshing it at resolve
      // time (before the navigator open) kept a corrupt profile alive
      // across failed retries. Rows created by this open carry a fresh TTL
      // already; the save path refreshes on close (profileSaved).
      if (profileLock !== null && !profileLock.createdHere) {
        this.profiles.touchProfileRow(profileLock.id);
      }
      // Success: the reservation converts to a real session (which now counts
      // toward the caps via the sessions map). Release the in-flight slot.
      releaseReservation();
      this.sessions.set(sessionId, session);
      this.emit("session.open", session);
      return { session, grant, ...(profileStatus !== undefined ? { profileStatus } : {}) };
    } catch (error) {
      // On ANY failure after the navigator open was attempted (timeout,
      // refusal, cancellation), best-effort close the navigator session so a
      // late-completing launch cannot register an orphan browser/proxy/ingress
      // session. The navigator cancels an in-flight open on close; a close for
      // a session that never registered answers unknown_session and is
      // absorbed here. Best-effort: the local rollback always happens.
      if (navigatorOpenAttempted) {
        // Forced cleanup of a failed open: never save a profile.
        void this.deps.navigator.closeSession(sessionId, { saveProfile: false }).catch(() => {});
      }
      releaseReservation();
      // Phase 1: release the profile lock (ownership-aware — this open's own
      // claim); a profile row created by THIS failed open holds no navigator
      // bytes, so roll it back entirely so it cannot consume quota as an
      // empty profile.
      if (profileLock !== null) {
        this.profiles.releaseProfileLock(profileLock.id, sessionId);
        if (profileLock.createdHere) this.profiles.deleteProfileRow(profileLock.id);
      }
      throw error;
    }
  }

  /**
   * Closes a session: the navigator context (cookies die with it) and, with
   * it, the ingress registration — the navigator revokes the session's READY
   * pool and active streams. Best-effort on the navigator call — the local
   * teardown always happens.
   *
   * Phase 1 persistent profile: `opts.saveProfile` (default FALSE — only the
   * agent's explicit browser.close passes true) tells the navigator to commit
   * a profile-bound session's staging dir back to its saved profile. Every
   * forced path (idle/grant expiry, policy cascade, Hub-session teardown,
   * shutdown) leaves it false, so the navigator wipes the staging dir
   * instead. When the navigator answers profileSaved, the registry row's
   * idle TTL refreshes from the save.
   *
   * Phase 1 recording: when the closed session recorded video, the
   * navigator's close answer carries the recording descriptor (metadata
   * only); it is returned to the caller and registered in the bounded
   * closed-recordings map so the admin artifact relay can policy-check it
   * after close. Returns false when the session is unknown.
   */
  async close(
    sessionId: string,
    reason: string,
    opts: { saveProfile?: boolean; signal?: AbortSignal } = {},
  ): Promise<false | { recording: MediaArtifactDescriptor | null; profileSaved: boolean }> {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    // HITP Phase 1 PR 3: the takeover cleanup runs SYNCHRONOUSLY before the
    // first await (the revocation coordinator closes sessions in parallel
    // with a timeout) — the live state, the deadline timers and the linked
    // operation are settled before the navigator close is awaited, so no
    // exit path can leave a live lease or a waiting operation behind. The
    // navigator context close below destroys the session anyway, so no
    // separate takeover-state call is needed (navigatorReleased). A grant
    // expiry expires the linked operation; every other close reason cancels
    // it (agent close, policy cascade, tunnel teardown, shutdown).
    if (session.takeover.status !== "none" || session.takeover.operationId !== null) {
      this.exitTakeover(session, reason === "grant_expired" ? "expired" : "cancelled", {
        navigatorReleased: true,
      });
    }
    this.sessions.delete(sessionId);
    // Round-4 finding 4: a TERMINATED session never saves, even on the
    // agent's explicit close — markTerminated already released the profile
    // lock (the saved copy is intact; the forced close never saves), so the
    // profile may have been reopened by a NEW session and a late save from
    // the dead session would race it.
    const saveProfile =
      opts.saveProfile === true && session.profileId !== undefined && session.status === "active";
    let recording: MediaArtifactDescriptor | null = null;
    let profileSaved = false;
    try {
      const result = await this.deps.navigator.closeSession(
        sessionId,
        saveProfile
          ? { saveProfile: true, signal: opts.signal }
          : { saveProfile: false, signal: opts.signal },
      );
      recording = result.recording ?? null;
      profileSaved = result.profileSaved === true;
    } catch (error) {
      this.log({
        ts: new Date().toISOString(),
        event: "session.close_navigator_failed",
        sessionId,
        error: error instanceof Error ? error.message : String(error),
      });
      // T16: the local teardown happened, but the navigator may still hold
      // the context (and its cookies) — tombstone the close so the reconcile
      // pass retries it instead of leaking it silently.
      this.revocations.recordFailedClose(sessionId, reason);
    } finally {
      // Phase 1: the profile lock is released ONLY after the navigator close
      // (and its profile commit) has finished — releasing it before the await
      // let a concurrent open of the same profile restore the saved tree
      // mid-commit (review fix 9). The finally covers the failure path too.
      // Ownership-aware (round-4 finding 4): a stale close of a dead session
      // cannot release a NEW session's lock on the same profile.
      if (session.profileId !== undefined) {
        this.profiles.releaseProfileLock(session.profileId, session.sessionId);
      }
    }
    // Round-4 finding 3: a profile revoked while this close was in flight
    // (secret/source/exclave cascade or explicit delete — the session was
    // already out of the sessions map, so the cascade could not force-close
    // it) must not report profileSaved:true. The navigator refuses the
    // commit authoritatively (its own tombstone); this override is the Hub's
    // defense in depth for the reported result, and it also keeps the close
    // from re-touching the deleted registry row.
    if (
      profileSaved &&
      session.profileId !== undefined &&
      this.profiles.isRevoked(session.profileId)
    ) {
      profileSaved = false;
      this.log({
        ts: new Date().toISOString(),
        event: "profile.save_refused_revoked",
        sessionId,
        profileId: session.profileId,
      });
    }
    // Phase 1: a saved profile's idle TTL refreshes from the save.
    if (profileSaved && session.profileId !== undefined) {
      this.profiles.touchProfileRow(session.profileId);
    }
    if (recording !== null) {
      this.registerClosedRecording(session, recording);
    }
    this.emit("session.close", session, {
      reason,
      ...(profileSaved ? { profileSaved: true } : {}),
      ...(recording !== null
        ? {
            recording: {
              artifactId: recording.artifactId,
              mimeType: recording.mimeType,
              byteLength: recording.byteLength,
              expiresAt: recording.expiresAt,
            },
          }
        : {}),
    });
    return { recording, profileSaved };
  }

  /** Max closed-recording entries kept for the admin relay (bounded). */
  private static readonly MAX_CLOSED_RECORDINGS = 8;

  /** Register a closed-session recording for the bounded post-close relay window. */
  private registerClosedRecording(
    session: BrowserSession,
    artifact: MediaArtifactDescriptor,
  ): void {
    while (this.closedRecordings.size >= BrowserService.MAX_CLOSED_RECORDINGS) {
      const oldest = this.closedRecordings.keys().next();
      if (oldest.done === true) break;
      const entry = this.closedRecordings.get(oldest.value);
      if (entry !== undefined) {
        clearTimeout(entry.timer);
        this.closedRecordings.delete(oldest.value);
      }
    }
    const expiresAt = artifact.expiresAt;
    const timer = setTimeout(
      () => {
        this.closedRecordings.delete(session.sessionId);
      },
      Math.max(1, expiresAt - Date.now()),
    );
    timer.unref?.();
    this.closedRecordings.set(session.sessionId, {
      sessionId: session.sessionId,
      exclaveId: session.exclaveId,
      hubSessionId: session.hubSessionId,
      artifact,
      expiresAt,
      timer,
    });
  }

  /**
   * Ownership check for the admin artifact relay: the artifactId must belong
   * to a known browser session — an ACTIVE session (any artifact it stored)
   * or a CLOSED session whose recording descriptor matches the artifactId.
   * Returns the session context, or null (the relay answers 404 — existence
   * does not leak).
   */
  lookupArtifactAccess(
    sessionId: string,
    artifactId: string,
  ): { exclaveId: string; hubSessionId: string } | null {
    const session = this.sessions.get(sessionId);
    if (session !== undefined) {
      // Only an ACTIVE session may be relayed — a closing/terminated entry in
      // the map must not authorize artifact fetches.
      if (session.status !== "active") return null;
      return { exclaveId: session.exclaveId, hubSessionId: session.hubSessionId };
    }
    const closed = this.closedRecordings.get(sessionId);
    if (closed === undefined || closed.artifact.artifactId !== artifactId) return null;
    if (closed.expiresAt <= Date.now()) return null;
    return { exclaveId: closed.exclaveId, hubSessionId: closed.hubSessionId };
  }

  /** Metadata-only relay access record (never bytes/content) for the audit trail. */
  recordArtifactRelay(
    sessionId: string,
    artifactId: string,
    detail: { status: number; range?: string; byteLength?: number },
  ): void {
    this.log({
      ts: new Date().toISOString(),
      event: "session.artifact_relay",
      sessionId,
      artifactId,
      ...detail,
    });
  }

  /**
   * Forced termination on browser-relevant policy or credential changes.
   * Closes every session in scope (ALL sessions when scope.exclaveId is
   * absent) and cancels in-flight opens in scope, so no browser session kept
   * running under stale policy or credentials after the change landed.
   * Fail-closed: close() always tears down the local registry entry; the
   * navigator close is best-effort, and a failed or timed-out navigator
   * close is tombstoned for the reconcile pass (T16). Returns the number of
   * sessions closed.
   *
   * T16: the in-scope sessions close IN PARALLEL, each wait bounded by the
   * revocation coordinator's Hub-side timeout — one slow navigator cannot
   * serialize or stall the sweep — and the closed-recording relay entries in
   * scope are dropped so no fetchable recording window outlives the
   * revocation.
   *
   * Phase 1 persistent profiles: the extended scope also drives the PROFILE
   * cascade, independent of the session scope — a secret edit/delete
   * (secretKey), an external source edit/delete (sourceId), an exclave
   * revoke/delete (exclaveId) or an explicit revokeAllProfiles revokes every
   * profile that used the affected material: active sessions bound to those
   * profiles are force-closed WITHOUT saving, the registry rows are deleted
   * and the navigator-side bytes are deleted best-effort.
   */
  async terminateForPolicyChange(scope: BrowserPolicyChangeScope, reason: string): Promise<number> {
    const inScope = (exclaveId: string): boolean =>
      scope.exclaveId === undefined || exclaveId === scope.exclaveId;
    // Cancel in-flight opens in scope first — an open that is mid-await when
    // the policy changes must not register a session under the stale policy.
    for (const [sessionId, inFlight] of [...this.inFlightOpens.entries()]) {
      if (inScope(inFlight.exclaveId)) {
        inFlight.cancelled = true;
        this.log({
          ts: new Date().toISOString(),
          event: "session.open_cancelled",
          sessionId,
          exclaveId: inFlight.exclaveId,
          hubSessionId: inFlight.hubSessionId,
          reason,
        });
      }
    }
    let closed = 0;
    // T16: parallel close with a Hub-side timeout — one slow or hung
    // navigator must not serialize or stall the revocation sweep. The local
    // teardown is synchronous inside close(); a timed-out navigator wait is
    // tombstoned by the coordinator for the reconcile pass.
    const inScopeIds = [...this.sessions.values()]
      .filter((session) => inScope(session.exclaveId))
      .map((session) => session.sessionId);
    closed += await this.revocations.closeParallel(inScopeIds, (sessionId) =>
      this.close(sessionId, reason).then((result) => result !== false),
    );
    // Phase 1 profile cascade (see the method doc above).
    if (
      scope.secretKey !== undefined ||
      scope.sourceId !== undefined ||
      scope.secretKeys !== undefined ||
      scope.exclaveId !== undefined ||
      scope.revokeAllProfiles === true
    ) {
      closed += await this.profiles.revokeProfilesForScope(scope, reason);
    }
    // T16: a revoked policy must not leave fetchable recording windows
    // behind — drop the closed-recording relay entries in scope (their TTL
    // timers are cleared with them).
    for (const [sessionId, entry] of [...this.closedRecordings.entries()]) {
      if (!inScope(entry.exclaveId)) continue;
      clearTimeout(entry.timer);
      this.closedRecordings.delete(sessionId);
    }
    return closed;
  }

  /**
   * T16 reconcile pass: retries the tombstoned navigator closes (bounded
   * attempts, never saving a profile — a retried close is always forced).
   * Wired into the health probe's healthy branch, so a navigator that comes
   * back after an outage gets its lingering contexts closed instead of
   * leaking cookies indefinitely; exposed for tests. A Hub restart needs no
   * reconcile — the boot GC (revokeStale + the profile startup GC in
   * start()) wipes what a previous process left behind.
   */
  async retryPendingCloses(): Promise<number> {
    if (this.revocations.pendingCloseCount === 0) return 0;
    return this.revocations.retryPending((sessionId) =>
      this.deps.navigator.closeSession(sessionId, { saveProfile: false }).then(
        () => true,
        () => false,
      ),
    );
  }

  // -------------------------------------------------------------------------
  // Phase 1 persistent profile ops — delegated to the BrowserProfileCoordinator
  // (profile-coordinator.ts), which owns the profile registry (ticket 8e4e5).
  // -------------------------------------------------------------------------

  /**
   * Phase 1 ops support: lists the calling exclave's saved profiles with
   * their idle-TTL deadlines and in-use flags. Empty when the registry is
   * not configured. Delegated to the BrowserProfileCoordinator.
   */
  listProfiles(exclaveId: string): Array<{
    name: string;
    lastUsedAt: number;
    expiresAt: number;
    inUse: boolean;
  }> {
    return this.profiles.listProfiles(exclaveId);
  }

  /**
   * Phase 1 ops support: deletes one of the calling exclave's profiles by
   * name. Throws not_found (unknown name — existence does not leak across
   * exclaves) or profile_in_use (bound to a registered active session).
   *
   * Round-5 finding 4: a profile locked by an IN-FLIGHT open (the open has
   * taken the profile lock but not yet registered a session) is CANCELLED —
   * the in-flight open is marked cancelled (its next checkpoint throws
   * session_terminated and its catch releases the reservation/lock cleanly),
   * a best-effort navigator close cancels the launch promptly, and the
   * profile row + bytes are deleted. A profile locked by a REGISTERED active
   * session still answers profile_in_use — 0.9.17: the error names the
   * owning sessionId (message + details.sessionId) when that session belongs
   * to the same (exclaveId, hubSessionId) caller, and stays opaque
   * otherwise. Delegated to the BrowserProfileCoordinator.
   */
  deleteProfile(exclaveId: string, hubSessionId: string, name: string): void {
    this.profiles.deleteProfile(exclaveId, hubSessionId, name);
  }

  /** Destroys every session bound to one Hub tunnel session (close/evict/shutdown). */
  async teardownHubSession(exclaveId: string, hubSessionId: string, reason: string): Promise<void> {
    // Cancel any in-flight opens for this hub session first — an open that
    // is mid-await when the hub session ends must not register an orphan.
    for (const [sessionId, inFlight] of [...this.inFlightOpens.entries()]) {
      if (inFlight.exclaveId === exclaveId && inFlight.hubSessionId === hubSessionId) {
        inFlight.cancelled = true;
        this.log({
          ts: new Date().toISOString(),
          event: "session.open_cancelled",
          sessionId,
          exclaveId,
          hubSessionId,
          reason,
        });
      }
    }
    for (const session of [...this.sessions.values()]) {
      if (session.exclaveId === exclaveId && session.hubSessionId === hubSessionId) {
        await this.close(session.sessionId, reason);
      }
    }
  }

  /**
   * Marks every session terminated after a navigator health failure: the navigator
   * (and with it every BrowserContext, cookie and ingress pool) may be gone, so
   * the Hub fails closed — refuses further ops on those sessions until they are
   * closed and reopened.
   */
  private markAllTerminated(reason: string): void {
    for (const session of [...this.sessions.values()]) {
      this.markTerminated(session.sessionId, reason);
    }
  }

  /**
   * Marks ONE session terminated (navigator loss discovered by an op, not only
   * by the health timer): best-effort closes the navigator context (so cookies
   * do not outlive termination when the navigator is still alive — the close
   * also revokes the ingress pool), and refuses further ops until the session
   * is closed and reopened. Idempotent.
   */
  markTerminated(sessionId: string, reason: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session || session.status === "terminated") return false;
    session.status = "terminated";
    // HITP Phase 1 PR 3: a navigator loss fails the linked takeover
    // operation (navigator_unavailable) and clears the live lease state
    // synchronously, before the best-effort navigator close below. The
    // navigator context close destroys the session anyway, so no separate
    // takeover-state call is needed (navigatorReleased).
    if (session.takeover.status !== "none" || session.takeover.operationId !== null) {
      this.exitTakeover(session, "failed", {
        errorMessage: "Navigator became unavailable; the takeover failed.",
        navigatorReleased: true,
      });
    }
    // Best-effort navigator close: when the navigator is still reachable
    // (e.g. a single op discovered the loss before the health timer), close
    // the context so cookies do not outlive the termination. When the
    // navigator is already gone, this is a no-op. Forced termination: never
    // save a profile.
    void this.deps.navigator.closeSession(sessionId, { saveProfile: false }).catch(() => {});
    // Round-4 finding 4: release the profile lock so the saved profile can be
    // reopened immediately — the forced close never saves, so the saved copy
    // is intact. Ownership-aware: this session's later explicit close cannot
    // release a NEW session's lock on the same profile (and a terminated
    // session never saves — see close()).
    if (session.profileId !== undefined) {
      this.profiles.releaseProfileLock(session.profileId, sessionId);
    }
    this.emit("session.terminated", session, { reason });
    return true;
  }

  private async checkNavigatorHealth(): Promise<void> {
    try {
      // F06: health() only RESOLVES when the navigator answered a
      // DTO-valid /health body with ok === true (a malformed or ok=false
      // answer throws) — resolving here therefore means genuinely healthy.
      await this.deps.navigator.health();
      this.navigatorHealthy = true;
      // T16: a navigator that answers again reconciles the tombstoned closes
      // (bounded attempts inside retryPendingCloses). Best-effort: a reconcile
      // failure must never flip the health state this probe just established.
      await this.retryPendingCloses().catch(() => {});
    } catch {
      if (!this.navigatorHealthy) return;
      this.navigatorHealthy = false;
      this.log({ ts: new Date().toISOString(), event: "navigator.unhealthy" });
      this.markAllTerminated("navigator unhealthy");
    }
  }

  // -------------------------------------------------------------------------
  // HITP Phase 1 PR 3: the takeover state machine
  // -------------------------------------------------------------------------
  //
  // `BrowserSession.takeover` is the single authority for `none | requested |
  // active`; the linked operations row keeps the generic lifecycle only. Every
  // deadline is clamped to `session.grantExpiresAt` (never extended). The
  // public methods are the seams the ops handler (browser.request_takeover)
  // and the PR 4 operator REST/WS layer call; the exit paths (close,
  // markTerminated, the deadline timer, the operations.cancel hook) all run
  // through exitTakeover below.

  /**
   * The agent-facing takeover request (browser.request_takeover). SYNCHRONOUS
   * by construction — no await between the state check, the operation creation
   * and the state mutation — so two concurrent request frames are serialized
   * by the event loop and at most one operations row exists per session.
   *
   * Duplicate semantics (the primary idempotency layer is this in-memory
   * check; the optional caller idempotencyKey is the secondary layer, passed
   * to createOperation with the canonical request hash):
   * - requested/active with an attached operation → the SAME operation is
   *   returned (no second row);
   * - active WITHOUT an attached operation (operator-initiated takeover) → a
   *   new waiting_human operation is ATTACHED to the existing lease (no new
   *   lease is minted) and expires at activeMaxExpiresAt;
   * - none → a fresh waiting_human operation is created with
   *   expires_at = min(now + requestTtl, grantExpiresAt). There is
   *   deliberately NO permanent session-scoped idempotency key: after a
   *   previous takeover ends, a fresh request mints a fresh operation (a
   *   caller-supplied key still dedupes through the operations plane's own
   *   matrix).
   */
  requestTakeover(
    session: BrowserSession,
    opts: { reason?: string; idempotencyKey?: string | null } = {},
  ): BrowserTakeoverRequestResult {
    const operations = this.deps.operations;
    if (operations === undefined) {
      throw new BrowserServiceError(
        "server_error",
        "The operations plane is not wired; takeover requests are unavailable.",
      );
    }
    const now = Date.now();
    if (session.grantExpiresAt <= now) {
      throw new BrowserServiceError(
        "session_terminated",
        BROWSER_ERROR_MESSAGES.session_terminated,
      );
    }
    const t = session.takeover;
    const reason = opts.reason ?? null;
    const idempotencyKey = opts.idempotencyKey ?? null;

    // Duplicate while a takeover with an attached operation exists: return
    // the SAME operation (idempotent).
    if (t.status !== "none" && t.operationId !== null) {
      const deadlineMs = t.status === "active" ? t.activeMaxExpiresAt : t.requestExpiresAt;
      return {
        operationId: t.operationId,
        status: "waiting_human",
        expiresAt: new Date(deadlineMs ?? now).toISOString(),
        sessionId: session.sessionId,
      };
    }

    if (t.status === "active") {
      // Operator-initiated takeover (no linked operation yet): attach a new
      // waiting_human operation to the EXISTING active lease — no new leaseId,
      // claimedBy, claimedAt or activeMaxExpiresAt is minted. The operation
      // follows the active lease's lifecycle and expires at activeMaxExpiresAt
      // (already clamped to grantExpiresAt).
      const expiresAtMs =
        t.activeMaxExpiresAt ??
        Math.min(now + BROWSER_TAKEOVER_LIMITS.requestTtlMs, session.grantExpiresAt);
      const outcome = this.createTakeoverOperation(
        session,
        reason,
        idempotencyKey,
        expiresAtMs,
        operations,
      );
      if (!outcome.created) {
        // Idempotent replay of a row that outlives the in-memory state: answer
        // it without re-attaching (see createTakeoverOperation).
        return this.takeoverReplayAnswer(session, outcome);
      }
      t.operationId = outcome.operation.id;
      this.emitTakeover(session, "operation_attached", {
        operationId: outcome.operation.id,
        ...(reason !== null ? { reason } : {}),
      });
      return {
        operationId: outcome.operation.id,
        status: "waiting_human",
        expiresAt: new Date(expiresAtMs).toISOString(),
        sessionId: session.sessionId,
      };
    }

    // none → requested: create the waiting_human operation and arm the
    // request-TTL deadline, all in this synchronous turn.
    const requestExpiresAt = Math.min(
      now + BROWSER_TAKEOVER_LIMITS.requestTtlMs,
      session.grantExpiresAt,
    );
    const outcome = this.createTakeoverOperation(
      session,
      reason,
      idempotencyKey,
      requestExpiresAt,
      operations,
    );
    if (!outcome.created) {
      return this.takeoverReplayAnswer(session, outcome);
    }
    t.status = "requested";
    t.operationId = outcome.operation.id;
    t.reason = reason;
    t.requestedAt = now;
    t.requestExpiresAt = requestExpiresAt;
    this.armTakeoverTimer(session);
    this.emitTakeover(session, "requested", {
      operationId: outcome.operation.id,
      ...(reason !== null ? { reason } : {}),
      requestExpiresAt,
    });
    return {
      operationId: outcome.operation.id,
      status: "waiting_human",
      expiresAt: new Date(requestExpiresAt).toISOString(),
      sessionId: session.sessionId,
    };
  }

  /**
   * The operator claim (PR 4 REST layer passes the authenticated operator
   * identity). FAIL-CLOSED order: mint the lease id, call the navigator
   * takeover-state {active:true} FIRST (recording suppression must be active
   * before the Hub flips its own state), then RE-CHECK after the await that
   * the session is still the registered, active, unexpired one — on failure
   * the lease is rolled back and nothing stays active. A second concurrent
   * claim answers takeover_already_claimed (the synchronous claimInFlight
   * guard fires before any await).
   */
  async claimTakeover(sessionId: string, operator: string): Promise<BrowserTakeoverClaimResult> {
    const session = this.sessions.get(sessionId);
    if (session === undefined) {
      throw new BrowserServiceError("session_not_found", BROWSER_ERROR_MESSAGES.session_not_found);
    }
    if (session.status !== "active" || session.grantExpiresAt <= Date.now()) {
      throw new BrowserServiceError(
        "session_terminated",
        BROWSER_ERROR_MESSAGES.session_terminated,
      );
    }
    const t = session.takeover;
    if (t.status === "active" || t.claimInFlight) {
      throw new BrowserServiceError(
        "takeover_already_claimed",
        BROWSER_ERROR_MESSAGES.takeover_already_claimed,
      );
    }
    // Synchronous guard before the first await: a second concurrent claim
    // sees claimInFlight and conflicts instead of minting a second lease.
    t.claimInFlight = true;
    const leaseId = `lse_${randomBytes(16).toString("hex")}`;
    try {
      await this.deps.navigator.setTakeoverState(sessionId, { active: true });
    } catch (error) {
      // Fail closed: the navigator refused — no lease, nothing active.
      t.claimInFlight = false;
      throw asBrowserServiceError(error);
    }
    // Re-check after the await: the session must still be the registered,
    // active, unexpired one — a close, termination or grant expiry during the
    // navigator call wins and nothing is resurrected. A takeover-state reset
    // during the await (the request TTL expired, the cancel hook ran) does NOT
    // abort the claim: the operator explicitly claimed, so it completes as an
    // operator-initiated active takeover with whatever operation is attached
    // now (possibly none) — the Phase 1 none → active allowance. claimInFlight
    // stays set across the whole await and is cleared ONLY by this method (on
    // its error, abort and completion paths) — exitTakeover never clears it,
    // so a second concurrent claim keeps conflicting even across an exit-path
    // reset: never two live leases.
    const stillCurrent =
      this.sessions.get(sessionId) === session &&
      session.status === "active" &&
      session.grantExpiresAt > Date.now();
    if (!stillCurrent) {
      t.claimInFlight = false;
      // Roll back the navigator side best-effort (an unknown_session answer
      // for an already-closed session is absorbed).
      void this.deps.navigator.setTakeoverState(sessionId, { active: false }).catch(() => {});
      throw new BrowserServiceError(
        "session_terminated",
        BROWSER_ERROR_MESSAGES.session_terminated,
      );
    }
    // Defense in depth: a live active lease appeared during the await. With
    // claimInFlight owned solely by this method no second claim can have
    // started, so this is unreachable in practice — but a live lease is never
    // overwritten if it ever happens. The navigator side is left alone: the
    // live lease owns it now. (Re-read through the session reference: the
    // pre-await guard narrowed `t.status`, but the await can change it.)
    if (session.takeover.status === "active") {
      t.claimInFlight = false;
      throw new BrowserServiceError(
        "takeover_already_claimed",
        BROWSER_ERROR_MESSAGES.takeover_already_claimed,
      );
    }
    const claimedAt = Date.now();
    const activeMaxExpiresAt = Math.min(
      claimedAt + BROWSER_TAKEOVER_LIMITS.activeMaxMs,
      session.grantExpiresAt,
    );
    const hadRequest = t.status === "requested";
    t.status = "active";
    t.leaseId = leaseId;
    t.claimedBy = operator;
    t.claimedAt = claimedAt;
    t.lastInputAt = claimedAt;
    t.activeMaxExpiresAt = activeMaxExpiresAt;
    t.disconnectGraceUntil = null;
    t.claimInFlight = false;
    this.armTakeoverTimer(session);
    // Extend the attached operation's expiry to cover the active window —
    // including an operation attached DURING the navigator await (the state
    // re-read above sees it). The extension is atomic and non-reviving: an
    // already-expired row is never resurrected.
    const operationId = t.operationId;
    if (operationId !== null && this.deps.operations !== undefined) {
      extendOperationExpiry(this.deps.operations, operationId, activeMaxExpiresAt);
    }
    this.emitTakeover(session, hadRequest ? "claimed" : "claimed_operator_initiated", {
      ...(operationId !== null ? { operationId } : {}),
      leaseId,
      claimedBy: operator,
      activeMaxExpiresAt,
    });
    return { leaseId, status: "active", operationId, activeMaxExpiresAt, claimedBy: operator };
  }

  /**
   * The operator release (PR 4 REST layer passes the authenticated operator
   * identity and the lease id). The navigator takeover-state {active:false}
   * (stuck-input release) is attempted first, BEST-EFFORT: the local release
   * must complete even when the navigator is unreachable — keeping the agent
   * locked out would wedge the session, so the local control release always
   * wins (fail-closed locally). After the await the lease is re-validated (a
   * timeout or close during the call already ended the takeover) and the
   * attached operation is RE-READ — an agent request may have attached one to
   * this lease during the navigator call. The linked operation transitions
   * waiting_human → ready via decideOperation (60 s claim window); an
   * already-terminal row still releases control.
   */
  async releaseTakeover(
    leaseId: string,
    operator: string,
  ): Promise<{ released: true; operationId: string | null }> {
    const session = this.findSessionByLease(leaseId);
    if (session === undefined) {
      throw new BrowserServiceError(
        "takeover_not_active",
        BROWSER_ERROR_MESSAGES.takeover_not_active,
      );
    }
    // Captured before the await for the early-return answer below (another
    // exit path already transitioned the row this lease carried).
    const operationId = session.takeover.operationId;
    const claimedBy = session.takeover.claimedBy;
    try {
      await this.deps.navigator.setTakeoverState(session.sessionId, { active: false });
    } catch (error) {
      this.log({
        ts: new Date().toISOString(),
        event: "session.takeover_navigator_release_failed",
        sessionId: session.sessionId,
        leaseId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
    // Re-check after the await: the lease must still be the live active one.
    if (
      this.sessions.get(session.sessionId) !== session ||
      session.takeover.status !== "active" ||
      session.takeover.leaseId !== leaseId
    ) {
      // Another exit path already ended the takeover; nothing left to release.
      return { released: true, operationId };
    }
    // Re-read the attached operation AFTER the await: an agent request may
    // have attached one to this lease while the navigator call was in flight
    // (an operator-initiated active takeover carries none) — that row is what
    // this release transitions to ready, so the answer must name it.
    const currentOperationId = session.takeover.operationId;
    this.exitTakeover(session, "released", {
      actor: operator || claimedBy || "operator",
      navigatorReleased: true,
    });
    return { released: true, operationId: currentOperationId };
  }

  /**
   * PR 4 operator-input relay seam: marks operator input on the active lease
   * (the idle-timeout baseline) and re-arms the deadline timer. Answers false
   * when the lease is not the live active one.
   */
  recordTakeoverInput(sessionId: string, leaseId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (session === undefined) return false;
    const t = session.takeover;
    if (t.status !== "active" || t.leaseId !== leaseId) return false;
    t.lastInputAt = Date.now();
    this.touch(session);
    this.armTakeoverTimer(session);
    return true;
  }

  /**
   * PR 4 controller-disconnect seam: starts the disconnect grace (clamped by
   * the active max and the grant). The lease expires when the grace elapses
   * unless the same operator resumes it.
   */
  startTakeoverDisconnectGrace(leaseId: string): boolean {
    const session = this.findSessionByLease(leaseId);
    if (session === undefined) return false;
    const t = session.takeover;
    const now = Date.now();
    t.disconnectGraceUntil = Math.min(
      now + BROWSER_TAKEOVER_LIMITS.disconnectGraceMs,
      t.activeMaxExpiresAt ?? now + BROWSER_TAKEOVER_LIMITS.disconnectGraceMs,
      session.grantExpiresAt,
    );
    this.armTakeoverTimer(session);
    this.emitTakeover(session, "disconnect_grace_started", { leaseId });
    return true;
  }

  /** PR 4 controller-reconnect seam: the same operator resumed the lease. */
  resumeTakeoverDisconnect(leaseId: string): boolean {
    const session = this.findSessionByLease(leaseId);
    if (session === undefined) return false;
    session.takeover.disconnectGraceUntil = null;
    this.armTakeoverTimer(session);
    this.emitTakeover(session, "disconnect_grace_resumed", { leaseId });
    return true;
  }

  /**
   * The operations.cancel hook (wired by the composition root): the wire
   * cancel already transitioned the row to `cancelled`; this clears the live
   * takeover state, timers and the navigator side WITHOUT re-transitioning
   * the row (no recursion into the operations plane).
   */
  releaseTakeoverForCancelledOperation(operationId: string): void {
    for (const session of this.sessions.values()) {
      if (session.takeover.operationId === operationId && session.takeover.status !== "none") {
        this.exitTakeover(session, "cancelled", { skipOperationTransition: true });
        return;
      }
    }
  }

  /** Introspection seam (PR 4 routes/tests): the live takeover state. */
  getTakeover(sessionId: string): BrowserTakeoverState | null {
    return this.sessions.get(sessionId)?.takeover ?? null;
  }

  /**
   * HITP Phase 1 PR 4: the number of sessions with an ACTIVE operator
   * takeover — the count the admin snapshot carries (wired by the
   * composition root through the hub's generic source port).
   */
  activeTakeoverCount(): number {
    let count = 0;
    for (const session of this.sessions.values()) {
      if (session.takeover.status === "active") count += 1;
    }
    return count;
  }

  /**
   * HITP Phase 1 PR 4: the safe admin projection of every live browser
   * session for `GET /api/browser/sessions`. Metadata ONLY — the raw
   * BrowserSession (grant material, hub session binding, timers) never
   * leaves the service:
   * - `urlHost` is the hostname of the last completed navigation
   *   (session.currentHost is recorded through ops.ts urlHost(), which
   *   returns parsed.hostname only) — never a full URL, query, fragment,
   *   token or cookie;
   * - the takeover projection carries status/operationId/reason/claimedBy
   *   and the current state's ISO deadline — never lease ids, input,
   *   pixels or coordinates (the viewerCount is added by the route layer
   *   from the live relay's accessor).
   */
  listAdminProjections(): BrowserSessionAdminProjection[] {
    const projections: BrowserSessionAdminProjection[] = [];
    for (const session of this.sessions.values()) {
      if (session.status !== "active") continue;
      projections.push({
        sessionId: session.sessionId,
        exclaveId: session.exclaveId,
        status: session.status,
        urlHost: session.currentHost,
        createdAt: new Date(session.createdAt).toISOString(),
        grantExpiresAt: new Date(session.grantExpiresAt).toISOString(),
        takeover: this.takeoverProjection(session),
      });
    }
    return projections;
  }

  /**
   * The compact takeover projection shared by the sessions list, the claim/
   * release answers and the admin event broadcast. `expiresAt` is the ISO
   * deadline of the CURRENT state (request TTL while requested; the
   * disconnect grace while it runs, else the active max while active; null
   * when no deadline applies).
   */
  takeoverProjection(session: BrowserSession): BrowserTakeoverAdminProjection {
    const t = session.takeover;
    let expiresAtMs: number | null = null;
    if (t.status === "requested") {
      expiresAtMs = t.requestExpiresAt;
    } else if (t.status === "active") {
      expiresAtMs = t.disconnectGraceUntil ?? t.activeMaxExpiresAt;
    }
    return {
      status: t.status,
      operationId: t.operationId,
      reason: t.reason,
      claimedBy: t.claimedBy,
      expiresAt: expiresAtMs === null ? null : new Date(expiresAtMs).toISOString(),
    };
  }

  /**
   * The takeover projection of one session by id (the live relay and the
   * composition-root admin-event hook hold session ids, not session
   * objects). Null when the session is unknown.
   */
  takeoverProjectionFor(sessionId: string): BrowserTakeoverAdminProjection | null {
    const session = this.sessions.get(sessionId);
    return session === undefined ? null : this.takeoverProjection(session);
  }

  /** Creates the linked browser.takeover operation (generic lifecycle only). */
  private createTakeoverOperation(
    session: BrowserSession,
    reason: string | null,
    idempotencyKey: string | null,
    expiresAtMs: number,
    operations: OperationsServiceDeps,
  ): CreateOperationOutcome {
    const now = Date.now();
    const outcome = createOperation(operations, {
      exclaveId: session.exclaveId,
      sessionId: session.hubSessionId,
      kind: "browser.takeover",
      requiresApproval: false,
      ...(idempotencyKey !== null ? { idempotencyKey } : {}),
      requestPayload: {
        sessionId: session.sessionId,
        ...(reason !== null ? { reason } : {}),
      },
      summary: `Operator takeover requested for browser session ${session.sessionId}`.slice(
        0,
        OPERATION_LIMITS.maxSummaryLength,
      ),
      details: {
        sessionId: session.sessionId,
        ...(reason !== null ? { reason } : {}),
      },
      initialStatus: "waiting_human",
      waitTtlMs: Math.max(1, expiresAtMs - now),
    });
    if (!outcome.created) {
      // Idempotent replay through the operations plane's own matrix. A row
      // still waiting_human is answered as-is; any other active status (ready
      // — the operator already released) is a conflict, never re-attached to
      // a fresh takeover. Terminal rows already threw inside createOperation.
      if (outcome.operation.status !== "waiting_human") {
        throw new OperationsError(
          "operation_conflict",
          "The takeover operation already left the waiting state; wait for it with wait_for_operation.",
          { operationId: outcome.operation.id, status: outcome.operation.status },
        );
      }
      return outcome;
    }
    // createOperation clamps waitTtlMs into [30 s, 30 min]; when the grant
    // bound sits below that floor the row's expires_at would overshoot the
    // takeover deadline — clamp it back down through the same atomic,
    // non-reviving extension so the row never outlives the session grant.
    const rowExpiryMs =
      outcome.operation.expires_at === null ? null : Date.parse(outcome.operation.expires_at);
    if (rowExpiryMs !== null && rowExpiryMs > expiresAtMs) {
      extendOperationExpiry(operations, outcome.operation.id, expiresAtMs);
    }
    // The adapter emits operation.created itself, AFTER the creation
    // transaction committed.
    emitOperationCreated(operations, outcome.operation);
    return outcome;
  }

  /** The uniform answer for an idempotent replay of a still-waiting row. */
  private takeoverReplayAnswer(
    session: BrowserSession,
    outcome: CreateOperationOutcome,
  ): BrowserTakeoverRequestResult {
    return {
      operationId: outcome.operation.id,
      status: "waiting_human",
      expiresAt: outcome.operation.expires_at ?? new Date(session.grantExpiresAt).toISOString(),
      sessionId: session.sessionId,
    };
  }

  /** The session holding one active lease, when any. */
  private findSessionByLease(leaseId: string): BrowserSession | undefined {
    for (const session of this.sessions.values()) {
      if (session.takeover.status === "active" && session.takeover.leaseId === leaseId) {
        return session;
      }
    }
    return undefined;
  }

  /**
   * Arms the single per-session deadline timer at the EARLIEST pending
   * deadline (the grant bound always participates; the request TTL while
   * requested; the disconnect grace, active max and idle deadline while
   * active). One timer per session keeps the timer count bounded; the callback
   * re-evaluates every deadline and re-arms.
   */
  private armTakeoverTimer(session: BrowserSession): void {
    const t = session.takeover;
    if (t.timer !== null) {
      clearTimeout(t.timer);
      t.timer = null;
    }
    if (t.status === "none") return;
    const now = Date.now();
    const deadlines: number[] = [session.grantExpiresAt];
    if (t.status === "requested" && t.requestExpiresAt !== null) {
      deadlines.push(t.requestExpiresAt);
    }
    if (t.status === "active") {
      if (t.disconnectGraceUntil !== null) deadlines.push(t.disconnectGraceUntil);
      if (t.activeMaxExpiresAt !== null) deadlines.push(t.activeMaxExpiresAt);
      if (t.lastInputAt !== null) {
        deadlines.push(t.lastInputAt + BROWSER_TAKEOVER_LIMITS.activeIdleMs);
      }
    }
    const next = Math.min(...deadlines);
    const timer = setTimeout(
      () => {
        t.timer = null;
        this.onTakeoverTimer(session);
      },
      Math.max(1, next - now),
    );
    timer.unref?.();
    t.timer = timer;
  }

  /** The deadline-timer callback: enforces every takeover deadline. */
  private onTakeoverTimer(session: BrowserSession): void {
    // Defensive: a session removed without takeover cleanup never fires.
    if (this.sessions.get(session.sessionId) !== session) return;
    const t = session.takeover;
    if (t.status === "none") return;
    const now = Date.now();
    // The grant bound is always enforced — it closes the session, whose close
    // runs the takeover cleanup with the expired transition.
    if (session.grantExpiresAt <= now) {
      void this.close(session.sessionId, "grant_expired").catch(() => {});
      return;
    }
    if (t.status === "requested" && t.requestExpiresAt !== null && now >= t.requestExpiresAt) {
      this.exitTakeover(session, "expired");
      return;
    }
    if (t.status === "active") {
      if (t.disconnectGraceUntil !== null && now >= t.disconnectGraceUntil) {
        this.exitTakeover(session, "expired");
        return;
      }
      if (t.activeMaxExpiresAt !== null && now >= t.activeMaxExpiresAt) {
        this.exitTakeover(session, "expired");
        return;
      }
      if (t.lastInputAt !== null && now - t.lastInputAt >= BROWSER_TAKEOVER_LIMITS.activeIdleMs) {
        this.exitTakeover(session, "expired");
        return;
      }
    }
    this.armTakeoverTimer(session);
  }

  /**
   * The single exit path every takeover ending runs through: clears the live
   * state and the deadline timer SYNCHRONOUSLY, releases the navigator side
   * best-effort (unless the caller already did or the context is being
   * destroyed anyway), transitions the linked operation per the exit reason
   * and emits metadata-only lifecycle log. Idempotent — a second call on an
   * already-cleared state is a no-op.
   *
   * Operation transitions: released → ready (decideOperation approve, 60 s
   * claim window); expired → expired (force, waking waiters); cancelled →
   * cancelled (scoped cancel); failed → failed (navigator unavailable).
   */
  private exitTakeover(
    session: BrowserSession,
    transition: "released" | "expired" | "cancelled" | "failed",
    opts: {
      actor?: string;
      errorMessage?: string;
      skipOperationTransition?: boolean;
      navigatorReleased?: boolean;
    } = {},
  ): void {
    const t = session.takeover;
    if (t.status === "none" && t.operationId === null) return;
    const operationId = t.operationId;
    const leaseId = t.leaseId;
    const claimedBy = t.claimedBy;
    const wasActive = t.status === "active";
    // Clear the live state and the timer synchronously, before any await —
    // IN PLACE, so a claim holding this state object across its navigator
    // await sees the reset operationId/leaseId. Per the claim's design that
    // reset does not abort it: the operator explicitly claimed, so the claim
    // completes as an operator-initiated active takeover (or aborts honestly
    // when the session itself became invalid) — never two live leases.
    // claimInFlight is deliberately NOT cleared here: it is owned solely by
    // claimTakeover, which clears it on its own error, abort and completion
    // paths. That ownership is what keeps a second concurrent claim
    // conflicting (takeover_already_claimed) while the first claim is still
    // awaiting the navigator, even across an exit-path reset.
    if (t.timer !== null) {
      clearTimeout(t.timer);
    }
    t.status = "none";
    t.operationId = null;
    t.reason = null;
    t.requestedAt = null;
    t.requestExpiresAt = null;
    t.leaseId = null;
    t.claimedBy = null;
    t.claimedAt = null;
    t.lastInputAt = null;
    t.activeMaxExpiresAt = null;
    t.disconnectGraceUntil = null;
    t.controllerSocketId = null;
    t.timer = null;
    // Best-effort navigator release for the paths that keep the session (and
    // its navigator context) alive — timeouts, the cancel hook. Close and
    // termination paths destroy the context anyway (navigatorReleased).
    if (wasActive && opts.navigatorReleased !== true) {
      void this.deps.navigator
        .setTakeoverState(session.sessionId, { active: false })
        .catch((error: unknown) => {
          this.log({
            ts: new Date().toISOString(),
            event: "session.takeover_navigator_release_failed",
            sessionId: session.sessionId,
            ...(leaseId !== null ? { leaseId } : {}),
            error: error instanceof Error ? error.message : String(error),
          });
        });
    }
    // The linked operation transition (skipped when the wire cancel already
    // transitioned the row, or when the operations plane is not wired).
    const operations = this.deps.operations;
    if (operationId !== null && operations !== undefined && opts.skipOperationTransition !== true) {
      try {
        switch (transition) {
          case "released":
            // waiting_human → ready with the 60 s claim window; an
            // already-terminal row still releases control (the throw is
            // absorbed and logged).
            decideOperation(operations, {
              operationId,
              decision: "approve",
              actor: opts.actor ?? claimedBy ?? "operator",
              note: null,
            });
            break;
          case "expired":
            expireOperationNow(operations, operationId);
            break;
          case "cancelled":
            handleOperationsCancel(operations, session.exclaveId, operationId);
            break;
          case "failed":
            failOperation(
              operations,
              operationId,
              OPERATION_STAMPED_ERROR_CODES.failed,
              opts.errorMessage ?? "The takeover failed.",
            );
            break;
        }
      } catch (error) {
        // The row already left the transitionable state (expired, terminal,
        // raced) — the live state is cleared regardless; log metadata only.
        this.log({
          ts: new Date().toISOString(),
          event: "session.takeover_operation_transition_failed",
          sessionId: session.sessionId,
          operationId,
          transition,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    // The session stays usable after a takeover ends (except the close paths,
    // which delete it right after) — restart its idle countdown.
    this.touch(session);
    this.emitTakeover(session, transition, {
      ...(operationId !== null ? { operationId } : {}),
      ...(leaseId !== null ? { leaseId } : {}),
      ...(claimedBy !== null ? { claimedBy } : {}),
    });
  }

  /**
   * Metadata-only takeover lifecycle log: sessionId, operationId, leaseId,
   * operator, transition, reason and timestamps — NEVER input, pixels,
   * coordinates, typed text, tickets or secrets.
   */
  private emitTakeover(
    session: BrowserSession,
    transition: string,
    detail: Record<string, unknown>,
  ): void {
    this.emit("session.takeover", session, { transition, ...detail });
  }

  private sweepIdle(): void {
    const now = Date.now();
    const idleMs = this.deps.config.browserSessionIdleMs;
    for (const session of [...this.sessions.values()]) {
      // grantExpiresAt is the session lifetime bound — an expired grant
      // terminates the session regardless of activity (and the close runs
      // the takeover cleanup with the expired transition).
      if (session.grantExpiresAt <= now) {
        void this.close(session.sessionId, "grant_expired");
        continue;
      }
      // HITP Phase 1 PR 3: idle-eviction PAUSES while a takeover holds the
      // session — the takeover's own deadlines (request TTL, active idle,
      // active max, disconnect grace) govern it instead. The grant bound
      // above is still enforced and never extended.
      if (session.takeover.status !== "none") continue;
      if (now - session.lastActivity > idleMs) {
        void this.close(session.sessionId, "idle timeout");
      }
    }
    // Phase 1: persistent-profile idle TTL sweep (expired, not in use).
    this.profiles.sweepExpiredProfiles(now);
  }

  // -------------------------------------------------------------------------
  // Lifecycle log
  // -------------------------------------------------------------------------

  private emit(event: string, session: BrowserSession, detail?: Record<string, unknown>): void {
    // Redacted by construction: no URLs with credentials, no page content,
    // no secret or cookie values, no grant tokens ever reach this log.
    this.log({
      ts: new Date().toISOString(),
      event,
      sessionId: session.sessionId,
      exclaveId: session.exclaveId,
      hubSessionId: session.hubSessionId,
      host: session.currentHost,
      ...detail,
    });
    this.deps.onLifecycle?.(event, session, detail);
  }

  /** Records a navigation host on the session (called by the ops layer). */
  recordNavigation(session: BrowserSession, host: string): void {
    this.touch(session, host);
    this.emit("session.navigate", session, { host });
  }

  /**
   * Whether a session is still the registered ACTIVE session (still in the
   * sessions map with status "active"). Used by the fill_secret op after the
   * navigator fill await (round-5 finding 2): a cascade that ran in the
   * await window force-closed the session, and a late recordFillSecret must
   * not insert a secret link for a revoked key or report false success.
   */
  isSessionActive(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    return session !== undefined && session.status === "active";
  }

  /** Whether a profile id has been revoked (round-5 finding 2). */
  isProfileRevoked(profileId: string): boolean {
    return this.profiles.isRevoked(profileId);
  }

  /**
   * Records a successful secret fill. Round-5 findings 2+7: FAIL-CLOSED —
   * the caller MUST have re-checked isSessionActive/isProfileRevoked after
   * the navigator fill await and before calling this. Returns a result
   * instead of throwing so the ops layer can map it to a structured error:
   * - { ok: true } — the fill was recorded (link inserted or no profile);
   * - { ok: false, code: "session_terminated" } — the session was terminated
   *   or the profile revoked in the fill-await window (finding 2): no link
   *   is recorded, no success reported;
   * - { ok: false, code: "profile_io" } — the secret-link insert failed
   *   (finding 7): the profile is revoked/deleted so no untracked profile
   *   can outlive secret revocation, and the fill is NOT reported as success.
   */
  recordFillSecret(
    session: BrowserSession,
    secretKey: string,
    filled: string[],
  ): { ok: true } | { ok: false; code: "session_terminated" | "profile_io" } {
    // Round-5 finding 2: re-check that the session is still the registered
    // active session and the profile is not revoked — a cascade that ran
    // during the navigator fill await must not leave a stale link behind.
    if (!this.isSessionActive(session.sessionId)) {
      this.log({
        ts: new Date().toISOString(),
        event: "profile.fill_refused_terminated",
        sessionId: session.sessionId,
        ...(session.profileId !== undefined ? { profileId: session.profileId } : {}),
      });
      return { ok: false, code: "session_terminated" };
    }
    if (session.profileId !== undefined && this.profiles.isRevoked(session.profileId)) {
      this.log({
        ts: new Date().toISOString(),
        event: "profile.fill_refused_revoked",
        sessionId: session.sessionId,
        profileId: session.profileId,
      });
      return { ok: false, code: "session_terminated" };
    }
    this.touch(session);
    // The secret KEY is not a value; filled lists field names only.
    this.emit("session.fill_secret", session, { secretKey, filled });
    // Phase 1 persistent profiles: remember which secret KEYS this profile
    // has filled from (key names only, never values) so a later credential
    // change (secret edit/delete, external unbind, source delete) can revoke
    // exactly the profiles that used the affected material.
    const db = this.deps.db;
    if (db && session.profileId !== undefined && filled.length > 0) {
      try {
        linkProfileSecret(db, session.profileId, secretKey);
      } catch (err) {
        // Round-5 finding 7: a failed link insert must NOT be swallowed —
        // the profile would be untracked and a later cascade would miss it.
        // Fail closed: revoke/delete the profile (row + navigator bytes) so
        // no untracked profile can outlive secret revocation, and report the
        // failure instead of success.
        this.log({
          ts: new Date().toISOString(),
          event: "profile.secret_link_failed",
          profileId: session.profileId,
          error: err instanceof Error ? err.message : String(err),
        });
        // Revoke the profile: mark revoked, delete the row, best-effort
        // delete navigator bytes. The session is force-closed no-save.
        this.profiles.deleteProfileRow(session.profileId);
        void this.close(session.sessionId, "secret link failed", { saveProfile: false }).catch(
          () => {},
        );
        return { ok: false, code: "profile_io" };
      }
    }
    return { ok: true };
  }

  /**
   * Records a screenshot refusal (the navigator answered
   * screenshot_blocked_sensitive — a filled password is visible in plain
   * text). Session id and event only: never page content, never the secret.
   */
  recordScreenshotBlocked(session: BrowserSession): void {
    this.touch(session);
    this.emit("session.screenshot_blocked", session);
  }

  /**
   * Records a stored screenshot artifact BEFORE the exclave fetches the bytes
   * (Phase 0 binary streaming). Descriptor METADATA only — artifactId,
   * mimeType, byteLength, sha256, expiresAt; never bytes or base64.
   */
  recordScreenshotArtifact(session: BrowserSession, artifact: MediaArtifactDescriptor): void {
    this.touch(session);
    this.emit("session.screenshot", session, {
      artifactId: artifact.artifactId,
      mimeType: artifact.mimeType,
      byteLength: artifact.byteLength,
      sha256: artifact.sha256,
      expiresAt: artifact.expiresAt,
    });
  }
}

// Re-exported so the feature's public import path (features/browser/service)
// keeps working unchanged; the code union and error class live in
// error-catalog.ts next to the single owned message catalog so internal
// modules (profile-coordinator.ts) can throw BrowserServiceError without an
// import cycle (ticket 8e4e5).
export type { BrowserServiceErrorCode };
export { BrowserServiceError };

/**
 * 0.9.8: the structured details a session-cap `rate_limited` error carries —
 * the cap kind and the configured limit number only. Never another session's
 * id, profile, page or content.
 */
function sessionCapDetails(
  cap: BrowserSessionCapKind,
  limit: number,
): { cap: BrowserSessionCapKind; limit: number } {
  return { cap, limit };
}

/**
 * Maps a navigator-client failure onto the feature error vocabulary. The
 * navigator-to-Hub code mapping is the ONE shared table
 * (error-catalog.ts NAVIGATOR_ERROR_CODE_MAP, SSOT-08) — the service layer
 * and the ops layer read the same table, so a structured navigator code
 * can never keep its meaning on one surface and flatten to
 * `navigator_error` on the other. The text always comes from the single
 * owned catalog (Hub-controlled, never the navigator's raw string — a
 * fixed whitelist); unmapped codes fail closed to the generic
 * `navigator_error`.
 */
export function asBrowserServiceError(error: unknown): BrowserServiceError {
  if (error instanceof BrowserServiceError) return error;
  if (error instanceof NavigatorError) {
    const mapped = lookupNavigatorHubCode(error.code);
    if (mapped !== undefined) {
      return new BrowserServiceError(mapped, BROWSER_ERROR_MESSAGES[mapped]);
    }
  }
  return new BrowserServiceError("navigator_error", BROWSER_ERROR_MESSAGES.navigator_error);
}
