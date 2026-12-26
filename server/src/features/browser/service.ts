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
 * the ops audit log through the audit policy in ops.ts.
 */

import type { Database } from "bun:sqlite";
import { randomBytes } from "node:crypto";
import type { BrowserAutoScreenshotMode } from "@muzzle/protocol/browser-dto";
import {
  EGRESS_ALLOWED_PORTS,
  type EgressGrant,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { MAX_OP_ID, OP_FRAME_MAX_BYTES } from "@muzzle/wire";
import type { BrowserPolicyChangeScope } from "../../core/browser-policy";
import type { ServerConfig } from "../../core/config";
// The source→secret-keys hop lives in the external feature (it owns the
// secret_bindings table); the browser feature already reads external views
// (fill-policy.ts), so the import is acyclic.
import { secretKeysForSource } from "../external";
import {
  BROWSER_ERROR_MESSAGES,
  BROWSER_SESSION_CAP_MESSAGES,
  type BrowserSessionCapKind,
} from "./error-catalog";
import { type NavigatorChallengeState, NavigatorClient, NavigatorError } from "./navigator-client";
import {
  allProfileIds,
  countProfilesByExclave,
  deleteProfileRow as deleteProfileRowSql,
  findProfileByName,
  insertProfile,
  linkProfileSecret,
  listExpiredProfileIds,
  listProfileIds,
  listProfilesByExclave,
  profileIdsByExclave,
  profileIdsForSecretKey,
  touchProfile,
} from "./repository";

/**
 * Headroom subtracted from the ops frame cap when deriving the per-result
 * budget (`maxResultBytes`) the navigator enforces for snapshot/screenshot
 * results — derived from the actual wire envelope (F11) instead of a fixed
 * guess. The cap the codec enforces is the `OpResult` wire message body
 * (`packages/wire/src/messages/ops.ts`): the UTF-8 bytes of
 * `{"opId":<id>,"result":<R>,"durationMs":<ms>}` (the `type` discriminant is
 * stripped before encoding). The headroom is the fixed wrapper around the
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
 * the configured ops frame cap (clamped to the wire cap) minus the derived
 * envelope headroom, floored at 1 byte so a tiny cap fails closed — every
 * result refuses with its structured too-large code — instead of a floor
 * that could exceed the cap and hard-close the tunnel.
 */
export function browserMaxResultBytes(opsFrameBytes: number): number {
  return Math.max(1, Math.min(opsFrameBytes, OP_FRAME_MAX_BYTES) - RESULT_ENVELOPE_HEADROOM_BYTES);
}

export type BrowserSessionStatus = "active" | "terminated";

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
   * Phase 1 persistent profile: the Hub-minted profile id this session is
   * bound to (absent for ephemeral sessions). Held in activeProfileIds
   * while the session is open; a normal agent close saves the profile back,
   * every forced path discards the staging dir navigator-side.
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
   * Phase 1 persistent profiles: ids of profiles currently bound to an open
   * (or opening) session, mapped to the OWNING sessionId. Checked
   * synchronously in open() — a second open naming the same profile fails
   * closed with profile_in_use. Entries are added at profile resolution and
   * removed on close/failure/cascade/markTerminated. Ownership-aware
   * (round-4 finding 4): a release only clears the entry when the caller
   * owns it, so a stale close of a dead session cannot release a NEW
   * session's lock on the same profile.
   */
  private readonly activeProfileIds = new Map<string, string>();
  /**
   * Round-4 finding 3: profile ids the Hub has REVOKED (registry row
   * deleted via deleteProfileRow — cascade, explicit delete, TTL sweep).
   * Marked synchronously at revocation time, before any await, so a close()
   * continuation that returns after the revocation cannot report
   * profileSaved:true for a revoked profile or re-touch its deleted row.
   * The navigator-side tombstone (ProfileStore.revokeProfile) is the
   * authoritative defense against byte resurrection; this set is the Hub's
   * defense-in-depth for the reported result. Bounded: profile ids are
   * minted fresh (crypto.randomUUID) and never reused, so evicting the
   * oldest tombstones cannot re-open a race for a live id.
   */
  private readonly revokedProfileIds = new Set<string>();
  /** Bound on the revocation tombstone set (see revokedProfileIds). */
  private static readonly MAX_REVOKED_PROFILE_IDS = 1024;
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
    void this.runStartupProfileGc();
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
       * F05: the Hub op-deadline cancellation signal (optional). Forwarded
       * to the navigator openSession call so a Hub-enforced browser.open
       * deadline aborts the in-flight launch instead of orphaning it.
       */
      signal?: AbortSignal;
    } = {},
  ): Promise<{
    session: BrowserSession;
    grant: EgressGrant;
    profileStatus?: "created" | "restored";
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
      this.assertProfileNotInUse(exclaveId, opts.profile);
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
    let profileStatus: "created" | "restored" | undefined;

    try {
      // Phase 1 persistent profile: resolve the name to a registry row and
      // take the profile lock — the first synchronous statement of the try,
      // still in the same run-to-first-await block as the cap reservation
      // above, so concurrent opens naming the same profile cannot both pass.
      // Any throw here is caught below and releases the cap reservation.
      if (opts.profile !== undefined) {
        profileLock = this.resolveProfileForOpen(exclaveId, opts.profile, sessionId);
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
        this.touchProfileRow(profileLock.id);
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
        this.releaseProfileLock(profileLock.id, sessionId);
        if (profileLock.createdHere) this.deleteProfileRow(profileLock.id);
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
    } finally {
      // Phase 1: the profile lock is released ONLY after the navigator close
      // (and its profile commit) has finished — releasing it before the await
      // let a concurrent open of the same profile restore the saved tree
      // mid-commit (review fix 9). The finally covers the failure path too.
      // Ownership-aware (round-4 finding 4): a stale close of a dead session
      // cannot release a NEW session's lock on the same profile.
      if (session.profileId !== undefined) {
        this.releaseProfileLock(session.profileId, session.sessionId);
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
      this.revokedProfileIds.has(session.profileId)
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
      this.touchProfileRow(session.profileId);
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
   * navigator close is best-effort. Returns the number of sessions closed.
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
    for (const session of [...this.sessions.values()]) {
      if (inScope(session.exclaveId) && (await this.close(session.sessionId, reason))) {
        closed++;
      }
    }
    // Phase 1 profile cascade (see the method doc above).
    if (
      scope.secretKey !== undefined ||
      scope.sourceId !== undefined ||
      scope.secretKeys !== undefined ||
      scope.exclaveId !== undefined ||
      scope.revokeAllProfiles === true
    ) {
      closed += await this.revokeProfilesForScope(scope, reason);
    }
    return closed;
  }

  // -------------------------------------------------------------------------
  // Phase 1 persistent profile registry (SQLite metadata + navigator bytes)
  // -------------------------------------------------------------------------

  /** Take the profile lock for one session (ownership-aware, finding 4). */
  private claimProfileLock(profileId: string, sessionId: string): void {
    this.activeProfileIds.set(profileId, sessionId);
  }

  /**
   * Release the profile lock ONLY when the caller owns it (round-4 finding
   * 4): a stale close of a dead session must not release a NEW session's
   * lock on the same profile.
   */
  private releaseProfileLock(profileId: string, sessionId: string): void {
    if (this.activeProfileIds.get(profileId) === sessionId) {
      this.activeProfileIds.delete(profileId);
    }
  }

  /** Whether a profile is currently locked by any session. */
  private isProfileLocked(profileId: string): boolean {
    return this.activeProfileIds.has(profileId);
  }

  /**
   * Round-4 finding 3: record a revocation tombstone, bounded (oldest
   * evicted — profile ids are minted fresh and never reused).
   */
  private markProfileRevoked(profileId: string): void {
    if (this.revokedProfileIds.has(profileId)) return;
    this.revokedProfileIds.add(profileId);
    while (this.revokedProfileIds.size > BrowserService.MAX_REVOKED_PROFILE_IDS) {
      const oldest = this.revokedProfileIds.values().next();
      if (oldest.done === true) break;
      this.revokedProfileIds.delete(oldest.value);
    }
  }

  /**
   * Round-4 finding 5: read-only pre-check that runs BEFORE the generic
   * session-cap errors in open(), so a duplicate open of an ALREADY-OPEN
   * profile answers profile_in_use even when the cap is reached (the cap
   * error must not mask the profile lock). Takes no lock, creates no row
   * and reserves no slot, so it cannot leak state on any path; the
   * authoritative check remains resolveProfileForOpen inside open()'s
   * guarded block (same synchronous run-to-first-await, so no new race
   * window). Without a registry it defers — resolveProfileForOpen answers
   * profile_storage_disabled.
   */
  private assertProfileNotInUse(exclaveId: string, name: string): void {
    const db = this.deps.db;
    if (!db) return;
    const existing = findProfileByName(db, exclaveId, name);
    if (existing !== null && this.isProfileLocked(existing.id)) {
      throw new BrowserServiceError("profile_in_use", BROWSER_ERROR_MESSAGES.profile_in_use);
    }
  }

  /**
   * Resolves a profile NAME to a registry row and takes the profile lock,
   * synchronously (called inside open()'s reservation block, before any
   * await). Creates the row on first use; treats an expired row as absent
   * (deleted, then recreated). Round-4 finding 8: the idle TTL is NOT
   * refreshed here — an existing row's TTL refreshes only after the open
   * actually succeeds (open()), so a failed open of a corrupt profile cannot
   * keep it alive across retries. Throws profile_storage_disabled (no db),
   * profile_in_use (lock held) or profile_quota_exceeded (per-exclave cap
   * reached).
   */
  private resolveProfileForOpen(
    exclaveId: string,
    name: string,
    sessionId: string,
  ): { id: string; name: string; createdHere: boolean } {
    const db = this.deps.db;
    if (!db) {
      throw new BrowserServiceError(
        "profile_storage_disabled",
        BROWSER_ERROR_MESSAGES.profile_storage_disabled,
      );
    }
    const c = this.deps.config;
    const now = Date.now();
    const existing = findProfileByName(db, exclaveId, name);
    if (existing !== null) {
      if (this.isProfileLocked(existing.id)) {
        throw new BrowserServiceError("profile_in_use", BROWSER_ERROR_MESSAGES.profile_in_use);
      }
      if (existing.expires_at > now) {
        this.claimProfileLock(existing.id, sessionId);
        return { id: existing.id, name, createdHere: false };
      }
      // Expired row: delete it (row + navigator bytes best-effort) and fall
      // through to create a fresh profile under the same name.
      this.deleteProfileRow(existing.id);
    }
    const count = countProfilesByExclave(db, exclaveId);
    if (count >= c.browserMaxProfilesPerExclave) {
      throw new BrowserServiceError(
        "profile_quota_exceeded",
        `Profile limit reached for this exclave (${c.browserMaxProfilesPerExclave}); delete an unused profile first.`,
      );
    }
    const id = `bp_${crypto.randomUUID()}`;
    insertProfile(db, {
      id,
      exclave_id: exclaveId,
      name,
      created_at: now,
      last_used_at: now,
      expires_at: now + c.browserProfileTtlMs,
    });
    this.claimProfileLock(id, sessionId);
    return { id, name, createdHere: true };
  }

  /** Refreshes a profile row's idle TTL (open reuse / successful save). */
  private touchProfileRow(profileId: string): void {
    const db = this.deps.db;
    if (!db) return;
    touchProfile(db, profileId, Date.now(), this.deps.config.browserProfileTtlMs);
  }

  /**
   * Deletes a profile registry row (secret-link rows cascade) and best-effort
   * deletes the navigator-side bytes. Fail-closed order: the Hub row goes
   * first; the startup gc-profiles sweep re-cleans any navigator orphan.
   * Round-4 finding 3: the revocation tombstone is marked SYNCHRONOUSLY
   * first — before the row delete and before the (unawaited) navigator
   * delete — so a close() continuation that returns after this point cannot
   * report profileSaved:true for the revoked profile (the navigator-side
   * tombstone additionally refuses any in-flight commit).
   */
  private deleteProfileRow(profileId: string): void {
    this.markProfileRevoked(profileId);
    const db = this.deps.db;
    if (db) {
      deleteProfileRowSql(db, profileId);
    }
    // The profile is destroyed — its lock entry is moot. (Live owners are
    // force-closed by the cascade before this runs; a mid-close session's
    // own close() releases its lock ownership-aware.)
    this.activeProfileIds.delete(profileId);
    void this.deps.navigator.deleteProfile(profileId).catch((err: unknown) => {
      this.log({
        ts: new Date().toISOString(),
        event: "profile.navigator_delete_failed",
        profileId,
        error: err instanceof Error ? err.message : String(err),
      });
    });
  }

  /**
   * The profile cascade of terminateForPolicyChange: collects the profile ids
   * the scope names (secret key / source's secrets / exclave / all), force-
   * closes any active session bound to them WITHOUT saving, and deletes the
   * rows + navigator bytes. Returns the number of sessions it closed.
   *
   * Round-4 finding 3: a session MID-CLOSE (already removed from the sessions
   * map, navigator close in flight) is covered without being force-closed
   * here — every affected id is marked revoked SYNCHRONOUSLY before the first
   * await below (and again in deleteProfileRow), so a mid-close continuation
   * cannot report profileSaved:true even while another profile in the same
   * multi-profile cascade is still awaiting its force-close; the navigator
   * refuses any in-flight commit via its store tombstone. No interleaving
   * resurrects revoked bytes or reports false success.
   */
  private async revokeProfilesForScope(
    scope: BrowserPolicyChangeScope,
    reason: string,
  ): Promise<number> {
    const db = this.deps.db;
    if (!db) return 0;
    const ids = new Set<string>();
    if (scope.revokeAllProfiles === true) {
      for (const id of allProfileIds(db)) ids.add(id);
    }
    if (scope.exclaveId !== undefined) {
      for (const id of profileIdsByExclave(db, scope.exclaveId)) ids.add(id);
    }
    if (scope.secretKey !== undefined) {
      for (const id of profileIdsForSecretKey(db, scope.secretKey)) ids.add(id);
    }
    // The source cascade's first hop: the secret KEYS bound to the source,
    // then the profiles that filled from any of them (key names only — never
    // values). A pre-snapshotted secretKeys list (force-deleted source: the
    // bindings are already gone) takes precedence over the live lookup.
    const sourceKeys =
      scope.secretKeys ??
      (scope.sourceId !== undefined ? secretKeysForSource(db, scope.sourceId) : undefined);
    if (sourceKeys !== undefined) {
      for (const key of sourceKeys) {
        for (const id of profileIdsForSecretKey(db, key)) ids.add(id);
      }
    }
    // Mark every profile in this cascade revoked synchronously BEFORE any
    // await: a mid-close session for profile P1 could otherwise finish and
    // report profileSaved:true while the loop is awaiting the force-close of
    // P0 (no bytes resurrect — P1 is still deleted later — but the report
    // must not claim success for a revoked profile).
    for (const profileId of ids) {
      this.markProfileRevoked(profileId);
    }
    let closed = 0;
    for (const profileId of ids) {
      // Force-close active sessions bound to this profile WITHOUT saving —
      // the credential material they hold is exactly what changed.
      for (const session of [...this.sessions.values()]) {
        if (session.profileId === profileId) {
          if (await this.close(session.sessionId, reason, { saveProfile: false })) closed++;
        }
      }
      this.deleteProfileRow(profileId);
      this.log({
        ts: new Date().toISOString(),
        event: "profile.revoked",
        profileId,
        reason,
      });
    }
    return closed;
  }

  /**
   * Phase 1 ops support: lists the calling exclave's saved profiles with
   * their idle-TTL deadlines and in-use flags. Empty when the registry is
   * not configured.
   */
  listProfiles(exclaveId: string): Array<{
    name: string;
    lastUsedAt: number;
    expiresAt: number;
    inUse: boolean;
  }> {
    const db = this.deps.db;
    if (!db) return [];
    return listProfilesByExclave(db, exclaveId).map((row) => ({
      name: row.name,
      lastUsedAt: row.last_used_at,
      expiresAt: row.expires_at,
      inUse: this.activeProfileIds.has(row.id),
    }));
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
   * session still answers profile_in_use.
   */
  deleteProfile(exclaveId: string, name: string): void {
    const db = this.deps.db;
    if (!db) {
      throw new BrowserServiceError(
        "profile_storage_disabled",
        BROWSER_ERROR_MESSAGES.profile_storage_disabled,
      );
    }
    const row = findProfileByName(db, exclaveId, name);
    if (row === null) {
      throw new BrowserServiceError("not_found", "Profile not found.");
    }
    const ownerSessionId = this.activeProfileIds.get(row.id);
    if (ownerSessionId !== undefined) {
      // Round-5 finding 4: distinguish an in-flight open from a registered
      // active session. The in-flight open holds the profile lock but has not
      // yet registered in the sessions map.
      const inFlight = this.inFlightOpens.get(ownerSessionId);
      const registeredSession = this.sessions.get(ownerSessionId);
      if (inFlight !== undefined && registeredSession === undefined) {
        // In-flight open: cancel it and proceed with the delete.
        inFlight.cancelled = true;
        this.log({
          ts: new Date().toISOString(),
          event: "session.open_cancelled",
          sessionId: ownerSessionId,
          exclaveId: inFlight.exclaveId,
          hubSessionId: inFlight.hubSessionId,
          reason: "profile deleted during open",
        });
        // Best-effort navigator close to cancel the launch promptly (the
        // navigator cancels an in-flight open on close).
        void this.deps.navigator
          .closeSession(ownerSessionId, { saveProfile: false })
          .catch(() => {});
      } else {
        // Registered active session: the delete must fail.
        throw new BrowserServiceError("profile_in_use", BROWSER_ERROR_MESSAGES.profile_in_use);
      }
    }
    this.deleteProfileRow(row.id);
    this.log({
      ts: new Date().toISOString(),
      event: "profile.deleted",
      profileId: row.id,
      exclaveId,
    });
  }

  /**
   * Phase 1 startup orphan GC + TTL sweep: deletes expired profile rows that
   * are not in use, then sends the live profile id list to the navigator's
   * gc-profiles admin route so orphaned saved profiles and .staging
   * leftovers (crash remnants, rows deleted while the navigator was down)
   * are purged. Best-effort — a navigator restart wipes its own staging.
   */
  private async runStartupProfileGc(): Promise<void> {
    const db = this.deps.db;
    if (!db) return;
    this.sweepExpiredProfiles(Date.now());
    try {
      const removed = await this.deps.navigator.gcProfiles(listProfileIds(db));
      if (removed.removed > 0) {
        this.log({
          ts: new Date().toISOString(),
          event: "profile.startup_gc",
          removed: removed.removed,
        });
      }
    } catch (err) {
      this.log({
        ts: new Date().toISOString(),
        event: "profile.startup_gc_failed",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  /**
   * Phase 1 TTL sweep: deletes profile rows past their idle expiry that are
   * not currently in use (an in-use profile's open refreshes its expiry).
   * Runs from the idle sweep timer and at startup.
   */
  private sweepExpiredProfiles(now: number): void {
    const db = this.deps.db;
    if (!db) return;
    for (const profileId of listExpiredProfileIds(db, now)) {
      if (this.activeProfileIds.has(profileId)) continue;
      this.deleteProfileRow(profileId);
      this.log({
        ts: new Date().toISOString(),
        event: "profile.expired",
        profileId,
      });
    }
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
      this.releaseProfileLock(session.profileId, sessionId);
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
    } catch {
      if (!this.navigatorHealthy) return;
      this.navigatorHealthy = false;
      this.log({ ts: new Date().toISOString(), event: "navigator.unhealthy" });
      this.markAllTerminated("navigator unhealthy");
    }
  }

  private sweepIdle(): void {
    const now = Date.now();
    const idleMs = this.deps.config.browserSessionIdleMs;
    for (const session of [...this.sessions.values()]) {
      // grantExpiresAt is the session lifetime bound — an expired grant
      // terminates the session regardless of activity.
      if (session.grantExpiresAt <= now) {
        void this.close(session.sessionId, "grant_expired");
        continue;
      }
      if (now - session.lastActivity > idleMs) {
        void this.close(session.sessionId, "idle timeout");
      }
    }
    // Phase 1: persistent-profile idle TTL sweep (expired, not in use).
    this.sweepExpiredProfiles(now);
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
    return this.revokedProfileIds.has(profileId);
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
    if (session.profileId !== undefined && this.revokedProfileIds.has(session.profileId)) {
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
        this.deleteProfileRow(session.profileId);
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

export type BrowserServiceErrorCode =
  | "browser_disabled"
  | "session_not_found"
  | "session_terminated"
  | "record_video_disabled"
  | "record_video_unavailable"
  | "not_allowed"
  | "not_found"
  | "secret_unsupported"
  | "secret_pending"
  | "human_required"
  | "navigator_error"
  | "navigator_unavailable"
  | "navigator_launch_failed"
  | "navigator_setup_failed"
  | "snapshot_too_large"
  | "snapshot_timeout"
  | "snapshot_unredactable"
  | "snapshot_blocked_sensitive"
  | "snapshot_not_settled"
  | "snapshot_capture_failed"
  | "screenshot_timeout"
  | "click_at_out_of_viewport"
  | "act_timeout"
  | "act_fill_disabled"
  | "act_fill_not_fillable"
  | "act_dialog_auto_dismissed"
  | "act_native_shortcut"
  | "act_native_control"
  | "act_target_unresolvable"
  | "fill_cross_origin_target"
  | "fill_target_unresolvable"
  | "upstream_unavailable"
  | "upstream_auth"
  | "upstream_timeout"
  | "upstream_rate_limited"
  | "rate_limited"
  | "profile_in_use"
  | "profile_unrestorable"
  | "profile_quota_exceeded"
  | "profile_storage_disabled"
  | "profile_io"
  | "navigator_timeout"
  | "download_too_large"
  | "download_timeout"
  | "download_failed"
  | "artifact_quota_exceeded"
  | "server_error";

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

export class BrowserServiceError extends Error {
  constructor(
    readonly code: BrowserServiceErrorCode,
    message: string,
    /**
     * Optional structured details the ops layer merges into the error frame's
     * `details` when the service message is surfaced as the frame `message`
     * (0.9.8 session caps). Hub-controlled, metadata only.
     */
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "BrowserServiceError";
  }
}

/**
 * Agent-actionable navigator codes that keep their structured meaning through
 * the Hub instead of flattening to navigator_error. The mapping is code-only:
 * the message text comes from the single owned catalog (error-catalog.ts
 * BROWSER_ERROR_MESSAGES), so this surface and the ops surface cannot drift.
 * The text is Hub-controlled (never the navigator's raw string — a fixed
 * whitelist); server/test/browser-error-messages.test.ts scans every text
 * against the dead-transport marker list.
 */
const STRUCTURED_NAVIGATOR_ERROR_CODES: Record<string, BrowserServiceErrorCode> = {
  snapshot_too_large: "snapshot_too_large",
  snapshot_timeout: "snapshot_timeout",
  snapshot_unredactable: "snapshot_unredactable",
  snapshot_blocked_sensitive: "snapshot_blocked_sensitive",
  snapshot_not_settled: "snapshot_not_settled",
  snapshot_capture_failed: "snapshot_capture_failed",
  screenshot_timeout: "screenshot_timeout",
  click_at_out_of_viewport: "click_at_out_of_viewport",
  act_timeout: "act_timeout",
  act_fill_disabled: "act_fill_disabled",
  act_fill_not_fillable: "act_fill_not_fillable",
  act_dialog_auto_dismissed: "act_dialog_auto_dismissed",
  act_native_shortcut: "act_native_shortcut",
  act_native_control: "act_native_control",
  act_target_unresolvable: "act_target_unresolvable",
  fill_cross_origin_target: "fill_cross_origin_target",
  fill_target_unresolvable: "fill_target_unresolvable",
  // Phase 1 persistent profiles: the navigator's structured profile codes
  // pass through with Hub-controlled text (a fixed whitelist — arbitrary
  // navigator strings are never echoed).
  profile_unrestorable: "profile_unrestorable",
  profile_storage_disabled: "profile_storage_disabled",
  // Round-4 finding 7: profile storage IO failures (fingerprint generation,
  // copy, staging unreadable, commit failure) get an actionable Hub-controlled
  // text instead of flattening to the generic navigator_error.
  profile_io: "profile_io",
  // Round-5 finding 3: the navigator control channel is unreachable (connection
  // refused / DNS failure / socket error) — a stable, actionable code instead
  // of the generic navigator_error. The session-op failOp path still marks the
  // session terminated on unreachable; this mapping covers opens and other
  // non-session-scoped calls.
  unreachable: "navigator_unavailable",
  // Round-5 finding 3: non-profile launch/setup failures get stable codes
  // instead of flattening to the generic navigator_error.
  launch_failed: "navigator_launch_failed",
  setup_failed: "navigator_setup_failed",
  // Navigator file download support: structured download failure codes pass
  // through with Hub-controlled text (a fixed whitelist) instead of
  // flattening to the generic navigator_error.
  download_too_large: "download_too_large",
  download_timeout: "download_timeout",
  download_failed: "download_failed",
  artifact_quota_exceeded: "artifact_quota_exceeded",
};

/**
 * Round-4 finding 7: navigator open/lifecycle TIMEOUT codes (the Hub
 * client's own fetch timeout plus the navigator's bounded open/close
 * deadlines) map to one stable, actionable Hub error instead of flattening
 * to the generic navigator_error. The message text comes from the single
 * owned catalog (error-catalog.ts BROWSER_ERROR_MESSAGES.navigator_timeout;
 * scanned by server/test/browser-error-messages.test.ts). Op-scoped timeouts that
 * already have their own structured codes (snapshot_timeout,
 * screenshot_timeout, act_timeout, navigate_timeout) are NOT remapped here.
 */
const NAVIGATOR_TIMEOUT_CODES: ReadonlySet<string> = new Set([
  "timeout",
  "launch_timeout",
  "context_create_timeout",
  "page_create_timeout",
  "context_close_timeout",
  "proxy_stop_timeout",
  "browser_close_timeout",
  "close_lock_timeout",
]);

/** Maps a navigator-client failure onto the feature error vocabulary. */
export function asBrowserServiceError(error: unknown): BrowserServiceError {
  if (error instanceof BrowserServiceError) return error;
  if (error instanceof NavigatorError) {
    if (error.code === "unknown_session") {
      // The text comes from the single owned catalog (error-catalog.ts): it
      // must not contain dead-transport marker substrings.
      return new BrowserServiceError("session_not_found", BROWSER_ERROR_MESSAGES.session_not_found);
    }
    // Structured code mapping — the navigator answers not_allowed for an
    // egress-policy-blocked navigation (Firefox NS_ERROR_PROXY_FORBIDDEN), so
    // the agent gets the policy error instead of a generic navigator_error.
    if (error.code === "not_allowed") {
      return new BrowserServiceError("not_allowed", BROWSER_ERROR_MESSAGES.not_allowed);
    }
    // The navigator pre-checks its pinned ffmpeg binary before opening a
    // recording context — a missing binary must fail the open, not crash.
    if (error.code === "record_video_unavailable") {
      return new BrowserServiceError(
        "record_video_unavailable",
        BROWSER_ERROR_MESSAGES.record_video_unavailable,
      );
    }
    // Round-4 finding 7: open/lifecycle timeout codes map to one stable,
    // actionable error instead of the generic navigator_error.
    if (NAVIGATOR_TIMEOUT_CODES.has(error.code)) {
      return new BrowserServiceError("navigator_timeout", BROWSER_ERROR_MESSAGES.navigator_timeout);
    }
    // Agent-actionable structured codes pass through with Hub-controlled
    // text from the single owned catalog (a fixed whitelist — arbitrary
    // navigator strings are never echoed).
    const structured = STRUCTURED_NAVIGATOR_ERROR_CODES[error.code];
    if (structured !== undefined) {
      return new BrowserServiceError(structured, BROWSER_ERROR_MESSAGES[structured]);
    }
    return new BrowserServiceError("navigator_error", BROWSER_ERROR_MESSAGES.navigator_error);
  }
  return new BrowserServiceError("navigator_error", BROWSER_ERROR_MESSAGES.navigator_error);
}
