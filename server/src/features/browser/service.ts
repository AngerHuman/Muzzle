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
import { randomBytes } from "node:crypto";
import {
  EGRESS_ALLOWED_PORTS,
  type EgressGrant,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { OP_FRAME_MAX_BYTES } from "@muzzle/wire";
import type { ServerConfig } from "../../core/config";
import { NavigatorClient, NavigatorError } from "./navigator-client";

/**
 * Headroom subtracted from the ops frame cap when deriving the per-result
 * budget the navigator enforces for snapshot/screenshot results: the op
 * frame envelope (type/opId/result wrapper) plus the JSON-escaping slope of
 * aria snapshots (newlines and quotes escape to two bytes each).
 */
const RESULT_ENVELOPE_HEADROOM_BYTES = 8 * 1024;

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

export interface BrowserServiceDeps {
  config: ServerConfig;
  navigator: NavigatorClient;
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
   * Synchronous in-flight open reservations, counted toward the session
   * caps. The cap check and the reservation increment happen in the same
   * synchronous block (before any await), so concurrent opens cannot all pass
   * the check before any of them registers. Cleaned on failure/teardown.
   */
  private openingCount = 0;
  private openingByExclave = new Map<string, number>();
  /**
   * In-flight opens tracked by sessionId with their hubSessionId and a
   * cancellation flag. teardownHubSession/set stop can cancel an in-flight
   * open so a hub session that ends mid-open never leaves an orphan session.
   */
  private inFlightOpens = new Map<
    string,
    { exclaveId: string; hubSessionId: string; cancelled: boolean; recordVideo: boolean }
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
   * Phase 1: `opts.recordVideo` opts the session into a Playwright recordVideo
   * (.webm) capture, bounded by the recording-session cap
   * (MUZZLE_BROWSER_MAX_RECORDING_SESSIONS; 0 disables recording entirely).
   */
  async open(
    exclaveId: string,
    hubSessionId: string,
    opts: { recordVideo?: boolean } = {},
  ): Promise<{ session: BrowserSession; grant: EgressGrant }> {
    const ready = this.ready();
    if (!ready.ok) throw new BrowserServiceError("browser_disabled", ready.reason);
    const c = this.deps.config;
    const recordVideo = opts.recordVideo === true;
    // Recording cap, enforced in the same synchronous block as the session
    // caps: 0 disables recording outright; beyond the cap the open fails
    // closed instead of silently opening an unrecorded session.
    if (recordVideo && c.browserMaxRecordingSessions <= 0) {
      throw new BrowserServiceError(
        "record_video_disabled",
        "Video recording is disabled (MUZZLE_BROWSER_MAX_RECORDING_SESSIONS=0).",
      );
    }

    // Cap check + reservation increment in one synchronous block (before
    // any await). Concurrent opens cannot all pass the check — each one
    // atomically reserves a slot that counts toward both caps. The reservation
    // is released on failure (catch below) or converted to a real session on
    // success (the session itself then counts toward the caps).
    const active = [...this.sessions.values()].filter((s) => s.status === "active");
    const exclaveActive = active.filter((s) => s.exclaveId === exclaveId).length;
    const exclaveOpening = this.openingByExclave.get(exclaveId) ?? 0;
    if (active.length + this.openingCount >= c.browserMaxSessions) {
      throw new BrowserServiceError(
        "rate_limited",
        `Global browser session limit reached (${c.browserMaxSessions}).`,
      );
    }
    if (exclaveActive + exclaveOpening >= c.browserMaxSessionsPerExclave) {
      throw new BrowserServiceError(
        "rate_limited",
        `Per-exclave browser session limit reached (${c.browserMaxSessionsPerExclave}).`,
      );
    }
    if (recordVideo) {
      const recordingActive = active.filter((s) => s.recordVideo).length;
      const recordingOpening = [...this.inFlightOpens.values()].filter((f) => f.recordVideo).length;
      if (recordingActive + recordingOpening >= c.browserMaxRecordingSessions) {
        throw new BrowserServiceError(
          "rate_limited",
          `Recording session limit reached (${c.browserMaxRecordingSessions}).`,
        );
      }
    }
    this.openingCount++;
    this.openingByExclave.set(exclaveId, exclaveOpening + 1);

    const sessionId = `bs_${crypto.randomUUID()}`;
    // Track this in-flight open so teardownHubSession/stop can cancel it.
    const inFlight = { exclaveId, hubSessionId, cancelled: false, recordVideo };
    this.inFlightOpens.set(sessionId, inFlight);

    let reserved = true;
    const releaseReservation = () => {
      if (!reserved) return;
      reserved = false;
      this.openingCount--;
      const current = this.openingByExclave.get(exclaveId) ?? 1;
      if (current <= 1) this.openingByExclave.delete(exclaveId);
      else this.openingByExclave.set(exclaveId, current - 1);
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

    try {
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
        await this.deps.navigator.openSession(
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
            maxResultBytes: Math.max(
              1024,
              Math.min(c.opsFrameBytes, OP_FRAME_MAX_BYTES) - RESULT_ENVELOPE_HEADROOM_BYTES,
            ),
            // Test-only knob for self-signed test targets; default false.
            ...(c.browserIgnoreHTTPSErrors ? { ignoreHTTPSErrors: true } : {}),
            // Phase 1: per-session opt-in recordVideo (.webm) capture.
            ...(recordVideo ? { recordVideo: true } : {}),
          },
          c.browserOpenReadyTimeoutMs,
        );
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
      // Success: the reservation converts to a real session (which now counts
      // toward the caps via the sessions map). Release the in-flight slot.
      releaseReservation();
      this.sessions.set(sessionId, session);
      this.emit("session.open", session);
      return { session, grant };
    } catch (error) {
      // On ANY failure after the navigator open was attempted (timeout,
      // refusal, cancellation), best-effort close the navigator session so a
      // late-completing launch cannot register an orphan browser/proxy/ingress
      // session. The navigator cancels an in-flight open on close; a close for
      // a session that never registered answers unknown_session and is
      // absorbed here. Best-effort: the local rollback always happens.
      if (navigatorOpenAttempted) {
        void this.deps.navigator.closeSession(sessionId).catch(() => {});
      }
      releaseReservation();
      throw error;
    }
  }

  /**
   * Closes a session: the navigator context (cookies die with it) and, with
   * it, the ingress registration — the navigator revokes the session's READY
   * pool and active streams. Best-effort on the navigator call — the local
   * teardown always happens.
   *
   * Phase 1: when the closed session recorded video, the navigator's close
   * answer carries the recording descriptor (metadata only); it is returned
   * to the caller and registered in the bounded closed-recordings map so the
   * admin artifact relay can policy-check it after close. Returns false when
   * the session is unknown.
   */
  async close(
    sessionId: string,
    reason: string,
  ): Promise<false | { recording: MediaArtifactDescriptor | null }> {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    this.sessions.delete(sessionId);
    let recording: MediaArtifactDescriptor | null = null;
    try {
      const result = await this.deps.navigator.closeSession(sessionId);
      recording = result.recording ?? null;
    } catch (error) {
      this.log({
        ts: new Date().toISOString(),
        event: "session.close_navigator_failed",
        sessionId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
    if (recording !== null) {
      this.registerClosedRecording(session, recording);
    }
    this.emit("session.close", session, {
      reason,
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
    return { recording };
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
   */
  async terminateForPolicyChange(scope: { exclaveId?: string }, reason: string): Promise<number> {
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
    return closed;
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
    // navigator is already gone, this is a no-op.
    void this.deps.navigator.closeSession(sessionId).catch(() => {});
    this.emit("session.terminated", session, { reason });
    return true;
  }

  private async checkNavigatorHealth(): Promise<void> {
    try {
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

  recordFillSecret(session: BrowserSession, secretKey: string, filled: string[]): void {
    this.touch(session);
    // The secret KEY is not a value; filled lists field names only.
    this.emit("session.fill_secret", session, { secretKey, filled });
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
  | "fill_cross_origin_target"
  | "fill_target_unresolvable"
  | "upstream_unavailable"
  | "upstream_auth"
  | "upstream_timeout"
  | "upstream_rate_limited"
  | "rate_limited"
  | "server_error";

export class BrowserServiceError extends Error {
  constructor(
    readonly code: BrowserServiceErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "BrowserServiceError";
  }
}

/**
 * Agent-actionable navigator codes that keep their structured meaning through
 * the Hub instead of flattening to navigator_error. The message text is
 * Hub-controlled (never the navigator's raw string) and mirrors
 * CODE_MESSAGES in ops.ts; server/test/browser-error-messages.test.ts scans
 * every text against the dead-transport marker list.
 */
const STRUCTURED_NAVIGATOR_ERROR_TEXT: Record<
  string,
  { code: BrowserServiceErrorCode; message: string }
> = {
  snapshot_too_large: {
    code: "snapshot_too_large",
    message:
      "Snapshot exceeds the ops frame size budget; try a lighter page or a screenshot instead.",
  },
  snapshot_timeout: {
    code: "snapshot_timeout",
    message: "Snapshot timed out while capturing the page.",
  },
  snapshot_unredactable: {
    code: "snapshot_unredactable",
    message:
      "Snapshot refused: the page's editable content could not be safely cleared for capture.",
  },
  snapshot_blocked_sensitive: {
    code: "snapshot_blocked_sensitive",
    message:
      "Snapshot refused: a filled password is visible in plain text. Hide it or navigate away before taking a snapshot.",
  },
  snapshot_not_settled: {
    code: "snapshot_not_settled",
    message:
      "Snapshot is empty because the page did not settle into renderable content; retry shortly.",
  },
  snapshot_capture_failed: {
    code: "snapshot_capture_failed",
    message: "Snapshot capture failed on the page.",
  },
  screenshot_timeout: {
    code: "screenshot_timeout",
    message: "Screenshot timed out while capturing the page.",
  },
  click_at_out_of_viewport: {
    code: "click_at_out_of_viewport",
    message: "Click coordinates are outside the current page viewport.",
  },
  act_timeout: {
    code: "act_timeout",
    message:
      "Browser action timed out; it may already have been applied — take a snapshot before retrying.",
  },
  act_fill_disabled: {
    code: "act_fill_disabled",
    message: "Fill target is disabled or read-only.",
  },
  act_fill_not_fillable: {
    code: "act_fill_not_fillable",
    message: "Fill target is not a fillable element.",
  },
  act_dialog_auto_dismissed: {
    code: "act_dialog_auto_dismissed",
    message:
      "Action triggered a JavaScript dialog, which was auto-dismissed; dialog flows are unsupported.",
  },
  act_native_shortcut: {
    code: "act_native_shortcut",
    message:
      "Key targets native browser UI (tab or window management, tab switching, zoom, or chrome focus); browser-chrome shortcuts are unsupported.",
  },
  act_native_control: {
    code: "act_native_control",
    message:
      "Click target is a native picker control (date, time, color, or file input); native picker dialogs are unsupported.",
  },
  fill_cross_origin_target: {
    code: "fill_cross_origin_target",
    message: "Fill target is in a cross-origin frame.",
  },
  fill_target_unresolvable: {
    code: "fill_target_unresolvable",
    message: "Fill target could not be resolved on the page.",
  },
};

/** Maps a navigator-client failure onto the feature error vocabulary. */
export function asBrowserServiceError(error: unknown): BrowserServiceError {
  if (error instanceof BrowserServiceError) return error;
  if (error instanceof NavigatorError) {
    if (error.code === "unknown_session") {
      // Keep in sync with CODE_MESSAGES.session_not_found in ops.ts: the text
      // must not contain dead-transport marker substrings (see ops.ts).
      return new BrowserServiceError("session_not_found", "Browser session is no longer open.");
    }
    // Structured code mapping — the navigator answers not_allowed for an
    // egress-policy-blocked navigation (Firefox NS_ERROR_PROXY_FORBIDDEN), so
    // the agent gets the policy error instead of a generic navigator_error.
    if (error.code === "not_allowed") {
      return new BrowserServiceError(
        "not_allowed",
        "Target is not allowed by the browser egress policy.",
      );
    }
    // The navigator pre-checks its pinned ffmpeg binary before opening a
    // recording context — a missing binary must fail the open, not crash.
    if (error.code === "record_video_unavailable") {
      return new BrowserServiceError(
        "record_video_unavailable",
        "Video recording is unavailable on the navigator (ffmpeg binary missing).",
      );
    }
    // Agent-actionable structured codes pass through with Hub-controlled
    // text (a fixed whitelist — arbitrary navigator strings are never
    // echoed). Keep every message in sync with CODE_MESSAGES in ops.ts.
    const structured = STRUCTURED_NAVIGATOR_ERROR_TEXT[error.code];
    if (structured !== undefined) {
      return new BrowserServiceError(structured.code, structured.message);
    }
    return new BrowserServiceError("navigator_error", "Navigator request failed.");
  }
  return new BrowserServiceError("navigator_error", "Navigator request failed.");
}
