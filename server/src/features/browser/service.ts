/**
 * Browser feature: Hub-side browser session service.
 *
 * Owns the browser session registry (bound to the calling exclave AND the
 * Hub tunnel session), drives the egress gateway (per-session CONNECT proxy +
 * connector lease files) and the navigator control client, and enforces the
 * fail-closed lifecycle: idle TTL, navigator-health loss, Hub session teardown
 * and explicit close all destroy the navigator context, the gateway session and
 * the connector lease together.
 *
 * Lifecycle events go to a structured, redacted JSON log (never secret or
 * cookie values); op-driven events additionally land in the ops audit log
 * through the audit policy in ops.ts.
 */
import fs from "node:fs";
import path from "node:path";
import { hostAllowed } from "@muzzle/egress";
import type { ServerConfig } from "../../core/config";
import { EgressGateway } from "./gateway";
import { NavigatorClient, NavigatorError } from "./navigator-client";

export type BrowserSessionStatus = "active" | "terminated";

export interface BrowserSession {
  sessionId: string;
  exclaveId: string;
  /** The Hub tunnel session the browser session is bound to. */
  hubSessionId: string;
  proxyPort: number;
  /** Connector channel token (never leaves the Hub except into the lease file). */
  token: string;
  /** Host of the last completed navigation (redirect target included). */
  currentHost: string | null;
  createdAt: number;
  lastActivity: number;
  status: BrowserSessionStatus;
}

export interface BrowserServiceDeps {
  config: ServerConfig;
  gateway: EgressGateway;
  navigator: NavigatorClient;
  /** Structured lifecycle log sink; defaults to console.log. */
  log?: (entry: Record<string, unknown>) => void;
  /** Called after a session opened/closed so the audit hook can emit rows. */
  onLifecycle?: (event: string, session: BrowserSession, detail?: Record<string, unknown>) => void;
}

const LEASE_VERSION = 1;

export class BrowserService {
  private sessions = new Map<string, BrowserSession>();
  /**
   * P0-3: synchronous in-flight open reservations, counted toward the session
   * caps. The cap check and the reservation increment happen in the same
   * synchronous block (before any await), so concurrent opens cannot all pass
   * the check before any of them registers. Cleaned on failure/teardown.
   */
  private openingCount = 0;
  private openingByExclave = new Map<string, number>();
  /**
   * R2: in-flight opens tracked by sessionId with their hubSessionId and a
   * cancellation flag. teardownHubSession/set stop can cancel an in-flight
   * open so a hub session that ends mid-open never leaves an orphan session.
   */
  private inFlightOpens = new Map<
    string,
    { exclaveId: string; hubSessionId: string; cancelled: boolean }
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

  /** Fail-closed readiness: enabled AND minimally configured. */
  ready(): { ok: true } | { ok: false; reason: string } {
    const c = this.deps.config;
    if (!c.browserEnabled) return { ok: false, reason: "disabled" };
    if (!c.navigatorUrl || !c.navigatorToken) {
      return { ok: false, reason: "navigator_not_configured" };
    }
    if (c.browserAllowlist.length === 0) return { ok: false, reason: "allowlist_empty" };
    if (!c.browserChannelCertsDir) return { ok: false, reason: "channel_certs_missing" };
    // P1-20 fail-closed: the control channel carries secret values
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
    // Clean stale connector lease files from a previous Hub run: the lease
    // directory is shared state, and a file left behind by a crashed Hub would
    // make the connector dial channels for sessions that no longer exist.
    this.cleanStaleLeases();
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
  }

  /**
   * Removes every lease file in the lease directory at startup. The Hub's
   * session registry is in-memory only, so any file on disk belongs to a
   * previous process lifetime and is stale by definition.
   */
  private cleanStaleLeases(): void {
    const dir = this.deps.config.browserLeaseDir;
    if (!dir) return;
    try {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.isFile() && entry.name.endsWith(".json")) {
          fs.rmSync(path.join(dir, entry.name), { force: true });
        }
      }
      this.log({ ts: new Date().toISOString(), event: "lease.stale_cleaned" });
    } catch {
      // A missing/unreadable directory is not fatal — writeLeaseFile creates
      // it on first use.
    }
  }

  async stop(): Promise<void> {
    if (this.idleTimer) clearInterval(this.idleTimer);
    if (this.healthTimer) clearInterval(this.healthTimer);
    this.idleTimer = null;
    this.healthTimer = null;
    // R2: cancel all in-flight opens before closing sessions.
    for (const inFlight of this.inFlightOpens.values()) {
      inFlight.cancelled = true;
    }
    for (const id of [...this.sessions.keys()]) {
      await this.close(id, "service shutdown");
    }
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

  /** Opens a browser session: gateway proxy + connector lease + navigator context. */
  async open(exclaveId: string, hubSessionId: string): Promise<BrowserSession> {
    const ready = this.ready();
    if (!ready.ok) throw new BrowserServiceError("browser_disabled", ready.reason);
    const c = this.deps.config;

    // P0-3: cap check + reservation increment in one synchronous block (before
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
    this.openingCount++;
    this.openingByExclave.set(exclaveId, exclaveOpening + 1);

    const sessionId = `bs_${crypto.randomUUID()}`;
    // R2: track this in-flight open so teardownHubSession/stop can cancel it.
    const inFlight = { exclaveId, hubSessionId, cancelled: false };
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

    // R2: after each await, check if this open was cancelled by teardown.
    const checkCancelled = () => {
      if (inFlight.cancelled) {
        throw new BrowserServiceError("session_terminated", "Hub session ended during open.");
      }
    };

    try {
      const { proxyPort, token, proxyUsername, proxyPassword } =
        await this.deps.gateway.registerSession({
          sessionId,
          exclaveId,
          allowlist: c.browserAllowlist,
          allowedPorts: [443],
        });
      checkCancelled();
      const session: BrowserSession = {
        sessionId,
        exclaveId,
        hubSessionId,
        proxyPort,
        token,
        currentHost: null,
        createdAt: Date.now(),
        lastActivity: Date.now(),
        status: "active",
      };
      try {
        await this.deps.navigator.openSession({
          sessionId,
          // P1-20: embed the per-session proxy credentials in the URL so the
          // browser presents Proxy-Authorization on every CONNECT. The gateway
          // rejects unauthenticated CONNECT with 407.
          proxyUrl: `http://${proxyUsername}:${proxyPassword}@${c.browserProxyAdvertiseHost}:${proxyPort}`,
          // Test-only knob for self-signed test targets; default false.
          ...(c.browserIgnoreHTTPSErrors ? { ignoreHTTPSErrors: true } : {}),
        });
      } catch (error) {
        // Navigator refused: roll the gateway side back so no lease/proxy leaks.
        this.log({
          ts: new Date().toISOString(),
          event: "session.open_failed",
          sessionId,
          exclaveId,
          error: error instanceof Error ? error.message : String(error),
        });
        this.deps.gateway.revokeSession(sessionId, "navigator open failed");
        this.writeLeaseFile(exclaveId);
        throw error;
      }
      // R2: final cancellation check before registering the session.
      checkCancelled();
      // Success: the reservation converts to a real session (which now counts
      // toward the caps via the sessions map). Release the in-flight slot.
      releaseReservation();
      this.sessions.set(sessionId, session);
      this.writeLeaseFile(exclaveId);
      this.emit("session.open", session, { proxyPort });
      return session;
    } catch (error) {
      // R2: if cancelled mid-open, clean up any gateway/navigator state created.
      if (inFlight.cancelled) {
        this.deps.gateway.revokeSession(sessionId, "hub session ended during open");
        void this.deps.navigator.closeSession(sessionId).catch(() => {});
        this.writeLeaseFile(exclaveId);
      }
      releaseReservation();
      throw error;
    }
  }

  /**
   * Closes a session everywhere: navigator context (cookies die with it), gateway
   * proxy + channel, connector lease. Best-effort on the navigator call — the
   * local teardown always happens.
   */
  async close(sessionId: string, reason: string): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    this.sessions.delete(sessionId);
    try {
      await this.deps.navigator.closeSession(sessionId);
    } catch (error) {
      this.log({
        ts: new Date().toISOString(),
        event: "session.close_navigator_failed",
        sessionId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
    this.deps.gateway.revokeSession(sessionId, reason);
    this.writeLeaseFile(session.exclaveId);
    this.emit("session.close", session, { reason });
    return true;
  }

  /** Destroys every session bound to one Hub tunnel session (close/evict/shutdown). */
  async teardownHubSession(exclaveId: string, hubSessionId: string, reason: string): Promise<void> {
    // R2: cancel any in-flight opens for this hub session first — an open that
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
   * (and with it every BrowserContext and cookie) may be gone, so the Hub
   * fails closed — revokes the egress side and refuses further ops on those
   * sessions until they are closed and reopened.
   */
  private markAllTerminated(reason: string): void {
    for (const session of [...this.sessions.values()]) {
      this.markTerminated(session.sessionId, reason);
    }
  }

  /**
   * Marks ONE session terminated (navigator loss discovered by an op, not only
   * by the health timer): revokes its egress side, best-effort closes the
   * navigator context (so cookies do not outlive termination when the
   * navigator is still alive), and refuses further ops until the session is
   * closed and reopened. Idempotent.
   */
  markTerminated(sessionId: string, reason: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session || session.status === "terminated") return false;
    session.status = "terminated";
    this.deps.gateway.revokeSession(sessionId, reason);
    // Best-effort navigator close: when the navigator is still reachable
    // (e.g. a single op discovered the loss before the health timer), close
    // the context so cookies do not outlive the termination. When the
    // navigator is already gone, this is a no-op.
    void this.deps.navigator.closeSession(sessionId).catch(() => {});
    this.writeLeaseFile(session.exclaveId);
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
      if (now - session.lastActivity > idleMs) {
        void this.close(session.sessionId, "idle timeout");
      }
    }
  }

  // -------------------------------------------------------------------------
  // Connector lease files
  // -------------------------------------------------------------------------

  /**
   * Rewrites the lease file of one exclave from the live session registry.
   * Atomic (tmp + rename) so the polling connector never reads a partial
   * file. With no live sessions the file is removed.
   */
  private writeLeaseFile(exclaveId: string): void {
    const dir = this.deps.config.browserLeaseDir;
    if (!dir) return;
    const file = path.join(dir, `${exclaveId}.json`);
    const sessions = [...this.sessions.values()].filter(
      (s) => s.exclaveId === exclaveId && s.status === "active",
    );
    try {
      // P0-11/R3: lease directory and files carry bearer tokens — restrict to
      // owner-only (0o700 dir, 0o600 files). chmodSync after mkdir tightens
      // permissions on a pre-existing directory too (mkdir mode only applies
      // on creation).
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      try {
        fs.chmodSync(dir, 0o700);
      } catch {
        // Best-effort: a read-only or foreign-owned dir cannot be chmod'd.
      }
      if (sessions.length === 0) {
        fs.rmSync(file, { force: true });
        return;
      }
      const payload = {
        version: LEASE_VERSION,
        exclaveId,
        sessions: sessions.map((s) => ({
          sessionId: s.sessionId,
          token: s.token,
          allowlist: this.deps.config.browserAllowlist,
          allowedPorts: [443],
        })),
      };
      const tmp = `${file}.tmp`;
      fs.writeFileSync(tmp, JSON.stringify(payload), { mode: 0o600 });
      fs.renameSync(tmp, file);
      // renameSync preserves the tmp file's mode; ensure the final file is
      // also 0o600 in case the filesystem applied a different umask.
      fs.chmodSync(file, 0o600);
    } catch (error) {
      this.log({
        ts: new Date().toISOString(),
        event: "lease.write_failed",
        exclaveId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  // -------------------------------------------------------------------------
  // Lifecycle log
  // -------------------------------------------------------------------------

  private emit(event: string, session: BrowserSession, detail?: Record<string, unknown>): void {
    // Redacted by construction: no URLs with credentials, no page content,
    // no secret or cookie values ever reach this log.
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
}

export type BrowserServiceErrorCode =
  | "browser_disabled"
  | "session_not_found"
  | "session_terminated"
  | "not_allowed"
  | "not_found"
  | "secret_not_opted_in"
  | "secret_unsupported"
  | "secret_pending"
  | "human_required"
  | "navigator_error"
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

/** Maps a navigator-client failure onto the feature error vocabulary. */
export function asBrowserServiceError(error: unknown): BrowserServiceError {
  if (error instanceof BrowserServiceError) return error;
  if (error instanceof NavigatorError) {
    if (error.code === "unknown_session") {
      return new BrowserServiceError("session_not_found", "Browser session not found.");
    }
    return new BrowserServiceError("navigator_error", "Navigator request failed.");
  }
  return new BrowserServiceError("navigator_error", "Navigator request failed.");
}

/** Domain check shared by navigate and fill_secret (session host vs allowlist). */
export function sessionHostAllowed(config: ServerConfig, host: string): boolean {
  return hostAllowed(config.browserAllowlist, host);
}
