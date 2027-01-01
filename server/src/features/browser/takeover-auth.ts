/**
 * HITP Phase 1 PR 4: operator live-view authentication — the single-use,
 * session-scoped, operator-bound live-view ticket store and the
 * session-access authorization seam.
 *
 * Threat model (plan §C.4 / §E): the live-view WebSocket carries pixels and
 * operator input, so it must never be reachable with the ambient admin
 * cookie alone. The browser mints a short-lived single-use ticket over the
 * admin REST surface (`POST /api/browser/sessions/:id/live-ticket`) and
 * presents it in the FIRST WebSocket frame — never in the URL (urls leak into
 * logs, history and proxies). The ticket is:
 *
 * - 256-bit random (32 bytes, 64 lowercase hex) — unguessable, and never
 *   logged, persisted or echoed back by any surface in this feature;
 * - bound to one browser session id AND one operator identity — a ticket
 *   minted for another session or operator is rejected identically to an
 *   unknown one (existence does not leak);
 * - single-use: the consume is atomic (read-and-delete in one synchronous
 *   turn), so a replay — even a concurrent one — fails;
 * - short-lived (~30 s TTL) with lazy expiry plus a periodic sweep, so an
 *   abandoned ticket dies on its own;
 * - invalidated wholesale when the browser session closes or is revoked
 *   (revokeSession), so a pending ticket cannot outlive its session.
 *
 * `authorizeSessionAccess` is the authorization seam every live-view surface
 * (ticket mint, claim, release, WS upgrade) calls after authentication.
 * Phase 1 is admin-only: the only principals that exist are administrator
 * sessions, so the decision is role-based today; the structured decision
 * leaves the per-session RBAC shape for a future multi-user phase without
 * changing any call site.
 */

import { randomBytes } from "node:crypto";
import type { SessionUser } from "../auth";

/** The live-view ticket TTL (~30 s — plan §C.4). */
export const LIVE_TICKET_TTL_MS = 30_000;

/** The ticket entropy: 32 random bytes = 256 bits, hex-encoded (64 chars). */
export const LIVE_TICKET_BYTES = 32;

/** The ticket wire shape (also the shape the WS auth-frame DTO enforces). */
export const LIVE_TICKET_RE = /^[0-9a-f]{64}$/;
export const LIVE_TICKET_MESSAGE =
  "ticket must be 64 lowercase hex characters (a 256-bit random live-view ticket)";

/** The takeover lease id shape (`lse_<32 hex>` — minted by BrowserService). */
export const LEASE_ID_RE = /^lse_[0-9a-f]{32}$/;
export const LEASE_ID_MESSAGE = "leaseId must match lse_<32 lowercase hex characters>";

/**
 * The bound on simultaneously pending tickets. Beyond the cap the OLDEST
 * pending ticket is evicted at mint time, so a mint flood cannot grow the
 * store without limit; an evicted ticket simply fails its consume, which is
 * the fail-closed outcome anyway.
 */
export const LIVE_TICKET_STORE_CAP = 256;

/** The administrator role `Auth` mints for the configured operator user. */
const ADMINISTRATOR_ROLE = "Administrator";

/**
 * The structured authorization decision. `allow: false` always carries a
 * stable machine-readable `reason` — never raw text — so callers map it to a
 * fixed status/body without leaking internals.
 */
export interface SessionAccessDecision {
  allow: boolean;
  reason?: "role_not_authorized";
}

/**
 * The session-access gate for every operator live-view surface (HITP Phase 1
 * PR 4). Phase 1 is ADMIN-ONLY: the Hub has a single operator principal, so
 * any authenticated session whose user carries the administrator role is
 * authorized for every browser session; any other role is denied. The
 * `sessionId` parameter is the seam a future multi-user RBAC phase reads
 * (per-session ACLs) — call sites already pass it, so that phase changes
 * this function alone.
 */
export function authorizeSessionAccess(
  user: SessionUser,
  sessionId: string,
): SessionAccessDecision {
  // The session id is deliberately not inspected in Phase 1 (single-admin
  // deployment); it is part of the signature so the future per-session ACL
  // needs no call-site change.
  void sessionId;
  if (user.role !== ADMINISTRATOR_ROLE) {
    return { allow: false, reason: "role_not_authorized" };
  }
  return { allow: true };
}

interface LiveTicketEntry {
  /** The browser session the ticket is bound to. */
  sessionId: string;
  /** The operator identity the ticket is bound to (the SessionUser name). */
  operator: string;
  /** Epoch ms expiry. */
  expiresAtMs: number;
}

export interface LiveTicketStoreOptions {
  /** TTL override (tests); defaults to LIVE_TICKET_TTL_MS. */
  ttlMs?: number;
  /** Clock override (tests); defaults to Date.now. */
  now?: () => number;
}

/**
 * The single-use live-view ticket store (in-memory, per-Hub-process — a Hub
 * restart invalidates every outstanding ticket, which is the fail-closed
 * default: operators simply mint fresh ones).
 *
 * The store NEVER logs: no method writes to any log sink, and the ticket
 * value never appears in any structured log entry this feature emits.
 */
export class LiveTicketStore {
  private readonly tickets = new Map<string, LiveTicketEntry>();
  private readonly ttlMs: number;
  private readonly now: () => number;
  private sweepTimer: NodeJS.Timeout | null = null;

  constructor(options: LiveTicketStoreOptions = {}) {
    this.ttlMs = options.ttlMs ?? LIVE_TICKET_TTL_MS;
    this.now = options.now ?? (() => Date.now());
  }

  /**
   * Mints a single-use ticket bound to (sessionId, operator). The ticket is
   * returned exactly once, to the authenticated admin caller, over the REST
   * response body — never in a URL, never in a log.
   */
  mint(sessionId: string, operator: string): { ticket: string; expiresAt: string } {
    const expiresAtMs = this.now() + this.ttlMs;
    const ticket = randomBytes(LIVE_TICKET_BYTES).toString("hex");
    if (this.tickets.size >= LIVE_TICKET_STORE_CAP) {
      const oldest = this.tickets.keys().next().value;
      if (oldest !== undefined) this.tickets.delete(oldest);
    }
    this.tickets.set(ticket, { sessionId, operator, expiresAtMs });
    this.ensureSweep();
    return { ticket, expiresAt: new Date(expiresAtMs).toISOString() };
  }

  /**
   * Atomic consume-once: the entry is deleted in the same synchronous turn as
   * the read, so two concurrent consumes cannot both succeed. ANY consume
   * attempt burns the ticket — a presentation against the wrong session or
   * operator, an expired ticket and a replay all fail identically (the answer
   * is a bare boolean; which of the four failed is never disclosed).
   */
  consume(ticket: string, sessionId: string, operator: string): boolean {
    const entry = this.tickets.get(ticket);
    if (entry === undefined) return false;
    this.tickets.delete(ticket);
    if (entry.expiresAtMs <= this.now()) return false;
    return entry.sessionId === sessionId && entry.operator === operator;
  }

  /**
   * Invalidates every pending ticket bound to one browser session (session
   * close / revocation / termination). Idempotent.
   */
  revokeSession(sessionId: string): void {
    for (const [ticket, entry] of this.tickets) {
      if (entry.sessionId === sessionId) this.tickets.delete(ticket);
    }
  }

  /** The number of live (unexpired) tickets, optionally per session (tests). */
  pendingCount(sessionId?: string): number {
    const now = this.now();
    let count = 0;
    for (const entry of this.tickets.values()) {
      if (entry.expiresAtMs <= now) continue;
      if (sessionId !== undefined && entry.sessionId !== sessionId) continue;
      count += 1;
    }
    return count;
  }

  /** Stops the expiry sweep (service shutdown); pending tickets die with the process. */
  stop(): void {
    if (this.sweepTimer !== null) {
      clearInterval(this.sweepTimer);
      this.sweepTimer = null;
    }
    this.tickets.clear();
  }

  /** Arms the periodic expiry sweep once (unref'd — never keeps the process alive). */
  private ensureSweep(): void {
    if (this.sweepTimer !== null) return;
    this.sweepTimer = setInterval(() => this.sweepExpired(), this.ttlMs);
    this.sweepTimer.unref?.();
  }

  private sweepExpired(): void {
    const now = this.now();
    for (const [ticket, entry] of this.tickets) {
      if (entry.expiresAtMs <= now) this.tickets.delete(ticket);
    }
  }
}
