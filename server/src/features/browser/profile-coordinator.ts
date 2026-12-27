/**
 * Browser feature: Phase 1 persistent-profile coordinator.
 *
 * Owns every profile-registry responsibility of the browser feature — the
 * profile lock (activeProfileIds), the revocation tombstones
 * (revokedProfileIds), profile row resolution/creation, idle-TTL touch and
 * sweep, list/delete, the startup orphan GC and the policy-change profile
 * cascade — extracted from service.ts (ticket 8e4e5). BrowserService
 * delegates to this class and retains session/health/timer ownership.
 *
 * The coordinator never owns session state: the operations that must touch
 * sessions (the cascade's force-close, the explicit delete's in-flight-open
 * cancellation) go through the BrowserProfileSessionHooks BrowserService
 * injects at construction, so session ownership stays in service.ts. The
 * shared error type is imported from error-catalog.ts (not service.ts), so
 * no import cycle forms.
 *
 * Fail-closed ordering invariants are preserved exactly (round-4 finding 3,
 * round-5 finding 4): revocation tombstones are marked synchronously before
 * any await or row delete, and lock release is ownership-aware.
 */

import type { Database } from "bun:sqlite";
import type { BrowserPolicyChangeScope } from "../../core/browser-policy";
import type { ServerConfig } from "../../core/config";
// The source→secret-keys hop lives in the external feature (it owns the
// secret_bindings table); the browser feature already reads external views
// (fill-policy.ts), so the import is acyclic.
import { secretKeysForSource } from "../external";
import {
  BROWSER_ERROR_MESSAGES,
  BrowserServiceError,
  browserProfileInUseOwnedMessage,
} from "./error-catalog";
import type { NavigatorClient } from "./navigator-client";
import {
  allProfileIds,
  countProfilesByExclave,
  deleteProfileRow as deleteProfileRowSql,
  findProfileByName,
  insertProfile,
  listExpiredProfileIds,
  listProfileIds,
  listProfilesByExclave,
  profileIdsByExclave,
  profileIdsForSecretKey,
  touchProfile,
} from "./repository";

/**
 * Session-registry hooks owned by BrowserService (session ownership stays
 * there). The coordinator calls these where a profile operation must
 * interact with sessions; it never touches the session maps directly.
 */
export interface BrowserProfileSessionHooks {
  /** Ids of every registered session bound to the profile (cascade force-close candidates). */
  sessionIdsBoundToProfile(profileId: string): string[];
  /**
   * Force-close one session WITHOUT saving (BrowserService.close with
   * saveProfile: false); resolves false when the session is unknown.
   */
  closeSession(sessionId: string, reason: string): Promise<boolean>;
  /** The in-flight open reservation for a session id, when one exists (read-only). */
  inFlightOpen(sessionId: string): { exclaveId: string; hubSessionId: string } | undefined;
  /** Whether a session id is a registered session (read-only). */
  isRegisteredSession(sessionId: string): boolean;
  /**
   * The (exclaveId, hubSessionId) owning a REGISTERED session (read-only).
   * Undefined for unknown ids and for in-flight opens — an in-flight owner
   * is deliberately not resolvable here: the 0.9.17 same-caller
   * profile_in_use recovery only names registered sessions (an in-flight
   * sessionId cannot be closed with browser_close yet), so in-flight owners
   * keep the opaque text.
   */
  sessionOwner(sessionId: string): { exclaveId: string; hubSessionId: string } | undefined;
  /** Marks an in-flight open cancelled so its next checkpoint throws session_terminated. */
  cancelInFlightOpen(sessionId: string): void;
}

export interface BrowserProfileCoordinatorDeps {
  config: ServerConfig;
  navigator: NavigatorClient;
  /**
   * Phase 1 persistent profiles: the Hub database (browser_profiles /
   * browser_profile_secrets registry). Optional so embedders and tests that
   * never use profiles keep working; any profile operation fails closed with
   * profile_storage_disabled when absent.
   */
  db?: Database;
  /** Structured lifecycle log sink (BrowserService's redacted log). */
  log: (entry: Record<string, unknown>) => void;
  /** Session-registry hooks owned by BrowserService. */
  sessions: BrowserProfileSessionHooks;
}

export class BrowserProfileCoordinator {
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
  private readonly log: (entry: Record<string, unknown>) => void;

  constructor(private readonly deps: BrowserProfileCoordinatorDeps) {
    this.log = deps.log;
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
  releaseProfileLock(profileId: string, sessionId: string): void {
    if (this.activeProfileIds.get(profileId) === sessionId) {
      this.activeProfileIds.delete(profileId);
    }
  }

  /** Whether a profile is currently locked by any session. */
  private isProfileLocked(profileId: string): boolean {
    return this.activeProfileIds.has(profileId);
  }

  /**
   * 0.9.17: builds the profile_in_use error for a locked profile. When the
   * lock is held by a REGISTERED session owned by the same (exclaveId,
   * hubSessionId) caller — the same ownership predicate as
   * BrowserService.getForCaller — the error names that session id (message
   * + structured details.sessionId) so the caller can recover a lost
   * sessionId instead of waiting out the idle timeout. Every other owner
   * (different hub session/exclave, unknown id, in-flight open) keeps the
   * opaque catalog text with no sessionId in message or details — foreign
   * sessions never leak.
   */
  private profileInUseError(
    profileId: string,
    caller: { exclaveId: string; hubSessionId: string },
  ): BrowserServiceError {
    const ownerSessionId = this.activeProfileIds.get(profileId);
    if (ownerSessionId !== undefined) {
      const owner = this.deps.sessions.sessionOwner(ownerSessionId);
      if (
        owner !== undefined &&
        owner.exclaveId === caller.exclaveId &&
        owner.hubSessionId === caller.hubSessionId
      ) {
        return new BrowserServiceError(
          "profile_in_use",
          browserProfileInUseOwnedMessage(ownerSessionId),
          { sessionId: ownerSessionId },
        );
      }
    }
    return new BrowserServiceError("profile_in_use", BROWSER_ERROR_MESSAGES.profile_in_use);
  }

  /** Whether a profile id carries a revocation tombstone (round-4 finding 3). */
  isRevoked(profileId: string): boolean {
    return this.revokedProfileIds.has(profileId);
  }

  /**
   * Round-4 finding 3: record a revocation tombstone, bounded (oldest
   * evicted — profile ids are minted fresh and never reused).
   */
  private markProfileRevoked(profileId: string): void {
    if (this.revokedProfileIds.has(profileId)) return;
    this.revokedProfileIds.add(profileId);
    while (this.revokedProfileIds.size > BrowserProfileCoordinator.MAX_REVOKED_PROFILE_IDS) {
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
  assertProfileNotInUse(exclaveId: string, hubSessionId: string, name: string): void {
    const db = this.deps.db;
    if (!db) return;
    const existing = findProfileByName(db, exclaveId, name);
    if (existing !== null && this.isProfileLocked(existing.id)) {
      throw this.profileInUseError(existing.id, { exclaveId, hubSessionId });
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
   * profile_in_use (lock held — 0.9.17: naming the owning sessionId when it
   * belongs to the same (exclaveId, hubSessionId) caller, opaque otherwise)
   * or profile_quota_exceeded (per-exclave cap reached).
   */
  resolveProfileForOpen(
    exclaveId: string,
    hubSessionId: string,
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
        throw this.profileInUseError(existing.id, { exclaveId, hubSessionId });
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
  touchProfileRow(profileId: string): void {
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
  deleteProfileRow(profileId: string): void {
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
  async revokeProfilesForScope(scope: BrowserPolicyChangeScope, reason: string): Promise<number> {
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
      // Force-close every session bound to this profile WITHOUT saving —
      // the credential material they hold is exactly what changed. The
      // session registry stays owned by BrowserService; the coordinator
      // reaches it only through the injected hooks.
      for (const sessionId of this.deps.sessions.sessionIdsBoundToProfile(profileId)) {
        if (await this.deps.sessions.closeSession(sessionId, reason)) closed++;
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
   * session still answers profile_in_use — 0.9.17: naming the owning
   * sessionId when that session belongs to the same (exclaveId, hubSessionId)
   * caller (see profileInUseError), opaque otherwise.
   */
  deleteProfile(exclaveId: string, hubSessionId: string, name: string): void {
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
      // yet registered in the sessions map. Both registries stay owned by
      // BrowserService; the coordinator queries them through the hooks.
      const inFlight = this.deps.sessions.inFlightOpen(ownerSessionId);
      const registered = this.deps.sessions.isRegisteredSession(ownerSessionId);
      if (inFlight !== undefined && !registered) {
        // In-flight open: cancel it and proceed with the delete.
        this.deps.sessions.cancelInFlightOpen(ownerSessionId);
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
        // Registered active session: the delete must fail (0.9.17: with the
        // owning sessionId when it belongs to this same caller).
        throw this.profileInUseError(row.id, { exclaveId, hubSessionId });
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
  async runStartupProfileGc(): Promise<void> {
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
  sweepExpiredProfiles(now: number): void {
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
}
