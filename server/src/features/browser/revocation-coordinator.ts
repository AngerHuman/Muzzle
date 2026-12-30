/**
 * Browser feature: the fail-closed revocation coordinator (0.10.7 T16).
 *
 * Owns the revocation mechanics BrowserService delegates to it, extracted the
 * same way profile-coordinator.ts was (ticket 8e4e5) — session-registry
 * ownership stays in service.ts and is reached only through injected
 * closures:
 *
 * - the navigator-close TOMBSTONES: a close whose navigator call failed (or
 *   hit the Hub-side timeout) removed the Hub registry entry but may have
 *   left the navigator context — and its cookies — alive. The tombstone
 *   records the debt; the reconcile pass retries it with bounded attempts.
 * - the PARALLEL CLOSE with a Hub-side timeout: a policy revocation sweep
 *   closes every in-scope session CONCURRENTLY, each wait bounded, so one
 *   slow or hung navigator cannot serialize or stall the sweep. Local
 *   teardown already ran synchronously inside BrowserService.close; a
 *   timed-out wait tombstones the navigator side for the reconcile pass.
 * - the RETRY / RECONCILE pass: re-issues the tombstoned navigator closes
 *   (never saving a profile — a retry is always a forced close), clearing
 *   tombstones that succeed and dropping them after a bounded number of
 *   attempts. Wired into the navigator health probe's healthy branch and
 *   exposed for tests; a Hub restart needs no reconcile — the boot GC
 *   (navigator revokeStale + profile startup GC in service.start()) wipes
 *   everything a previous process left behind.
 *
 * The synchronous revoked barrier itself (revocation tombstones marked
 * before the first await) lives in profile-coordinator.ts and is unchanged.
 */

/** Hub-side bound for one close wait inside a parallel revocation sweep. */
export const REVOCATION_CLOSE_TIMEOUT_MS = 15_000;

/** Bounded retry attempts for one tombstoned close before it is dropped. */
export const CLOSE_RETRY_MAX_ATTEMPTS = 3;

export interface RevocationCoordinatorDeps {
  /** Structured lifecycle log sink (BrowserService's redacted log). */
  log: (entry: Record<string, unknown>) => void;
  /** Hub-side bound for one close wait inside a parallel sweep. */
  closeTimeoutMs: number;
  /** Bounded retry attempts for one tombstoned close before it is dropped. */
  maxRetryAttempts: number;
}

interface PendingClose {
  reason: string;
  attempts: number;
}

type CloseOutcome = "closed" | "unknown" | "timeout" | "failed";

export class RevocationCoordinator {
  /**
   * Navigator closes that failed or timed out and still owe a retry. Bounded
   * by construction: entries are added only for session ids the Hub minted
   * and removes them on success, on attempt exhaustion, on clear() (stop) —
   * and a Hub restart drops the whole map with the process.
   */
  private readonly pending = new Map<string, PendingClose>();

  constructor(private readonly deps: RevocationCoordinatorDeps) {}

  /**
   * Tombstone a navigator close that failed: the Hub-side teardown already
   * happened, but the navigator may still hold the context. Idempotent — the
   * first reason wins. Metadata only: session id and a fixed reason string,
   * never page content or credential material.
   */
  recordFailedClose(sessionId: string, reason: string): void {
    if (this.pending.has(sessionId)) return;
    this.pending.set(sessionId, { reason, attempts: 0 });
    this.deps.log({
      ts: new Date().toISOString(),
      event: "session.close_tombstoned",
      sessionId,
      reason,
    });
  }

  /** Whether a session id carries an outstanding close tombstone. */
  hasPendingClose(sessionId: string): boolean {
    return this.pending.has(sessionId);
  }

  /** The number of outstanding close tombstones. */
  get pendingCloseCount(): number {
    return this.pending.size;
  }

  /**
   * Parallel close with a Hub-side timeout (T16): every id closes
   * CONCURRENTLY and each wait is bounded by `closeTimeoutMs` — a slow
   * navigator must not serialize the sweep or stall it past the bound.
   *
   * `close` resolves true when the session was torn down, false when the id
   * was unknown (no tombstone — there is no Hub registry entry to reconcile).
   * A wait that hits the timeout tombstones the navigator side for the
   * reconcile pass and still counts as closed: the local teardown inside
   * BrowserService.close ran synchronously before its navigator await.
   *
   * Returns the number of sessions torn down.
   */
  async closeParallel(
    sessionIds: readonly string[],
    close: (sessionId: string) => Promise<boolean>,
  ): Promise<number> {
    const outcomes = await Promise.all(
      sessionIds.map((sessionId) => this.closeOne(sessionId, close)),
    );
    return outcomes.filter((outcome) => outcome === "closed" || outcome === "timeout").length;
  }

  private async closeOne(
    sessionId: string,
    close: (sessionId: string) => Promise<boolean>,
  ): Promise<CloseOutcome> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<"timeout">((resolve) => {
      timer = setTimeout(() => resolve("timeout"), this.deps.closeTimeoutMs);
      timer.unref?.();
    });
    try {
      const outcome = await Promise.race([
        close(sessionId).then(
          (closed) => (closed ? ("closed" as const) : ("unknown" as const)),
          () => "failed" as const,
        ),
        timeout,
      ]);
      if (outcome === "timeout") {
        // Local teardown already ran; the navigator side may still hold the
        // context — tombstone it for the reconcile pass.
        this.recordFailedClose(sessionId, "close timeout");
      } else if (outcome === "failed") {
        // Defensive: BrowserService.close swallows navigator errors itself
        // (and tombstones them there); a rejection here means the close broke
        // outside that guard — tombstone rather than silently drop the debt.
        this.recordFailedClose(sessionId, "close failed");
      }
      return outcome;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  /**
   * The reconcile pass (T16): retries every tombstoned navigator close
   * sequentially (the set is small and bounded), clearing tombstones that
   * succeed and dropping them once `maxRetryAttempts` is exhausted — a
   * navigator that stays down is covered by the health-loss termination and
   * the next Hub boot's revokeStale, not by an unbounded retry loop.
   *
   * `retry` must NEVER save a profile: a retried close is always forced.
   * Returns the number of tombstones cleared by a successful retry.
   */
  async retryPending(
    retry: (sessionId: string, reason: string) => Promise<boolean>,
  ): Promise<number> {
    let retried = 0;
    for (const [sessionId, pending] of [...this.pending.entries()]) {
      let ok = false;
      try {
        ok = await retry(sessionId, pending.reason);
      } catch {
        ok = false;
      }
      if (ok) {
        this.pending.delete(sessionId);
        retried += 1;
        this.deps.log({
          ts: new Date().toISOString(),
          event: "session.close_retried",
          sessionId,
        });
        continue;
      }
      pending.attempts += 1;
      if (pending.attempts >= this.deps.maxRetryAttempts) {
        this.pending.delete(sessionId);
        this.deps.log({
          ts: new Date().toISOString(),
          event: "session.close_retry_exhausted",
          sessionId,
          attempts: pending.attempts,
        });
      }
    }
    return retried;
  }

  /** Drops every tombstone (service stop — no timer or retry may outlive it). */
  clear(): void {
    this.pending.clear();
  }
}
