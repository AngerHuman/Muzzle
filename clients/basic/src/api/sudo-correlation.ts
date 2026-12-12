import type { SudoDecisionEventPayload } from "@muzzle/protocol/sudo";

/**
 * Correlation map for the `sudo.decision` nudge plane — the reserve for the
 * TODO `approve` policy. v1 auto-approves (the grant rides the `OpResult`), so
 * the nudge is unreachable today, but the wiring is real and unit-tested: one
 * entry per `sudo.request` in flight, settled by the decision, a timeout, an
 * abort or a session-wide `rejectAll` (revoke / session loss) — always
 * fail-closed.
 */

interface DecisionWaiter {
  promise: Promise<SudoDecisionEventPayload>;
  resolve(payload: SudoDecisionEventPayload): void;
  reject(error: Error): void;
  timer?: ReturnType<typeof setTimeout>;
  /** Detaches the AbortSignal listener once the waiter settles or is superseded. */
  detachAbort?: () => void;
}

export class SudoDecisionCorrelator {
  private readonly waiters = new Map<string, DecisionWaiter>();

  /**
   * Registers a waiter for `requestId` and returns its outcome promise. It
   * resolves with the decision nudge; it rejects when no decision arrives in
   * time (`muzzle: sudo_decision: timed out after <ms>ms`), when `signal`
   * aborts (`muzzle: sudo_decision: aborted`) or when `rejectAll` fires.
   * Waiting twice for the same id supersedes: the previous waiter rejects
   * with `muzzle: sudo_decision: superseded`.
   */
  wait(
    requestId: string,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<SudoDecisionEventPayload> {
    const previous = this.waiters.get(requestId);
    if (previous !== undefined) {
      this.waiters.delete(requestId);
      this.detach(previous);
      previous.reject(new Error("muzzle: sudo_decision: superseded"));
    }

    let resolve!: (payload: SudoDecisionEventPayload) => void;
    let reject!: (error: Error) => void;
    const promise = new Promise<SudoDecisionEventPayload>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    // A waiter can settle before anyone awaits it (a revoke racing the
    // request, or a supersede): keep that off the unhandled-rejection path —
    // the real awaiter still observes the same outcome.
    promise.catch(() => undefined);

    const waiter: DecisionWaiter = { promise, resolve, reject };
    this.waiters.set(requestId, waiter);

    if (signal?.aborted === true) {
      this.settle(requestId, waiter, { error: new Error("muzzle: sudo_decision: aborted") });
      return promise;
    }

    const timer = setTimeout(() => {
      this.settle(requestId, waiter, {
        error: new Error(`muzzle: sudo_decision: timed out after ${timeoutMs}ms`),
      });
    }, timeoutMs);
    // Never keep the process alive just to fail a request closed.
    timer.unref?.();
    waiter.timer = timer;

    if (signal !== undefined) {
      const onAbort = (): void => {
        this.settle(requestId, waiter, { error: new Error("muzzle: sudo_decision: aborted") });
      };
      signal.addEventListener("abort", onAbort, { once: true });
      waiter.detachAbort = () => signal.removeEventListener("abort", onAbort);
    }

    return promise;
  }

  /** Feeds a `sudo.decision` nudge; returns false when nobody waits for it. */
  resolve(payload: SudoDecisionEventPayload): boolean {
    const waiter = this.waiters.get(payload.requestId);
    if (waiter === undefined) return false;
    this.settle(payload.requestId, waiter, { payload });
    return true;
  }

  /** Rejects every waiter — the reason is carried verbatim. */
  rejectAll(reason: string): void {
    for (const [requestId, waiter] of Array.from(this.waiters)) {
      this.settle(requestId, waiter, { error: new Error(reason) });
    }
  }

  /**
   * Settles `waiter` once. The map identity check makes a late timer/abort of
   * a superseded (or already-settled) waiter inert: the first outcome wins.
   */
  private settle(
    requestId: string,
    waiter: DecisionWaiter,
    outcome: { payload: SudoDecisionEventPayload } | { error: Error },
  ): void {
    if (this.waiters.get(requestId) !== waiter) return;
    this.waiters.delete(requestId);
    this.detach(waiter);
    if ("payload" in outcome) waiter.resolve(outcome.payload);
    else waiter.reject(outcome.error);
  }

  private detach(waiter: DecisionWaiter): void {
    if (waiter.timer !== undefined) {
      clearTimeout(waiter.timer);
      waiter.timer = undefined;
    }
    waiter.detachAbort?.();
    waiter.detachAbort = undefined;
  }
}
