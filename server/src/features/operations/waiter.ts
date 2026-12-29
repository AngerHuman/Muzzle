/**
 * The in-process waiter hub for `operations.wait` (0.10.0 PR 1).
 *
 * One waiter slot per operationId with SUPERSEDE-PREVIOUS semantics: a new
 * wait on an operation that already has a waiter resolves the previous waiter
 * immediately with a benign wake (it re-reads the current state from the
 * database), never with a conflict error. A reconnect FIN therefore cannot
 * produce a false `conflict`, and memory stays O(1) per operation — bounded
 * fan-out would still yield spurious conflicts on rapid double-reconnects.
 *
 * The hub carries NO payloads: `notify` is a pure wake nudge and the woken
 * waiter re-reads the row, so a stale snapshot can never ride a notification
 * and no secret can leak through the hub.
 *
 * Restart semantics (per the PR 1 ticket): the hub is in-memory only. A Hub
 * restart drops every waiter (the map simply does not survive the process);
 * active rows are NOT swept at boot — they follow their normal `expires_at`
 * through lazy expiry and the 15 s sweeper. There is no `hub_restarted`
 * status and no restart-resume guarantee; a reconnected client simply calls
 * `operations.wait` again.
 */

export type WaiterWakeReason = "notified" | "timeout" | "aborted";

interface WaiterSlot {
  resolve(reason: WaiterWakeReason): void;
}

export class WaiterHub {
  /** operationId -> the single current waiter slot. */
  private readonly waiters = new Map<string, WaiterSlot>();

  /**
   * Registers a waiter for one operation and resolves when the hub is
   * notified, the timeout fires, or the signal aborts. A waiter already
   * registered for the same operationId is superseded: it resolves
   * immediately with "notified" (a benign wake — it re-reads current state).
   */
  wait(operationId: string, timeoutMs: number, signal?: AbortSignal): Promise<WaiterWakeReason> {
    const previous = this.waiters.get(operationId);
    if (previous !== undefined) {
      this.waiters.delete(operationId);
      previous.resolve("notified");
    }

    return new Promise<WaiterWakeReason>((resolve) => {
      let settled = false;
      const slot: WaiterSlot = {
        resolve: (reason) => finish(reason),
      };
      const finish = (reason: WaiterWakeReason): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        // Only drop the slot if it is still ours — a superseding waiter may
        // already have replaced it.
        if (this.waiters.get(operationId) === slot) {
          this.waiters.delete(operationId);
        }
        resolve(reason);
      };
      const onAbort = (): void => finish("aborted");
      const timer = setTimeout(() => finish("timeout"), Math.max(1, timeoutMs));
      // Never keep the process alive just to time a wait.
      timer.unref?.();
      this.waiters.set(operationId, slot);
      signal?.addEventListener("abort", onAbort, { once: true });
      // Close the window between the early check and the listener registration.
      if (signal?.aborted === true) finish("aborted");
    });
  }

  /**
   * Wakes the current waiter of one operation, if any. Called after state
   * transitions commit (approval, cancel, claim, expiry sweep, exclave
   * revocation) so a connected `operations.wait` answers immediately instead
   * of hanging out its full slice.
   */
  notify(operationId: string): void {
    const slot = this.waiters.get(operationId);
    if (slot === undefined) return;
    this.waiters.delete(operationId);
    slot.resolve("notified");
  }

  /**
   * Wakes every listed operation's waiter (the revocation/expiry cascades).
   */
  notifyAll(operationIds: readonly string[]): void {
    for (const id of operationIds) this.notify(id);
  }

  /** The number of live waiter slots (tests and diagnostics). */
  get size(): number {
    return this.waiters.size;
  }

  /**
   * Drops every waiter, resolving them with a benign wake. Used on shutdown
   * and by tests that simulate a Hub restart (in-memory waiters are lost; the
   * rows themselves are untouched).
   */
  dropAll(): void {
    for (const slot of this.waiters.values()) slot.resolve("notified");
    this.waiters.clear();
  }
}
