/**
 * Single-flight dedup for concurrent upstream reads.
 * N concurrent calls with the same key share one execution of `fn`; the entry
 * is evicted as soon as it settles (never a cache).
 *
 * T21: the flight is ref-counted over its waiters. Each `run` call is one
 * waiter; a waiter that passes a `signal` detaches when that signal aborts
 * (its own promise rejects with the abort reason, the shared call keeps
 * running for the remaining waiters). When the LAST waiter detaches, the
 * shared call is aborted through the `AbortSignal` `fn` receives, so the
 * underlying upstream fetch stops instead of lingering for a dead op. A
 * waiter without a signal never detaches early — with no signals involved
 * the behavior is exactly the pre-T21 one.
 *
 * T16: an optional epoch source namespaces every flight key with the CURRENT
 * policy-epoch value, so a policy mutation that lands while a call is in
 * flight makes the next caller start a FRESH execution instead of joining a
 * call that began under stale policy. Waiters already attached to the old
 * flight still settle normally (their caller's RevalidateGate refuses the
 * result); the T21 ref-counted abort is unchanged.
 */
export interface SingleFlight {
  run<T>(key: string, fn: (signal: AbortSignal) => Promise<T>, signal?: AbortSignal): Promise<T>;
}

export interface SingleFlightOptions {
  /** T16: returns the current policy-epoch value used to namespace keys. */
  epoch?: () => number;
}

interface InflightEntry {
  readonly promise: Promise<unknown>;
  readonly controller: AbortController;
  /** Live waiters; a signal-less waiter counts until the call settles. */
  waiters: number;
}

/** The rejection a detached waiter gets when its signal carries no reason. */
function abortReason(signal: AbortSignal): unknown {
  return signal.reason ?? new Error("The operation was aborted");
}

export function createSingleFlight(options: SingleFlightOptions = {}): SingleFlight {
  const inflight = new Map<string, InflightEntry>();

  /**
   * T16: the map key — the caller's key namespaced with the current epoch
   * value when an epoch source is configured.
   */
  function flightKey(key: string): string {
    return options.epoch === undefined ? key : `${key}@${options.epoch()}`;
  }

  /**
   * Detaches one waiter. The last detach aborts the shared call and evicts
   * the entry, so the next caller starts a fresh execution instead of
   * joining a call nobody is waiting on anymore.
   */
  function detach(key: string, entry: InflightEntry): void {
    entry.waiters -= 1;
    if (entry.waiters > 0) return;
    if (inflight.get(key) === entry) inflight.delete(key);
    entry.controller.abort();
  }

  function join<T>(key: string, entry: InflightEntry, signal: AbortSignal | undefined): Promise<T> {
    if (signal === undefined) {
      // No signal: a permanent waiter — the pre-T21 behavior.
      entry.waiters += 1;
      return entry.promise as Promise<T>;
    }
    entry.waiters += 1;
    return new Promise<T>((resolve, reject) => {
      const onAbort = (): void => {
        detach(key, entry);
        reject(abortReason(signal));
      };
      signal.addEventListener("abort", onAbort, { once: true });
      // Close the window between the early check and the listener registration.
      if (signal.aborted) onAbort();
      entry.promise.then(
        (value) => {
          signal.removeEventListener("abort", onAbort);
          resolve(value as T);
        },
        (error: unknown) => {
          signal.removeEventListener("abort", onAbort);
          reject(error);
        },
      );
    });
  }

  return {
    run<T>(key: string, fn: (signal: AbortSignal) => Promise<T>, signal?: AbortSignal): Promise<T> {
      // An already-dead waiter never starts or joins a call.
      if (signal?.aborted === true) return Promise.reject(abortReason(signal));

      const fk = flightKey(key);
      const existing = inflight.get(fk);
      if (existing !== undefined) return join(fk, existing, signal);

      const controller = new AbortController();
      const promise: Promise<T> = fn(controller.signal);
      const entry: InflightEntry = { promise, controller, waiters: 0 };
      inflight.set(fk, entry);
      const clear = (): void => {
        if (inflight.get(fk) === entry) inflight.delete(fk);
      };
      // Also marks a rejection as handled: an aborted shared call that every
      // waiter already detached from must not surface as unhandled.
      void promise.then(clear, clear);
      return join(fk, entry, signal);
    },
  };
}
