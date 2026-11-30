/**
 * Single-flight dedup for concurrent upstream reads.
 * N concurrent calls with the same key share one execution of `fn`; the entry
 * is evicted as soon as it settles (never a cache).
 */
export interface SingleFlight {
  run<T>(key: string, fn: () => Promise<T>): Promise<T>;
}

export function createSingleFlight(): SingleFlight {
  const inflight = new Map<string, Promise<unknown>>();

  return {
    run<T>(key: string, fn: () => Promise<T>): Promise<T> {
      const existing = inflight.get(key);
      if (existing !== undefined) return existing as Promise<T>;

      const promise: Promise<T> = fn();
      inflight.set(key, promise);
      const clear = (): void => {
        if (inflight.get(key) === promise) inflight.delete(key);
      };
      void promise.then(clear, clear);
      return promise;
    },
  };
}
