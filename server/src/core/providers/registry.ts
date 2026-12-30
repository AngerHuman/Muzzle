import {
  type ProviderLoader,
  type ProviderRegistry,
  type ProviderSlot,
  RegistryError,
  type SecretProvider,
} from "./port";

interface CachedEntry {
  slot: ProviderSlot;
  inflight: number;
  /**
   * Set by `invalidate`/`dispose` while calls are still in flight: the entry
   * left the map, but its provider must NOT be disposed synchronously under
   * a live call (0.10.4 T12 — a live Vaultwarden key zeroed mid-reveal).
   * Disposal is deferred to the drain of the last in-flight call.
   */
  retired: boolean;
}

/**
 * Lazy per-source provider cache with centralized concurrency enforcement.
 * Every caller (ops reveal, probe, sync, item listing) goes through
 * `withProvider`, so `maxConcurrent` is enforced uniformly and `invalidate`
 * takes effect everywhere immediately.
 */
export function createProviderRegistry(loader: ProviderLoader): ProviderRegistry {
  const entries = new Map<string, CachedEntry>();

  /** Best-effort disposal of one entry's provider. */
  function disposeEntry(entry: CachedEntry): void {
    try {
      void Promise.resolve(entry.slot.provider.dispose?.()).catch(() => undefined);
    } catch {
      // Disposal is best-effort.
    }
  }

  /**
   * Retire an entry that left the map: dispose now when idle, otherwise
   * defer to the drain of its in-flight calls (see `retired`).
   */
  function retireEntry(entry: CachedEntry): void {
    if (entry.inflight > 0) {
      entry.retired = true;
      return;
    }
    disposeEntry(entry);
  }

  function getOrLoad(sourceId: string): CachedEntry {
    const existing = entries.get(sourceId);
    if (existing) return existing;

    const slot = loader(sourceId);
    if (!slot) {
      throw new RegistryError("disabled", sourceId, "source is disabled or unavailable");
    }
    const entry: CachedEntry = {
      slot: {
        provider: slot.provider,
        maxConcurrent: Math.max(1, slot.maxConcurrent),
      },
      inflight: 0,
      retired: false,
    };
    entries.set(sourceId, entry);
    return entry;
  }

  return {
    async withProvider<T>(
      sourceId: string,
      fn: (provider: SecretProvider, signal?: AbortSignal) => Promise<T>,
      signal?: AbortSignal,
    ): Promise<T> {
      const entry = getOrLoad(sourceId);
      if (entry.inflight >= entry.slot.maxConcurrent) {
        throw new RegistryError(
          "inflight_overflow",
          sourceId,
          `source concurrency limit (${entry.slot.maxConcurrent}) reached`,
        );
      }
      entry.inflight += 1;
      try {
        // T21: the caller's op-cancellation signal rides through to the
        // provider fetch; the accounting above is signal-agnostic.
        return await fn(entry.slot.provider, signal);
      } finally {
        entry.inflight -= 1;
        // 0.10.4 T12: an invalidate/dispose that arrived mid-flight retired
        // this entry — now that the last in-flight call drained, dispose the
        // old provider (never synchronously under a live call).
        if (entry.inflight === 0 && entry.retired) disposeEntry(entry);
      }
    },

    invalidate(sourceId: string): void {
      const previous = entries.get(sourceId);
      entries.delete(sourceId);
      if (!previous) return;
      retireEntry(previous);
    },

    dispose(): void {
      for (const entry of entries.values()) {
        retireEntry(entry);
      }
      entries.clear();
    },
  };
}
