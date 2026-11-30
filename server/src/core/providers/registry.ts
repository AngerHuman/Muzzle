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
}

/**
 * Lazy per-source provider cache with centralized concurrency enforcement.
 * Every caller (ops reveal, probe, sync, item listing) goes through
 * `withProvider`, so `maxConcurrent` is enforced uniformly and `invalidate`
 * takes effect everywhere immediately.
 */
export function createProviderRegistry(loader: ProviderLoader): ProviderRegistry {
  const entries = new Map<string, CachedEntry>();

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
    };
    entries.set(sourceId, entry);
    return entry;
  }

  return {
    async withProvider<T>(
      sourceId: string,
      fn: (provider: SecretProvider) => Promise<T>,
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
        return await fn(entry.slot.provider);
      } finally {
        entry.inflight -= 1;
      }
    },

    invalidate(sourceId: string): void {
      const previous = entries.get(sourceId);
      entries.delete(sourceId);
      if (!previous) return;
      try {
        void Promise.resolve(previous.slot.provider.dispose?.()).catch(() => undefined);
      } catch {
        // Disposal is best-effort.
      }
    },

    dispose(): void {
      for (const entry of entries.values()) {
        try {
          void Promise.resolve(entry.slot.provider.dispose?.()).catch(() => undefined);
        } catch {
          // Best-effort.
        }
      }
      entries.clear();
    },
  };
}
