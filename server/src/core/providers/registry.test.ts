import { describe, expect, test } from "bun:test";
import type { ExternalRef, ProviderLoader, SecretProvider } from "./port";
import { createProviderRegistry } from "./registry";

/**
 * Unit tests for the lazy provider registry (server/src/core/providers/registry.ts):
 * the concurrency envelope, the lazy load, and the 0.10.4 T12 invalidate
 * semantics — a provider with in-flight calls is NEVER disposed synchronously.
 */

function fakeProvider(name: string, log: string[]): SecretProvider {
  return {
    probe: async () => ({ ok: true }),
    list: async () => ({ items: [] }),
    reveal: async (_ref: ExternalRef) => ({
      fields: {},
      freshness: "cache",
    }),
    dispose: () => {
      log.push(`dispose:${name}`);
    },
  };
}

function makeLoader(log: string[], names: string[] = ["prov"]): ProviderLoader {
  let next = 0;
  return (sourceId: string) => {
    const name = names[Math.min(next, names.length - 1)] as string;
    next += 1;
    log.push(`load:${sourceId}:${name}`);
    return { provider: fakeProvider(name, log), maxConcurrent: 2 };
  };
}

describe("createProviderRegistry", () => {
  test("loads lazily and reuses the cached provider", async () => {
    const log: string[] = [];
    const registry = createProviderRegistry(makeLoader(log));
    await registry.withProvider("src", async () => "a");
    await registry.withProvider("src", async () => "b");
    expect(log.filter((line) => line.startsWith("load:"))).toEqual(["load:src:prov"]);
  });

  test("enforces maxConcurrent and answers inflight_overflow", async () => {
    const log: string[] = [];
    const registry = createProviderRegistry(makeLoader(log));
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const first = registry.withProvider("src", async () => gate);
    const second = registry.withProvider("src", async () => gate);
    await expect(registry.withProvider("src", async () => "third")).rejects.toMatchObject({
      code: "inflight_overflow",
    });
    release();
    await first;
    await second;
  });

  test("invalidate disposes an idle provider immediately", async () => {
    const log: string[] = [];
    const registry = createProviderRegistry(makeLoader(log));
    await registry.withProvider("src", async () => "a");
    registry.invalidate("src");
    expect(log).toContain("dispose:prov");
    // The next call loads a fresh provider.
    await registry.withProvider("src", async () => "b");
    expect(log.filter((line) => line.startsWith("load:"))).toHaveLength(2);
  });

  test("0.10.4 T12: invalidate never disposes a provider synchronously under an in-flight call", async () => {
    const log: string[] = [];
    const registry = createProviderRegistry(makeLoader(log, ["old", "new"]));
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });

    const inflight = registry.withProvider("src", async () => gate);
    // The invalidate arrives while the reveal is live: the old provider must
    // NOT be disposed yet (a live Vaultwarden key zeroed mid-reveal).
    registry.invalidate("src");
    expect(log).not.toContain("dispose:old");

    // A new call already gets a fresh provider.
    await registry.withProvider("src", async () => "fresh");
    expect(log).toContain("load:src:new");
    expect(log).not.toContain("dispose:old");

    // Once the in-flight call drains, the retired provider is disposed.
    release();
    await inflight;
    expect(log).toContain("dispose:old");
  });

  test("0.10.4 T12: dispose defers live providers the same way", async () => {
    const log: string[] = [];
    const registry = createProviderRegistry(makeLoader(log));
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });

    const inflight = registry.withProvider("src", async () => gate);
    registry.dispose();
    expect(log).not.toContain("dispose:prov");
    release();
    await inflight;
    expect(log).toContain("dispose:prov");
  });
});
