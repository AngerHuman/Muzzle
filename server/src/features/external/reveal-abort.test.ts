import { describe, expect, test } from "bun:test";
import type { ProviderRegistry, ProviderReveal, SecretProvider } from "../../core/providers/port";
import { createSingleFlight } from "../../core/providers/singleflight";
import { type RevealBindingRef, revealExternalBinding } from "./reveal";

/**
 * T21: abort propagation through the external reveal core
 * (server/src/features/external/reveal.ts). A fake provider observes the
 * AbortSignal it is handed, standing in for the upstream fetch: an aborted op
 * must stop the underlying fetch, but a shared (single-flighted) call must
 * keep running while another waiter remains.
 */

interface FakeCall {
  readonly signal: AbortSignal | undefined;
  resolve(value: ProviderReveal): void;
}

/** A registry whose provider records every reveal call and never answers unless told. */
function makeRegistry(calls: FakeCall[]): ProviderRegistry {
  const provider: SecretProvider = {
    probe: async () => ({ ok: true }),
    list: async () => ({ items: [] }),
    reveal: (_ref, signal) =>
      new Promise<ProviderReveal>((resolve, reject) => {
        calls.push({ signal, resolve });
        // A real fetch rejects when its signal aborts.
        signal?.addEventListener("abort", () => reject(signal.reason), { once: true });
      }),
  };
  return {
    withProvider: (_sourceId, fn, signal) => fn(provider, signal),
    invalidate: () => {},
    dispose: () => {},
  };
}

const BINDING: RevealBindingRef = {
  sourceId: "src_1",
  externalRef: "item-1",
  refreshMode: "op",
  revision: null,
};

const TARGETS = ["password"] as const;

describe("revealExternalBinding (T21 abort propagation)", () => {
  test("an aborted op stops the underlying provider fetch (single waiter, with flight)", async () => {
    const calls: FakeCall[] = [];
    const registry = makeRegistry(calls);
    const flight = createSingleFlight();
    const controller = new AbortController();

    const pending = revealExternalBinding(registry, flight, BINDING, TARGETS, controller.signal);
    await Bun.sleep(10);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.signal?.aborted).toBe(false);

    controller.abort();
    // The waiter stops waiting (mapped to a neutral driver failure)…
    const result = await pending;
    expect(result.ok).toBe(false);
    // …and the underlying fetch observed the abort: this was the last waiter.
    expect(calls[0]?.signal?.aborted).toBe(true);
  });

  test("a shared call is NOT aborted while another waiter remains", async () => {
    const calls: FakeCall[] = [];
    const registry = makeRegistry(calls);
    const flight = createSingleFlight();
    const first = new AbortController();
    const second = new AbortController();

    const a = revealExternalBinding(registry, flight, BINDING, TARGETS, first.signal);
    const b = revealExternalBinding(registry, flight, BINDING, TARGETS, second.signal);
    await Bun.sleep(10);
    // Single-flight dedup: one provider call shared by both waiters.
    expect(calls).toHaveLength(1);

    first.abort();
    const abortedResult = await a;
    expect(abortedResult.ok).toBe(false);
    // The shared fetch keeps running for the second waiter.
    expect(calls[0]?.signal?.aborted).toBe(false);

    calls[0]?.resolve({ fields: { password: "pw" }, freshness: "op" });
    await expect(b).resolves.toEqual({ ok: true, values: { password: "pw" } });
    expect(calls[0]?.signal?.aborted).toBe(false);
  });

  test("without a flight the caller's own signal rides straight into the provider fetch", async () => {
    const calls: FakeCall[] = [];
    const registry = makeRegistry(calls);
    const controller = new AbortController();

    const pending = revealExternalBinding(registry, undefined, BINDING, TARGETS, controller.signal);
    await Bun.sleep(10);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.signal).toBe(controller.signal);

    controller.abort();
    const result = await pending;
    expect(result.ok).toBe(false);
    expect(calls[0]?.signal?.aborted).toBe(true);
  });

  test("an already-aborted signal never reaches the provider", async () => {
    const calls: FakeCall[] = [];
    const registry = makeRegistry(calls);
    const flight = createSingleFlight();
    const controller = new AbortController();
    controller.abort();

    const result = await revealExternalBinding(
      registry,
      flight,
      BINDING,
      TARGETS,
      controller.signal,
    );
    expect(result.ok).toBe(false);
    expect(calls).toHaveLength(0);
  });

  test("no signal: the reveal behaves exactly as before T21", async () => {
    const calls: FakeCall[] = [];
    const registry = makeRegistry(calls);
    const flight = createSingleFlight();

    const pending = revealExternalBinding(registry, flight, BINDING, TARGETS);
    await Bun.sleep(10);
    expect(calls).toHaveLength(1);
    expect(calls[0]?.signal?.aborted).toBe(false);

    calls[0]?.resolve({ fields: { password: "pw" }, freshness: "op" });
    await expect(pending).resolves.toEqual({ ok: true, values: { password: "pw" } });
  });
});
