import { afterEach, describe, expect, test } from "bun:test";
import type { ProviderError } from "../../../core/providers/port";
import { VaultwardenDriver } from "./vaultwarden";
import type { VaultwardenConfig } from "./vaultwarden-config";

/**
 * T21: VaultwardenDriver.fetchJson combines the calling op's cancellation
 * signal with the driver's own timeout via AbortSignal.any — EITHER aborting
 * cancels the fetch (server/src/features/sources/drivers/vaultwarden.ts).
 * The private fetchJson seam is exercised directly with a stubbed global
 * fetch that emulates a real one: it never answers and rejects with the
 * signal's reason when the signal aborts.
 */

interface FetchJsonResult {
  ok: boolean;
  status?: number;
  data?: unknown;
  error?: ProviderError;
  detail?: string;
}

type FetchJsonFn = (
  path: string,
  init: RequestInit,
  redactValues: readonly string[],
  callerSignal?: AbortSignal,
) => Promise<FetchJsonResult>;

/** The private seam under test (TS `private` is compile-time only). */
function fetchJsonOf(driver: VaultwardenDriver): FetchJsonFn {
  const raw = (driver as unknown as { fetchJson: FetchJsonFn }).fetchJson;
  return raw.bind(driver) as FetchJsonFn;
}

function makeDriver(timeoutMs: number): VaultwardenDriver {
  const config: VaultwardenConfig = {
    email: "nobody@example.invalid",
    masterPassword: "test-only-not-a-real-secret",
  };
  return new VaultwardenDriver({
    baseUrl: "https://vaultwarden.example.invalid",
    config,
    timeoutMs,
    outputCapBytes: 4096,
  });
}

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

/**
 * Installs a fetch stub that captures the request signal and hangs until that
 * signal aborts, then rejects with the signal's reason — the way a real fetch
 * behaves (AbortError for a caller abort, TimeoutError for AbortSignal.timeout).
 */
function stubHangingFetch(captured: { signal: AbortSignal | null }): void {
  const stub = (_url: unknown, init?: RequestInit): Promise<Response> => {
    const signal = init?.signal ?? null;
    captured.signal = signal;
    return new Promise<Response>((_resolve, reject) => {
      const onAbort = (): void => reject(signal?.reason);
      if (signal?.aborted === true) {
        onAbort();
        return;
      }
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  };
  globalThis.fetch = stub as unknown as typeof fetch;
}

describe("VaultwardenDriver.fetchJson (T21 combined abort signal)", () => {
  test("the caller's signal aborting cancels the fetch", async () => {
    const driver = makeDriver(60_000);
    const captured: { signal: AbortSignal | null } = { signal: null };
    stubHangingFetch(captured);
    const controller = new AbortController();

    const pending = fetchJsonOf(driver)("/api/sync", { method: "GET" }, [], controller.signal);
    await Bun.sleep(10);
    expect(captured.signal).not.toBeNull();
    expect(captured.signal?.aborted).toBe(false);

    controller.abort();
    const result = await pending;
    // The fetch saw the abort through the combined signal…
    expect(captured.signal?.aborted).toBe(true);
    // …and the failure is attributed to the caller, not the upstream.
    expect(result.ok).toBe(false);
    expect(result.error).toBe("upstream_unavailable");
    expect(result.detail).toBe("request aborted by caller");
  });

  test("the driver's own timeout still cancels the fetch (no caller signal)", async () => {
    const driver = makeDriver(30);
    const captured: { signal: AbortSignal | null } = { signal: null };
    stubHangingFetch(captured);

    const result = await fetchJsonOf(driver)("/api/sync", { method: "GET" }, []);
    expect(captured.signal?.aborted).toBe(true);
    expect(result.ok).toBe(false);
    expect(result.error).toBe("upstream_timeout");
  });

  test("the timeout cancels the fetch even while a live caller signal is attached", async () => {
    const driver = makeDriver(30);
    const captured: { signal: AbortSignal | null } = { signal: null };
    stubHangingFetch(captured);
    const controller = new AbortController();

    const result = await fetchJsonOf(driver)("/api/sync", { method: "GET" }, [], controller.signal);
    expect(controller.signal.aborted).toBe(false);
    expect(captured.signal?.aborted).toBe(true);
    expect(result.ok).toBe(false);
    expect(result.error).toBe("upstream_timeout");
  });

  test("an already-aborted caller signal fails without a fetch ever completing", async () => {
    const driver = makeDriver(60_000);
    const captured: { signal: AbortSignal | null } = { signal: null };
    stubHangingFetch(captured);
    const controller = new AbortController();
    controller.abort();

    const result = await fetchJsonOf(driver)("/api/sync", { method: "GET" }, [], controller.signal);
    expect(result.ok).toBe(false);
    expect(result.error).toBe("upstream_unavailable");
    expect(result.detail).toBe("request aborted by caller");
  });
});
