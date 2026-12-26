import { describe, expect, test } from "bun:test";
import { DEFAULT_DEAD_WINDOW_MS, DEFAULT_HEARTBEAT_MS, type TunnelCloseInfo } from "@muzzle/tunnel";
import { DUPLICATE_MESSAGE, TERMINAL_MESSAGE, UNTRUSTED_SERVER_MESSAGE } from "./close";
import { createReconnectPolicy, DEFAULT_STALE_WINDOW_MS, duplicateDelay } from "./reconnect";

function closeInfo(overrides: Partial<TunnelCloseInfo> = {}): TunnelCloseInfo {
  return {
    code: 4409,
    reason: "session_conflict",
    initiatedBy: "peer",
    ...overrides,
  };
}

describe("duplicateDelay", () => {
  test("the explicit host wait wins verbatim — no jitter, no bye value", () => {
    expect(duplicateDelay(closeInfo({ retryAfterMs: 30_000 }), 15)).toBe(15);
  });

  test("the bye's retryAfterMs paces with 500..750 ms of jitter", () => {
    const delay = duplicateDelay(closeInfo({ retryAfterMs: 30 }), undefined);
    // 30 ms advertised + the jitter band, never the 60 s default.
    expect(delay).toBeGreaterThanOrEqual(530);
    expect(delay).toBeLessThanOrEqual(780);
  });

  test("a conflict carrying no wait falls back to the default window", () => {
    const delay = duplicateDelay(closeInfo(), undefined);
    expect(delay).toBeGreaterThanOrEqual(DEFAULT_STALE_WINDOW_MS + 500);
    expect(delay).toBeLessThanOrEqual(DEFAULT_STALE_WINDOW_MS + 750);
  });

  test("the 4409 stale window is distinct from the kernel timing matrix", () => {
    // Duplicate-session pacing (4409) and kernel liveness (deadWindowMs /
    // 4408) answer different questions and must never share one value.
    expect(DEFAULT_STALE_WINDOW_MS).toBe(60_000);
    expect(DEFAULT_STALE_WINDOW_MS).not.toBe(DEFAULT_HEARTBEAT_MS);
    expect(DEFAULT_STALE_WINDOW_MS).not.toBe(DEFAULT_DEAD_WINDOW_MS);
  });
});

describe("createReconnectPolicy", () => {
  test("consecutive 4409s are stale-paced and the third is terminal", () => {
    const retries: Array<[number, number]> = [];
    const terminals: Array<[number, string]> = [];
    let backoffCalls = 0;
    const policy = createReconnectPolicy({
      backoff: () => {
        backoffCalls += 1;
        return 5;
      },
      onRetry: (code, delayMs) => retries.push([code, delayMs]),
      onTerminal: (code, message) => terminals.push([code, message]),
    });

    // A duplicate close is never paced by the normal reconnect backoff.
    const first = policy.nextDelayMs(1, closeInfo({ retryAfterMs: 30 }));
    const second = policy.nextDelayMs(2, closeInfo({ retryAfterMs: 30 }));
    expect(first).not.toBeNull();
    expect(second).not.toBeNull();
    expect(backoffCalls).toBe(0);
    for (const [, delayMs] of retries) {
      expect(delayMs).toBeGreaterThanOrEqual(530);
      expect(delayMs).toBeLessThanOrEqual(780);
    }

    expect(policy.nextDelayMs(3, closeInfo({ retryAfterMs: 30 }))).toBeNull();
    expect(terminals).toEqual([[4409, DUPLICATE_MESSAGE]]);
  });

  test("a fresh welcome resets the duplicate counter", () => {
    const terminals: Array<[number, string]> = [];
    const policy = createReconnectPolicy({
      backoff: () => 5,
      onRetry: () => {},
      onTerminal: (code, message) => terminals.push([code, message]),
    });

    policy.nextDelayMs(1, closeInfo());
    policy.nextDelayMs(2, closeInfo());
    policy.resetDuplicates();

    // After the reset the next conflict is paced again, not terminal.
    expect(policy.nextDelayMs(3, closeInfo())).not.toBeNull();
    expect(terminals).toHaveLength(0);
  });

  test("a planned peer BYE paces on the reconnect backoff", () => {
    const retries: Array<[number, number]> = [];
    const policy = createReconnectPolicy({
      backoff: () => 7,
      onRetry: (code, delayMs) => retries.push([code, delayMs]),
      onTerminal: () => {},
    });

    expect(policy.nextDelayMs(1, closeInfo({ code: 1000 }))).toBe(7);
    expect(policy.nextDelayMs(2, closeInfo({ code: 1001 }))).toBe(7);
    expect(retries).toEqual([
      [1000, 7],
      [1001, 7],
    ]);
  });

  test("terminal close codes 4401/4402/4403 return terminal immediately without backoff", () => {
    // The non-4409 terminal codes (bad/revoked client certificate, untrusted
    // server identity) never retry: no backoff call, no onRetry, one
    // onTerminal per close with the code's own message — on the first
    // attempt and on any later one alike.
    for (const [code, message, reason] of [
      [4401, TERMINAL_MESSAGE, "invalid certificate"],
      [4402, UNTRUSTED_SERVER_MESSAGE, "pin mismatch"],
      [4403, TERMINAL_MESSAGE, "revoked"],
    ] as const) {
      const retries: Array<[number, number]> = [];
      const terminals: Array<[number, string]> = [];
      let backoffCalls = 0;
      const policy = createReconnectPolicy({
        backoff: () => {
          backoffCalls += 1;
          return 5;
        },
        onRetry: (retryCode, delayMs) => retries.push([retryCode, delayMs]),
        onTerminal: (terminalCode, terminalMessage) =>
          terminals.push([terminalCode, terminalMessage]),
      });

      expect(policy.nextDelayMs(1, closeInfo({ code, reason }))).toBeNull();
      expect(policy.nextDelayMs(2, closeInfo({ code, reason }))).toBeNull();
      expect(backoffCalls).toBe(0);
      expect(retries).toEqual([]);
      expect(terminals).toEqual([
        [code, message],
        [code, message],
      ]);

      // A terminal verdict never touches the 4409 duplicate counter: a
      // conflict afterwards is still stale-paced, not terminal.
      expect(policy.nextDelayMs(3, closeInfo())).not.toBeNull();
      expect(terminals).toHaveLength(2);
    }
  });

  test("a 4408 kernel dead-window close stays transient and backoff-paced", () => {
    // 4408 is the kernel's no-inbound liveness close (deadWindowMs), not a
    // duplicate-session conflict: it reconnects on the plain backoff and
    // never waits out the 4409 stale window.
    const retries: Array<[number, number]> = [];
    const terminals: Array<[number, string]> = [];
    const policy = createReconnectPolicy({
      backoff: () => 7,
      onRetry: (code, delayMs) => retries.push([code, delayMs]),
      onTerminal: (code, message) => terminals.push([code, message]),
    });

    const delay = policy.nextDelayMs(1, closeInfo({ code: 4408, reason: "dead window exceeded" }));
    expect(delay).toBe(7);
    expect(retries).toEqual([[4408, 7]]);
    expect(terminals).toHaveLength(0);
    // Explicitly not stale-paced.
    expect(delay).toBeLessThan(DEFAULT_STALE_WINDOW_MS);
  });
});
