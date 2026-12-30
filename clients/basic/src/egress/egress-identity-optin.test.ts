/**
 * 0.10.5 T12b regression tests: the egress-identity worker is lazy/opt-in.
 *
 * The worker dials third-party geo endpoints (which necessarily see the
 * exclave's source IP), so it must NOT probe at startup unless browser.*
 * actually needs an identity or the operator opts in via
 * MUZZLE_EGRESS_IDENTITY. Covered here without any network: a recording
 * fake dial stands in for the policy dialer, so "the worker started" is
 * observable as "the dial was called".
 *
 * The wiring under test mirrors clients/basic/src/index.ts:
 * - mode "lazy" (env absent)   -> new EgressIdentityWorker({ lazy: true }), no start()
 * - mode "eager" (env opt-in)  -> new EgressIdentityWorker(...), start() at startup
 * - mode "off" (env "off")     -> new EgressIdentityWorker(...), never start()ed
 */
import { afterEach, describe, expect, test } from "bun:test";
import type net from "node:net";
import {
  EGRESS_IDENTITY_ENV,
  EgressIdentityWorker,
  egressIdentityModeFromEnv,
} from "./egress-identity";

const workers: EgressIdentityWorker[] = [];
afterEach(() => {
  for (const worker of workers.splice(0)) worker.stop("test-cleanup");
});

/** A fake policy dialer that records every call and always fails the dial. */
function makeRecordingDial(calls: { host: string; port: number }[]) {
  return (host: string, port: number, _dialTimeoutMs: number): Promise<net.Socket> => {
    calls.push({ host, port });
    return Promise.reject(new Error("dial refused by test fake"));
  };
}

function makeWorker(
  calls: { host: string; port: number }[],
  overrides: Partial<ConstructorParameters<typeof EgressIdentityWorker>[0]> = {},
): EgressIdentityWorker {
  const worker = new EgressIdentityWorker({
    dial: makeRecordingDial(calls),
    endpoints: [
      { host: "geo.test", path: "/ok" },
      { host: "geo.test", path: "/ok" },
    ],
    ...overrides,
  });
  workers.push(worker);
  return worker;
}

describe("egressIdentityModeFromEnv", () => {
  test("an absent or blank knob is the lazy default", () => {
    expect(egressIdentityModeFromEnv({})).toBe("lazy");
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: "" })).toBe("lazy");
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: "   " })).toBe("lazy");
  });

  test('"off" (any case, padded) is the hard opt-out', () => {
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: "off" })).toBe("off");
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: "OFF" })).toBe("off");
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: " Off " })).toBe("off");
  });

  test("any other explicit value is the operator opt-in (eager)", () => {
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: "on" })).toBe("eager");
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: "1" })).toBe("eager");
    expect(egressIdentityModeFromEnv({ [EGRESS_IDENTITY_ENV]: "yes" })).toBe("eager");
  });
});

describe("egress-identity worker is not started without browser usage or opt-in", () => {
  test("a lazy worker (the default wiring) never dials before the first browser use", async () => {
    const calls: { host: string; port: number }[] = [];
    const worker = makeWorker(calls, { lazy: true });

    // Construction alone — the getState() wiring — must not probe.
    expect(calls).toEqual([]);
    expect(worker.currentIdentity()).toBeNull();
    // Reading the cache is not a browser use either.
    expect(worker.currentIdentity()).toBeNull();
    await Bun.sleep(20);
    expect(calls).toEqual([]);
  });

  test("the first waitForIdentity (browser.* use) starts a lazy worker exactly once", async () => {
    const calls: { host: string; port: number }[] = [];
    const worker = makeWorker(calls, { lazy: true });

    // The dial fake always fails, so the probe fails over both endpoints and
    // the wait answers the fallback — but the probe DID run.
    expect(await worker.waitForIdentity(1000)).toBeNull();
    expect(calls.length).toBeGreaterThan(0);
    const afterFirstWait = calls.length;

    // A second open after the failed probe must NOT restart it: the
    // backoff schedule owns probing now, the open path answers the fallback.
    expect(await worker.waitForIdentity(50)).toBeNull();
    expect(calls.length).toBe(afterFirstWait);
  });

  test("a worker that was never started (the 'off' wiring) never probes, even on a wait", async () => {
    const calls: { host: string; port: number }[] = [];
    // index.ts constructs the worker with lazy:false and never calls start()
    // when MUZZLE_EGRESS_IDENTITY=off.
    const worker = makeWorker(calls, { lazy: false });

    expect(worker.currentIdentity()).toBeNull();
    expect(await worker.waitForIdentity(50)).toBeNull();
    await Bun.sleep(20);
    expect(calls).toEqual([]);
  });

  test("a non-lazy worker that was never started keeps the old contract: a wait never probes", async () => {
    const calls: { host: string; port: number }[] = [];
    const worker = makeWorker(calls); // lazy defaults to false

    expect(await worker.waitForIdentity(50)).toBeNull();
    expect(calls).toEqual([]);
  });

  test("the eager opt-in wiring (explicit start()) probes without any browser use", async () => {
    const calls: { host: string; port: number }[] = [];
    const worker = makeWorker(calls); // lazy:false, started explicitly below

    // index.ts: if (egressIdentityMode === "eager") egressIdentity.start();
    worker.start();
    await Bun.sleep(20);
    expect(calls.length).toBeGreaterThan(0);
  });

  test("a lazy worker stopped before first use never starts (stdin EOF / self-update)", async () => {
    const calls: { host: string; port: number }[] = [];
    const worker = makeWorker(calls, { lazy: true });

    worker.stop("stdin_closed");
    expect(await worker.waitForIdentity(50)).toBeNull();
    await Bun.sleep(20);
    expect(calls).toEqual([]);
  });
});
