import { describe, expect, test } from "bun:test";
import { createSingleFlight } from "./singleflight";

/**
 * T16: the epoch-keyed single-flight (server/src/core/providers/singleflight.ts).
 * With an epoch source configured, every flight key is namespaced with the
 * CURRENT epoch value: a policy mutation that lands while a call is in flight
 * makes the next caller start a FRESH execution instead of joining a call
 * that began under stale policy. Waiters already attached to the old flight
 * still settle, and the T21 ref-counted abort is unchanged.
 */

describe("createSingleFlight (T16 epoch keying)", () => {
  test("callers in the same epoch still share one execution", async () => {
    const epoch = 1;
    const flight = createSingleFlight({ epoch: () => epoch });
    let executions = 0;
    let release: (value: string) => void = () => {};
    const gate = new Promise<string>((resolve) => {
      release = resolve;
    });
    const fn = () => {
      executions += 1;
      return gate;
    };

    const a = flight.run("k", fn);
    const b = flight.run("k", fn);
    expect(executions).toBe(1);
    release("value");
    await expect(a).resolves.toBe("value");
    await expect(b).resolves.toBe("value");
  });

  test("a policy change mid-flight starts a fresh execution for the next caller", async () => {
    let epoch = 1;
    const flight = createSingleFlight({ epoch: () => epoch });
    const releases: Array<(value: string) => void> = [];
    let executions = 0;
    const fn = () => {
      executions += 1;
      return new Promise<string>((resolve) => {
        releases.push(resolve);
      });
    };

    const first = flight.run("k", fn);
    expect(executions).toBe(1);

    // The policy epoch moves while the first call is in flight…
    epoch = 2;
    // …so the next caller does NOT join the stale call.
    const second = flight.run("k", fn);
    expect(executions).toBe(2);

    // Both calls settle independently; the old waiter still gets its own
    // result (its caller's RevalidateGate is what refuses it).
    releases[0]?.("old-policy-value");
    releases[1]?.("new-policy-value");
    await expect(first).resolves.toBe("old-policy-value");
    await expect(second).resolves.toBe("new-policy-value");

    // Once both settled, a caller in the current epoch starts clean again.
    epoch = 3;
    const third = flight.run("k", fn);
    expect(executions).toBe(3);
    releases[2]?.("third-value");
    await expect(third).resolves.toBe("third-value");
  });

  test("the T21 ref-counted abort still works with epoch keying", async () => {
    let epoch = 1;
    const flight = createSingleFlight({ epoch: () => epoch });
    const controller = new AbortController();
    let sharedSignal: AbortSignal | undefined;

    const pending = flight.run(
      "k",
      (signal) => {
        sharedSignal = signal;
        return new Promise<string>((_resolve, reject) => {
          signal.addEventListener("abort", () => reject(signal.reason), { once: true });
        });
      },
      controller.signal,
    );
    expect(sharedSignal?.aborted).toBe(false);

    controller.abort();
    await expect(pending).rejects.toBe(controller.signal.reason);
    expect(sharedSignal?.aborted).toBe(true);

    // A caller in a new epoch is unaffected by the aborted old flight.
    epoch = 2;
    await expect(flight.run("k", () => Promise.resolve("fresh"))).resolves.toBe("fresh");
  });

  test("without an epoch source the keying is exactly the pre-T16 behavior", async () => {
    const flight = createSingleFlight();
    let executions = 0;
    let release: (value: string) => void = () => {};
    const gate = new Promise<string>((resolve) => {
      release = resolve;
    });
    const fn = () => {
      executions += 1;
      return gate;
    };
    const a = flight.run("k", fn);
    const b = flight.run("k", fn);
    expect(executions).toBe(1);
    release("v");
    await expect(a).resolves.toBe("v");
    await expect(b).resolves.toBe("v");
  });
});
