import { describe, expect, test } from "bun:test";
import { createSingleFlight } from "./singleflight";

/**
 * T21: the ref-counted single-flight (server/src/core/providers/singleflight.ts).
 * A waiter that passes a signal detaches when it aborts; the shared call is
 * aborted through the signal `fn` receives only when the LAST waiter detaches.
 * With no signals involved the pre-T21 behavior is unchanged.
 */

describe("createSingleFlight (T21 ref-counted abort)", () => {
  test("no signals: concurrent calls share one execution, evicted after settle", async () => {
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
    release("value");
    await expect(a).resolves.toBe("value");
    await expect(b).resolves.toBe("value");

    // Settled entries are evicted (never a cache): the next call re-executes.
    await expect(flight.run("k", fn)).resolves.toBe("value");
    expect(executions).toBe(2);
  });

  test("the last waiter aborting aborts the underlying shared call", async () => {
    const flight = createSingleFlight();
    const controller = new AbortController();
    let sharedSignal: AbortSignal | undefined;
    let started = 0;

    const pending = flight.run(
      "k",
      (signal) => {
        started += 1;
        sharedSignal = signal;
        // An underlying fetch that honors its signal.
        return new Promise<string>((_resolve, reject) => {
          signal.addEventListener("abort", () => reject(signal.reason), { once: true });
        });
      },
      controller.signal,
    );
    expect(started).toBe(1);
    expect(sharedSignal?.aborted).toBe(false);

    controller.abort();
    // The waiter stops waiting with the abort reason…
    await expect(pending).rejects.toBe(controller.signal.reason);
    // …and the underlying shared call observed the abort.
    expect(sharedSignal?.aborted).toBe(true);
  });

  test("one waiter aborting does NOT abort the call while another waiter remains", async () => {
    const flight = createSingleFlight();
    const first = new AbortController();
    const second = new AbortController();
    let sharedSignal: AbortSignal | undefined;
    let release: (value: string) => void = () => {};
    const gate = new Promise<string>((resolve) => {
      release = resolve;
    });
    const fn = (signal: AbortSignal) => {
      sharedSignal = signal;
      return gate;
    };

    const a = flight.run("k", fn, first.signal);
    const b = flight.run("k", fn, second.signal);
    expect(sharedSignal?.aborted).toBe(false);

    first.abort();
    await expect(a).rejects.toBe(first.signal.reason);
    // The shared call keeps running for the remaining waiter.
    expect(sharedSignal?.aborted).toBe(false);

    release("shared-value");
    await expect(b).resolves.toBe("shared-value");
    expect(sharedSignal?.aborted).toBe(false);
  });

  test("a signal-less waiter keeps the shared call alive when a signaled waiter aborts", async () => {
    const flight = createSingleFlight();
    const controller = new AbortController();
    let sharedSignal: AbortSignal | undefined;
    let release: (value: string) => void = () => {};
    const gate = new Promise<string>((resolve) => {
      release = resolve;
    });
    const fn = (signal: AbortSignal) => {
      sharedSignal = signal;
      return gate;
    };

    const signaled = flight.run("k", fn, controller.signal);
    const permanent = flight.run("k", fn);
    controller.abort();
    await expect(signaled).rejects.toBe(controller.signal.reason);
    expect(sharedSignal?.aborted).toBe(false);

    release("kept-alive");
    await expect(permanent).resolves.toBe("kept-alive");
  });

  test("an already-aborted signal never starts or joins a call", async () => {
    const flight = createSingleFlight();
    const controller = new AbortController();
    controller.abort();
    let started = 0;
    const fn = () => {
      started += 1;
      return Promise.resolve("value");
    };

    await expect(flight.run("k", fn, controller.signal)).rejects.toBe(controller.signal.reason);
    expect(started).toBe(0);
  });

  test("a waiter that aborts after the call settled still gets the settled value", async () => {
    const flight = createSingleFlight();
    const controller = new AbortController();
    const settled = flight.run("k", () => Promise.resolve("done"), controller.signal);
    await expect(settled).resolves.toBe("done");
    // A late abort of a waiter whose call already settled is a no-op.
    controller.abort();
    await expect(settled).resolves.toBe("done");
  });
});
