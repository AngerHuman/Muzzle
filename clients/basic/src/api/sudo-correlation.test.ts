import { describe, expect, test } from "bun:test";
import { SudoDecisionCorrelator } from "./sudo-correlation";

describe("SudoDecisionCorrelator", () => {
  test("resolve settles the waiter with the decision nudge", async () => {
    const correlator = new SudoDecisionCorrelator();
    const waiting = correlator.wait("sr_1", 5_000);

    expect(correlator.resolve({ requestId: "sr_1", decision: "approve" })).toBe(true);
    expect(await waiting).toEqual({ requestId: "sr_1", decision: "approve" });
  });

  test("resolve returns false when nobody waits for the requestId", () => {
    const correlator = new SudoDecisionCorrelator();
    expect(correlator.resolve({ requestId: "ghost", decision: "deny" })).toBe(false);
  });

  test("wait rejects when no decision arrives before the timeout", async () => {
    const correlator = new SudoDecisionCorrelator();
    await expect(correlator.wait("sr_1", 20)).rejects.toThrow(
      "muzzle: sudo_decision: timed out after 20ms",
    );
  });

  test("an abort rejects the waiter", async () => {
    const correlator = new SudoDecisionCorrelator();
    const controller = new AbortController();
    const waiting = correlator.wait("sr_1", 5_000, controller.signal);

    controller.abort();

    await expect(waiting).rejects.toThrow("muzzle: sudo_decision: aborted");
  });

  test("an already-aborted signal rejects immediately", async () => {
    const correlator = new SudoDecisionCorrelator();
    const controller = new AbortController();
    controller.abort();

    await expect(correlator.wait("sr_1", 5_000, controller.signal)).rejects.toThrow(
      "muzzle: sudo_decision: aborted",
    );
  });

  test("rejectAll rejects every waiter with the reason verbatim", async () => {
    const correlator = new SudoDecisionCorrelator();
    const first = correlator.wait("sr_1", 5_000);
    const second = correlator.wait("sr_2", 5_000);

    correlator.rejectAll("muzzle: exclave session lost");

    await expect(first).rejects.toThrow("muzzle: exclave session lost");
    await expect(second).rejects.toThrow("muzzle: exclave session lost");
  });

  test("a second wait for the same requestId supersedes the first", async () => {
    const correlator = new SudoDecisionCorrelator();
    const first = correlator.wait("sr_1", 5_000);
    const second = correlator.wait("sr_1", 5_000);

    await expect(first).rejects.toThrow("muzzle: sudo_decision: superseded");

    expect(correlator.resolve({ requestId: "sr_1", decision: "deny" })).toBe(true);
    expect(await second).toEqual({ requestId: "sr_1", decision: "deny" });
  });

  test("a settled waiter ignores a late decision or rejectAll", async () => {
    const correlator = new SudoDecisionCorrelator();
    const waiting = correlator.wait("sr_1", 5_000);

    expect(correlator.resolve({ requestId: "sr_1", decision: "approve" })).toBe(true);
    expect(correlator.resolve({ requestId: "sr_1", decision: "deny" })).toBe(false);
    correlator.rejectAll("muzzle: exclave session lost");

    expect(await waiting).toEqual({ requestId: "sr_1", decision: "approve" });
  });
});
