import { describe, expect, test } from "bun:test";
import { type AttemptEvent, type AttemptState, ExecAttempt } from "./exec-attempt";

/**
 * The transition contract, pinned against EXPECTED_TABLE — a literal written
 * independently of the implementation — probed behaviorally through the public
 * API (the production table is private).
 */

const ALL_STATES: AttemptState[] = [
  "admitted",
  "verified",
  "claimed",
  "spawned",
  "cancelling",
  "reaped",
  "refused",
];
const ALL_EVENTS: AttemptEvent[] = [
  "verify",
  "claim",
  "spawn",
  "reap",
  "finish",
  "cancel",
  "refuse",
];
const TERMINAL: AttemptState[] = ["reaped", "refused"];

const EXPECTED_TABLE: Record<AttemptState, Partial<Record<AttemptEvent, AttemptState>>> = {
  admitted: { verify: "verified", cancel: "cancelling", refuse: "refused" },
  verified: { claim: "claimed", finish: "reaped", cancel: "cancelling", refuse: "refused" },
  claimed: { spawn: "spawned", cancel: "cancelling", refuse: "refused" },
  spawned: { reap: "reaped", cancel: "cancelling", refuse: "refused" },
  cancelling: { reap: "reaped", cancel: "cancelling", refuse: "refused" },
  reaped: {},
  refused: {},
};

/** The forward chain that walks a fresh attempt into each state. */
const FORWARD_CHAIN: Record<AttemptState, AttemptEvent[]> = {
  admitted: [],
  verified: ["verify"],
  claimed: ["verify", "claim"],
  spawned: ["verify", "claim", "spawn"],
  cancelling: ["cancel"],
  reaped: ["verify", "finish"],
  refused: ["refuse"],
};

function attemptIn(state: AttemptState): ExecAttempt {
  const attempt = new ExecAttempt({ id: `chain-${state}`, callerUid: 1000, kind: "exec" });
  for (const event of FORWARD_CHAIN[state]) {
    expect(attempt.transition(event)).toBe(true);
  }
  expect(attempt.currentState).toBe(state);
  return attempt;
}

describe("ExecAttempt transition contract", () => {
  test("every state x event move matches the independent literal", () => {
    for (const state of ALL_STATES) {
      for (const event of ALL_EVENTS) {
        const attempt = attemptIn(state);
        const moved = attempt.transition(event);
        const expected = EXPECTED_TABLE[state][event] ?? null;
        const label = `${state} --${event}-->`;
        expect(moved, label).toBe(expected !== null);
        expect(attempt.currentState, label).toBe(expected ?? state);
      }
    }
  });

  test("500 seeded walks never leave the table and keep the lifecycle invariants", () => {
    // A tiny deterministic PRNG so a failure reproduces from its seed.
    const mulberry32 = (seed: number): (() => number) => {
      let a = seed >>> 0;
      return () => {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
      };
    };

    for (let seed = 1; seed <= 500; seed += 1) {
      const rand = mulberry32(seed);
      const attempt = new ExecAttempt({ id: `walk-${seed}`, callerUid: 1000, kind: "exec" });
      let enteredCancelling = false;
      for (let i = 0; i < 64; i += 1) {
        const event = ALL_EVENTS[Math.floor(rand() * ALL_EVENTS.length)] as AttemptEvent;
        const before = attempt.currentState;
        const moved = attempt.transition(event);
        const expected = EXPECTED_TABLE[before][event] ?? null;
        expect(moved).toBe(expected !== null);
        expect(attempt.currentState).toBe(expected ?? before);
        if (TERMINAL.includes(before)) {
          expect(attempt.currentState).toBe(before);
        }
        if (attempt.currentState === "cancelling") enteredCancelling = true;
        if (enteredCancelling) {
          expect(["spawned", "claimed", "verified"]).not.toContain(attempt.currentState);
        }
        if (attempt.isTerminal) break;
      }
      expect(ALL_STATES).toContain(attempt.currentState);
    }
  });

  test("cancel from any non-terminal state is accepted exactly once, then idempotent", () => {
    for (const state of ALL_STATES) {
      if (TERMINAL.includes(state)) continue;
      const attempt = attemptIn(state);
      expect(attempt.cancel()).toBe(state !== "cancelling");
      expect(attempt.currentState).toBe("cancelling");
      expect(attempt.wasCancelRequested).toBe(true);
      expect(attempt.cancel()).toBe(false);
      expect(attempt.currentState).toBe("cancelling");
      expect(attempt.transition("spawn")).toBe(false);
      expect(attempt.transition("claim")).toBe(false);
      expect(attempt.transition("verify")).toBe(false);
    }
  });

  test("a terminal attempt refuses every event, including cancel", () => {
    for (const terminal of TERMINAL) {
      const attempt = attemptIn(terminal);
      expect(attempt.isTerminal).toBe(true);
      for (const event of ALL_EVENTS) {
        expect(attempt.transition(event)).toBe(false);
        expect(attempt.currentState).toBe(terminal);
      }
      expect(attempt.cancel()).toBe(false);
      expect(attempt.wasCancelRequested).toBe(false);
    }
  });
});

describe("ExecAttempt recorded facts", () => {
  test("starts admitted with no cancel requested and empty kill facts", () => {
    const attempt = new ExecAttempt({ id: "jti-1", callerUid: 1000, kind: "exec" });
    expect(attempt.currentState).toBe("admitted");
    expect(attempt.isTerminal).toBe(false);
    expect(attempt.isCancelling).toBe(false);
    expect(attempt.wasCancelRequested).toBe(false);
    expect(attempt.pid).toBeNull();
    expect(attempt.unitName).toBeNull();
    expect(attempt.timedOut).toBe(false);
  });

  test("recordSpawn and markTimedOut are the only ways the kill facts change", () => {
    const attempt = attemptIn("spawned");
    attempt.recordSpawn(4242, "muzzle-exec-abc");
    attempt.markTimedOut();
    expect(attempt.pid).toBe(4242);
    expect(attempt.unitName).toBe("muzzle-exec-abc");
    expect(attempt.timedOut).toBe(true);
  });

  test("transition('cancel') is the single cancel authority and the record survives the settle", () => {
    const attempt = new ExecAttempt({ id: "jti-2", callerUid: 1000, kind: "exec" });
    expect(attempt.transition("cancel")).toBe(true);
    expect(attempt.isCancelling).toBe(true);
    expect(attempt.wasCancelRequested).toBe(true);
    expect(attempt.cancel()).toBe(false);
    expect(attempt.transition("reap")).toBe(true);
    expect(attempt.currentState).toBe("reaped");
    expect(attempt.wasCancelRequested).toBe(true);
  });
});
