import { describe, expect, test } from "bun:test";
import {
  ATTEMPT_TRANSITIONS,
  type AttemptEvent,
  type AttemptState,
  ExecAttempt,
  nextAttemptState,
  TERMINAL_STATES,
} from "./exec-attempt";

/**
 * The declarative transition table is the contract: these tests pin it
 * exhaustively (every state × every event) and then property-test the
 * invariants the ticket demands — cancel is legal and idempotent from any
 * non-terminal state, spawn is reachable only via verified → claimed, and
 * once an attempt is cancelling, spawned is unreachable (no root process
 * after cancel).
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

/** Breadth-first reachability over the table, from `from` following `events`. */
function reachable(from: AttemptState, events: readonly AttemptEvent[]): Set<AttemptState> {
  const seen = new Set<AttemptState>([from]);
  const queue: AttemptState[] = [from];
  while (queue.length > 0) {
    const state = queue.shift() as AttemptState;
    for (const event of events) {
      const next = nextAttemptState(state, event);
      if (next !== null && !seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return seen;
}

describe("ATTEMPT_TRANSITIONS table", () => {
  /**
   * The contract, written out independently of the implementation: the table
   * must equal THIS literal, not merely agree with its own lookup function.
   */
  const EXPECTED_TABLE: Record<AttemptState, Partial<Record<AttemptEvent, AttemptState>>> = {
    admitted: { verify: "verified", cancel: "cancelling", refuse: "refused" },
    verified: { claim: "claimed", finish: "reaped", cancel: "cancelling", refuse: "refused" },
    claimed: { spawn: "spawned", cancel: "cancelling", refuse: "refused" },
    spawned: { reap: "reaped", cancel: "cancelling", refuse: "refused" },
    cancelling: { reap: "reaped", cancel: "cancelling", refuse: "refused" },
    reaped: {},
    refused: {},
  };

  test("the table matches the independently written contract, state for state", () => {
    expect(ATTEMPT_TRANSITIONS).toEqual(EXPECTED_TABLE);
    expect(Object.keys(ATTEMPT_TRANSITIONS).sort()).toEqual([...ALL_STATES].sort());
    for (const state of ALL_STATES) {
      for (const event of Object.keys(ATTEMPT_TRANSITIONS[state])) {
        expect(ALL_EVENTS).toContain(event as AttemptEvent);
      }
    }
  });

  test("the terminal states have no outgoing transitions", () => {
    for (const state of TERMINAL_STATES) {
      expect(Object.keys(ATTEMPT_TRANSITIONS[state])).toHaveLength(0);
      for (const event of ALL_EVENTS) {
        expect(nextAttemptState(state, event)).toBeNull();
      }
    }
    expect([...TERMINAL_STATES].sort()).toEqual(["reaped", "refused"]);
  });

  test("cancel is legal from every non-terminal state and idempotent on cancelling", () => {
    for (const state of ALL_STATES) {
      if (TERMINAL_STATES.has(state)) continue;
      expect(nextAttemptState(state, "cancel")).toBe("cancelling");
    }
    // Idempotent: cancelling --cancel--> cancelling, never an error, never a
    // different state.
    expect(nextAttemptState("cancelling", "cancel")).toBe("cancelling");
  });

  test("spawn exists only on the claimed row; claim only on verified; verify only on admitted", () => {
    for (const state of ALL_STATES) {
      const row = ATTEMPT_TRANSITIONS[state];
      if (state === "claimed") expect(row.spawn).toBe("spawned");
      else expect(row.spawn).toBeUndefined();
      if (state === "verified") expect(row.claim).toBe("claimed");
      else expect(row.claim).toBeUndefined();
      if (state === "admitted") expect(row.verify).toBe("verified");
      else expect(row.verify).toBeUndefined();
    }
  });

  test("spawned is reachable only via admitted -> verified -> claimed -> spawned", () => {
    // Following every event except the forward chain, spawned must be unreachable.
    const withoutChain = ALL_EVENTS.filter((e) => e !== "verify" && e !== "claim" && e !== "spawn");
    expect(reachable("admitted", withoutChain).has("spawned")).toBe(false);
    // And the chain itself reaches it in exactly that order.
    expect(nextAttemptState("admitted", "verify")).toBe("verified");
    expect(nextAttemptState("verified", "claim")).toBe("claimed");
    expect(nextAttemptState("claimed", "spawn")).toBe("spawned");
  });

  test("once cancelling, spawned/claimed/verified are unreachable (no spawn after cancel)", () => {
    const seen = reachable("cancelling", ALL_EVENTS);
    expect(seen.has("spawned")).toBe(false);
    expect(seen.has("claimed")).toBe(false);
    expect(seen.has("verified")).toBe(false);
    // The only ways out of cancelling are the terminal states (and staying).
    expect([...seen].sort()).toEqual(["cancelling", "reaped", "refused"]);
  });

  test("finish is the read-only prepare completion: verified -> reaped only", () => {
    for (const state of ALL_STATES) {
      const row = ATTEMPT_TRANSITIONS[state];
      if (state === "verified") expect(row.finish).toBe("reaped");
      else expect(row.finish).toBeUndefined();
    }
  });

  test("reap exists only on the spawned and cancelling rows", () => {
    for (const state of ALL_STATES) {
      const row = ATTEMPT_TRANSITIONS[state];
      if (state === "spawned" || state === "cancelling") expect(row.reap).toBe("reaped");
      else expect(row.reap).toBeUndefined();
    }
  });
});

describe("transition-table property tests (seeded random walks)", () => {
  /** A tiny deterministic PRNG so a failure reproduces from its seed. */
  function mulberry32(seed: number): () => number {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  test("500 seeded walks never leave the table and keep the lifecycle invariants", () => {
    for (let seed = 1; seed <= 500; seed += 1) {
      const rand = mulberry32(seed);
      const attempt = new ExecAttempt({
        id: `walk-${seed}`,
        callerUid: 1000,
        kind: "exec",
      });
      let enteredCancelling = false;
      for (let i = 0; i < 64; i += 1) {
        const event = ALL_EVENTS[Math.floor(rand() * ALL_EVENTS.length)] as AttemptEvent;
        const before = attempt.currentState;
        const moved = attempt.transition(event);
        const expected = nextAttemptState(before, event);
        // The class agrees with the pure table on every move.
        expect(moved).toBe(expected !== null);
        if (expected !== null) {
          expect(attempt.currentState).toBe(expected);
        } else {
          expect(attempt.currentState).toBe(before);
        }
        // Invariant: a terminal state is never left.
        if (TERMINAL_STATES.has(before)) {
          expect(attempt.currentState).toBe(before);
        }
        // Invariant: once cancelling was entered, no forward state is ever
        // reached again — the state-machine half of "no spawn after cancel".
        if (attempt.currentState === "cancelling") enteredCancelling = true;
        if (enteredCancelling) {
          expect(attempt.currentState === "spawned").toBe(false);
          expect(attempt.currentState === "claimed").toBe(false);
          expect(attempt.currentState === "verified").toBe(false);
        }
        if (attempt.isTerminal) break;
      }
      // The table never produced an unknown state.
      expect(ALL_STATES).toContain(attempt.currentState);
    }
  });

  test("cancel from any non-terminal state is accepted exactly once, then idempotent", () => {
    for (const state of ALL_STATES) {
      if (TERMINAL_STATES.has(state)) continue;
      const attempt = new ExecAttempt({
        id: `cancel-${state}`,
        callerUid: 1000,
        kind: "exec",
      });
      // Walk the attempt into `state` along the table's own forward chain.
      // `cancelling` is entered through the idempotent cancel() path itself.
      const chain: AttemptEvent[] =
        state === "admitted" || state === "cancelling"
          ? []
          : state === "verified"
            ? ["verify"]
            : state === "claimed"
              ? ["verify", "claim"]
              : ["verify", "claim", "spawn"];
      for (const event of chain) expect(attempt.transition(event)).toBe(true);
      if (state === "cancelling") expect(attempt.cancel()).toBe(true);
      expect(attempt.currentState).toBe(state);

      expect(attempt.cancel()).toBe(state !== "cancelling");
      expect(attempt.currentState).toBe("cancelling");
      expect(attempt.wasCancelRequested).toBe(true);
      // Idempotent: further cancels change nothing and report no transition.
      expect(attempt.cancel()).toBe(false);
      expect(attempt.currentState).toBe("cancelling");
      // And the only legal exits are reap/refuse.
      expect(attempt.transition("spawn")).toBe(false);
      expect(attempt.transition("claim")).toBe(false);
      expect(attempt.transition("verify")).toBe(false);
    }
  });

  test("a terminal attempt refuses every event, including cancel", () => {
    for (const terminal of ["reaped", "refused"] as const) {
      const attempt = new ExecAttempt({
        id: `term-${terminal}`,
        callerUid: 1000,
        kind: "exec",
      });
      if (terminal === "reaped") {
        expect(attempt.transition("verify")).toBe(true);
        expect(attempt.transition("finish")).toBe(true);
      } else {
        expect(attempt.transition("refuse")).toBe(true);
      }
      expect(attempt.isTerminal).toBe(true);
      for (const event of ALL_EVENTS) {
        expect(attempt.transition(event)).toBe(false);
        expect(attempt.currentState).toBe(terminal);
      }
      expect(attempt.cancel()).toBe(false);
    }
  });
});

describe("ExecAttempt recorded facts", () => {
  test("starts admitted with no cancel requested and empty kill facts", () => {
    const attempt = new ExecAttempt({
      id: "jti-1",
      callerUid: 1000,
      kind: "exec",
    });
    expect(attempt.currentState).toBe("admitted");
    expect(attempt.isTerminal).toBe(false);
    expect(attempt.isCancelling).toBe(false);
    expect(attempt.wasCancelRequested).toBe(false);
    expect(attempt.pid).toBeNull();
    expect(attempt.unitName).toBeNull();
    expect(attempt.timedOut).toBe(false);
  });

  test("wasCancelRequested survives the settle, so the audit can still map it", () => {
    const attempt = new ExecAttempt({
      id: "jti-2",
      callerUid: 1000,
      kind: "exec",
    });
    attempt.cancel();
    expect(attempt.transition("reap")).toBe(true);
    expect(attempt.currentState).toBe("reaped");
    expect(attempt.wasCancelRequested).toBe(true);
  });

  test("transition('cancel') is the single cancel authority, not just cancel()", () => {
    const attempt = new ExecAttempt({
      id: "jti-3",
      callerUid: 1000,
      kind: "exec",
    });
    // A direct table move records the request exactly like cancel() does.
    expect(attempt.transition("cancel")).toBe(true);
    expect(attempt.isCancelling).toBe(true);
    expect(attempt.wasCancelRequested).toBe(true);
    // Idempotent: cancel() on an already-cancelling attempt performs nothing.
    expect(attempt.cancel()).toBe(false);
    expect(attempt.currentState).toBe("cancelling");
    // ...and the record survives the settle, which is what the audit reads.
    expect(attempt.transition("reap")).toBe(true);
    expect(attempt.currentState).toBe("reaped");
    expect(attempt.wasCancelRequested).toBe(true);
  });
});
