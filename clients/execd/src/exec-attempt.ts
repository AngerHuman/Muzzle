/**
 * `ExecAttempt` — the explicit lifecycle of one admitted operation (the
 * structural root fix for the F01/F02 checkpoint-scatter class): where the
 * v1 pipeline carried a handful of mutable flags (`cancelled`, `pid`,
 * `unitName`, `killTimer`, `timedOut`) read at arbitrary points of linear
 * code, an attempt now owns one state machine whose legal moves are declared
 * in `ATTEMPT_TRANSITIONS` below and property-tested in `exec-attempt.test.ts`.
 *
 * States:
 *
 *   admitted   the registry reserved the slot (grant already verified for an
 *              exec; request shape already validated for a prepare)
 *   verified   every pre-spawn re-check passed (binary, path chain, denylist,
 *              sha256, cwd, scope availability) — spawn is still forbidden
 *   claimed    the jti is spent; strictly between verified and spawned
 *   spawned    the process exists; only reap (or cancel) may follow
 *   cancelling cancel/shutdown was requested; legal from ANY non-terminal
 *              state and idempotent; no forward progress except settling
 *   reaped     terminal: the operation settled (exit, or cancel-settle
 *              without a spawn)
 *   refused    terminal: a typed refusal ended the attempt
 *
 * Invariants the table encodes (and the property tests pin):
 *
 * - `spawn` exists only on the `claimed` row, `claim` only on `verified`,
 *   `verify` only on `admitted` — so a spawn is reachable exclusively via
 *   admitted → verified → claimed → spawned, and `jti.claim()` strictly
 *   precedes it;
 * - from `cancelling` the only moves are reap/refuse/cancel — once an attempt
 *   is cancelling, `spawned` is unreachable (no root process after cancel);
 * - the terminal states have no outgoing transitions.
 *
 * The kill machinery (signalling, PGIDs, unit names, timers) is NOT here:
 * `AttemptRegistry` owns it. The attempt only records the facts (pid,
 * unitName, timedOut) the registry's timers and signals read.
 */

export type AttemptState =
  | "admitted"
  | "verified"
  | "claimed"
  | "spawned"
  | "cancelling"
  | "reaped"
  | "refused";

export type AttemptEvent = "verify" | "claim" | "spawn" | "reap" | "finish" | "cancel" | "refuse";

/** The states no event may leave. */
export const TERMINAL_STATES: ReadonlySet<AttemptState> = new Set(["reaped", "refused"]);

/**
 * The declarative transition table. `finish` is the read-only completion of a
 * `prepare` attempt (verified → reaped without claim/spawn); an exec never
 * emits it. Everything else maps one event on one state to the next state.
 */
export const ATTEMPT_TRANSITIONS: Readonly<
  Record<AttemptState, Readonly<Partial<Record<AttemptEvent, AttemptState>>>>
> = {
  admitted: {
    verify: "verified",
    cancel: "cancelling",
    refuse: "refused",
  },
  verified: {
    claim: "claimed",
    finish: "reaped",
    cancel: "cancelling",
    refuse: "refused",
  },
  claimed: {
    spawn: "spawned",
    cancel: "cancelling",
    refuse: "refused",
  },
  spawned: {
    reap: "reaped",
    cancel: "cancelling",
    refuse: "refused",
  },
  cancelling: {
    reap: "reaped",
    cancel: "cancelling",
    refuse: "refused",
  },
  reaped: {},
  refused: {},
};

/** The pure table lookup: the next state, or `null` when the move is illegal. */
export function nextAttemptState(state: AttemptState, event: AttemptEvent): AttemptState | null {
  return ATTEMPT_TRANSITIONS[state][event] ?? null;
}

export type AttemptKind = "prepare" | "exec";

export interface ExecAttemptOptions {
  /** The registry key: the jti for an exec, a generated id for a prepare. */
  id: string;
  callerUid: number;
  kind: AttemptKind;
  /** The pipeline's clock, for duration reporting. */
  startedAt: number;
}

/**
 * One in-flight operation. All mutations go through `transition`/`cancel`, so
 * the state can never be edited past the table; the recorded facts (`pid`,
 * `unitName`, `timedOut`) are plain data the registry's kill path reads.
 */
export class ExecAttempt {
  readonly id: string;
  readonly callerUid: number;
  readonly kind: AttemptKind;
  readonly startedAt: number;

  private state: AttemptState = "admitted";
  private cancelRequested = false;

  /** The grant jti; set by the executor right after admission of an exec. */
  jti: string | null = null;
  /** PGID of the spawned process; `null` until the spawn lands. */
  pid: number | null = null;
  /** systemd scope unit, when the spawn went through `systemd-run`. */
  unitName: string | null = null;
  /** Set by the registry's timeout timer; the audit maps it to `timeout`. */
  timedOut = false;

  constructor(options: ExecAttemptOptions) {
    this.id = options.id;
    this.callerUid = options.callerUid;
    this.kind = options.kind;
    this.startedAt = options.startedAt;
  }

  get currentState(): AttemptState {
    return this.state;
  }

  get isTerminal(): boolean {
    return TERMINAL_STATES.has(this.state);
  }

  get isCancelling(): boolean {
    return this.state === "cancelling";
  }

  /**
   * True once a cancel or shutdown was requested, including after the attempt
   * settled — the audit event choice reads this, not the final state.
   */
  get wasCancelRequested(): boolean {
    return this.cancelRequested;
  }

  /**
   * Applies one table move. Returns `false` (and changes nothing) when the
   * move is illegal — callers treat that as a pipeline bug, never as input.
   */
  transition(event: AttemptEvent): boolean {
    const next = nextAttemptState(this.state, event);
    if (next === null) return false;
    this.state = next;
    return true;
  }

  /**
   * The idempotent cancelling path: legal from any non-terminal state, a
   * no-op on an already-cancelling or terminal attempt. Returns `true` only
   * when this call performed the transition.
   */
  cancel(): boolean {
    if (this.isTerminal || this.state === "cancelling") return false;
    this.cancelRequested = true;
    return this.transition("cancel");
  }
}
