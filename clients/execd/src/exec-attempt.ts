export type AttemptState =
  | "admitted"
  | "verified"
  | "claimed"
  | "spawned"
  | "cancelling"
  | "reaped"
  | "refused";

export type AttemptEvent = "verify" | "claim" | "spawn" | "reap" | "finish" | "cancel" | "refuse";

export type AttemptKind = "prepare" | "exec";

const TERMINAL_STATES: ReadonlySet<AttemptState> = new Set(["reaped", "refused"]);

/**
 * Module-private; tests pin it against an independent literal through the public
 * API. Cancelling has no forward moves (no root process after cancel).
 */
const TRANSITIONS: Record<AttemptState, Partial<Record<AttemptEvent, AttemptState>>> = {
  admitted: { verify: "verified", cancel: "cancelling", refuse: "refused" },
  verified: { claim: "claimed", finish: "reaped", cancel: "cancelling", refuse: "refused" },
  claimed: { spawn: "spawned", cancel: "cancelling", refuse: "refused" },
  spawned: { reap: "reaped", cancel: "cancelling", refuse: "refused" },
  cancelling: { reap: "reaped", cancel: "cancelling", refuse: "refused" },
  reaped: {},
  refused: {},
};

export interface ExecAttemptOptions {
  id: string;
  callerUid: number;
  kind: AttemptKind;
}

export class ExecAttempt {
  readonly id: string;
  readonly callerUid: number;
  readonly kind: AttemptKind;

  private state: AttemptState = "admitted";
  private cancelRequested = false;
  private pidValue: number | null = null;
  private unitNameValue: string | null = null;
  private timedOutValue = false;

  constructor(options: ExecAttemptOptions) {
    this.id = options.id;
    this.callerUid = options.callerUid;
    this.kind = options.kind;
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

  /** True once cancel/shutdown was requested, even after settle (the audit reads it). */
  get wasCancelRequested(): boolean {
    return this.cancelRequested;
  }

  get pid(): number | null {
    return this.pidValue;
  }

  get unitName(): string | null {
    return this.unitNameValue;
  }

  get timedOut(): boolean {
    return this.timedOutValue;
  }

  recordSpawn(pid: number, unitName: string | null): void {
    this.pidValue = pid;
    this.unitNameValue = unitName;
  }

  markTimedOut(): void {
    this.timedOutValue = true;
  }

  /**
   * One table move; `false` when illegal. A successful `cancel` move records
   * the request — `transition` is the single cancel authority.
   */
  transition(event: AttemptEvent): boolean {
    const next = TRANSITIONS[this.state][event] ?? null;
    if (next === null) return false;
    this.state = next;
    if (event === "cancel") this.cancelRequested = true;
    return true;
  }

  /** Idempotent cancelling path; `true` only when this call performed the move. */
  cancel(): boolean {
    if (this.isTerminal || this.isCancelling) return false;
    return this.transition("cancel");
  }
}
