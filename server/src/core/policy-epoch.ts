/**
 * PolicyEpoch (0.10.7 T16): process-wide monotonic counters over the policy
 * scopes whose mutation must invalidate operations that are already in
 * flight.
 *
 * The problem this solves: a reveal / fill / approval claim reads policy
 * (mode flags, allowed_domains, binding presence, exclave credentials),
 * then AWAITS external I/O (a provider fetch, a navigator round-trip).
 * A policy mutation that lands inside that await window would otherwise let
 * the operation complete under stale policy. Every mutation path bumps the
 * epoch (secret / source / exclave policy routes, and a presence sync that
 * actually changed bindings); every await boundary re-checks it through a
 * RevalidateGate and refuses fail-closed when it moved.
 *
 * The counters are deliberately coarse: any mutation bumps `global` plus its
 * own scope, and a gate compares the whole snapshot. Fail-closed wins over
 * precision — an operation that must re-run under current policy costs one
 * retry, an operation that completed under revoked policy costs a leak.
 *
 * The process-wide `policyEpoch` singleton is the default every feature
 * shares; `createPolicyEpoch()` exists for isolated tests.
 */

export type PolicyEpochScope = "global" | "secret" | "source" | "exclave";

/** A point-in-time read of every scope counter. */
export interface PolicyEpochSnapshot {
  readonly global: number;
  readonly secret: number;
  readonly source: number;
  readonly exclave: number;
}

export interface PolicyEpoch {
  /** The current snapshot (all scopes). */
  snapshot(): PolicyEpochSnapshot;
  /** The global counter alone (cheap read for key namespacing). */
  current(): number;
  /**
   * Records a policy mutation: increments `global` plus the named scope
   * (`bump("global")` increments only the global counter).
   */
  bump(scope: PolicyEpochScope): void;
  /** Whether nothing moved in any scope since `since`. */
  unchanged(since: PolicyEpochSnapshot): boolean;
}

export function createPolicyEpoch(): PolicyEpoch {
  const counters: { -readonly [K in PolicyEpochScope]: number } = {
    global: 0,
    secret: 0,
    source: 0,
    exclave: 0,
  };
  return {
    snapshot(): PolicyEpochSnapshot {
      return {
        global: counters.global,
        secret: counters.secret,
        source: counters.source,
        exclave: counters.exclave,
      };
    },
    current(): number {
      return counters.global;
    },
    bump(scope: PolicyEpochScope): void {
      counters.global += 1;
      if (scope !== "global") counters[scope] += 1;
    },
    unchanged(since: PolicyEpochSnapshot): boolean {
      return (
        counters.global === since.global &&
        counters.secret === since.secret &&
        counters.source === since.source &&
        counters.exclave === since.exclave
      );
    },
  };
}

/** The process-wide epoch every feature and the composition root share. */
export const policyEpoch: PolicyEpoch = createPolicyEpoch();

/**
 * The refusal a RevalidateGate raises when the epoch moved: fail-closed, no
 * partial results, no secret material in the message.
 */
export class PolicyChangedError extends Error {
  constructor() {
    super("Policy changed while the operation was in flight.");
    this.name = "PolicyChangedError";
  }
}

/**
 * A post-await revalidation gate (T16). Opened synchronously at operation
 * start — before the first await — and checked after every await whose
 * result would be used under the policy that was current at open time.
 */
export interface RevalidateGate {
  /** Throws PolicyChangedError when any scope moved since the gate opened. */
  check(): void;
}

/**
 * Opens a gate over the given epoch (the process-wide singleton by default).
 * The snapshot is taken synchronously, so no await can slip between the
 * operation start and the epoch read.
 */
export function openRevalidateGate(epoch: PolicyEpoch = policyEpoch): RevalidateGate {
  const since = epoch.snapshot();
  return {
    check(): void {
      if (!epoch.unchanged(since)) throw new PolicyChangedError();
    },
  };
}
