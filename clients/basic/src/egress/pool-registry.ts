/**
 * Canonical iterable connection-state registry for the exclave egress READY
 * pool (clients/basic/src/egress/manager.ts).
 *
 * This module lives INSIDE clients/basic/src/egress on purpose: the tree is
 * deployed self-contained (the browser-e2e image copies only this directory,
 * see e2e/browser/Dockerfile), so nothing here may import from outside it —
 * enforced by scripts/check-boundaries.test.ts ("egress tree is
 * self-contained").
 *
 * Why a registry instead of manual counters: the manager used to mutate
 * availableCount/pendingCount by hand across ~9 sites while the actual
 * connections lived in a Set<TLSSocket> (populated only after the dial
 * resolved) plus a non-iterable WeakMap — so pending dials could not be
 * enumerated at all and the counters could drift from the real connection
 * set. Here ONE iterable entry per connection exists from dial start to
 * close, and every pool count is DERIVED by iterating those entries:
 *
 * - "pending":   dial in flight or phase-1 request sent, 101 not yet received
 * - "available": 101 received, waiting for CONNECT
 * - "stream":    claimed by a CONNECT (busy piping; not part of the pool)
 *
 * A connection is counted in exactly one phase from dial start to close, so
 * the refill loop (available + pending < poolSize) can never overshoot.
 * Phase transitions are guarded no-ops off their expected source phase,
 * mirroring the manager's original guards.
 */
import type { TLSSocket } from "node:tls";

/** The one bucket a pool connection is counted in at any moment. */
export type EgressPoolPhase = "pending" | "available" | "stream";

/**
 * One canonical pool entry. `socket` is null while the dial is still in
 * flight (a pending dial has no socket to enumerate until it resolves).
 */
export interface EgressPoolEntry {
  phase: EgressPoolPhase;
  socket: TLSSocket | null;
}

/** Derived pool counts, computed by iterating the canonical entries. */
export interface EgressPoolCounts {
  pending: number;
  available: number;
  stream: number;
  total: number;
}

/**
 * The canonical iterable set of pool entries. The manager owns one instance
 * per session; all pool bookkeeping goes through it and all counts are
 * derived from it.
 */
export class EgressPoolRegistry {
  private readonly entries = new Set<EgressPoolEntry>();

  /** Register a new dial in flight: phase "pending", no socket yet. */
  addPending(): EgressPoolEntry {
    const entry: EgressPoolEntry = { phase: "pending", socket: null };
    this.entries.add(entry);
    return entry;
  }

  /**
   * Attach the dialed socket to an entry. The phase is unchanged: the
   * connection is still "pending" until the phase-1 101 arrives.
   */
  attachSocket(entry: EgressPoolEntry, socket: TLSSocket): void {
    entry.socket = socket;
  }

  /** pending -> available (phase-1 101 received). No-op off "pending". */
  markAvailable(entry: EgressPoolEntry): void {
    if (entry.phase === "pending") {
      entry.phase = "available";
    }
  }

  /** available -> stream (claimed by a CONNECT). No-op off "available". */
  claimForStream(entry: EgressPoolEntry): void {
    if (entry.phase === "available") {
      entry.phase = "stream";
    }
  }

  /**
   * Drop an entry from the registry (dial failure, connection loss, stop()
   * teardown). Returns whether the entry was still tracked — a loss handler
   * uses this to avoid scheduling a second backoff refill for an entry that
   * was already dropped.
   */
  remove(entry: EgressPoolEntry): boolean {
    return this.entries.delete(entry);
  }

  /** Find the entry owning a socket (the iterable replacement for a WeakMap lookup). */
  findBySocket(socket: TLSSocket): EgressPoolEntry | undefined {
    for (const entry of this.entries) {
      if (entry.socket === socket) return entry;
    }
    return undefined;
  }

  /** Derived counts, computed by iterating the canonical entries. */
  counts(): EgressPoolCounts {
    let pending = 0;
    let available = 0;
    let stream = 0;
    for (const entry of this.entries) {
      if (entry.phase === "pending") pending += 1;
      else if (entry.phase === "available") available += 1;
      else stream += 1;
    }
    return { pending, available, stream, total: pending + available + stream };
  }

  /** Derived number of pending dials (dial in flight or phase-1 sent). */
  get pendingCount(): number {
    return this.counts().pending;
  }

  /** Derived number of READY (available) connections. */
  get availableCount(): number {
    return this.counts().available;
  }

  /** Total tracked entries (pending + available + stream). */
  get size(): number {
    return this.entries.size;
  }

  /** Iterate the canonical entries (tests and diagnostics). */
  [Symbol.iterator](): Iterator<EgressPoolEntry> {
    return this.entries[Symbol.iterator]();
  }

  /**
   * stop() teardown: destroy every attached socket and clear the registry.
   * Each destroy is guarded — stop() runs from timer and event callbacks, and
   * a throwing destroy must not escape as an uncaught exception; the error is
   * reported through onSocketError instead. Entries still mid-dial have no
   * socket yet: the manager destroys those sockets when their dial resolves
   * after stop().
   */
  clearAndDestroyAll(onSocketError?: (error: unknown) => void): void {
    for (const entry of this.entries) {
      const socket = entry.socket;
      if (socket === null) continue;
      try {
        socket.destroy();
      } catch (error) {
        onSocketError?.(error);
      }
    }
    this.entries.clear();
  }
}
