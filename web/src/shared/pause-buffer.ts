import { PAUSE_BUFFER_CAP } from "./limits";
import type { OpLogEntry } from "./types";

/**
 * The pause buffer of the unified logs feed: while the tail is paused, live
 * rows and sudo nudges are held here and flushed when the pause lifts.
 *
 * Capped (T15): unique ops by id AND unique nudges by operation id each hold
 * at most `PAUSE_BUFFER_CAP` entries. Beyond the cap the overflow is COUNTED
 * but not stored, so a flood of frames while paused cannot grow memory without
 * bound; the flush re-reads the pages to recover whatever overflowed instead of
 * silently dropping it.
 */
export interface PauseBuffer {
  ops: Map<number, OpLogEntry>;
  nudges: Set<string>;
  overflow: number;
}

export function createPauseBuffer(): PauseBuffer {
  return { ops: new Map(), nudges: new Set(), overflow: 0 };
}

/** Buffers one live op row; a duplicate id is ignored (no double count). */
export function bufferOpEntry(buffer: PauseBuffer, entry: OpLogEntry): void {
  if (buffer.ops.has(entry.id)) return;
  if (buffer.ops.size >= PAUSE_BUFFER_CAP) {
    buffer.overflow += 1;
  } else {
    buffer.ops.set(entry.id, entry);
  }
}

/**
 * Buffers one sudo nudge (an operation id), capped exactly like the ops (T15):
 * the old code added nudges to an unbounded Set, so a paused feed could be
 * grown without limit by operation events alone.
 */
export function bufferNudgeId(buffer: PauseBuffer, id: string): void {
  if (buffer.nudges.has(id)) return;
  if (buffer.nudges.size >= PAUSE_BUFFER_CAP) {
    buffer.overflow += 1;
  } else {
    buffer.nudges.add(id);
  }
}

/** The buffered-count badge: stored rows + stored nudges + counted overflow. */
export function pauseBufferCount(buffer: PauseBuffer): number {
  return buffer.ops.size + buffer.nudges.size + buffer.overflow;
}
