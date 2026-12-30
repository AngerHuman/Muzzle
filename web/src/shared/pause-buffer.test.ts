import { describe, expect, test } from "bun:test";
import { opLogEntry } from "../../test/fixtures";
import { PAUSE_BUFFER_CAP } from "./limits";
import { bufferNudgeId, bufferOpEntry, createPauseBuffer, pauseBufferCount } from "./pause-buffer";

/**
 * The pause buffer of the unified logs feed (T15): ops AND nudges are each
 * capped at PAUSE_BUFFER_CAP, overflow is counted but not stored, and the
 * buffered-count badge adds stored + overflow. The hook
 * (hooks/useUnifiedLogs.ts) delegates to these functions, so the cap is
 * pinned here without rendering the feed.
 */

describe("pause buffer", () => {
  test("stores unique ops and nudges and counts them", () => {
    const buffer = createPauseBuffer();
    bufferOpEntry(buffer, opLogEntry({ id: 1 }));
    bufferOpEntry(buffer, opLogEntry({ id: 2 }));
    bufferNudgeId(buffer, "op_1");
    bufferNudgeId(buffer, "op_2");
    expect(buffer.ops.size).toBe(2);
    expect(buffer.nudges.size).toBe(2);
    expect(pauseBufferCount(buffer)).toBe(4);
  });

  test("duplicate ops and nudges are not double counted", () => {
    const buffer = createPauseBuffer();
    bufferOpEntry(buffer, opLogEntry({ id: 1 }));
    bufferOpEntry(buffer, opLogEntry({ id: 1 }));
    bufferNudgeId(buffer, "op_1");
    bufferNudgeId(buffer, "op_1");
    expect(pauseBufferCount(buffer)).toBe(2);
    expect(buffer.overflow).toBe(0);
  });

  test("ops beyond the cap are counted as overflow, not stored", () => {
    const buffer = createPauseBuffer();
    for (let id = 1; id <= PAUSE_BUFFER_CAP + 50; id++) {
      bufferOpEntry(buffer, opLogEntry({ id }));
    }
    expect(buffer.ops.size).toBe(PAUSE_BUFFER_CAP);
    expect(buffer.overflow).toBe(50);
    expect(pauseBufferCount(buffer)).toBe(PAUSE_BUFFER_CAP + 50);
  });

  test("nudges beyond the cap are counted as overflow, not stored (T15)", () => {
    const buffer = createPauseBuffer();
    // The old code added nudges to an unbounded Set: a paused feed could grow
    // without limit through operation events alone.
    for (let index = 0; index < PAUSE_BUFFER_CAP + 25; index++) {
      bufferNudgeId(buffer, `op_${index}`);
    }
    expect(buffer.nudges.size).toBe(PAUSE_BUFFER_CAP);
    expect(buffer.overflow).toBe(25);
    expect(pauseBufferCount(buffer)).toBe(PAUSE_BUFFER_CAP + 25);
  });

  test("ops and nudges share the overflow counter but keep separate caps", () => {
    const buffer = createPauseBuffer();
    for (let id = 1; id <= PAUSE_BUFFER_CAP; id++) {
      bufferOpEntry(buffer, opLogEntry({ id }));
    }
    for (let index = 0; index < PAUSE_BUFFER_CAP; index++) {
      bufferNudgeId(buffer, `op_${index}`);
    }
    // Both stores are full but nothing overflowed yet...
    expect(buffer.overflow).toBe(0);
    expect(pauseBufferCount(buffer)).toBe(2 * PAUSE_BUFFER_CAP);
    // ...and the next op AND the next nudge each count as overflow.
    bufferOpEntry(buffer, opLogEntry({ id: PAUSE_BUFFER_CAP + 1 }));
    bufferNudgeId(buffer, "op_overflow");
    expect(buffer.ops.size).toBe(PAUSE_BUFFER_CAP);
    expect(buffer.nudges.size).toBe(PAUSE_BUFFER_CAP);
    expect(buffer.overflow).toBe(2);
  });
});
