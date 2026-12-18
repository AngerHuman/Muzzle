import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { composeExclaveOps, type OpsPeer } from "../../core/ops";
import { createExclaveUpdateOpsHandler, UPDATE_FETCH_OPS_PER_WINDOW } from "./update-ops";

/**
 * The `update.*` ops handler's rate-window contract (`docs/design/self-update.md`):
 * one artifact is thousands of `update.fetch` chunks, so the method runs on its
 * own isolated per-exclave window instead of the shared tool-ops budget, while
 * `update.check` keeps spending the shared window like every other op.
 */

function testConfig(overrides: Partial<ReturnType<typeof loadConfig>> = {}) {
  return loadConfig({ dbPath: ":memory:", ...overrides }, {});
}

function makePeer(exclaveId = "ex_1") {
  const frames: Array<Record<string, unknown>> = [];
  const peer: OpsPeer = {
    identity: { exclaveId },
    send(payload) {
      frames.push(payload as Record<string, unknown>);
      return true;
    },
  };
  return { peer, frames };
}

describe("update ops descriptor", () => {
  test("declares an isolated window for update.fetch and none for update.check", () => {
    const db = openDatabase(":memory:");
    const handler = createExclaveUpdateOpsHandler(db, testConfig());
    const described = handler.describe();

    expect(UPDATE_FETCH_OPS_PER_WINDOW).toBe(4096);
    expect(described.capabilities).toEqual(["update.check", "update.fetch"]);
    expect(described.methodRateLimits).toEqual({
      "update.fetch": { limit: UPDATE_FETCH_OPS_PER_WINDOW },
    });

    db.close();
  });
});

describe("update.fetch isolated rate window", () => {
  test("chunk ops never spend the shared budget; update.check still does", async () => {
    const db = openDatabase(":memory:");
    // A shared budget of one op: any shared spend is visible immediately.
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const composed = composeExclaveOps([createExclaveUpdateOpsHandler(db, config)], config);

    // Chunk ops reach the handler (no artifact row, so not_found — never
    // rate_limited) and leave the shared window untouched.
    for (let opId = 1; opId <= 3; opId += 1) {
      const { peer, frames } = makePeer();
      const outcome = await composed.handle(peer, {
        opId,
        method: "update.fetch",
        params: { offset: 0, length: 48 * 1024 },
      });
      expect(outcome).toEqual({ status: "err", errorCode: "not_found" });
      expect(frames[0]).toMatchObject({ type: "err", code: "not_found" });
    }

    // The shared budget is still whole: the first update.check is admitted.
    const first = makePeer();
    expect(
      (await composed.handle(first.peer, { opId: 4, method: "update.check", params: {} })).status,
    ).toBe("ok");

    // The second update.check spends the shared window and is rate_limited.
    const second = makePeer();
    const limited = await composed.handle(second.peer, {
      opId: 5,
      method: "update.check",
      params: {},
    });
    expect(limited).toEqual({ status: "err", errorCode: "rate_limited" });
    const details = second.frames[0]?.details as { retryAfterMs: number };
    expect(details.retryAfterMs).toBeGreaterThan(0);
    expect(details.retryAfterMs).toBeLessThanOrEqual(10_000);

    // update.fetch still owns a whole window of its own.
    const fetch = makePeer();
    expect(
      (
        await composed.handle(fetch.peer, {
          opId: 6,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("not_found");

    db.close();
  });

  test("the isolated update.fetch window is per exclave", async () => {
    const db = openDatabase(":memory:");
    const config = testConfig({ opsLimit: 1, opsWindowMs: 10_000 });
    const handler = createExclaveUpdateOpsHandler(db, config);
    // A tiny isolated limit, so the boundary is reachable in a test.
    const composed = composeExclaveOps(
      [
        {
          ...handler,
          describe: () => ({
            ...handler.describe(),
            methodRateLimits: { "update.fetch": { limit: 1 } },
          }),
        },
      ],
      config,
    );

    const first = makePeer("ex_1");
    expect(
      (
        await composed.handle(first.peer, {
          opId: 1,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("not_found");

    const limited = makePeer("ex_1");
    expect(
      (
        await composed.handle(limited.peer, {
          opId: 2,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("rate_limited");

    // A different exclave owns its own isolated window.
    const other = makePeer("ex_2");
    expect(
      (
        await composed.handle(other.peer, {
          opId: 3,
          method: "update.fetch",
          params: { offset: 0, length: 1024 },
        })
      ).errorCode,
    ).toBe("not_found");

    db.close();
  });
});
