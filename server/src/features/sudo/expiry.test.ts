import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import { createExpiryCoordinator } from "./expiry";
import { getSudoRequestForExclave } from "./repository";

/**
 * The ExpiryCoordinator against an in-memory database with an injected clock:
 * an `arm()` sweep wipes the expired grant blobs immediately, a future
 * deadline only arms the (unref'd) timer, and repeated `arm()`/`stop()`
 * calls are idempotent in every state.
 */

const NOW = new Date("2026-06-01T00:00:00.000Z");

/** One approved request row carrying a live grant blob. */
function insertApprovedRequest(db: Database, id: string, grantExpiresAt: string): void {
  db.query(
    `INSERT INTO sudo_requests
       (id, exclave_id, host_id, caller_uid, command, exec_path, binary_sha256,
        cwd, reason, status, decision_actor, decided_at, timeout_ms, jti,
        grant_payload_b64, grant_sig_b64, grant_expires_at, created_at)
     VALUES (?, 'ex_1', 'host-1234', 1000, 'echo', '/bin/echo', ?, '/home/operator',
             'why', 'approved', 'auto', ?, 60000, ?, 'blob-payload', 'blob-sig', ?, ?)`,
  ).run(
    id,
    "ab".repeat(32),
    "2026-05-01T00:00:00.000Z",
    `jti-${id}`,
    grantExpiresAt,
    NOW.toISOString(),
  );
}

function mustGetRow(db: Database, id: string) {
  const row = getSudoRequestForExclave(db, "ex_1", id);
  if (row === undefined) throw new Error(`missing sudo_requests row ${id}`);
  return row;
}

describe("createExpiryCoordinator", () => {
  test("arm() sweeps grants whose deadline has passed, immediately", () => {
    const db = openDatabase(":memory:");
    insertApprovedRequest(db, "sr_expired", "2026-05-31T23:59:59.000Z");
    insertApprovedRequest(db, "sr_live", "2026-06-02T00:00:00.000Z");
    const coordinator = createExpiryCoordinator({
      db,
      now: () => NOW,
    });

    coordinator.arm();

    // The past deadline lost its blob on the spot; the future one is untouched.
    expect(mustGetRow(db, "sr_expired").grant_payload_b64).toBeNull();
    expect(mustGetRow(db, "sr_expired").grant_sig_b64).toBeNull();
    expect(mustGetRow(db, "sr_live").grant_payload_b64).toBe("blob-payload");
    expect(mustGetRow(db, "sr_live").grant_sig_b64).toBe("blob-sig");

    coordinator.stop();
  });

  test("repeated arm() and stop() are idempotent, in every state", () => {
    const db = openDatabase(":memory:");
    const coordinator = createExpiryCoordinator({
      db,
      now: () => NOW,
    });

    // Nothing waiting: arm/stop must not throw on an empty database.
    coordinator.arm();
    coordinator.arm();

    // With a future deadline: arming again replaces the timer, and the sweep
    // still runs on every arm.
    insertApprovedRequest(db, "sr_live", "2026-06-02T00:00:00.000Z");
    coordinator.arm();
    coordinator.arm();
    expect(mustGetRow(db, "sr_live").grant_payload_b64).toBe("blob-payload");

    // An expired grant is swept by the next arm — while the coordinator lives.
    insertApprovedRequest(db, "sr_expired", "2026-05-01T00:00:00.000Z");
    coordinator.arm();
    expect(mustGetRow(db, "sr_expired").grant_payload_b64).toBeNull();

    // Stopping twice is harmless, and leaves the live grant's blob alone.
    coordinator.stop();
    coordinator.stop();
    expect(mustGetRow(db, "sr_live").grant_payload_b64).toBe("blob-payload");
  });

  test("arm() after stop() is a no-op: no sweep, no timer", () => {
    const db = openDatabase(":memory:");
    insertApprovedRequest(db, "sr_expired", "2026-05-01T00:00:00.000Z");
    const coordinator = createExpiryCoordinator({
      db,
      now: () => NOW,
    });

    coordinator.stop();
    // A sudo op draining during the transport shutdown can still reach arm():
    // the stopped coordinator neither sweeps nor resurrects the timer — the
    // database closes right behind stop(), and a late timer would fire into
    // it. The past deadline would have been swept on a live arm.
    expect(() => coordinator.arm()).not.toThrow();
    expect(mustGetRow(db, "sr_expired").grant_payload_b64).toBe("blob-payload");

    // Closing the database proves it: a resurrected timer (its deadline is in
    // the past, so it would fire immediately) would query the closed database.
    db.close();
  });

  test("a future deadline arms without waiting; arm() simply does not throw", () => {
    const db = openDatabase(":memory:");
    // Two minutes out: a real future deadline (well inside the 32-bit timer
    // range), armed and left alone — the test never waits for it.
    insertApprovedRequest(db, "sr_future", "2026-06-01T00:02:00.000Z");
    const coordinator = createExpiryCoordinator({
      db,
      now: () => NOW,
    });

    // The deadline is ahead: the timer is set (unref'd) and the test does
    // not wait for it — the contract here is "arm returns, nothing threw".
    expect(() => coordinator.arm()).not.toThrow();
    expect(mustGetRow(db, "sr_future").grant_payload_b64).toBe("blob-payload");
    coordinator.stop();
  });

  test("a deadline beyond the 32-bit timer range is clamped, not overflowed", async () => {
    const db = openDatabase(":memory:");
    // 30 days out: past setTimeout's 2^31-1 ms (~24.8 days) range.
    const far = new Date(NOW.getTime() + 30 * 24 * 60 * 60 * 1000);
    insertApprovedRequest(db, "sr_far", far.toISOString());
    let nowMs = NOW.getTime();
    const coordinator = createExpiryCoordinator({
      db,
      now: () => new Date(nowMs),
    });

    coordinator.arm();

    // Without the clamp the overflowing timer fires immediately (Bun sets it
    // to 1 ms) and re-arms in a hot loop; jumping the clock past the deadline
    // then proves how many arms ran — the clamped timer waits its ~24.8 days,
    // so nothing fires and nothing sweeps.
    nowMs = far.getTime() + 1;
    await Bun.sleep(20);
    expect(mustGetRow(db, "sr_far").grant_payload_b64).toBe("blob-payload");

    coordinator.stop();
  });
});
