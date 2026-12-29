import { describe, expect, test } from "bun:test";
import { WaiterHub } from "./waiter";

/**
 * The waiter hub in isolation: supersede-previous single slot per
 * operationId (a reconnect FIN never yields a false conflict), notify wakes,
 * timeout and abort resolution, O(1) memory, and dropAll (the Hub-restart
 * simulation: in-memory waiters are lost, rows are untouched).
 */

describe("WaiterHub", () => {
  test("notify wakes the registered waiter", async () => {
    const hub = new WaiterHub();
    const waiting = hub.wait("op_1", 60_000);
    await Bun.sleep(10);
    hub.notify("op_1");
    await expect(waiting).resolves.toBe("notified");
    expect(hub.size).toBe(0);
  });

  test("a wait with no notify resolves on timeout", async () => {
    const hub = new WaiterHub();
    const started = Date.now();
    await expect(hub.wait("op_1", 40)).resolves.toBe("timeout");
    expect(Date.now() - started).toBeGreaterThanOrEqual(30);
    expect(hub.size).toBe(0);
  });

  test("an aborted signal resolves the wait as aborted", async () => {
    const hub = new WaiterHub();
    const controller = new AbortController();
    const waiting = hub.wait("op_1", 60_000, controller.signal);
    await Bun.sleep(10);
    controller.abort();
    await expect(waiting).resolves.toBe("aborted");
    expect(hub.size).toBe(0);
  });

  test("supersede-previous: a second wait on the same id resolves the first benignly", async () => {
    const hub = new WaiterHub();
    const first = hub.wait("op_1", 60_000);
    await Bun.sleep(10);
    const second = hub.wait("op_1", 40);
    // The first waiter was superseded with a benign wake — never a conflict.
    await expect(first).resolves.toBe("notified");
    await expect(second).resolves.toBe("timeout");
    expect(hub.size).toBe(0);
  });

  test("one slot per operationId: distinct ids wait independently (O(1) memory)", async () => {
    const hub = new WaiterHub();
    const a = hub.wait("op_a", 60_000);
    const b = hub.wait("op_b", 60_000);
    await Bun.sleep(10);
    expect(hub.size).toBe(2);
    hub.notify("op_a");
    await expect(a).resolves.toBe("notified");
    expect(hub.size).toBe(1);
    hub.notify("op_b");
    await expect(b).resolves.toBe("notified");
    expect(hub.size).toBe(0);
  });

  test("notify on an id with no waiter is a no-op", () => {
    const hub = new WaiterHub();
    expect(() => hub.notify("op_missing")).not.toThrow();
    hub.notifyAll(["op_missing", "op_also_missing"]);
    expect(hub.size).toBe(0);
  });

  test("dropAll resolves every waiter benignly and empties the hub (Hub restart)", async () => {
    const hub = new WaiterHub();
    const a = hub.wait("op_a", 60_000);
    const b = hub.wait("op_b", 60_000);
    await Bun.sleep(10);
    hub.dropAll();
    await expect(a).resolves.toBe("notified");
    await expect(b).resolves.toBe("notified");
    expect(hub.size).toBe(0);
  });

  test("a late notify after timeout does not settle anything twice", async () => {
    const hub = new WaiterHub();
    await expect(hub.wait("op_1", 30)).resolves.toBe("timeout");
    expect(() => hub.notify("op_1")).not.toThrow();
  });
});
