import { afterEach, describe, expect, spyOn, test } from "bun:test";
import {
  installStubWebSocket,
  lastSocket,
  restoreStubs,
  StubWebSocket,
} from "../../test/stub-websocket";
import { type AdminEventsHandle, openAdminEvents } from "./admin-events";

// The channel logs dropped frames and failed opens; tests assert behaviour,
// not the log line.
const warnSpy = spyOn(console, "warn").mockImplementation(() => {});

const openHandles: AdminEventsHandle[] = [];

function setup(
  options: {
    pingIntervalMs?: number;
    pongTimeoutMs?: number;
    reconnectDelayMs?: (attempt: number) => number;
  } = {},
) {
  const statuses: boolean[] = [];
  const events: unknown[] = [];
  const handle = openAdminEvents(
    {
      onEvent: (event) => events.push(event),
      onStatus: (live) => statuses.push(live),
    },
    { pingIntervalMs: 40, pongTimeoutMs: 80, reconnectDelayMs: () => 10, ...options },
  );
  openHandles.push(handle);
  return { handle, statuses, events };
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

function setVisibility(state: "visible" | "hidden"): void {
  Object.defineProperty(document, "visibilityState", {
    configurable: true,
    get: () => state,
  });
}

afterEach(() => {
  for (const handle of openHandles.splice(0)) handle.close();
  restoreSocketAndWarn();
});

function restoreSocketAndWarn(): void {
  setVisibility("visible");
  restoreStubs();
  warnSpy.mockClear();
}

describe("admin events socket", () => {
  test("a socket that stops proving itself is abandoned and reconnects", async () => {
    installStubWebSocket();
    const { statuses } = setup();
    const ws = lastSocket();
    ws.fireOpen();

    // The channel answers, so the first watchdog rounds are quiet success.
    await sleep(50);
    expect(ws.sentTypes().filter((type) => type === "ping").length).toBeGreaterThanOrEqual(1);
    ws.fireMessage({ type: "pong", ts: 1, serverTime: "2026-11-29T00:00:00.000Z" });

    // Then it goes silent past the pong timeout: the socket is abandoned
    // (no waiting for a half-open `onclose` that may never fire) and a new
    // connection is scheduled.
    await sleep(140);
    expect(ws.readyState).toBe(StubWebSocket.CLOSED);
    expect(statuses.at(-1)).toBe(false);
    expect(StubWebSocket.instances.length).toBe(2);
  });

  test("any inbound frame counts as liveness, valid or not", async () => {
    installStubWebSocket();
    const { statuses } = setup();
    const ws = lastSocket();
    ws.fireOpen();

    for (let round = 0; round < 6; round += 1) {
      await sleep(25);
      ws.fireRaw(round % 2 === 0 ? "{not json" : JSON.stringify({ type: "ping" }));
    }

    // 150 ms of "garbage" is 150 ms of proven life: no abandonment.
    expect(ws.readyState).toBe(StubWebSocket.OPEN);
    expect(StubWebSocket.instances.length).toBe(1);
    expect(statuses).toEqual([true]);
  });

  test("a late close from an abandoned socket does not disturb the new one", async () => {
    installStubWebSocket();
    const { statuses } = setup();
    const ws = lastSocket();
    ws.fireOpen();

    await sleep(140); // watchdog abandons, new connect is scheduled
    expect(StubWebSocket.instances.length).toBe(2);
    const statusCount = statuses.length;

    // The abandoned socket still owes an `onclose`; handlers are detached,
    // so it must not flip status or schedule another reconnect.
    ws.fireClose();
    await sleep(30);
    expect(statuses).toHaveLength(statusCount);
    expect(StubWebSocket.instances.length).toBe(2);
  });

  test("send reports whether the frame went out", async () => {
    installStubWebSocket();
    const { handle } = setup();
    const ws = lastSocket();

    expect(handle.send({ type: "resync" })).toBe(false);

    ws.fireOpen();
    expect(handle.send({ type: "resync" })).toBe(true);
    expect(JSON.parse(ws.sent.at(-1) ?? "{}")).toEqual({ type: "resync" });

    handle.close();
    expect(handle.send({ type: "resync" })).toBe(false);
  });

  test("a hidden tab does not abandon a healthy socket", async () => {
    installStubWebSocket();
    const { statuses } = setup();
    const ws = lastSocket();
    ws.fireOpen();

    setVisibility("hidden");
    // 5 watchdog rounds of silence: setInterval throttling in background
    // tabs must not be mistaken for a dead pipe.
    await sleep(200);
    expect(ws.readyState).toBe(StubWebSocket.OPEN);
    expect(statuses).toEqual([true]);

    // Becoming visible re-opens the watchdog window and proves liveness
    // immediately, without waiting a full interval.
    setVisibility("visible");
    document.dispatchEvent(new Event("visibilitychange"));
    expect(ws.sentTypes().at(-1)).toBe("ping");
  });

  test("becoming visible reconnects right away when the socket died", async () => {
    installStubWebSocket();
    // A long backoff keeps the scheduled reconnect pending: only the
    // visibility handler is allowed to connect in this test.
    setup({ reconnectDelayMs: () => 10_000 });
    const first = lastSocket();
    first.fireOpen();

    setVisibility("hidden");
    first.fireClose(); // dies quietly while nobody watches
    await sleep(50);
    expect(StubWebSocket.instances.length).toBe(1); // the backoff has not fired

    setVisibility("visible");
    const before = StubWebSocket.instances.length;
    document.dispatchEvent(new Event("visibilitychange"));

    // Exactly one socket appears — the visible operator waits for no timer.
    expect(StubWebSocket.instances.length).toBe(before + 1);
    expect(lastSocket().readyState).toBe(StubWebSocket.CONNECTING);

    // And the pending backoff was cancelled: no second connect sneaks in.
    await sleep(50);
    expect(StubWebSocket.instances.length).toBe(before + 1);
  });

  test("malformed frames are dropped without changing status", async () => {
    installStubWebSocket();
    const { statuses, events } = setup();
    const ws = lastSocket();
    ws.fireOpen();

    ws.fireRaw("{oops");
    ws.fireRaw("[]");
    await sleep(10);

    expect(statuses).toEqual([true]);
    expect(events).toHaveLength(0);
    expect(ws.readyState).toBe(StubWebSocket.OPEN);
  });
});

describe("admin events reconnect probe", () => {
  test("each failed attempt is reported, and a successful open resets the count", async () => {
    installStubWebSocket();
    const attempts: number[] = [];
    const handle = openAdminEvents(
      {
        onEvent: () => {},
        onReconnectAttempt: (attempt) => attempts.push(attempt),
      },
      { pingIntervalMs: 40, pongTimeoutMs: 80, reconnectDelayMs: () => 10 },
    );
    openHandles.push(handle);

    // Drop the first socket without ever opening it: attempt 1.
    lastSocket().fireClose();
    await sleep(20);
    expect(attempts).toEqual([1]);

    // The replacement opens, then dies: the counter restarted from zero and
    // the next failure is attempt 1 again, not 3.
    lastSocket().fireOpen();
    lastSocket().fireClose();
    await sleep(20);
    expect(attempts).toEqual([1, 1]);
  });
});
