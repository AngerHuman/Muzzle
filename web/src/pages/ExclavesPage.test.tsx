import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, interact, render } from "../../test/render";
import { lastSocket, restoreStubs, StubWebSocket } from "../../test/stub-websocket";
import type { ExclaveRecord, ExclaveSession } from "../shared/types";
import { ExclavesPage } from "./ExclavesPage";

const realFetch = globalThis.fetch;

function exclave(overrides: Partial<ExclaveRecord> = {}): ExclaveRecord {
  return {
    id: "ex_1",
    name: "laptop",
    token: "ex_live_abcdef1234567890",
    baseUrl: "http://127.0.0.1:8081",
    target: "bun-linux-x64",
    createdAt: "2026-11-20T10:00:00.000Z",
    status: "active",
    sizeBytes: 1024,
    downloads: 1,
    connected: true,
    activeSessions: 1,
    lastSeenAt: "2026-11-27T09:00:00.000Z",
    conflictCount: 0,
    lastConflictAt: null,
    ...overrides,
  };
}

const SESSIONS: ExclaveSession[] = [
  {
    id: "se_1",
    exclaveId: "ex_1",
    exclaveName: "laptop",
    connectedAt: "2026-11-27T08:00:00.000Z",
    disconnectedAt: null,
    lastHeartbeatAt: "2026-11-27T09:00:00.000Z",
    remoteAddr: "10.0.0.4",
    userAgent: null,
    closeReason: null,
    durationSeconds: null,
  },
];

function mockFetch(payloads: Record<string, unknown>): string[] {
  const calls: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    const path = url.split("?")[0] ?? url;
    const body = payloads[path];
    if (!body) return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
    return new Response(JSON.stringify(body), { status: 200 });
  }) as typeof fetch;
  return calls;
}

afterEach(() => {
  globalThis.fetch = realFetch;
  restoreStubs();
  cleanup();
});

function response(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200 });
}

function snapshotOf(exclaves: unknown[]): unknown {
  return { type: "snapshot", stats: {}, exclaves, sessions: [] };
}

/** Presence pills of table rows; the header feed chip has its own semantics. */
function pillTexts(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll(".exclave-row .status-pill")).map(
    (el) => el.textContent ?? "",
  );
}

function deferredListFetch(): { settle: (body: unknown) => void } {
  let resolve!: (res: Response) => void;
  globalThis.fetch = ((input: RequestInfo | URL) => {
    if (String(input).split("?")[0] === "/api/exclaves") {
      return new Promise<Response>((r) => {
        resolve = r;
      });
    }
    return Promise.resolve(response({ error: "not found" }));
  }) as typeof fetch;
  return {
    settle: (body: unknown) => resolve(response(body)),
  };
}

const tick = () =>
  act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });

function clickRefresh(container: HTMLElement): void {
  const button = Array.from(container.querySelectorAll("button")).find((el) =>
    el.textContent?.includes("Refresh"),
  );
  interact(() => {
    button?.click();
  });
}

/** Opens the stub socket and delivers the hub's first snapshot, as the real
 * hub does: the snapshot is always the first frame of a live connection. */
function openAndSnapshot(...exclaves: ExclaveRecord[]): void {
  act(() => {
    const ws = lastSocket();
    ws.fireOpen();
    ws.fireMessage(snapshotOf(exclaves));
  });
}

async function waitForSecondSocket(timeoutMs = 2_000): Promise<void> {
  const started = Date.now();
  while (StubWebSocket.instances.length < 2 && Date.now() - started < timeoutMs) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  if (StubWebSocket.instances.length < 2) throw new Error("no second stub socket appeared");
}

describe("ExclavesPage", () => {
  test("renders the real presence state, not the record flag", async () => {
    mockFetch({
      "/api/exclaves": [
        exclave(),
        exclave({ id: "ex_2", name: "drone", connected: false, lastSeenAt: null }),
        exclave({ id: "ex_3", name: "old", status: "revoked", connected: false }),
      ],
    });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    expect(pillTexts(container)).toContain("Connected");
    expect(pillTexts(container)).toContain("Offline");
    expect(pillTexts(container)).toContain("Revoked");
    expect(container.querySelector(".status-pill--active")).toBeNull();
    expect(container.textContent).toContain("Never connected");
    // No snapshot has landed yet: the view says so instead of pretending.
    expect(container.textContent).toContain("Connecting…");
  });

  test("clicking a row opens the detail dialog with session history", async () => {
    mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": SESSIONS,
    });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    interact(() => {
      container.querySelector<HTMLTableRowElement>(".exclave-row")?.click();
    });
    await tick();

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog?.getAttribute("aria-labelledby")).toBe("exclave-detail-title");
    expect(dialog?.textContent).toContain("Session history");
    expect(dialog?.textContent).toContain("10.0.0.4");
  });
});

describe("ExclavesPage phase model", () => {
  test("cold start paints from REST while the socket is connecting", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
    expect(pillTexts(container)).toContain("Offline");
    expect(container.textContent).toContain("Connecting…");
  });

  test("the first snapshot replaces the REST paint and marks the view live", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    openAndSnapshot(exclave({ connected: true }));
    await tick();

    expect(pillTexts(container)).toContain("Connected");
    expect(container.textContent).not.toContain("Connecting…");
  });

  test("a late REST response cannot overwrite a live snapshot", async () => {
    const list = deferredListFetch();
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    const ws = lastSocket();

    // The hub answers the subscribe with a live exclave while REST is in flight.
    act(() => {
      ws.fireOpen();
      ws.fireMessage(snapshotOf([exclave({ connected: true })]));
    });
    expect(pillTexts(container)).toContain("Connected");

    // REST was assembled before that connection and lands after it: ignored.
    act(() => {
      list.settle([exclave({ connected: false, lastSeenAt: "2026-11-26T00:00:00.000Z" })]);
    });
    await tick();

    expect(pillTexts(container)).toContain("Connected");
    expect(pillTexts(container)).not.toContain("Offline");
  });

  test("events before the first snapshot do not paint while connecting", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    act(() => {
      const ws = lastSocket();
      ws.fireOpen();
      // A stray event with no baseline yet: the hub always snapshots first,
      // so this can only be a protocol glitch — it must not claim the table.
      ws.fireMessage({
        type: "exclave.connected",
        exclave: exclave({ connected: true }),
        session: { id: "se_9" },
      });
    });
    await tick();

    expect(pillTexts(container)).toContain("Offline");
    expect(container.textContent).toContain("Connecting…");
  });

  test("Refresh sends resync and repaints from the snapshot", async () => {
    const calls = mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    // Hub baseline: offline.
    openAndSnapshot(exclave({ connected: false }));
    await tick();
    expect(pillTexts(container)).toContain("Offline");

    const restCalls = calls.length;
    clickRefresh(container);
    await tick();

    // The request rides the socket, not a second HTTP round-trip; the
    // repaint waits for the snapshot the hub answers with.
    expect(lastSocket().sentTypes()).toContain("resync");
    expect(calls).toHaveLength(restCalls);
    expect(pillTexts(container)).toContain("Offline");

    act(() => {
      lastSocket().fireMessage(snapshotOf([exclave({ connected: true })]));
    });
    await tick();
    expect(pillTexts(container)).toContain("Connected");
  });

  test("Refresh while the socket is down falls back to REST and stays degraded", async () => {
    const calls = mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: false }));
    await tick();

    act(() => {
      lastSocket().fireClose();
    });
    await tick();
    expect(container.textContent).toContain("Reconnecting…");

    clickRefresh(container);
    await tick();

    // REST fallback paints, and the honest label stays: the hub is still gone.
    expect(calls.length).toBeGreaterThan(1);
    expect(pillTexts(container)).toContain("Offline");
    expect(container.textContent).toContain("Reconnecting…");
  });

  test("events lost during a reconnect are healed by the next snapshot", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: true }));
    expect(pillTexts(container)).toContain("Connected");

    // The socket dies; a disconnect lands "too late" on the dead generation
    // and is dropped. The table keeps the last known hub state, labelled.
    act(() => {
      const ws = lastSocket();
      ws.fireClose();
      ws.fireMessage({
        type: "exclave.disconnected",
        exclave: exclave({ connected: false }),
        session: { id: "se_9" },
      });
    });
    await tick();
    expect(pillTexts(container)).toContain("Connected");
    expect(container.textContent).toContain("Reconnecting…");

    // The reconnect's subscribe snapshot heals the window.
    await waitForSecondSocket();
    act(() => {
      const ws = lastSocket();
      ws.fireOpen();
      ws.fireMessage(snapshotOf([exclave({ connected: false })]));
    });
    await tick();
    expect(pillTexts(container)).toContain("Offline");
    expect(container.textContent).not.toContain("Reconnecting…");
  });

  test("exclave.created adds a row REST never mentioned", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: false }));
    await tick();

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.created",
        exclave: exclave({ id: "ex_2", name: "drone", connected: false }),
      });
    });
    await tick();

    expect(container.querySelectorAll(".exclave-row")).toHaveLength(2);
    expect(container.textContent).toContain("drone");
  });

  test("a malformed exclave.created is dropped", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: false }));

    act(() => {
      lastSocket().fireMessage({ type: "exclave.created", exclave: { id: "ex_2" } });
    });
    await tick();

    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
  });

  test("exclave.deleted removes the row and closes its dialog", async () => {
    mockFetch({
      "/api/exclaves": [exclave(), exclave({ id: "ex_2", name: "drone" })],
      "/api/exclaves/ex_1/sessions": SESSIONS,
    });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave(), exclave({ id: "ex_2", name: "drone" }));
    await tick();

    interact(() => {
      container.querySelector<HTMLTableRowElement>(".exclave-row")?.click();
    });
    await tick();
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull();

    act(() => {
      lastSocket().fireMessage({ type: "exclave.deleted", exclaveId: "ex_1" });
    });
    await tick();

    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
    expect(document.body.querySelector('[role="dialog"]')).toBeNull();
  });

  test("exclave.connected merges into the hub-painted list", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: false }));
    expect(pillTexts(container)).toContain("Offline");

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: exclave({ connected: true, lastSeenAt: "2026-11-27T09:30:00.000Z" }),
        session: { id: "se_9" },
      });
    });
    await tick();

    expect(pillTexts(container)).toContain("Connected");
    expect(pillTexts(container)).not.toContain("Offline");
  });

  test("exclave.disconnected paints the row offline", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: true }));

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.disconnected",
        exclave: exclave({ connected: false }),
        session: { id: "se_9" },
      });
    });
    await tick();

    expect(pillTexts(container)).toContain("Offline");
  });

  test("exclave.revoked outranks a live connection in the same event", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: true }));

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.revoked",
        exclave: exclave({ connected: true, status: "revoked" }),
      });
    });
    await tick();

    expect(pillTexts(container)).toContain("Revoked");
  });

  test("session.conflict surfaces the conflict badge", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: true }));
    expect(container.querySelector(".conflict-badge")).toBeNull();

    act(() => {
      lastSocket().fireMessage({
        type: "session.conflict",
        exclave: exclave({
          connected: true,
          conflictCount: 2,
          lastConflictAt: "2026-11-27T09:00:00.000Z",
        }),
        remoteAddr: "203.0.113.7",
        occurredAt: "2026-11-27T09:00:00.000Z",
      });
    });
    await tick();

    expect(container.querySelector(".conflict-badge")?.textContent).toContain("2");
  });

  test("a partial event record cannot poison good state via spread", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: false }));

    act(() => {
      // Passes an id-only check but would wipe name/baseUrl via spread.
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: { id: "ex_1", connected: true },
        session: { id: "se_9" },
      });
    });
    await tick();

    // Dropped as malformed: the honest offline pill survives, not poisoned data.
    expect(pillTexts(container)).toContain("Offline");
    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
  });

  test("a hub event read before a download cannot roll back the local tally", async () => {
    mockFetch({ "/api/exclaves": [exclave({ downloads: 5 })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: true, downloads: 5 }));

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: exclave({ connected: true, downloads: 3 }),
        session: { id: "se_9" },
      });
    });
    await tick();

    expect(container.querySelector(".download-tally")?.textContent).toContain("5");
  });

  test("malformed frames and snapshot rows are dropped, never fatal", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    act(() => {
      const ws = lastSocket();
      ws.fireOpen();
      ws.fireRaw("{not json");
      ws.fireMessage({ type: "secret.created", secret: { id: "sec_1" } });
      ws.fireMessage({ type: "exclave.connected", exclave: null });
      ws.fireMessage(snapshotOf([null, exclave({ id: "ex_ok", name: "ok", connected: true })]));
    });
    await tick();

    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
    expect(pillTexts(container)).toContain("Connected");
  });

  test("an all-malformed snapshot keeps the previous list", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: false }));

    act(() => {
      lastSocket().fireMessage(snapshotOf([null, { bogus: true }]));
    });
    await tick();

    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
  });

  test("a snapshot without an exclaves array is ignored; the next one still rules", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    openAndSnapshot(exclave({ connected: false }));

    act(() => {
      // e.g. a renamed key from a drifted protocol: silently tolerated, no
      // ownership claimed.
      lastSocket().fireMessage({ type: "snapshot", stats: {}, enclaves: [], sessions: [] });
    });
    await tick();
    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
    expect(pillTexts(container)).toContain("Offline");

    act(() => {
      lastSocket().fireMessage(snapshotOf([exclave({ connected: true })]));
    });
    await tick();
    expect(pillTexts(container)).toContain("Connected");
  });

  test("a valid snapshot clears a cold-start REST error", async () => {
    globalThis.fetch = ((input: RequestInfo | URL) => {
      void input;
      return Promise.resolve(new Response(JSON.stringify({ error: "boom" }), { status: 500 }));
    }) as typeof fetch;
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    expect(container.querySelector(".data-table")).toBeNull();

    openAndSnapshot(exclave({ connected: true }));
    await tick();

    expect(container.querySelector(".data-table")).not.toBeNull();
    expect(pillTexts(container)).toContain("Connected");
  });
});

describe("ExclavesPage detail dialog", () => {
  test("session responses arriving out of order cannot leak into another dialog", async () => {
    let resolveFirst!: (res: Response) => void;
    globalThis.fetch = ((input: RequestInfo | URL) => {
      const path = String(input).split("?")[0] ?? String(input);
      if (path === "/api/exclaves/ex_1/sessions") {
        return new Promise<Response>((r) => {
          resolveFirst = r;
        });
      }
      if (path === "/api/exclaves") {
        return Promise.resolve(response([exclave(), exclave({ id: "ex_2", name: "drone" })]));
      }
      if (path === "/api/exclaves/ex_2/sessions") {
        return Promise.resolve(
          response([
            {
              id: "se_2",
              exclaveId: "ex_2",
              exclaveName: "drone",
              connectedAt: "2026-11-27T08:30:00.000Z",
              disconnectedAt: null,
              lastHeartbeatAt: "2026-11-27T09:30:00.000Z",
              remoteAddr: "10.0.0.9",
              userAgent: null,
              closeReason: null,
              durationSeconds: null,
            },
          ]),
        );
      }
      return Promise.resolve(response({ error: "not found" }));
    }) as typeof fetch;
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    const rows = () => container.querySelectorAll<HTMLTableRowElement>(".exclave-row");
    interact(() => {
      rows()[0]?.click();
    });
    await tick();
    interact(() => {
      rows()[1]?.click();
    });
    await tick();

    // ex_1's slow history lands after the dialog switched to ex_2.
    act(() => {
      resolveFirst(response(SESSIONS));
    });
    await tick();

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog?.textContent).toContain("drone");
    expect(dialog?.textContent).toContain("10.0.0.9");
    expect(dialog?.textContent).not.toContain("10.0.0.4");
  });
});
