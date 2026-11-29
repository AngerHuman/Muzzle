import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, interact, render } from "../../test/render";
import type { ExclaveRecord, ExclaveSession } from "../shared/types";
import { ExclavesPage } from "./ExclavesPage";

const realFetch = globalThis.fetch;
const realWebSocket = globalThis.WebSocket;

class StubWebSocket {
  static instances: StubWebSocket[] = [];
  static OPEN = 1;
  static CLOSED = 3;
  readyState = 0;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;

  constructor() {
    StubWebSocket.instances.push(this);
  }

  send(): void {}
  close(): void {
    this.readyState = StubWebSocket.CLOSED;
  }

  /** Drive the live path the way the hub does: open, then frames. */
  fireOpen(): void {
    this.readyState = StubWebSocket.OPEN;
    this.onopen?.();
  }
  fireClose(): void {
    this.readyState = StubWebSocket.CLOSED;
    this.onclose?.();
  }
  fireMessage(event: unknown): void {
    this.onmessage?.({ data: JSON.stringify(event) });
  }
  fireRaw(data: string): void {
    this.onmessage?.({ data });
  }
}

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
  globalThis.WebSocket = realWebSocket;
  StubWebSocket.instances = [];
  cleanup();
});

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

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(container.querySelector(".status-pill--connected")?.textContent).toContain("Connected");
    expect(container.querySelector(".status-pill--offline")?.textContent).toContain("Offline");
    expect(container.querySelector(".status-pill--revoked")?.textContent).toContain("Revoked");
    expect(container.querySelector(".status-pill--active")).toBeNull();
    expect(container.textContent).toContain("Never connected");
  });

  test("clicking a row opens the detail dialog with session history", async () => {
    mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": SESSIONS,
    });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    interact(() => {
      container.querySelector<HTMLTableRowElement>(".exclave-row")?.click();
    });

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog?.getAttribute("aria-labelledby")).toBe("exclave-detail-title");
    expect(dialog?.textContent).toContain("Session history");
    expect(dialog?.textContent).toContain("10.0.0.4");
    expect(dialog?.textContent).toContain("live");
  });
});

function response(body: unknown): Response {
  return new Response(JSON.stringify(body), { status: 200 });
}

function snapshotOf(exclaves: unknown[]): unknown {
  return { type: "snapshot", stats: {}, exclaves, sessions: [] };
}

function pillTexts(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll(".status-pill")).map((el) => el.textContent ?? "");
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

function lastSocket(): StubWebSocket {
  const ws = StubWebSocket.instances[StubWebSocket.instances.length - 1];
  if (!ws) throw new Error("no stub websocket was created");
  return ws;
}

const tick = () =>
  act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });

describe("ExclavesPage live hub ingestion", () => {
  test("a late REST response does not roll back a fresher hub snapshot", async () => {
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

  test("exclave.connected merges into a REST-painted list", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    expect(pillTexts(container)).toContain("Offline");

    act(() => {
      lastSocket().fireOpen();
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

  test("auto REST yields to the hub baseline; a manual Refresh repaints", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    const clickRefresh = () => {
      const button = Array.from(container.querySelectorAll("button")).find((el) =>
        el.textContent?.includes("Refresh"),
      );
      interact(() => {
        button?.click();
      });
    };

    // Hub baseline says the exclave went offline.
    act(() => {
      lastSocket().fireOpen();
      lastSocket().fireMessage(snapshotOf([exclave({ connected: false })]));
    });
    await tick();
    expect(pillTexts(container)).toContain("Offline");

    // The operator explicitly asked for the server's current composition:
    // manual Refresh outranks the baseline (deleted/built elsewhere becomes
    // visible through it).
    clickRefresh();
    await tick();
    expect(pillTexts(container)).toContain("Connected");
  });

  test("exclave.disconnected paints the row offline", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    expect(pillTexts(container)).toContain("Connected");

    act(() => {
      lastSocket().fireOpen();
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

    act(() => {
      lastSocket().fireOpen();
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
    expect(container.querySelector(".conflict-badge")).toBeNull();

    act(() => {
      lastSocket().fireOpen();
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

    act(() => {
      lastSocket().fireOpen();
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

  test("a valid snapshot clears a cold-start REST error", async () => {
    globalThis.fetch = ((input: RequestInfo | URL) => {
      void input;
      return Promise.resolve(new Response(JSON.stringify({ error: "boom" }), { status: 500 }));
    }) as typeof fetch;
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();
    expect(container.querySelector(".data-table")).toBeNull();

    act(() => {
      lastSocket().fireOpen();
      lastSocket().fireMessage(snapshotOf([exclave({ connected: true })]));
    });
    await tick();

    expect(container.querySelector(".data-table")).not.toBeNull();
    expect(pillTexts(container)).toContain("Connected");
  });

  test("a hub event read before a download cannot roll back the local tally", async () => {
    mockFetch({ "/api/exclaves": [exclave({ downloads: 5 })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    act(() => {
      lastSocket().fireOpen();
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: exclave({ connected: true, downloads: 3 }),
        session: { id: "se_9" },
      });
    });
    await tick();

    expect(container.querySelector(".download-tally")?.textContent).toContain("5");
  });

  test("an all-malformed snapshot keeps the REST-painted list", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    globalThis.WebSocket = StubWebSocket as unknown as typeof WebSocket;

    const { container } = render(<ExclavesPage notify={() => {}} />);
    await tick();

    act(() => {
      lastSocket().fireOpen();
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

    act(() => {
      lastSocket().fireOpen();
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
});
