import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, interact, render } from "../../test/render";
import type { ExclaveRecord, ExclaveSession } from "../shared/types";
import { ExclavesPage } from "./ExclavesPage";

const realFetch = globalThis.fetch;
const realWebSocket = globalThis.WebSocket;

class StubWebSocket {
  static instances: StubWebSocket[] = [];
  readyState = 0;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((event: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;

  constructor() {
    StubWebSocket.instances.push(this);
  }

  send(): void {}
  close(): void {}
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
