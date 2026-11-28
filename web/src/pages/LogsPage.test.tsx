import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, interact, render } from "../../test/render";
import type { ExclaveRecord, OpLogEntry } from "../shared/types";
import { LogsPage } from "./LogsPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = realFetch;
  cleanup();
});

const EXCLAVES: ExclaveRecord[] = [
  {
    id: "ex_1",
    name: "laptop",
    token: "ex_live_abcdef1234567890",
    baseUrl: "http://127.0.0.1:8081",
    target: "bun-linux-x64",
    createdAt: "2026-11-20T10:00:00.000Z",
    status: "active",
    sizeBytes: 1024,
    downloads: 1,
  },
];

const LOGS: OpLogEntry[] = [
  {
    id: 2,
    ts: "2026-11-28T10:01:00.000Z",
    exclaveId: "ex_1",
    exclaveName: "laptop",
    sessionId: "sess-1",
    method: "secrets.inject",
    params: { key: "worker_pass", command: "worker-daemon", envVar: "WORKER_PASS" },
    status: "err",
    errorCode: "mode_forbidden",
    durationMs: 4,
  },
  {
    id: 1,
    ts: "2026-11-28T10:00:30.000Z",
    exclaveId: "ex_1",
    exclaveName: "laptop",
    sessionId: "sess-1",
    method: "secrets.list",
    params: {},
    status: "ok",
    errorCode: null,
    durationMs: 2,
  },
];

function mockApi(logs: OpLogEntry[] = LOGS, calls: string[] = []): void {
  globalThis.fetch = (async (url: unknown) => {
    const path = String(url);
    calls.push(path);
    if (path.startsWith("/api/logs")) return Response.json(logs);
    if (path.startsWith("/api/exclaves")) return Response.json(EXCLAVES);
    return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
  }) as typeof fetch;
}

async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 10));
  });
}

describe("LogsPage", () => {
  test("renders rows with exclave, method, params and outcome", async () => {
    mockApi();
    const { container } = render(<LogsPage />);
    await settle();

    const text = container.textContent ?? "";
    expect(text).toContain("secrets.inject");
    expect(text).toContain("secrets.list");
    expect(text).toContain("laptop");
    expect(text).toContain("ex_1");
    expect(text).toContain("worker-daemon");
    expect(text).toContain("mode_forbidden");

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(2);
    expect(container.querySelector(".status-pill--ok")).not.toBeNull();
    expect(container.querySelector(".status-pill--err")).not.toBeNull();
  });

  test("shows the empty state when nothing is logged", async () => {
    mockApi([]);
    const { container } = render(<LogsPage />);
    await settle();
    expect(container.textContent).toContain("No ops logged yet");
  });

  test("shows the server error when the log request fails", async () => {
    globalThis.fetch = (async (_url: unknown, _init?: RequestInit) =>
      new Response(JSON.stringify({ error: "log unavailable" }), {
        status: 500,
      })) as typeof fetch;
    const { container } = render(<LogsPage />);
    await settle();
    expect(container.textContent).toContain("log unavailable");
  });

  test("status filter re-queries with status=err", async () => {
    const calls: string[] = [];
    mockApi(LOGS, calls);
    const { container } = render(<LogsPage />);
    await settle();

    const statusSelect = container.querySelectorAll("select")[2] as HTMLSelectElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    interact(() => {
      setter?.call(statusSelect, "err");
      statusSelect.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await settle();

    expect(calls.some((call) => call.includes("status=err"))).toBe(true);
  });
});
