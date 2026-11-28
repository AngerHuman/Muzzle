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
    id: 3,
    ts: "2026-11-28T10:01:00.000Z",
    exclaveId: "ex_1",
    exclaveName: "laptop",
    sessionId: "sess-1",
    opId: 42,
    method: "secrets.inject",
    params: '{"key":"worker_pass","command":"worker-daemon","envVar":"WORKER_PASS"}',
    paramsTruncated: false,
    status: "err",
    errorCode: "mode_forbidden",
    delivered: true,
    durationMs: 4,
  },
  {
    id: 2,
    ts: "2026-11-28T10:00:45.000Z",
    exclaveId: "ex_1",
    exclaveName: "laptop",
    sessionId: "sess-1",
    opId: 41,
    method: "secrets.get",
    // Cut by the gateway mid-string, so it is not parseable JSON anymore.
    params: '{"key":"very_long_key_that_makes_the_serialized_payload_run_on',
    paramsTruncated: true,
    status: "ok",
    errorCode: null,
    delivered: false,
    durationMs: 7,
  },
  {
    id: 1,
    ts: "2026-11-28T10:00:30.000Z",
    exclaveId: "ex_1",
    exclaveName: null,
    sessionId: "sess-0",
    opId: 7,
    method: "secrets.list",
    params: "{}",
    paramsTruncated: false,
    status: "ok",
    errorCode: null,
    delivered: true,
    durationMs: 2,
  },
];

function mockApi(logs: OpLogEntry[] = LOGS, calls: string[] = [], failExclaves = false): void {
  globalThis.fetch = (async (url: unknown) => {
    const path = String(url);
    calls.push(path);
    if (path.startsWith("/api/logs")) return Response.json(logs);
    if (path.startsWith("/api/exclaves")) {
      return failExclaves
        ? new Response(JSON.stringify({ error: "exclaves unavailable" }), { status: 500 })
        : Response.json(EXCLAVES);
    }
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
    // The opId as the exclave sent it.
    expect(text).toContain("#42");

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
    expect(container.querySelector(".status-pill--ok")).not.toBeNull();
    expect(container.querySelector(".status-pill--err")).not.toBeNull();
  });

  test("shows stored params text as-is, even when the cut left invalid JSON", async () => {
    mockApi();
    const { container } = render(<LogsPage />);
    await settle();

    const pre = [...container.querySelectorAll(".params-cell pre")].map(
      (node) => node.textContent ?? "",
    );
    expect(pre).toContain(LOGS[1]?.params ?? "");
    // Marked as cut instead of silently looking like a complete payload.
    expect(container.textContent).toContain("cut this payload to 4 KiB");
  });

  test("flags an op whose response never reached the channel", async () => {
    mockApi();
    const { container } = render(<LogsPage />);
    await settle();

    const undelivered = container.querySelector(".status-pill--undelivered");
    expect(undelivered).not.toBeNull();
    expect(undelivered?.textContent).toContain("not delivered");
  });

  test("names a log row whose exclave is gone", async () => {
    mockApi();
    const { container } = render(<LogsPage />);
    await settle();
    expect(container.textContent).toContain("deleted exclave");
  });

  test("says the window is rolling, not an archive", async () => {
    mockApi();
    const { container } = render(<LogsPage />);
    await settle();
    expect(container.textContent).toContain("rolling window");
    expect(container.textContent).toContain("not an archive");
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

  test("keeps the table when only the exclave list fails", async () => {
    mockApi(LOGS, [], true);
    const { container } = render(<LogsPage />);
    await settle();

    expect(container.textContent).not.toContain("exclaves unavailable");
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(LOGS.length);
  });

  test("keeps the last successful read when a poll fails", async () => {
    let logsFailed = false;
    globalThis.fetch = (async (url: unknown) => {
      const path = String(url);
      if (path.startsWith("/api/logs")) {
        if (logsFailed) {
          return new Response(JSON.stringify({ error: "log unavailable" }), { status: 500 });
        }
        logsFailed = true;
        return Response.json(LOGS);
      }
      if (path.startsWith("/api/exclaves")) return Response.json(EXCLAVES);
      return new Response(JSON.stringify({ error: "not found" }), { status: 404 });
    }) as typeof fetch;

    const { container } = render(<LogsPage />);
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(LOGS.length);

    // Force a second read: the failing one must keep the rows on screen.
    const refresh = container.querySelector("button") as HTMLButtonElement;
    interact(() => refresh.click());
    await settle();

    expect(container.textContent).toContain("log unavailable");
    expect(container.textContent).toContain("last successful read");
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(LOGS.length);
  });

  test("status filter re-queries with status=err", async () => {
    const calls: string[] = [];
    mockApi(LOGS, calls);
    const { container } = render(<LogsPage />);
    await settle();

    const statusSelect = container.querySelectorAll("select")[1] as HTMLSelectElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    interact(() => {
      setter?.call(statusSelect, "err");
      statusSelect.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await settle();

    expect(calls.some((call) => call.includes("status=err"))).toBe(true);
  });

  test("exclave filter re-queries with the chosen id", async () => {
    const calls: string[] = [];
    mockApi(LOGS, calls);
    const { container } = render(<LogsPage />);
    await settle();

    const exclaveSelect = container.querySelectorAll("select")[0] as HTMLSelectElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    interact(() => {
      setter?.call(exclaveSelect, "ex_1");
      exclaveSelect.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await settle();

    expect(calls.some((call) => call.includes("exclaveId=ex_1"))).toBe(true);
  });
});
