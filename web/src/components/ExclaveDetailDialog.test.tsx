import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { renderLive } from "../../test/live";
import { cleanup } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
import type { ExclaveRecord, ExclaveSession } from "../shared/types";
import { ExclaveDetailDialog } from "./ExclaveDetailDialog";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
});

function record(overrides: Partial<ExclaveRecord> = {}): ExclaveRecord {
  return {
    id: "ex_1",
    name: "laptop",
    token: "ex_live_abcdef1234567890",
    baseUrl: "http://127.0.0.1:8081",
    target: "bun-linux-x64",
    createdAt: "2026-11-20T10:00:00.000Z",
    status: "active",
    sizeBytes: 1024,
    downloads: 0,
    connected: true,
    activeSessions: 1,
    lastSeenAt: "2026-11-27T09:00:00.000Z",
    conflictCount: 0,
    lastConflictAt: null,
    ...overrides,
  };
}

function session(overrides: Partial<ExclaveSession> = {}): ExclaveSession {
  return {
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
    ...overrides,
  };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

/** Holds the sessions read so an event can arrive while it is in flight. */
function stubSessions(rows: ExclaveSession[]): { release: () => void } {
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = () => {
      release = () => {};
      resolve();
    };
  });

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    if (!String(input).endsWith("/sessions")) return json({ error: "not found" }, 404);
    await held;
    return json(rows);
  }) as typeof fetch;

  return { release: () => release() };
}

async function tick(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function mount(): void {
  renderLive(
    <ExclaveDetailDialog
      exclave={record()}
      live
      onClose={() => {}}
      onDownload={() => {}}
      downloading={false}
      onDelete={() => {}}
    />,
  );
}

function sessionRows(): HTMLTableRowElement[] {
  return Array.from(
    document.querySelectorAll<HTMLTableRowElement>(".detail-sessions__table tbody tr"),
  );
}

function text(): string {
  return document.querySelector(".dialog-session, .dialog, body")?.textContent ?? "";
}

function open(): void {
  act(() => {
    lastSocket().fireOpen();
  });
}

describe("ExclaveDetailDialog session history", () => {
  test("a live session that lands mid-read survives the slower REST answer", async () => {
    installStubWebSocket();
    // The page describes the world before the event: the row it is missing is
    // exactly the one the event carries.
    const read = stubSessions([session({ id: "se_old", connectedAt: "2026-11-27T07:00:00.000Z" })]);

    mount();
    await tick();
    open();
    act(() => {
      lastSocket().fireMessage({ type: "snapshot", stats: {}, exclaves: [record()], sessions: [] });
    });
    expect(sessionRows()).toHaveLength(0);

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: record(),
        session: session({ id: "se_live", remoteAddr: "10.0.0.9" }),
      });
    });
    await tick();

    read.release();
    await tick();

    // Two rows, no duplicate: the fold is keyed by session id.
    expect(sessionRows()).toHaveLength(2);
    expect(text()).toContain("10.0.0.9");
    expect(text()).toContain("10.0.0.4");
  });

  test("a session the page already describes is not duplicated by the fold", async () => {
    installStubWebSocket();
    const read = stubSessions([session({ id: "se_1", remoteAddr: "10.0.0.4" })]);

    mount();
    await tick();
    open();
    act(() => {
      lastSocket().fireMessage({ type: "snapshot", stats: {}, exclaves: [record()], sessions: [] });
    });

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: record(),
        session: session({ id: "se_1", remoteAddr: "10.0.0.4" }),
      });
    });
    await tick();

    read.release();
    await tick();

    expect(sessionRows()).toHaveLength(1);
  });

  test("a socket that never opened still paints the REST history", async () => {
    installStubWebSocket();
    const read = stubSessions([session()]);

    mount();
    await tick();
    expect(text()).toContain("Loading sessions…");

    read.release();
    await tick();

    expect(sessionRows()).toHaveLength(1);
  });
});
