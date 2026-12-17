import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { act } from "react";
import { exclave, exclaveSession } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup, interact } from "../../test/render";
import {
  installStubWebSocket,
  lastSocket,
  restoreStubs,
  StubWebSocket,
} from "../../test/stub-websocket";
import type { ExclaveRecord, ExclaveSession } from "../shared/types";
import { ExclavesPage } from "./ExclavesPage";

const realFetch = globalThis.fetch;

const SESSIONS: ExclaveSession[] = [
  exclaveSession({
    id: "se_1",
    connectedAt: "2026-11-27T08:00:00.000Z",
    lastHeartbeatAt: "2026-11-27T09:00:00.000Z",
    remoteAddr: "10.0.0.4",
    userAgent: null,
  }),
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

function refreshButton(container: HTMLElement): HTMLButtonElement | undefined {
  return Array.from(container.querySelectorAll("button")).find((el) =>
    el.textContent?.includes("Refresh"),
  ) as HTMLButtonElement | undefined;
}

function clickRefresh(container: HTMLElement): void {
  interact(() => {
    refreshButton(container)?.click();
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

function dialogText(): string {
  return document.body.querySelector('[role="dialog"]')?.textContent ?? "";
}

const CLOSED_SESSION: ExclaveSession = {
  ...(SESSIONS[0] as ExclaveSession),
  id: "se_0",
  disconnectedAt: "2026-11-26T10:00:00.000Z",
  closeReason: "exclave_closed",
  remoteAddr: "10.0.0.2",
};

const OPEN_SESSION_TWO: ExclaveSession = {
  ...(SESSIONS[0] as ExclaveSession),
  id: "se_9",
  connectedAt: "2026-11-27T09:45:00.000Z",
  lastHeartbeatAt: "2026-11-27T09:46:00.000Z",
  remoteAddr: "10.0.0.9",
};

function sessionOf(id: string, exclaveId: string, remoteAddr: string): ExclaveSession {
  return { ...(SESSIONS[0] as ExclaveSession), id, exclaveId, remoteAddr };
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();

    expect(pillTexts(container)).toContain("Connected");
    expect(pillTexts(container)).toContain("Offline");
    expect(pillTexts(container)).toContain("Revoked");
    expect(container.querySelector(".status-pill--active")).toBeNull();
    expect(container.textContent).toContain("Never connected");
    // No snapshot has landed yet: the view says so instead of pretending.
    expect(container.textContent).toContain("Connecting…");
  });

  test("the name in the row is a real button, so the keyboard reaches the dialog too", async () => {
    mockFetch({ "/api/exclaves": [exclave()], "/api/exclaves/ex_1/sessions": SESSIONS });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(exclave());

    const opener = container.querySelector<HTMLButtonElement>(".exclave-row .row-activate");
    expect(opener).not.toBeNull();
    expect(opener?.tagName).toBe("BUTTON");
    expect(opener?.tabIndex).toBe(0);

    interact(() => opener?.click());
    await tick();

    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull();
  });

  test("shows the attested binary version and a soft outdated badge", async () => {
    mockFetch({
      "/api/exclaves": [
        exclave({
          id: "ex_old",
          name: "old",
          binaryVersion: "0.0.1",
          binaryVersionOutdated: true,
        }),
        exclave({ id: "ex_new", name: "new" }),
      ],
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(
      exclave({
        id: "ex_old",
        name: "old",
        binaryVersion: "0.0.1",
        binaryVersionOutdated: true,
      }),
      exclave({ id: "ex_new", name: "new" }),
    );

    // One badge, on the older binary only; the current one still shows its version.
    const badges = container.querySelectorAll(".version-badge");
    expect(badges).toHaveLength(1);
    expect(badges[0]?.textContent).toBe("outdated");
    expect(container.textContent).toContain("v0.0.1");
    expect(container.textContent).toContain("v0.1.5");
    // Informational, never a warning state: the row is still connected.
    expect(pillTexts(container)).toContain("Connected");
  });

  test("a record without an attested version reads as unknown, with no badge", async () => {
    mockFetch({ "/api/exclaves": [exclave({ binaryVersion: null })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(exclave({ binaryVersion: null }));

    expect(container.textContent).toContain("version unknown");
    expect(container.querySelector(".version-badge")).toBeNull();
  });

  test("clicking a row opens the detail dialog with session history", async () => {
    mockFetch({ "/api/exclaves": [exclave()], "/api/exclaves/ex_1/sessions": SESSIONS });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(exclave());

    interact(() => {
      container.querySelector<HTMLTableRowElement>(".exclave-row")?.click();
    });
    await tick();

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog?.getAttribute("aria-labelledby")).toBe("exclave-detail-title");
    expect(dialog?.textContent).toContain("Session history");

    await tick();
    expect(dialog?.textContent).toContain("10.0.0.4");
    expect(dialog?.textContent).toContain("live");
  });
});

describe("ExclavesPage phase model", () => {
  test("cold start paints from REST while the socket is connecting", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();

    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
    expect(pillTexts(container)).toContain("Offline");
    expect(container.textContent).toContain("Connecting…");
  });

  test("the first snapshot replaces the REST paint and marks the view live", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();

    openAndSnapshot(exclave({ connected: true }));
    await tick();

    expect(pillTexts(container)).toContain("Connected");
    expect(container.textContent).not.toContain("Connecting…");
  });

  test("a late REST response cannot overwrite a live snapshot", async () => {
    const list = deferredListFetch();
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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

  test("a refused resync unlocks the Refresh button", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(exclave({ connected: true }));
    await tick();

    clickRefresh(container);
    await tick();
    expect(lastSocket().sentTypes()).toContain("resync");
    // The spinner may not strand: a refusal has to clear it too.
    expect(refreshButton(container)?.disabled).toBe(true);

    act(() => {
      lastSocket().fireMessage({
        type: "admin.error",
        for: "resync",
        code: "rate_limited",
        message: "Too many requests.",
      });
    });
    await tick();

    expect(refreshButton(container)?.disabled).toBe(false);
    // The table keeps its last honest paint through the refusal.
    expect(pillTexts(container)).toContain("Connected");

    // A second click can ask again.
    clickRefresh(container);
    await tick();
    expect(
      lastSocket()
        .sentTypes()
        .filter((type) => type === "resync"),
    ).toHaveLength(2);
  });

  test("an all-malformed resync answer unlocks Refresh but keeps the paint", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(exclave({ connected: true }));
    await tick();

    clickRefresh(container);
    await tick();
    expect(refreshButton(container)?.disabled).toBe(true);

    act(() => {
      lastSocket().fireMessage({ type: "snapshot", stats: {}, exclaves: [null], sessions: [] });
    });
    await tick();

    // The answer was garbage, but it was an answer: no stranded spinner,
    // and the table keeps the last trustworthy paint.
    expect(refreshButton(container)?.disabled).toBe(false);
    expect(pillTexts(container)).toContain("Connected");
  });

  test("a snapshot without an exclaves array also unlocks the Refresh spinner", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: true })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(exclave({ connected: true }));
    await tick();

    clickRefresh(container);
    await tick();
    expect(refreshButton(container)?.disabled).toBe(true);

    // Wrong key shape (missing/renamed `exclaves`): same "garbage but an
    // answer" rule — the frame arrived, the waiter must wake up.
    act(() => {
      lastSocket().fireMessage({ type: "snapshot", stats: {}, exclaves: "nope", sessions: [] });
    });
    await tick();

    expect(refreshButton(container)?.disabled).toBe(false);
    expect(pillTexts(container)).toContain("Connected");
  });

  test("exclave.created adds a row REST never mentioned", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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

    warn.mockRestore();
    expect(container.querySelectorAll(".exclave-row")).toHaveLength(1);
    expect(pillTexts(container)).toContain("Connected");
  });

  test("an all-malformed snapshot keeps the previous list", async () => {
    mockFetch({ "/api/exclaves": [exclave({ connected: false })] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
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
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    expect(container.querySelector(".data-table")).toBeNull();

    openAndSnapshot(exclave({ connected: true }));
    await tick();

    expect(container.querySelector(".data-table")).not.toBeNull();
    expect(pillTexts(container)).toContain("Connected");
  });
});

describe("ExclavesPage detail dialog sessions over REST", () => {
  async function openDialogForFirstRow(container: HTMLElement): Promise<void> {
    await tick();
    openAndSnapshot(exclave());
    await tick();
    interact(() => {
      container.querySelector<HTMLTableRowElement>(".exclave-row")?.click();
    });
    await tick();
  }

  test("opening the dialog reads history over REST, not the socket", async () => {
    const calls = mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": SESSIONS,
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();

    expect(calls.some((url) => url.endsWith("/api/exclaves/ex_1/sessions"))).toBe(true);
    expect(lastSocket().sentTypes()).not.toContain("sessions.get");
    expect(dialogText()).toContain("10.0.0.4");
  });

  test("reopening the dialog re-reads the history", async () => {
    const calls = mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": SESSIONS,
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();
    expect(dialogText()).toContain("10.0.0.4");

    interact(() => {
      document.body
        .querySelector<HTMLButtonElement>('[role="dialog"] [aria-label="Close dialog"]')
        ?.click();
    });
    await tick();
    expect(document.body.querySelector('[role="dialog"]')).toBeNull();

    interact(() => container.querySelector<HTMLTableRowElement>(".exclave-row")?.click());
    await tick();

    // The second open is a new question: a cached "already read" mark would
    // leave the fresh dialog at "Loading sessions…" forever.
    expect(calls.filter((url) => url.includes("/sessions"))).toHaveLength(2);
    expect(dialogText()).toContain("10.0.0.4");
  });

  test("history is fetched only for the opened exclave", async () => {
    const calls = mockFetch({
      "/api/exclaves": [exclave(), exclave({ id: "ex_2", name: "drone" })],
      "/api/exclaves/ex_1/sessions": SESSIONS,
      "/api/exclaves/ex_2/sessions": [sessionOf("se_2", "ex_2", "10.0.0.9")],
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();

    const sessionReads = calls.filter((url) => url.includes("/sessions"));
    expect(sessionReads).toEqual(["/api/exclaves/ex_1/sessions"]);
    expect(dialogText()).toContain("10.0.0.4");
    expect(dialogText()).not.toContain("10.0.0.9");
  });

  test("exclave.disconnected while the dialog is open closes the live row", async () => {
    mockFetch({ "/api/exclaves": [exclave()], "/api/exclaves/ex_1/sessions": SESSIONS });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();
    expect(dialogText()).toContain("live");

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.disconnected",
        exclave: exclave({ connected: false }),
        session: {
          ...SESSIONS[0],
          disconnectedAt: "2026-11-27T09:50:00.000Z",
          closeReason: "exclave_closed",
        },
      });
    });
    await tick();

    expect(dialogText()).toContain("exclave_closed");
    expect(dialogText()).not.toContain("live");
  });

  test("exclave.connected while the dialog is open adds a row", async () => {
    mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": [CLOSED_SESSION],
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();
    expect(dialogText()).toContain("10.0.0.2");
    expect(dialogText()).not.toContain("10.0.0.9");

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: exclave({ connected: true }),
        session: OPEN_SESSION_TWO,
      });
    });
    await tick();

    expect(dialogText()).toContain("10.0.0.9");
    expect(dialogText()).toContain("10.0.0.2");
  });

  test("the dialog re-reads history after a reconnect", async () => {
    const calls = mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": SESSIONS,
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();
    const reads = () => calls.filter((url) => url.includes("/sessions")).length;
    expect(reads()).toBe(1);

    act(() => {
      lastSocket().fireClose();
    });
    await waitForSecondSocket();
    act(() => {
      const ws = lastSocket();
      ws.fireOpen();
      ws.fireMessage(snapshotOf([exclave()]));
    });
    await tick();
    await tick();

    // Rows missed while the feed was down are healed by the server's own
    // list, not by replaying events.
    expect(reads()).toBe(2);
  });

  test("offline dialog marks open rows stale", async () => {
    mockFetch({ "/api/exclaves": [exclave()], "/api/exclaves/ex_1/sessions": SESSIONS });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();
    expect(dialogText()).toContain("live");

    act(() => {
      lastSocket().fireClose();
    });
    await tick();

    expect(dialogText()).toContain("stale");
    expect(dialogText()).not.toContain("live");
  });

  test("history still loads when the socket never opened", async () => {
    const calls = mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": SESSIONS,
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    interact(() => {
      container.querySelector<HTMLTableRowElement>(".exclave-row")?.click();
    });
    await tick();

    // Reads are REST: a dead socket is not a reason to hide the history.
    expect(calls.some((url) => url.includes("/sessions"))).toBe(true);
    expect(dialogText()).toContain("10.0.0.4");
    expect(dialogText()).toContain("stale");
  });

  test("a body with no valid rows is reported as malformed, not empty", async () => {
    mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": [{ bogus: true }],
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();

    expect(dialogText()).toContain("malformed");
    expect(dialogText()).not.toContain("No sessions recorded");
  });

  test("an HTTP error surfaces in the dialog", async () => {
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/exclaves") return response([exclave()]);
      return new Response(JSON.stringify({ error: "Exclave not found." }), { status: 404 });
    }) as typeof fetch;
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();

    expect(dialogText()).toContain("Exclave not found.");
    expect(dialogText()).not.toContain("Loading sessions…");
  });

  test("a non-array body is reported instead of stranding the dialog", async () => {
    mockFetch({ "/api/exclaves": [exclave()], "/api/exclaves/ex_1/sessions": "nope" });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();

    expect(dialogText()).toContain("malformed");
    expect(dialogText()).not.toContain("Loading sessions…");
  });

  test("a live upsert keeps newest-first order", async () => {
    mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/sessions": [CLOSED_SESSION],
    });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await openDialogForFirstRow(container);
    await tick();

    act(() => {
      lastSocket().fireMessage({
        type: "exclave.connected",
        exclave: exclave({ connected: true }),
        session: OPEN_SESSION_TWO,
      });
    });
    await tick();

    const rows = Array.from(
      document.body.querySelectorAll('[role="dialog"] .detail-sessions__table tbody tr'),
    );
    expect(rows).toHaveLength(2);
    // Newest connection first.
    expect(rows[0]?.textContent).toContain("10.0.0.9");
    expect(rows[1]?.textContent).toContain("10.0.0.2");
  });
});

describe("ExclavesPage self-update", () => {
  test("an available release, a staged one and a failure each earn their own badge", async () => {
    const available = exclave({
      id: "ex_up",
      name: "up",
      binaryVersion: "0.2.0",
      availableVersion: "0.3.0",
    });
    const staged = exclave({
      id: "ex_staged",
      name: "staged",
      binaryVersion: "0.2.0",
      availableVersion: "0.3.0",
      stagedVersion: "0.3.0",
      updateStatus: "staged",
    });
    const failed = exclave({
      id: "ex_failed",
      name: "failed",
      binaryVersion: "0.2.0",
      availableVersion: "0.3.0",
      updateStatus: "failed",
      updateError: "sha_mismatch: digest differs",
    });
    const current = exclave({
      id: "ex_current",
      name: "current",
      binaryVersion: "0.2.0",
      availableVersion: "0.2.0",
    });
    mockFetch({ "/api/exclaves": [available, staged, failed, current] });
    installStubWebSocket();

    const { container } = renderLive(<ExclavesPage notify={() => {}} mockApi={false} />);
    await tick();
    openAndSnapshot(available, staged, failed, current);

    const badges = Array.from(container.querySelectorAll(".update-badge")).map(
      (badge) => badge.textContent ?? "",
    );
    expect(badges).toEqual(["update v0.3.0", "staged v0.3.0", "update failed"]);
    // The failure explains itself in the tooltip, not in a wall of row text.
    const failedBadge = container.querySelector(".update-badge--failed");
    expect(failedBadge?.getAttribute("title")).toContain("sha_mismatch");
    // A release equal to the running one is not an update.
    expect(
      container.querySelectorAll(".exclave-row")[3]?.querySelector(".update-badge"),
    ).toBeNull();
  });

  test("the fleet button rebuilds every exclave and reports the outcome", async () => {
    const notifications: Array<{ title: string; body?: string; tone?: string }> = [];
    const calls: string[] = [];
    mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/update-all": { updated: ["ex_1"], failed: [] },
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      calls.push(`${init?.method ?? "GET"} ${url}`);
      return realFetch(input, init);
    }) as typeof fetch;
    installStubWebSocket();

    const { container } = renderLive(
      <ExclavesPage
        notify={(title, body, tone) => notifications.push({ title, body, tone })}
        mockApi={false}
      />,
    );
    await tick();
    openAndSnapshot(exclave());

    const fleetButton = Array.from(container.querySelectorAll("button")).find((button) =>
      button.textContent?.includes("Update fleet"),
    );
    expect(fleetButton).not.toBeUndefined();

    await act(async () => {
      fleetButton?.click();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(calls).toContain("POST /api/exclaves/update-all");
    expect(notifications[0]?.title).toBe("Fleet updated");
    expect(notifications[0]?.body).toContain("1 exclave");
  });

  test("the row update button rebuilds only that exclave", async () => {
    const notifications: Array<{ title: string }> = [];
    const calls: string[] = [];
    mockFetch({
      "/api/exclaves": [exclave()],
      "/api/exclaves/ex_1/update": exclave({ availableVersion: "0.3.0" }),
    });
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      calls.push(`${init?.method ?? "GET"} ${String(input)}`);
      return realFetch(input, init);
    }) as typeof fetch;
    installStubWebSocket();

    const { container } = renderLive(
      <ExclavesPage notify={(title) => notifications.push({ title })} mockApi={false} />,
    );
    await tick();
    openAndSnapshot(exclave());

    const updateButton = container.querySelector<HTMLButtonElement>(
      'button[aria-label="Update laptop"]',
    );
    expect(updateButton).not.toBeNull();

    await act(async () => {
      updateButton?.click();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(calls).toContain("POST /api/exclaves/ex_1/update");
    expect(notifications[0]?.title).toBe("Update built");
    // The record the server answered replaces the row, so the badge appears
    // without waiting for the exclave to report back.
    expect(container.querySelector(".update-badge")?.textContent).toBe("update v0.3.0");
  });
});
