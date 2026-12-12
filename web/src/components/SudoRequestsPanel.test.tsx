import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { exclave, json, settle } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup, click, interact } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
import type { ExclaveRecord, SudoRequestRecord } from "../shared/types";
import { SudoRequestsPanel } from "./SudoRequestsPanel";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
});

const BIN_SHA = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
const OUT_SHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const EXCLAVES: ExclaveRecord[] = [
  exclave(),
  exclave({
    id: "ex_2",
    name: "drone",
    token: "ex_live_ffff000011112222",
    baseUrl: "http://127.0.0.1:8082",
    target: "bun-linux-arm64",
    createdAt: "2026-11-21T10:00:00.000Z",
    sizeBytes: 2048,
    downloads: 0,
  }),
];

/** A complete approved-and-reported record; a test overrides only its fields. */
function sudoRequest(overrides: Partial<SudoRequestRecord> = {}): SudoRequestRecord {
  return {
    id: "sreq_01",
    exclaveId: "ex_1",
    sessionId: "sess-1",
    hostId: "host-prod-01",
    callerUid: 1000,
    profile: "default",
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: BIN_SHA,
    argsCount: 2,
    argsPreview: "restart nginx",
    args: ["restart", "nginx"],
    cwd: "/srv/app",
    reason: "Reload nginx after cert update",
    status: "approved",
    timeoutMs: 30_000,
    jti: "jti_01",
    grantExpiresAt: "2026-12-12T10:00:30.000Z",
    exitCode: 0,
    signal: null,
    durationMs: 1_200,
    stdoutBytes: 412,
    stderrBytes: 0,
    truncated: false,
    outputSha256: OUT_SHA,
    createdAt: "2026-12-12T09:59:00.000Z",
    reportedAt: "2026-12-12T09:59:01.200Z",
    ...overrides,
  };
}

/** The same record before anything was decided or reported. */
function pendingRequest(overrides: Partial<SudoRequestRecord> = {}): SudoRequestRecord {
  return sudoRequest({
    status: "pending",
    sessionId: null,
    profile: null,
    jti: null,
    grantExpiresAt: null,
    exitCode: null,
    signal: null,
    durationMs: null,
    stdoutBytes: null,
    stderrBytes: null,
    outputSha256: null,
    reportedAt: null,
    ...overrides,
  });
}

interface RequestsStub {
  calls: URL[];
  /** Replace the backing rows for subsequent reads. */
  setRows(rows: SudoRequestRecord[]): void;
  /** Make the next read fail with this status/body. */
  failNext(status?: number, body?: unknown): void;
  /** Answer the next read with this raw body, bypassing the row pipeline.
   * `sticky` keeps answering with it — the reconnect baseline re-read would
   * otherwise heal the malformed reply away. */
  respondWith(body: unknown, sticky?: boolean): void;
  /** Hold the next read until `release()` is called. */
  holdNext(): { release: () => void };
}

function byNewest(a: SudoRequestRecord, b: SudoRequestRecord): number {
  const byTime = Date.parse(b.createdAt) - Date.parse(a.createdAt);
  return byTime !== 0 ? byTime : b.id.localeCompare(a.id);
}

/**
 * REST stub for `GET /api/sudo/requests`: filters, applies the exclusive
 * cursor and the limit exactly like the server. `before` is the previous
 * page's last row id, which the stub treats as the opaque cursor.
 */
function stubRequests(initial: SudoRequestRecord[] = []): RequestsStub {
  let rows = initial;
  let failure: { status: number; body: unknown } | null = null;
  let raw: { body: unknown; sticky: boolean } | null = null;
  let held: Promise<void> | null = null;
  const calls: URL[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    calls.push(url);
    if (url.pathname !== "/api/sudo/requests") return json({ error: "not found" }, 404);
    if (held) await held;
    if (raw) {
      const { body, sticky } = raw;
      if (!sticky) raw = null;
      return json(body);
    }
    if (failure) {
      const { status, body } = failure;
      failure = null;
      return json(body, status);
    }
    const before = url.searchParams.get("before");
    const exclaveId = url.searchParams.get("exclaveId");
    const status = url.searchParams.get("status");
    const requestId = url.searchParams.get("requestId");
    const limit = Number(url.searchParams.get("limit") ?? "200");
    // Detail read: the single full record for this id (the only response
    // carrying the complete argv).
    if (requestId !== null) {
      const row = rows.find((candidate) => candidate.id === requestId);
      return json({ requests: row === undefined ? [] : [row], nextBefore: null });
    }
    let ordered = rows
      .filter((row) => (exclaveId === null ? true : row.exclaveId === exclaveId))
      .filter((row) => (status === null ? true : row.status === status))
      .sort(byNewest);
    if (before !== null) {
      const index = ordered.findIndex((row) => row.id === before);
      ordered = index === -1 ? [] : ordered.slice(index + 1);
    }
    const page = ordered.slice(0, limit);
    const last = page[page.length - 1];
    return json({
      requests: page,
      nextBefore: ordered.length > limit && last ? last.id : null,
    });
  }) as typeof fetch;

  return {
    calls,
    setRows(next) {
      rows = next;
    },
    failNext(status = 500, body = { error: "The sudo store is unavailable." }) {
      failure = { status, body };
    },
    respondWith(body, sticky = false) {
      raw = { body, sticky };
    },
    holdNext() {
      // Each gate keeps its own resolver: releasing the first hold must not
      // resolve the second, or the race test would never deliver the stale
      // answer it is meant to drop.
      let resolveGate: () => void = () => {};
      const gate = new Promise<void>((resolve) => {
        resolveGate = resolve;
      });
      held = gate;
      return {
        release: () => {
          if (held === gate) held = null;
          resolveGate();
        },
      };
    },
  };
}

function snapshotFrame(exclaves: unknown[] = EXCLAVES): unknown {
  return { type: "snapshot", stats: {}, exclaves, sessions: [] };
}

/** Mounts the panel, lands the hub's snapshot, and lets the REST page settle. */
async function openPanel(
  options: {
    onViewExclaveOps?: (exclaveId: string) => void;
    onRefreshChange?: (refresh: (() => void) | null) => void;
  } = {},
): Promise<HTMLElement> {
  installStubWebSocket();
  const { container } = renderLive(
    <SudoRequestsPanel
      onViewExclaveOps={options.onViewExclaveOps ?? (() => {})}
      onRefreshChange={options.onRefreshChange}
    />,
  );
  await settle();
  act(() => {
    lastSocket().fireOpen();
  });
  await settle();
  act(() => {
    lastSocket().fireMessage(snapshotFrame());
  });
  await settle();
  return container;
}

/** Real rows: the skeleton rows carry `skeleton-row`, the empty state does not. */
function bodyRows(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll(".sudo-table tbody tr:not(.skeleton-row)"));
}

/** One cell's text by row and 1-based column index. */
function cellText(container: HTMLElement, rowIndex: number, column: number): string {
  const td = bodyRows(container)[rowIndex]?.querySelectorAll("td")[column - 1];
  return (td?.textContent ?? "").trim();
}

function setSelect(container: HTMLElement, index: number, value: string): void {
  const select = container.querySelectorAll("select")[index] as HTMLSelectElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  interact(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

function clickButton(container: HTMLElement, label: string): void {
  const button = Array.from(container.querySelectorAll("button")).find((el) =>
    el.textContent?.includes(label),
  );
  if (!button) throw new Error(`no button "${label}"`);
  interact(() => button.click());
}

/** 250 distinct records, one minute apart, newest first. */
function historyRows(count = 250): SudoRequestRecord[] {
  return Array.from({ length: count }, (_unused, index) =>
    sudoRequest({
      id: `sreq_${String(index).padStart(4, "0")}`,
      command: `cmd-${index}`,
      createdAt: new Date(Date.parse("2026-12-12T10:00:00.000Z") - index * 60_000).toISOString(),
    }),
  );
}

describe("SudoRequestsPanel", () => {
  test("loads the first page over REST and renders the lifecycle cells", async () => {
    const stub = stubRequests([
      sudoRequest(),
      pendingRequest({
        id: "sreq_02",
        command: "apt-get",
        args: ["update"],
        createdAt: "2026-12-12T09:58:00.000Z",
      }),
    ]);
    installStubWebSocket();
    const { container } = renderLive(<SudoRequestsPanel onViewExclaveOps={() => {}} />);
    await settle();

    // The first read is the page read: no socket involved.
    const call = stub.calls[0];
    expect(call?.pathname).toBe("/api/sudo/requests");
    expect(call?.searchParams.get("limit")).toBe("200");

    expect(bodyRows(container)).toHaveLength(2);

    // Approved and reported: the exit, the duration and the byte counts.
    expect(cellText(container, 0, 4)).toContain("approved");
    expect(cellText(container, 0, 5)).toContain("exit 0");
    expect(cellText(container, 0, 6)).toBe("1.2 s");
    expect(cellText(container, 0, 7)).toContain("out 412 B / err 0 B");

    // Pending: nothing decided, nothing reported — every outcome is a dash.
    expect(cellText(container, 1, 4)).toContain("pending");
    expect(cellText(container, 1, 5)).toBe("—");
    expect(cellText(container, 1, 6)).toBe("—");
    expect(cellText(container, 1, 7)).toBe("—");
  });

  test("filters ride the REST read and a slow old answer cannot repaint", async () => {
    const stub = stubRequests([
      sudoRequest(),
      pendingRequest({
        id: "sreq_02",
        exclaveId: "ex_2",
        command: "journalctl",
        status: "denied",
        createdAt: "2026-12-12T09:58:00.000Z",
      }),
    ]);
    const container = await openPanel();
    expect(bodyRows(container)).toHaveLength(2);

    // The exclave filter reaches the wire and the table.
    setSelect(container, 0, "ex_2");
    await settle();
    expect(stub.calls.at(-1)?.searchParams.get("exclaveId")).toBe("ex_2");
    expect(bodyRows(container)).toHaveLength(1);
    expect(cellText(container, 0, 3)).toContain("journalctl");

    // Two status changes race: hold both reads, release in reverse order.
    const first = stub.holdNext();
    setSelect(container, 1, "approved");
    await settle();
    // The old rows must not linger under the new label while the read is in
    // flight; the skeleton is all that is left.
    expect(bodyRows(container)).toHaveLength(0);
    const second = stub.holdNext();
    setSelect(container, 1, "denied");
    await settle();

    second.release();
    await settle();
    first.release();
    await settle();

    // The abandoned filter's answer never paints: only the denied row stands.
    expect(bodyRows(container)).toHaveLength(1);
    expect(cellText(container, 0, 4)).toContain("denied");
    const last = stub.calls.at(-1);
    expect(last?.searchParams.get("exclaveId")).toBe("ex_2");
    expect(last?.searchParams.get("status")).toBe("denied");
  });

  test("Load older pages with the opaque cursor and merges by id", async () => {
    const stub = stubRequests(historyRows(250));
    const container = await openPanel();

    expect(bodyRows(container)).toHaveLength(200);
    expect(container.textContent).toContain("200+");

    clickButton(container, "Load older");
    await settle();

    // The second page rides the first page's cursor verbatim.
    const older = stub.calls.find((url) => url.searchParams.has("before"));
    expect(older?.searchParams.get("before")).toBe("sreq_0199");
    expect(bodyRows(container)).toHaveLength(250);
    // The history ended: the cursor is null and the button retires itself.
    expect(stub.calls.at(-1)?.searchParams.get("before")).toBe("sreq_0199");
    expect(container.textContent).not.toContain("200+");
    expect(
      Array.from(container.querySelectorAll("button")).some((el) =>
        el.textContent?.includes("Load older"),
      ),
    ).toBe(false);
  });

  test("a malformed envelope or rows is an error, not an empty history", async () => {
    const envelope = stubRequests();
    envelope.respondWith([1, 2, 3], true);
    const envelopeContainer = await openPanel();
    expect(envelopeContainer.textContent).toContain(
      "The sudo request history came back malformed.",
    );
    expect(envelopeContainer.textContent).not.toContain("No sudo requests yet");

    const rowsStub = stubRequests();
    rowsStub.respondWith({ requests: [{ bogus: true }], nextBefore: null }, true);
    const container = await openPanel();
    expect(container.textContent).toContain("The sudo request history came back malformed.");
  });

  test("a failed refresh keeps the rows under a stale banner", async () => {
    const stub = stubRequests([sudoRequest()]);
    const received: Array<(() => void) | null> = [];
    const container = await openPanel({
      onRefreshChange: (refresh) => {
        received.push(refresh);
      },
    });

    stub.failNext();
    interact(() => received.at(-1)?.());
    await settle();

    expect(container.textContent).toContain("The sudo store is unavailable.");
    expect(container.textContent).toContain("Showing the last successful read.");
    expect(bodyRows(container)).toHaveLength(1);
  });

  test("empty history and no-match are distinct states", async () => {
    const stub = stubRequests([]);
    const container = await openPanel();

    expect(container.textContent).toContain("No sudo requests yet");
    expect(container.textContent).toContain(
      "When an exclave requests elevated execution, its lifecycle shows up here.",
    );

    setSelect(container, 1, "approved");
    await settle();
    expect(stub.calls.at(-1)?.searchParams.get("status")).toBe("approved");
    expect(container.textContent).toContain("No matching sudo requests");
    expect(container.textContent).toContain(
      "Try clearing the exclave or status filter to see more requests.",
    );

    clickButton(container, "Clear filters");
    await settle();
    expect(container.textContent).toContain("No sudo requests yet");
    const last = stub.calls.at(-1);
    expect(last?.searchParams.has("exclaveId")).toBe(false);
    expect(last?.searchParams.has("status")).toBe(false);
  });

  test("Details opens the audit dialog and View exclave ops reports the id", async () => {
    stubRequests([sudoRequest()]);
    const viewOps: string[] = [];
    const container = await openPanel({ onViewExclaveOps: (id) => viewOps.push(id) });

    clickButton(container, "Details");
    await settle();

    const dialog = document.querySelector<HTMLElement>(".dialog");
    expect(dialog).not.toBeNull();
    expect(dialog?.querySelector("h2")?.textContent).toContain("systemctl");
    // The exclave name is resolved from the hub's fleet.
    expect(dialog?.textContent).toContain("laptop");
    expect(dialog?.textContent).toContain("Reload nginx after cert update");

    click(".dialog__actions .button--ghost");
    await settle();
    expect(viewOps).toEqual(["ex_1"]);
    expect(document.querySelector(".dialog")).toBeNull();
  });

  test("sudo.resolved re-reads the first page and merges by id", async () => {
    const pending = pendingRequest({ createdAt: "2026-12-12T09:59:00.000Z" });
    const stub = stubRequests([pending]);
    const container = await openPanel();

    expect(cellText(container, 0, 4)).toContain("pending");
    expect(cellText(container, 0, 5)).toBe("—");

    // The same request, now approved and reported: the nudge must fold the
    // outcome into the existing row, not duplicate or drop it.
    const resolved = sudoRequest({
      createdAt: "2026-12-12T09:59:00.000Z",
      durationMs: 84,
      stdoutBytes: 64,
      reportedAt: "2026-12-12T09:59:00.084Z",
    });
    stub.setRows([resolved]);
    act(() => {
      lastSocket().fireMessage({ type: "sudo.resolved", id: resolved.id, status: resolved.status });
    });
    await settle();

    expect(bodyRows(container)).toHaveLength(1);
    expect(cellText(container, 0, 4)).toContain("approved");
    expect(cellText(container, 0, 5)).toContain("exit 0");
    expect(cellText(container, 0, 6)).toBe("84 ms");
    expect(cellText(container, 0, 7)).toContain("out 64 B / err 0 B");
  });

  test("sudo.requested is ignored: no nudge, no re-read", async () => {
    const stub = stubRequests([sudoRequest()]);
    const container = await openPanel();
    const callsBefore = stub.calls.length;

    act(() => {
      lastSocket().fireMessage({
        type: "sudo.requested",
        request: pendingRequest({ id: "sreq_99", createdAt: "2026-12-12T10:05:00.000Z" }),
      });
    });
    await settle();

    expect(stub.calls).toHaveLength(callsBefore);
    expect(bodyRows(container)).toHaveLength(1);
  });

  test("hands a stable refresh to the parent and takes it back on unmount", async () => {
    const stub = stubRequests([sudoRequest()]);
    const received: Array<(() => void) | null> = [];
    const { container } = renderLive(
      <SudoRequestsPanel
        onViewExclaveOps={() => {}}
        onRefreshChange={(refresh) => {
          received.push(refresh);
        }}
      />,
    );
    await settle();

    // One hand-off per mount: the parent's callback identity must not re-run
    // the effect on every render.
    expect(received).toHaveLength(1);
    const refresh = received[0];
    expect(typeof refresh).toBe("function");

    const callsBefore = stub.calls.length;
    interact(() => refresh?.());
    await settle();
    expect(stub.calls.length).toBeGreaterThan(callsBefore);
    // A refresh is a merge, not a reset: the row is still there.
    expect(bodyRows(container)).toHaveLength(1);

    cleanup();
    expect(received.at(-1)).toBeNull();
  });

  test("zero bytes are a measurement, and the truncated tag rides the cell", async () => {
    stubRequests([sudoRequest({ stdoutBytes: 0, stderrBytes: 0, truncated: true })]);
    const container = await openPanel();

    const output = bodyRows(container)[0]?.querySelectorAll("td")[6];
    expect(output?.textContent).toContain("out 0 B / err 0 B");
    expect(output?.querySelector(".sudo-truncated-tag")?.textContent).toBe("truncated");
  });

  test("REST loading and paging survive a dead socket", async () => {
    const stub = stubRequests(historyRows(250));
    installStubWebSocket();
    const { container } = renderLive(<SudoRequestsPanel onViewExclaveOps={() => {}} />);
    await settle();

    // The feed opens without a snapshot, then drops: the phase is degraded.
    act(() => {
      lastSocket().fireOpen();
    });
    await settle();
    act(() => {
      lastSocket().fireClose();
    });
    await settle();

    expect(container.textContent).toContain("Reconnecting…");
    expect(bodyRows(container)).toHaveLength(200);

    // REST reads and paging do not wait for the socket.
    clickButton(container, "Load older");
    await settle();
    expect(bodyRows(container)).toHaveLength(250);
    expect(stub.calls.some((url) => url.searchParams.has("before"))).toBe(true);
  });
});
