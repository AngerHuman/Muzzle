import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, interact, render } from "../../test/render";
import {
  installStubWebSocket,
  lastSocket,
  restoreStubs,
  StubWebSocket,
} from "../../test/stub-websocket";
import type { ExclaveRecord, OpLogEntry } from "../shared/types";
import { LogsPage } from "./LogsPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = realFetch;
  restoreStubs();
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
    params: '{"key":"qbit_pass","command":"qbittorrent-nox","envVar":"QBIT_PASS"}',
    paramsTruncated: false,
    status: "err",
    errorCode: "mode_forbidden",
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
    durationMs: 2,
  },
];

function snapshotFrame(exclaves: unknown[] = EXCLAVES): unknown {
  return { type: "snapshot", stats: {}, exclaves, sessions: [] };
}

function pageFrame(entries: unknown[], extra: Record<string, unknown> = {}): unknown {
  const oldest = entries.length > 0 ? (entries[entries.length - 1] as { id?: number }).id : null;
  // A shipped server always echoes `before`; null marks the subscription
  // baseline (replace), a number marks an older page (merge).
  return { type: "logs.page", before: null, entries, oldestId: oldest, hasMore: false, ...extra };
}

function entryFrame(entry: unknown): unknown {
  return { type: "logs.entry", entry };
}

async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function fire(...frames: unknown[]): void {
  act(() => {
    const ws = lastSocket();
    ws.fireOpen();
    for (const frame of frames) ws.fireMessage(frame);
  });
}

function fireOn(socket: StubWebSocket, ...frames: unknown[]): void {
  act(() => {
    for (const frame of frames) socket.fireMessage(frame);
  });
}

function sentPayloads(): Record<string, unknown>[] {
  return lastSocket()
    .sent.map((raw) => {
      try {
        return JSON.parse(raw) as Record<string, unknown>;
      } catch {
        return {};
      }
    })
    .filter((payload) => payload.type !== "ping");
}

/**
 * Opens the page and walks the hub to a live tail with the given entries,
 * in the order the hub really plays it: open → snapshot → (the page asks for
 * the tail) → page. Delivering the page before the request lands would let
 * state that belongs to the request's answer stomp over it.
 */
async function openWithPage(entries: unknown[] = LOGS, extra: Record<string, unknown> = {}) {
  installStubWebSocket();
  const { container } = render(<LogsPage />);
  await settle();
  act(() => {
    lastSocket().fireOpen();
  });
  await settle();
  fireOn(lastSocket(), snapshotFrame());
  await settle();
  fireOn(lastSocket(), pageFrame(entries, extra));
  await settle();
  return container;
}

function setStatusFilter(container: HTMLElement, value: string): void {
  const select = container.querySelectorAll("select")[1] as HTMLSelectElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  interact(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

/** Method-column texts of rendered data rows (skeletons have empty cells). */
function rowMethods(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll(".logs-table tbody tr td:nth-child(3)"))
    .map((td) => td.textContent ?? "")
    .filter((text) => text.length > 0);
}

function rowTexts(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll(".logs-table tbody tr")).map(
    (row) => row.textContent ?? "",
  );
}

describe("LogsPage", () => {
  test("renders rows with exclave, method, params and outcome", async () => {
    const container = await openWithPage();
    await settle();

    const text = container.textContent ?? "";
    expect(text).toContain("secrets.inject");
    expect(text).toContain("secrets.list");
    expect(text).toContain("laptop");
    expect(text).toContain("ex_1");
    expect(text).toContain("qbittorrent-nox");
    expect(text).toContain("mode_forbidden");
    // The opId as the exclave sent it.
    expect(text).toContain("#42");

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
    expect(container.querySelector(".status-pill--ok")).not.toBeNull();
    expect(container.querySelector(".status-pill--err")).not.toBeNull();
  });

  test("shows stored params text as-is, even when the cut left invalid JSON", async () => {
    const container = await openWithPage();
    await settle();

    const pre = [...container.querySelectorAll(".params-cell pre")].map(
      (node) => node.textContent ?? "",
    );
    expect(pre).toContain(LOGS[1]?.params ?? "");
    // Marked as cut instead of silently looking like a complete payload.
    expect(container.textContent).toContain("cut this payload to 4 KiB");
  });

  test("names a log row whose exclave is gone", async () => {
    const container = await openWithPage();
    await settle();
    expect(container.textContent).toContain("deleted exclave");
  });

  test("says history is kept for 30 days (up to 1 GB) per exclave", async () => {
    const container = await openWithPage();
    await settle();
    expect(container.textContent).toContain("30 days (up to 1 GB) per exclave");
  });

  test("subscribes once live and keeps the request surface honest", async () => {
    installStubWebSocket();
    const { container } = render(<LogsPage />);
    await settle();

    // While the socket is still connecting, no tail request is thrown away
    // on a dead pipe; the table says so.
    expect(sentPayloads()).toHaveLength(0);
    expect(container.textContent).toContain("Connecting…");

    fire(snapshotFrame(), pageFrame([]));
    await settle();

    const subscribe = sentPayloads().find((payload) => payload.type === "logs.subscribe");
    expect(subscribe).toEqual({
      type: "logs.subscribe",
      exclaveId: null,
      status: null,
      limit: 200,
    });
    expect(container.textContent).not.toContain("Connecting…");
  });

  test("an open socket without a snapshot does not claim live", async () => {
    installStubWebSocket();
    const { container } = render(<LogsPage />);
    await settle();
    act(() => {
      lastSocket().fireOpen();
    });
    await settle();

    // Open is not subscribed: no tail request before the baseline arrives.
    expect(container.textContent).toContain("Connecting…");
    expect(lastSocket().sentTypes()).not.toContain("logs.subscribe");

    fireOn(lastSocket(), snapshotFrame());
    await settle();
    expect(container.textContent).not.toContain("Connecting…");
    expect(lastSocket().sentTypes()).toContain("logs.subscribe");
  });

  test("shows the empty state when nothing is logged", async () => {
    const container = await openWithPage([]);
    await settle();
    expect(container.textContent).toContain("No ops logged yet");
  });

  test("the page makes no REST request at all — the hub is the only read", async () => {
    const calls: string[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      calls.push(String(input));
      return new Response("[]", { status: 200 });
    }) as typeof fetch;
    await openWithPage(LOGS);
    expect(calls.filter((call) => call.includes("/api/"))).toHaveLength(0);
  });

  test("streams a live entry on top of the page", async () => {
    const container = await openWithPage(LOGS);
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);

    const live: OpLogEntry = {
      ...(LOGS[0] as OpLogEntry),
      id: 4,
      ts: "2026-11-28T10:05:00.000Z",
      method: "secrets.put",
      opId: 43,
    };
    fireOn(lastSocket(), entryFrame(live));
    await settle();

    const rows = rowTexts(container);
    expect(rows).toHaveLength(4);
    expect(rows[0]).toContain("secrets.put");
  });

  test("a duplicate live entry never renders the row twice", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    fireOn(lastSocket(), entryFrame(LOGS[0]), entryFrame(LOGS[0]));
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });

  test("an overlapping older page extends the table without duplicates", async () => {
    const container = await openWithPage(LOGS.slice(0, 2), { oldestId: 2, hasMore: true });
    await settle();

    // An answer to `logs.more` carries its cursor echo: such pages merge.
    fireOn(lastSocket(), pageFrame(LOGS.slice(1), { before: 2, oldestId: 1, hasMore: false }));
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
    expect(container.textContent).toContain("secrets.list");
  });

  test("hasMore offers Load older and pages on the exclusive cursor", async () => {
    const container = await openWithPage(LOGS, { oldestId: 1, hasMore: true });
    await settle();

    const loadMore = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Load older"),
    ) as HTMLButtonElement;
    interact(() => loadMore.click());
    await settle();

    const more = sentPayloads().find((payload) => payload.type === "logs.more");
    expect(more).toEqual({ type: "logs.more", before: 1, limit: 200 });
  });

  test("a second page after Load older merges and turns the offer off", async () => {
    const container = await openWithPage(LOGS.slice(0, 1), { oldestId: 3, hasMore: true });
    await settle();

    const loadMore = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Load older"),
    ) as HTMLButtonElement;
    interact(() => loadMore.click());
    await settle();

    fireOn(
      lastSocket(),
      pageFrame(LOGS.slice(1, 3), { before: 3, oldestId: null, hasMore: false }),
    );
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
    expect(
      Array.from(container.querySelectorAll("button")).some((el) =>
        el.textContent?.includes("Load older"),
      ),
    ).toBe(false);
  });

  test("reconnect re-subscribes and the next page merges", async () => {
    const container = await openWithPage(LOGS);
    await settle();
    const first = lastSocket();
    expect(
      first.sent
        .map((raw) => JSON.parse(raw) as { type?: string })
        .filter((p) => p.type === "logs.subscribe"),
    ).toHaveLength(1);

    act(() => {
      first.fireClose();
    });
    await settle();
    expect(container.textContent).toContain("Reconnecting…");

    // The reconnect's socket answers with snapshot + page; the page heals
    // whatever the outage window swallowed.
    const started = Date.now();
    while (StubWebSocket.instances.length < 2 && Date.now() - started < 2_000) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    const second = StubWebSocket.instances[1] as StubWebSocket;
    act(() => {
      second.fireOpen();
    });
    await settle();
    fireOn(second, snapshotFrame(), pageFrame(LOGS));
    await settle();

    const payloads = second.sent
      .map((raw) => JSON.parse(raw) as Record<string, unknown>)
      .filter((payload) => payload.type === "logs.subscribe");
    expect(payloads).toHaveLength(1);
    expect(container.textContent).not.toContain("Reconnecting…");
  });

  test("rows survive a dropped feed; the label says paused", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    act(() => {
      lastSocket().fireClose();
    });
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
    expect(container.textContent).toContain("Reconnecting…");
  });

  test("status filter re-subscribes and live entries honor it", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    const statusSelect = container.querySelectorAll("select")[1] as HTMLSelectElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    interact(() => {
      setter?.call(statusSelect, "err");
      statusSelect.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await settle();

    const subscribe = sentPayloads().at(-1);
    expect(subscribe).toMatchObject({ type: "logs.subscribe", status: "err" });

    // A live row of another status cannot leak under the err filter.
    const okRow: OpLogEntry = { ...(LOGS[1] as OpLogEntry), id: 9 };
    fireOn(lastSocket(), entryFrame(okRow));
    await settle();
    expect(container.textContent).not.toContain("#41");

    const errRow: OpLogEntry = { ...(LOGS[0] as OpLogEntry), id: 10 };
    fireOn(lastSocket(), entryFrame(errRow));
    await settle();
    expect(container.textContent).toContain("#42");
  });

  test("a filter change repaints from scratch, not from the old filter rows", async () => {
    const container = await openWithPage(LOGS);
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);

    const statusSelect = container.querySelectorAll("select")[1] as HTMLSelectElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    interact(() => {
      setter?.call(statusSelect, "err");
      statusSelect.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await settle();

    // Waiting for the new page: the old-filter rows are gone, not mislabelled.
    expect(container.textContent).not.toContain("secrets.inject");

    fireOn(lastSocket(), pageFrame([LOGS[0]], { oldestId: 3 }));
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(1);
  });

  test("a late page answering an older filter cannot contaminate the new one", async () => {
    const container = await openWithPage(LOGS);
    setStatusFilter(container, "err");
    await settle();
    expect(rowMethods(container)).not.toContain("secrets.get");

    // The all-filter page drafted before the switch lands now: its echoed
    // filter says "not this table" — rows and cursor both refused.
    fireOn(
      lastSocket(),
      pageFrame([{ ...LOGS[1], id: 55 }], { filter: { exclaveId: null, status: null } }),
    );
    await settle();
    expect(rowMethods(container).some((text) => text.includes("secrets.get"))).toBe(false);
    // And its cursor does not drive this pagination.
    expect(container.textContent).not.toContain("Load older");
  });

  test("a stale page landing in the same turn as the filter change cannot repaint", async () => {
    const container = await openWithPage(LOGS);
    const stale = pageFrame(LOGS, { filter: { exclaveId: null, status: null } });
    const select = container.querySelectorAll("select")[1] as HTMLSelectElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;

    // The nastiest ordering: the old-filter page is already in flight and
    // lands in the same flush as the operator's filter change — before any
    // passive effect runs. The guard must already see the new intent.
    act(() => {
      setter?.call(select, "err");
      select.dispatchEvent(new Event("change", { bubbles: true }));
      fireOn(lastSocket(), stale);
    });
    await settle();
    expect(rowMethods(container).some((text) => text.includes("secrets.get"))).toBe(false);
  });

  test("a page echoed under the current filter applies rows and cursor", async () => {
    const container = await openWithPage(LOGS);
    setStatusFilter(container, "err");
    await settle();

    fireOn(
      lastSocket(),
      pageFrame([{ ...LOGS[0], id: 9 }], {
        filter: { exclaveId: null, status: "err" },
        oldestId: 9,
        hasMore: true,
      }),
    );
    await settle();
    expect(rowMethods(container).some((text) => text.includes("secrets.inject"))).toBe(true);
    expect(container.textContent).toContain("Load older");
  });

  test("filter change while degraded clears the table and asks on reconnect", async () => {
    const container = await openWithPage(LOGS);
    act(() => {
      lastSocket().fireClose();
    });
    await settle();
    expect(container.textContent).toContain("Reconnecting…");

    setStatusFilter(container, "err");
    await settle();
    // Rows of another filter do not keep their old label.
    expect(rowMethods(container)).toHaveLength(0);

    const first = StubWebSocket.instances.length;
    const started = Date.now();
    while (StubWebSocket.instances.length < first + 1 && Date.now() - started < 2_000) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    const second = lastSocket();
    expect(second).not.toBe(StubWebSocket.instances[0]);
    act(() => {
      second.fireOpen();
    });
    fireOn(second, snapshotFrame());
    await settle();

    const subscribe = second.sent
      .map((raw) => JSON.parse(raw) as Record<string, unknown>)
      .filter((p) => p.type === "logs.subscribe")
      .at(-1);
    expect(subscribe).toMatchObject({ type: "logs.subscribe", status: "err" });

    // The err-filter page repaints the cleared table.
    fireOn(second, pageFrame([LOGS[0]], { oldestId: 3 }));
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(1);
    expect(container.textContent).not.toContain("secrets.get");
  });

  test("the exclave filter rides the subscribe frame", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    const exclaveSelect = container.querySelectorAll("select")[0] as HTMLSelectElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
    interact(() => {
      setter?.call(exclaveSelect, "ex_1");
      exclaveSelect.dispatchEvent(new Event("change", { bubbles: true }));
    });
    await settle();

    expect(sentPayloads().at(-1)).toMatchObject({ type: "logs.subscribe", exclaveId: "ex_1" });
  });

  test("the dropdown is fed by the hub snapshot", async () => {
    const container = await openWithPage([]);
    await settle();

    const options = container.querySelectorAll("select")[0]?.querySelectorAll("option") ?? [];
    // "All exclaves" + the snapshot row.
    expect(options).toHaveLength(2);
    expect(options[1]?.textContent).toContain("laptop");
  });

  test("Refresh re-asks the server for a fresh page", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    const refresh = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Refresh"),
    ) as HTMLButtonElement;
    interact(() => refresh.click());
    await settle();

    expect(sentPayloads().filter((p) => p.type === "logs.subscribe")).toHaveLength(2);
  });

  test("a refresh baseline replaces the table — merged gaps cannot strand rows", async () => {
    const container = await openWithPage([{ ...LOGS[0], id: 10 }], {
      oldestId: 10,
      hasMore: true,
    });
    expect(rowMethods(container).some((text) => text.includes("#42"))).toBe(true);

    // Time passes, ops pile up server-side; the operator hits Refresh.
    const refresh = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Refresh"),
    ) as HTMLButtonElement;
    interact(() => refresh.click());
    await settle();

    // The answer is a fresh baseline (`before: null`) covering newer rows.
    // Merging would leave id 10 below 20 as a phantom where older ops live
    // in a gap the server page no longer describes; replacing cannot.
    fireOn(
      lastSocket(),
      pageFrame([{ ...LOGS[1], id: 20, opId: 77 }], {
        oldestId: 20,
        hasMore: true,
        filter: { exclaveId: null, status: null },
      }),
    );
    await settle();

    const rows = rowMethods(container);
    expect(rows.some((text) => text.includes("#77"))).toBe(true);
    expect(rows.some((text) => text.includes("#42"))).toBe(false);
  });

  test("a page without an entries array wakes the waiter with an error", async () => {
    installStubWebSocket();
    const { container } = render(<LogsPage />);
    await settle();
    act(() => {
      lastSocket().fireOpen();
    });
    await settle();
    fireOn(lastSocket(), snapshotFrame());
    await settle();

    // The subscribe is out; the answer is garbage. It is still an answer:
    // the skeleton must not stay up forever (same rule as ExclavesPage).
    fireOn(lastSocket(), {
      type: "logs.page",
      filter: { exclaveId: null, status: null },
      before: null,
      entries: "nope",
    });
    await settle();

    expect(container.querySelectorAll(".skeleton-row")).toHaveLength(0);
    expect(container.textContent).toContain("malformed");
  });

  test("an empty fleet snapshot clears the exclave dropdown", async () => {
    // The last exclave was deleted: an empty fleet is a real answer, and
    // the dropdown must not keep offering a ghost option.
    const container = await openWithPage(LOGS);
    fireOn(lastSocket(), snapshotFrame([]));
    await settle();
    const select = container.querySelectorAll("select")[0] as HTMLSelectElement;
    expect(select.options).toHaveLength(1); // just "All exclaves"
  });

  test("the echo guard refuses a page whose rows would pass the row filter", async () => {
    const container = await openWithPage(LOGS);
    setStatusFilter(container, "err");
    await settle();

    // Rows that match the err filter — the row guard alone would accept
    // them — but the page was drafted for another exclave's subscription.
    fireOn(
      lastSocket(),
      pageFrame([{ ...LOGS[0], id: 88, exclaveId: "ex_other", opId: 99 }], {
        filter: { exclaveId: "ex_other", status: "err" },
      }),
    );
    await settle();
    expect(rowMethods(container)).toHaveLength(0);

    // Positive control: the same rows under the right identity do paint.
    fireOn(
      lastSocket(),
      pageFrame([{ ...LOGS[0], id: 88, opId: 99 }], {
        filter: { exclaveId: null, status: "err" },
      }),
    );
    await settle();
    expect(rowMethods(container).some((text) => text.includes("#99"))).toBe(true);
  });

  test("admin.error for the tail surfaces and keeps the rows", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    fireOn(lastSocket(), {
      type: "admin.error",
      for: "logs.subscribe",
      code: "rate_limited",
      message: "Too many requests.",
    });
    await settle();

    expect(container.textContent).toContain("Too many requests.");
    expect(container.textContent).toContain("last successful read");
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });

  test("malformed log frames are dropped, never fatal", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    fireOn(
      lastSocket(),
      { type: "logs.entry", entry: { id: 77 } },
      { type: "logs.page", entries: "nope" },
      { type: "logs.page", entries: [{ bogus: true }] },
    );
    await settle();

    // The good table survives; an all-malformed page is an anomaly, not
    // "no ops logged".
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
    expect(container.textContent).not.toContain("No ops logged yet");
  });

  test("an all-malformed page reports the anomaly, not an empty log", async () => {
    const container = await openWithPage([{ bogus: true }]);
    expect(container.textContent).toContain("malformed");
    expect(container.textContent).not.toContain("No ops logged yet");
  });

  test("keeps the last successful read when a refresh page errors", async () => {
    const container = await openWithPage(LOGS);
    await settle();

    const refresh = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Refresh"),
    ) as HTMLButtonElement;
    interact(() => refresh.click());
    await settle();

    fireOn(lastSocket(), {
      type: "admin.error",
      for: "logs.subscribe",
      code: "bad_request",
      message: "logs.subscribe limit must be an integer 1..500.",
    });
    await settle();

    expect(container.textContent).toContain("last successful read");
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });
});
