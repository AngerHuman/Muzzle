import { afterEach, describe, expect, test } from "bun:test";
import { act, useState } from "react";
import {
  byNewestSudo,
  exclave,
  json,
  opLogEntry,
  settle,
  sudoRequest as sudoRecord,
} from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup, interact } from "../../test/render";
import {
  installStubWebSocket,
  lastSocket,
  restoreStubs,
  StubWebSocket,
} from "../../test/stub-websocket";
import { SUDO_MERGE_DEBOUNCE_MS } from "../shared/limits";
import type { ExclaveRecord, OpLogEntry, SudoRequestRecord } from "../shared/types";
import { MAX_UNIFIED_ROWS, UNIFIED_PAGE_LIMIT } from "../shared/unified-logs";
import { DOCKED_INSPECTOR_QUERY, LogsPage } from "./LogsPage";

const realFetch = globalThis.fetch;
const realMatchMedia = window.matchMedia;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
  window.history.replaceState(null, "", "/");
  if (realMatchMedia) {
    Object.defineProperty(window, "matchMedia", { configurable: true, value: realMatchMedia });
  }
});

/** Test data depth: one full page plus one older page behind it. */
const PAGE_SPAN = UNIFIED_PAGE_LIMIT + 50;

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

/** The shared sudo record, defaulted to the second fleet exclave (drone). */
function sudoRequest(overrides: Partial<SudoRequestRecord> = {}): SudoRequestRecord {
  return sudoRecord({ exclaveId: "ex_2", ...overrides });
}

/** Ops entries are timestamped `09:00:00 + id seconds`; sudo rows sit at 09:59. */
function entry(id: number, overrides: Partial<OpLogEntry> = {}): OpLogEntry {
  return opLogEntry({
    id,
    ts: new Date(Date.parse("2026-12-12T09:00:00.000Z") + id * 1000).toISOString(),
    opId: id,
    method: "secrets.list",
    durationMs: 1,
    ...overrides,
  });
}

interface LogsStub {
  opsCalls: URL[];
  sudoCalls: URL[];
  setOps(rows: OpLogEntry[]): void;
  setSudo(rows: SudoRequestRecord[]): void;
  failNextOps(status?: number, body?: unknown): void;
  failNextSudo(status?: number, body?: unknown): void;
  /** The next ops list read answers a non-array body with status 200. */
  malformedNextOps(): void;
  /** Hold every request until `release()` is called. */
  holdNext(): { release: () => void };
}

interface StubOptions {
  sudoDown?: boolean;
  opsDown?: boolean;
}

/**
 * REST stub for `GET /api/logs` and `GET /api/sudo/requests`: filters
 * (exclave, method, status), the exclusive ops `before` cursor and the opaque
 * sudo cursor behave like the server. The sudo detail read (`requestId`)
 * answers one full record.
 */
function stubLogs(
  initialOps: OpLogEntry[] = [],
  initialSudo: SudoRequestRecord[] = [],
  options: StubOptions = {},
): LogsStub {
  let ops = initialOps;
  let sudo = initialSudo;
  let opsFailure: { status: number; body: unknown } | null = null;
  let sudoFailure: { status: number; body: unknown } | null = null;
  let malformedOps = false;
  let gate: Promise<void> | null = null;
  let release: (() => void) | null = null;
  const opsCalls: URL[] = [];
  const sudoCalls: URL[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    if (gate) await gate;

    if (url.pathname === "/api/sudo/requests") {
      sudoCalls.push(url);
      const requestId = url.searchParams.get("requestId");
      if (requestId !== null) {
        const found = sudo.find((row) => row.id === requestId);
        return found
          ? json({ requests: [found], nextBefore: null })
          : json({ error: "Unknown sudo request." }, 404);
      }
      if (options.sudoDown) return json({ error: "The sudo store is unavailable." }, 500);
      if (sudoFailure) {
        const { status, body } = sudoFailure;
        sudoFailure = null;
        return json(body, status);
      }
      const exclaveId = url.searchParams.get("exclaveId");
      const status = url.searchParams.get("status");
      const before = url.searchParams.get("before");
      const limit = Number(url.searchParams.get("limit") ?? "200");
      let filtered = sudo
        .filter((row) => (exclaveId === null ? true : row.exclaveId === exclaveId))
        .filter((row) => (status === null ? true : row.status === status))
        .sort(byNewestSudo);
      if (before !== null) {
        const [beforeTs, beforeId] = before.split("__");
        filtered = filtered.filter((row) => {
          const byTime = Date.parse(row.createdAt) - Date.parse(beforeTs ?? "");
          return byTime < 0 || (byTime === 0 && row.id.localeCompare(beforeId ?? "") < 0);
        });
      }
      const hasMore = filtered.length > limit;
      const page = hasMore ? filtered.slice(0, limit) : filtered;
      const last = hasMore ? page.at(-1) : undefined;
      return json({
        requests: page,
        nextBefore: last ? `${last.createdAt}__${last.id}` : null,
      });
    }

    opsCalls.push(url);
    if (url.pathname !== "/api/logs") return json({ error: "not found" }, 404);
    if (options.opsDown) return json({ error: "The log store is unavailable." }, 500);
    if (opsFailure) {
      const { status, body } = opsFailure;
      opsFailure = null;
      return json(body, status);
    }
    if (malformedOps) {
      malformedOps = false;
      return json({ bogus: true }, 200);
    }
    const before = url.searchParams.get("before");
    const exclaveId = url.searchParams.get("exclaveId");
    const method = url.searchParams.get("method");
    const status = url.searchParams.get("status");
    const limit = Number(url.searchParams.get("limit") ?? "200");
    const filtered = ops
      .filter((row) => (before === null ? true : row.id < Number(before)))
      .filter((row) => (exclaveId === null ? true : row.exclaveId === exclaveId))
      .filter((row) => (method === null ? true : row.method === method))
      .filter((row) => (status === null ? true : row.status === status))
      .sort((a, b) => b.id - a.id);
    return json(filtered.slice(0, limit));
  }) as typeof fetch;

  return {
    opsCalls,
    sudoCalls,
    setOps(next) {
      ops = next;
    },
    setSudo(next) {
      sudo = next;
    },
    failNextOps(status = 500, body = { error: "The log store is unavailable." }) {
      opsFailure = { status, body };
    },
    failNextSudo(status = 500, body = { error: "The sudo store is unavailable." }) {
      sudoFailure = { status, body };
    },
    malformedNextOps() {
      malformedOps = true;
    },
    holdNext() {
      gate = new Promise<void>((resolve) => {
        release = () => {
          gate = null;
          resolve();
        };
      });
      return {
        release: () => {
          const run = release;
          release = null;
          run?.();
        },
      };
    },
  };
}

/** Waits for the transport's jittered backoff to open a replacement socket. */
async function nextSocket(): Promise<StubWebSocket> {
  const started = Date.now();
  while (StubWebSocket.instances.length < 2 && Date.now() - started < 2_500) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
    });
  }
  return lastSocket();
}

/** Flushes timers and effects for `ms` milliseconds (debounce waits). */
async function settleMs(ms: number): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, ms));
  });
}

function snapshotFrame(exclaves: unknown[] = EXCLAVES): unknown {
  return { type: "snapshot", stats: {}, exclaves, sessions: [] };
}

/**
 * An operation event (0.10.0 PR 2) — the replacement for the retired
 * `sudo.resolved` nudge. Defaults to a consumed `sudo.exec` operation; the
 * operation id is only a dedup key for the pause buffer, the merge re-reads
 * the sudo feed either way.
 */
function operationEvent(
  type: "operation.created" | "operation.updated" = "operation.updated",
  overrides: Record<string, unknown> = {},
): unknown {
  return {
    type,
    operation: {
      operationId: "sreq_01",
      exclaveId: "ex_2",
      kind: "sudo.exec",
      status: "consumed",
      requiresApproval: false,
      summary: "sudo systemctl restart nginx",
      createdAt: "2026-12-12T09:59:00.000Z",
      updatedAt: "2026-12-12T09:59:01.000Z",
      expiresAt: null,
      ...overrides,
    },
  };
}

function fire(message: unknown): void {
  act(() => {
    lastSocket().fireMessage(message);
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

/** Mounts the page, lands the hub's snapshot, and lets the REST reads settle. */
async function openPage(): Promise<HTMLElement> {
  installStubWebSocket();
  const { container } = renderLive(<LogsPage />);
  await settle();
  act(() => {
    lastSocket().fireOpen();
  });
  await settle();
  fire(snapshotFrame());
  await settle();
  return container;
}

function clickButton(scope: ParentNode, label: string): void {
  const button = Array.from(scope.querySelectorAll("button")).find((el) =>
    el.textContent?.includes(label),
  );
  if (!button) throw new Error(`no button "${label}"`);
  interact(() => button.click());
}

function setSelect(container: HTMLElement, label: string, value: string): void {
  const select = container.querySelector<HTMLSelectElement>(`select[aria-label="${label}"]`);
  if (!select) throw new Error(`no select "${label}"`);
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  interact(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

function typeInSearch(container: HTMLElement, value: string): void {
  const input = container.querySelector<HTMLInputElement>(".logs-search input");
  if (!input) throw new Error("no search input");
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  interact(() => {
    setter?.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

function pressKey(key: string, target: EventTarget = document.body): void {
  interact(() => {
    target.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
  });
}

/** The feed's row uids in render order (newest first). */
function rowUids(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll<HTMLElement>("tr[data-uid]")).map(
    (row) => row.dataset.uid ?? "",
  );
}

function rowSubjects(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll(".log-activity__subject")).map(
    (el) => el.textContent ?? "",
  );
}

function inspector(): HTMLElement {
  const element = document.querySelector<HTMLElement>(".log-inspector");
  if (!element) throw new Error("no inspector rendered");
  return element;
}

function opsPageCalls(stub: LogsStub): URL[] {
  return stub.opsCalls.filter((url) => url.searchParams.has("before"));
}

describe("LogsPage — unified feed", () => {
  test("merges ops and sudo rows into one chronological stream", async () => {
    stubLogs(
      [
        entry(3, { ts: "2026-12-12T09:59:30.000Z", method: "secrets.get", params: '{"key":"k3"}' }),
        entry(1, { ts: "2026-12-12T09:58:00.000Z", method: "update.check", params: null }),
      ],
      [sudoRequest({ createdAt: "2026-12-12T09:59:00.000Z" })],
    );
    const container = await openPage();

    expect(rowUids(container)).toEqual(["op:3", "sudo:sreq_01", "op:1"]);
    expect(rowSubjects(container)).toEqual(["k3", "systemctl", "update.check"]);
  });

  test("folds the sudo lifecycle RPCs into one row that carries the outcome", async () => {
    stubLogs(
      [
        entry(5, {
          ts: "2026-12-12T09:59:00.100Z",
          method: "sudo.request",
          params: '{"requestId":"sreq_01","command":"systemctl"}',
        }),
        entry(3, {
          ts: "2026-12-12T09:59:00.300Z",
          method: "sudo.report",
          params: '{"requestId":"sreq_01","exitCode":0}',
        }),
      ],
      [sudoRequest()],
    );
    const container = await openPage();

    expect(rowUids(container)).toEqual(["sudo:sreq_01"]);
    expect(container.textContent).toContain("approved · exit 0");
    expect(container.textContent).toContain("restart nginx");
  });

  test("a failed sudo.request stays visible — it never created a sudo row", async () => {
    stubLogs(
      [
        entry(5, {
          method: "sudo.request",
          status: "err",
          errorCode: "posture_missing",
          params: '{"command":"systemctl"}',
        }),
      ],
      [],
    );
    const container = await openPage();

    expect(rowUids(container)).toEqual(["op:5"]);
    expect(container.textContent).toContain("err · posture_missing");
  });

  test("sudo.execdDownloadToken stays visible with its own subject", async () => {
    stubLogs([entry(5, { method: "sudo.execdDownloadToken", params: "{}" })], []);
    const container = await openPage();

    expect(rowUids(container)).toEqual(["op:5"]);
    expect(rowSubjects(container)).toEqual(["execd download token"]);
  });

  test("streams a live entry on top of the page, once", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    fire({ type: "logs.entry", entry: entry(40, { method: "secrets.inject", status: "ok" }) });
    await settle();
    expect(rowUids(container)[0]).toBe("op:40");

    fire({ type: "logs.entry", entry: entry(40, { method: "secrets.inject", status: "ok" }) });
    await settle();
    expect(rowUids(container).filter((uid) => uid === "op:40")).toHaveLength(1);
  });

  test("an operation.updated event mutates the row in place", async () => {
    const stub = stubLogs(
      [],
      [
        sudoRequest({
          status: "pending",
          exitCode: null,
          signal: null,
          durationMs: null,
          stdoutBytes: null,
          stderrBytes: null,
          reportedAt: null,
          outputSha256: null,
          jti: null,
          grantExpiresAt: null,
        }),
      ],
    );
    const container = await openPage();
    expect(container.textContent).toContain("pending");

    stub.setSudo([sudoRequest()]);
    fire(operationEvent());
    await settleMs(SUDO_MERGE_DEBOUNCE_MS + 100);

    expect(rowUids(container)).toEqual(["sudo:sreq_01"]);
    expect(container.textContent).toContain("approved · exit 0");
  });

  test("a live sudo.report op triggers the silent re-read; unrelated ops do not", async () => {
    const stub = stubLogs([], [sudoRequest()]);
    const container = await openPage();
    const sudoBefore = stub.sudoCalls.length;

    fire({
      type: "logs.entry",
      entry: entry(9, { method: "update.check", params: null }),
    });
    await settleMs(SUDO_MERGE_DEBOUNCE_MS + 100);
    expect(stub.sudoCalls.length).toBe(sudoBefore);

    fire({
      type: "logs.entry",
      entry: entry(10, { method: "sudo.report", params: '{"requestId":"sreq_01","exitCode":0}' }),
    });
    await settleMs(SUDO_MERGE_DEBOUNCE_MS + 100);
    expect(stub.sudoCalls.length).toBeGreaterThan(sudoBefore);
    // The unrelated op stays visible; the report folds into the sudo row.
    expect(rowUids(container)).toEqual(["sudo:sreq_01", "op:9"]);
  });
});

describe("LogsPage — request ownership (nudge races)", () => {
  test("a nudge during a baseline neither strands loading nor drops the read", async () => {
    const stub = stubLogs(
      [entry(1, { exclaveId: "ex_1" }), entry(2, { exclaveId: "ex_2" })],
      [sudoRequest()],
    );
    const container = await openPage();

    const held = stub.holdNext();
    setSelect(container, "Filter by exclave", "ex_2");
    // The baseline is in flight; a nudge arrives during it.
    fire(operationEvent());
    held.release();
    await settleMs(SUDO_MERGE_DEBOUNCE_MS + 100);

    // The baseline painted, the flushed nudge re-read once, nothing is stuck.
    expect(rowUids(container)).toEqual(["sudo:sreq_01", "op:2"]);
    const refreshButton = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Refresh"),
    );
    expect(refreshButton?.hasAttribute("disabled")).toBe(false);
  });

  test("a nudge during a refresh settles cleanly", async () => {
    const stub = stubLogs([entry(1)], [sudoRequest()]);
    const container = await openPage();
    const sudoBefore = stub.sudoCalls.length;

    const held = stub.holdNext();
    clickButton(container, "Refresh");
    fire(operationEvent());
    held.release();
    await settleMs(SUDO_MERGE_DEBOUNCE_MS + 100);

    expect(rowUids(container)).toEqual(["sudo:sreq_01", "op:1"]);
    // Refresh read + the flushed nudge merge.
    expect(stub.sudoCalls.length).toBe(sudoBefore + 2);
  });

  test("a nudge during Load older neither drops the older page nor strands paging", async () => {
    const ops = Array.from({ length: PAGE_SPAN }, (_, index) => entry(PAGE_SPAN - index));
    const sudo = Array.from({ length: PAGE_SPAN }, (_, index) =>
      sudoRequest({
        id: `sreq_${String(index).padStart(3, "0")}`,
        createdAt: new Date(Date.parse("2026-12-12T10:00:00.000Z") + index * 1000).toISOString(),
      }),
    );
    const stub = stubLogs(ops, sudo);
    const container = await openPage();
    expect(rowUids(container)).toHaveLength(2 * UNIFIED_PAGE_LIMIT);

    const held = stub.holdNext();
    clickButton(container, "Load older");
    fire(operationEvent("operation.updated", { operationId: "sreq_001" }));
    held.release();
    await settleMs(SUDO_MERGE_DEBOUNCE_MS + 100);

    // Both older pages applied despite the concurrent nudge.
    expect(rowUids(container)).toHaveLength(500);
    expect(
      Array.from(container.querySelectorAll("button")).some((el) =>
        el.textContent?.includes("Load older"),
      ),
    ).toBe(false);
  });
});

describe("LogsPage — cursor preservation", () => {
  test("a refresh after loading older keeps the cursor: the next page is new rows", async () => {
    const ops = Array.from({ length: 450 }, (_, index) => entry(450 - index));
    const stub = stubLogs(ops, []);
    const container = await openPage();

    clickButton(container, "Load older");
    await settle();
    expect(rowUids(container)).toHaveLength(2 * UNIFIED_PAGE_LIMIT);

    clickButton(container, "Refresh");
    await settle();
    expect(rowUids(container)).toHaveLength(2 * UNIFIED_PAGE_LIMIT);

    // The next Load older must page from the true horizon (the oldest kept id), not from
    // page 1's oldest id (251) — otherwise it would refetch loaded rows.
    clickButton(container, "Load older");
    await settle();
    const pageCalls = opsPageCalls(stub);
    expect(pageCalls.at(-1)?.searchParams.get("before")).toBe(
      String(PAGE_SPAN - UNIFIED_PAGE_LIMIT + 1),
    );
    expect(rowUids(container)).toHaveLength(450);
    expect(container.textContent).toContain("End of 30-day history.");
  });

  test("Load older is not resurrected after end-of-history by a refresh", async () => {
    const ops = Array.from({ length: PAGE_SPAN }, (_, index) => entry(PAGE_SPAN - index));
    stubLogs(ops, []);
    const container = await openPage();

    clickButton(container, "Load older");
    await settle();
    expect(rowUids(container)).toHaveLength(250);

    clickButton(container, "Refresh");
    await settle();
    expect(
      Array.from(container.querySelectorAll("button")).some((el) =>
        el.textContent?.includes("Load older"),
      ),
    ).toBe(false);
    expect(rowUids(container)).toHaveLength(250);
  });

  test("a refresh actually injects a new row", async () => {
    const stub = stubLogs([entry(1)], []);
    const container = await openPage();
    expect(rowUids(container)).toEqual(["op:1"]);

    stub.setOps([entry(2), entry(1)]);
    clickButton(container, "Refresh");
    await settle();
    expect(rowUids(container)).toEqual(["op:2", "op:1"]);
  });
});

describe("LogsPage — horizon policy", () => {
  test("days-old sudo rows are hidden behind an unloaded ops gap, then revealed", async () => {
    const ops = Array.from({ length: PAGE_SPAN }, (_, index) => entry(PAGE_SPAN - index));
    // Sudo rows from 08:00 — older than every op (09:00+).
    const sudo = Array.from({ length: PAGE_SPAN }, (_, index) =>
      sudoRequest({
        id: `sreq_${String(index).padStart(3, "0")}`,
        createdAt: new Date(Date.parse("2026-12-12T08:00:00.000Z") + index * 1000).toISOString(),
      }),
    );
    stubLogs(ops, sudo);
    const container = await openPage();

    // First pages: 200 ops + 200 sudo loaded, but every sudo row is older
    // than the oldest loaded op (09:00:51) while opsHasMore — hidden+counted.
    expect(rowUids(container)).toHaveLength(UNIFIED_PAGE_LIMIT);
    expect(container.textContent).toContain(`${UNIFIED_PAGE_LIMIT} older sudo events hidden`);

    // One Load older exhausts both sources; the horizon lifts and every
    // loaded row shows.
    clickButton(container, "Load older");
    await settle();
    expect(rowUids(container)).toHaveLength(500);
    expect(container.textContent).not.toContain("older sudo events hidden");
  });
});

describe("LogsPage — pause, buffer and reconnect", () => {
  test("pausing buffers unique events with an exact count; the banner's Resume flushes", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    clickButton(container, "Pause tail");
    await settle();

    fire({ type: "logs.entry", entry: entry(2) });
    fire({ type: "logs.entry", entry: entry(2) }); // duplicate frame: no double count
    fire({ type: "logs.entry", entry: entry(3) });
    fire(operationEvent());
    fire(operationEvent()); // deduped by operation id
    await settle();

    expect(rowUids(container)).toEqual(["op:1"]);
    expect(container.textContent).toContain("3 new events");

    // The banner's own Resume button (not the header's).
    const bannerButton = container.querySelector<HTMLButtonElement>(".logs-paused-banner__button");
    expect(bannerButton?.textContent).toContain("Resume");
    interact(() => bannerButton?.click());
    await settleMs(SUDO_MERGE_DEBOUNCE_MS + 100);

    expect(rowUids(container)).toEqual(["op:3", "op:2", "op:1"]);
    expect(container.textContent).not.toContain("new events");
  });

  test("scrolling deep into the feed pauses the tail automatically", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    const scroller = container.querySelector<HTMLElement>(".logs-feed");
    if (!scroller) throw new Error("no feed scroller");
    Object.defineProperty(scroller, "scrollTop", { configurable: true, value: 200 });
    interact(() => {
      scroller.dispatchEvent(new Event("scroll"));
    });
    await settle();

    expect(container.textContent).toContain("Resume tail");
    expect(container.querySelector("[role='status']")?.textContent).toContain("automatically");
  });

  test("the banner Resume cannot be undone by the scroll events it causes", async () => {
    stubLogs([entry(1), entry(2), entry(3)], []);
    const container = await openPage();

    const scroller = container.querySelector<HTMLElement>(".logs-feed");
    if (!scroller) throw new Error("no feed scroller");
    const scrollToCalls: Array<Record<string, unknown>> = [];
    Object.defineProperty(scroller, "scrollTo", {
      configurable: true,
      value: (options: Record<string, unknown>) => {
        scrollToCalls.push(options);
      },
    });
    const scrollDeep = () => {
      Object.defineProperty(scroller, "scrollTop", { configurable: true, value: 500 });
      interact(() => {
        scroller.dispatchEvent(new Event("scroll"));
      });
    };

    // Auto-pause, buffer one event so the banner shows, then resume via it.
    scrollDeep();
    await settle();
    act(() => {
      lastSocket().fireMessage({ type: "logs.entry", entry: entry(9) });
    });
    await settle();
    const banner = container.querySelector<HTMLButtonElement>(".logs-paused-banner__button");
    expect(banner?.textContent).toContain("Resume");
    interact(() => banner?.click());
    await settle();

    // Instant scroll to the newest rows, never a smooth animation.
    expect(scrollToCalls).toEqual([{ top: 0, behavior: "auto" }]);
    expect(container.textContent).toContain("Pause tail");

    // The race: a deep scroll event landing right after the resume (what a
    // smooth scroll used to emit mid-animation) must not re-pause the tail.
    scrollDeep();
    await settle();
    expect(container.textContent).toContain("Pause tail");
    expect(container.textContent).not.toContain("Resume tail");

    // The suppression is time-boxed, not permanent: a genuine deep scroll
    // after the window pauses again.
    await settleMs(600);
    scrollDeep();
    await settle();
    expect(container.textContent).toContain("Resume tail");
  });

  test("the header Resume also returns to the newest rows without re-pausing", async () => {
    stubLogs([entry(1), entry(2)], []);
    const container = await openPage();

    const scroller = container.querySelector<HTMLElement>(".logs-feed");
    if (!scroller) throw new Error("no feed scroller");
    const scrollToCalls: Array<Record<string, unknown>> = [];
    Object.defineProperty(scroller, "scrollTo", {
      configurable: true,
      value: (options: Record<string, unknown>) => {
        scrollToCalls.push(options);
      },
    });

    clickButton(container, "Pause tail");
    await settle();
    expect(container.textContent).toContain("Resume tail");

    clickButton(container, "Resume tail");
    await settle();
    expect(scrollToCalls).toEqual([{ top: 0, behavior: "auto" }]);

    Object.defineProperty(scroller, "scrollTop", { configurable: true, value: 500 });
    interact(() => {
      scroller.dispatchEvent(new Event("scroll"));
    });
    await settle();
    expect(container.textContent).toContain("Pause tail");
    expect(container.textContent).not.toContain("Resume tail");
  });

  test("j/k selection scrolls never auto-pause the tail", async () => {
    stubLogs([entry(1), entry(2), entry(3)], []);
    const container = await openPage();

    const scroller = container.querySelector<HTMLElement>(".logs-feed");
    if (!scroller) throw new Error("no feed scroller");
    // A scrollIntoView that lands deep and emits the scroll event a real
    // browser would emit: the suppression must swallow it.
    for (const row of container.querySelectorAll("tr[data-uid]")) {
      Object.defineProperty(row, "scrollIntoView", {
        configurable: true,
        value: () => {
          Object.defineProperty(scroller, "scrollTop", { configurable: true, value: 500 });
          scroller.dispatchEvent(new Event("scroll"));
        },
      });
    }

    pressKey("j");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")).not.toBeNull();
    expect(container.textContent).toContain("Pause tail");
    expect(container.textContent).not.toContain("Resume tail");
  });

  test("a reconnect rebuilds both sources from fresh first pages", async () => {
    const ops = Array.from({ length: PAGE_SPAN }, (_, index) => entry(PAGE_SPAN - index));
    const stub = stubLogs(ops, [sudoRequest()]);
    const container = await openPage();

    clickButton(container, "Load older");
    await settle();
    expect(rowUids(container).length).toBeGreaterThan(200);

    act(() => {
      lastSocket().fireClose();
    });
    await settle();
    stub.setOps([...ops, entry(251), entry(252)]);
    stub.setSudo([
      sudoRequest(),
      sudoRequest({ id: "sreq_02", createdAt: "2026-12-12T10:01:00.000Z" }),
    ]);

    const replacement = await nextSocket();
    act(() => {
      replacement.fireOpen();
    });
    await settle();
    act(() => {
      replacement.fireMessage(snapshotFrame());
    });
    await settle();

    expect(rowUids(container)).toHaveLength(202);
    expect(rowUids(container)[0]).toBe("sudo:sreq_02");
    expect(rowUids(container)).toContain("op:252");
    expect(rowUids(container)).not.toContain("op:1");
  });
});

describe("LogsPage — pagination", () => {
  test("Load older pages both sources from their own cursors", async () => {
    const ops = Array.from({ length: PAGE_SPAN }, (_, index) => entry(PAGE_SPAN - index));
    // Sudo rows newer than every op: the horizon policy never hides them.
    const sudo = Array.from({ length: PAGE_SPAN }, (_, index) =>
      sudoRequest({
        id: `sreq_${String(index).padStart(3, "0")}`,
        createdAt: new Date(Date.parse("2026-12-12T10:00:00.000Z") + index * 1000).toISOString(),
      }),
    );
    const stub = stubLogs(ops, sudo);
    const container = await openPage();

    expect(rowUids(container)).toHaveLength(2 * UNIFIED_PAGE_LIMIT);

    clickButton(container, "Load older");
    await settle();

    expect(opsPageCalls(stub).at(-1)?.searchParams.get("before")).toBe(
      String(PAGE_SPAN - UNIFIED_PAGE_LIMIT + 1),
    );
    expect(stub.sudoCalls.some((url) => url.searchParams.has("before"))).toBe(true);
    expect(rowUids(container)).toHaveLength(500);
    expect(
      Array.from(container.querySelectorAll("button")).some((el) =>
        el.textContent?.includes("Load older"),
      ),
    ).toBe(false);
    expect(container.textContent).toContain("End of 30-day history.");
  });

  test("a malformed non-array page during Load older reports malformed, not unavailable", async () => {
    const ops = Array.from({ length: PAGE_SPAN }, (_, index) => entry(PAGE_SPAN - index));
    const stub = stubLogs(ops, []);
    const container = await openPage();

    stub.malformedNextOps();
    clickButton(container, "Load older");
    await settle();

    expect(container.textContent).toContain("The log history came back malformed.");
    expect(container.textContent).not.toContain("Older entries are unavailable.");
  });

  test("the cap replaces the button and stops further fetches", async () => {
    const ops = Array.from({ length: MAX_UNIFIED_ROWS + 100 }, (_, index) =>
      entry(MAX_UNIFIED_ROWS + 100 - index),
    );
    const stub = stubLogs(ops, []);
    const container = await openPage();

    for (let page = 0; page < 12; page += 1) {
      const loadOlder = Array.from(container.querySelectorAll("button")).find((el) =>
        el.textContent?.includes("Load older"),
      );
      if (!loadOlder) break;
      clickButton(container, "Load older");
      await settle();
    }

    expect(rowUids(container)).toHaveLength(MAX_UNIFIED_ROWS);
    expect(container.textContent).toContain(
      `Showing the latest ${MAX_UNIFIED_ROWS.toLocaleString("en-US")} events`,
    );
    expect(
      Array.from(container.querySelectorAll("button")).some((el) =>
        el.textContent?.includes("Load older"),
      ),
    ).toBe(false);
    // One older page per full page down to the cap; the guard refused the
    // next one — no further request went out.
    expect(opsPageCalls(stub)).toHaveLength(MAX_UNIFIED_ROWS / UNIFIED_PAGE_LIMIT - 1);
  }, 60_000);
});

describe("LogsPage — filters, routing and search", () => {
  test("pill counts honor the active non-family filters and never contradict the stream", async () => {
    mixedStub();
    const container = await openPage();

    const pillCount = (label: string) => {
      const pill = Array.from(container.querySelectorAll(".logs-cat")).find((el) =>
        el.textContent?.startsWith(label),
      );
      return pill?.querySelector(".logs-cat__count")?.textContent;
    };
    // Unfiltered: 6 loaded rows (4 ops + 2 sudo).
    expect(pillCount("All")).toBe("6");

    // Searching narrows the stream; the All badge follows it exactly.
    typeInSearch(container, "systemctl");
    await settle();
    expect(rowUids(container)).toHaveLength(2);
    expect(pillCount("All")).toBe("2");
    expect(container.querySelector(".logs-scope-line")?.textContent).toContain(
      "2 of 6 loaded rows match the search",
    );
    // The scope note lives under the filters, not inside the search field.
    expect(container.querySelector(".logs-search")?.textContent).not.toContain("loaded rows match");

    typeInSearch(container, "");
    await settle();
    // The triage preset carries its own honest count (op:3 err + sreq_01 denied).
    const triage = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Errors & Denied"),
    );
    expect(triage?.querySelector(".logs-cat__count")?.textContent).toBe("2");
  });

  test("an impossible filter combination explains itself and offers a one-click fix", async () => {
    mixedStub();
    const container = await openPage();

    clickButton(container, "Errors & Denied");
    await settle();
    setSelect(container, "Filter by outcome", "ok");
    await settle();

    const note = container.querySelector(".logs-scope-line--conflict");
    expect(note?.textContent).toContain("Errors & Denied keeps err, denied and revoked");
    const fix = Array.from(note?.querySelectorAll("button") ?? []).find((el) =>
      el.textContent?.includes("Clear outcome"),
    );
    expect(fix).toBeDefined();
    interact(() => fix?.click());
    await settle();
    expect(container.querySelector(".logs-scope-line--conflict")).toBeNull();
    // The outcome select is back to All outcomes and rows match the preset.
    expect(rowUids(container).length).toBeGreaterThan(0);
  });

  test("a filtered-empty state offers Load older only when older pages can help", async () => {
    const ops = Array.from({ length: PAGE_SPAN }, (_, index) => entry(PAGE_SPAN - index));
    stubLogs(ops, []);
    const container = await openPage();

    typeInSearch(container, "no-such-event-xyz");
    await settle();
    expect(container.textContent).toContain("No matching activity");
    // Older pages exist, so the empty state offers to fetch them.
    const emptyState = container.querySelector(".empty-state");
    const loadOlder = Array.from(emptyState?.querySelectorAll("button") ?? []).find((el) =>
      el.textContent?.includes("Load older"),
    );
    expect(loadOlder).toBeDefined();
    interact(() => loadOlder?.click());
    await settle();
    // Paging worked from the empty state: the older page loaded (the search
    // still hides every row), and clearing it reveals the full history.
    expect(container.textContent).toContain(`of ${PAGE_SPAN}`);
    typeInSearch(container, "");
    await settle();
    expect(rowUids(container)).toHaveLength(PAGE_SPAN);
  });

  /**
   * Four ops (09:00:01–09:00:04, all ex_1) and two sudo rows (09:59 / 09:58,
   * ex_2). Newest first: sudo:sreq_01, sudo:sreq_02, op:4, op:3, op:2, op:1.
   * op:1 is the execd token mint (sudo family); op:3 is the only err.
   */
  function mixedStub() {
    return stubLogs(
      [
        entry(4, { method: "secrets.get", params: '{"key":"alpha"}', status: "ok" }),
        entry(3, {
          method: "secrets.get",
          params: '{"key":"beta"}',
          status: "err",
          errorCode: "mode_forbidden",
        }),
        entry(2, { method: "update.check", params: null }),
        entry(1, { method: "sudo.execdDownloadToken", params: "{}" }),
      ],
      [
        sudoRequest({
          id: "sreq_01",
          status: "denied",
          exitCode: null,
          reportedAt: null,
          durationMs: null,
        }),
        sudoRequest({
          id: "sreq_02",
          status: "pending",
          exitCode: null,
          reportedAt: null,
          durationMs: null,
          createdAt: "2026-12-12T09:58:00.000Z",
        }),
      ],
    );
  }

  test("the category pills are a roving radiogroup, not a tablist", async () => {
    mixedStub();
    const container = await openPage();

    expect(container.querySelector("[role='tablist']")).toBeNull();
    const group = container.querySelector("[role='radiogroup']");
    expect(group).not.toBeNull();
    const radios = group?.querySelectorAll("[role='radio']");
    expect(radios).toHaveLength(4);
    // Roving tabindex: exactly one tab stop.
    const tabbable = Array.from(radios ?? []).filter(
      (radio) => radio.getAttribute("tabindex") === "0",
    );
    expect(tabbable).toHaveLength(1);
  });

  test("arrow keys move the radio selection without moving the row selection", async () => {
    mixedStub();
    const container = await openPage();

    const checked = container.querySelector<HTMLButtonElement>(
      "[role='radio'][aria-checked='true']",
    );
    if (!checked) throw new Error("no checked radio");
    interact(() => checked.focus());
    pressKey("ArrowRight", checked);
    await settle();

    const nowChecked = container.querySelector("[role='radio'][aria-checked='true']");
    expect(nowChecked?.textContent).toContain("Secrets");
    expect(document.activeElement).toBe(nowChecked);
    // The global row shortcuts did not hijack the arrow.
    expect(container.querySelector(".log-row--selected")).toBeNull();
    expect(rowUids(container)).toEqual(["op:4", "op:3"]);
  });

  test("category pills filter the loaded rows in place, without a refetch", async () => {
    const stub = mixedStub();
    const container = await openPage();
    const opsBefore = stub.opsCalls.length;
    const sudoBefore = stub.sudoCalls.length;

    clickButton(container, "Sudo");
    await settle();
    expect(rowUids(container)).toEqual(["sudo:sreq_01", "sudo:sreq_02", "op:1"]);
    expect(stub.opsCalls.length).toBe(opsBefore);
    expect(stub.sudoCalls.length).toBe(sudoBefore);

    clickButton(container, "Secrets");
    await settle();
    expect(rowUids(container)).toEqual(["op:4", "op:3"]);

    clickButton(container, "System");
    await settle();
    expect(rowUids(container)).toEqual(["op:2"]);
  });

  test("Errors & Denied routes ops status=err and refines sudo client-side, with a scope hint", async () => {
    const stub = mixedStub();
    const container = await openPage();

    const chip = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Errors & Denied"),
    );
    interact(() => chip?.click());
    await settle();

    expect(chip?.getAttribute("aria-pressed")).toBe("true");
    expect(stub.opsCalls.at(-1)?.searchParams.get("status")).toBe("err");
    expect(rowUids(container)).toEqual(["sudo:sreq_01", "op:3"]);
    expect(container.textContent).toContain("sudo rows filtered from loaded pages");
  });

  test("a sudo-only outcome skips ops entirely and queries the sudo status", async () => {
    const stub = mixedStub();
    const container = await openPage();
    const opsBefore = stub.opsCalls.length;

    setSelect(container, "Filter by outcome", "pending");
    await settle();

    expect(stub.opsCalls.length).toBe(opsBefore);
    expect(stub.sudoCalls.at(-1)?.searchParams.get("status")).toBe("pending");
    expect(rowUids(container)).toEqual(["sudo:sreq_02"]);
  });

  test("outcome ok routes ops status=ok and sudo status=approved", async () => {
    const stub = mixedStub();
    const container = await openPage();

    setSelect(container, "Filter by outcome", "ok");
    await settle();

    expect(stub.opsCalls.at(-1)?.searchParams.get("status")).toBe("ok");
    expect(stub.sudoCalls.at(-1)?.searchParams.get("status")).toBe("approved");
    // Client refinement keeps only unified-ok rows.
    expect(rowUids(container)).toEqual(["op:4", "op:2", "op:1"]);
  });

  test("the watch frame carries the routed status", async () => {
    mixedStub();
    const container = await openPage();

    setSelect(container, "Filter by outcome", "err");
    await settle();
    const watched = sentPayloads().filter((payload) => payload.type === "logs.watch");
    expect(watched.at(-1)).toEqual({
      type: "logs.watch",
      exclaveId: null,
      method: null,
      status: "err",
    });
  });

  test("instant search filters loaded rows and states the scope", async () => {
    mixedStub();
    const container = await openPage();

    typeInSearch(container, "systemctl");
    await settle();

    expect(rowUids(container)).toEqual(["sudo:sreq_01", "sudo:sreq_02"]);
    expect(container.textContent).toContain("2 of 6 loaded");

    typeInSearch(container, "");
    await settle();
    expect(rowUids(container)).toHaveLength(6);
  });

  test("the exclave filter rides both REST reads and the watch frame", async () => {
    const stub = mixedStub();
    const container = await openPage();

    setSelect(container, "Filter by exclave", "ex_2");
    await settle();

    expect(stub.opsCalls.at(-1)?.searchParams.get("exclaveId")).toBe("ex_2");
    expect(stub.sudoCalls.at(-1)?.searchParams.get("exclaveId")).toBe("ex_2");
    const watched = sentPayloads().filter((payload) => payload.type === "logs.watch");
    expect(watched.at(-1)).toEqual({
      type: "logs.watch",
      exclaveId: "ex_2",
      method: null,
      status: null,
    });
    expect(rowUids(container)).toEqual(["sudo:sreq_01", "sudo:sreq_02"]);
  });

  test("a method filter skips the sudo source and renders lifecycle ops raw", async () => {
    const stub = stubLogs(
      [
        entry(4, { method: "secrets.get", params: '{"key":"alpha"}' }),
        entry(3, {
          method: "sudo.request",
          params: '{"requestId":"sreq_01","command":"systemctl"}',
        }),
      ],
      [sudoRequest()],
    );
    const container = await openPage();
    // Unfiltered: the request op folds into the sudo row.
    expect(rowUids(container)).toEqual(["sudo:sreq_01", "op:4"]);

    const sudoBefore = stub.sudoCalls.length;
    setSelect(container, "Filter by method", "sudo.request");
    await settle();

    // The sudo source is not fetched; folding cannot hide the requested op.
    expect(stub.sudoCalls.length).toBe(sudoBefore);
    expect(stub.opsCalls.at(-1)?.searchParams.get("method")).toBe("sudo.request");
    expect(rowUids(container)).toEqual(["op:3"]);
    expect(rowSubjects(container)).toEqual(["systemctl"]);
  });

  test("the method select is contextual to the Sudo category", async () => {
    const stub = mixedStub();
    const container = await openPage();

    setSelect(container, "Filter by method", "secrets.get");
    await settle();
    expect(rowUids(container)).toEqual(["op:4", "op:3"]);

    clickButton(container, "Sudo");
    await settle();
    const methodSelect = container.querySelector<HTMLSelectElement>(
      'select[aria-label="Filter by method"]',
    );
    expect(methodSelect?.disabled).toBe(true);
    expect(methodSelect?.value).toBe("");
    expect(rowUids(container)).toEqual(["sudo:sreq_01", "sudo:sreq_02", "op:1"]);
    expect(stub.opsCalls.at(-1)?.searchParams.get("method")).toBeNull();
  });

  test("contradictory filters show a filtered empty, never a spinner", async () => {
    mixedStub();
    const container = await openPage();

    // secrets family + a sudo-only outcome: nothing can match.
    clickButton(container, "Secrets");
    setSelect(container, "Filter by outcome", "denied");
    await settle();

    expect(container.textContent).toContain("No matching activity");
    expect(container.querySelector(".skeleton-row")).toBeNull();
  });

  test("Clear resets every filter", async () => {
    mixedStub();
    const container = await openPage();

    clickButton(container, "Sudo");
    typeInSearch(container, "systemctl");
    await settle();
    expect(rowUids(container)).toHaveLength(2);

    clickButton(container, "Clear");
    await settle();
    expect(rowUids(container)).toHaveLength(6);
  });

  test("a server-scope change clears the rows synchronously", async () => {
    const stub = stubLogs([entry(1, { exclaveId: "ex_1" }), entry(2, { exclaveId: "ex_2" })], []);
    const container = await openPage();
    expect(rowUids(container)).toHaveLength(2);

    const held = stub.holdNext();
    setSelect(container, "Filter by exclave", "ex_2");
    // Before any settle: the old rows are already gone — they never render
    // under the new label.
    expect(rowUids(container)).toEqual([]);
    held.release();
    await settle();
    expect(rowUids(container)).toEqual(["op:2"]);
  });

  test("a late answer for the old filter cannot repaint the new table", async () => {
    const stub = stubLogs([entry(1, { exclaveId: "ex_1" }), entry(2, { exclaveId: "ex_2" })], []);
    const container = await openPage();

    const held = stub.holdNext();
    setSelect(container, "Filter by exclave", "ex_1");
    await settle();
    setSelect(container, "Filter by exclave", "ex_2");
    await settle();
    held.release();
    await settle();

    expect(rowUids(container)).toEqual(["op:2"]);
  });
});

describe("LogsPage — URL state and deep links", () => {
  test("filters and selection sync to the query string", async () => {
    stubLogs([entry(1, { method: "secrets.get", params: '{"key":"alpha"}' })], [sudoRequest()]);
    const container = await openPage();

    clickButton(container, "Sudo");
    typeInSearch(container, "systemctl");
    await settle();

    expect(window.location.search).toContain("family=sudo");
    expect(window.location.search).toContain("q=systemctl");

    interact(() => {
      container.querySelector<HTMLButtonElement>("tr[data-uid] .log-row__inspect")?.click();
    });
    await settle();
    expect(window.location.search).toContain("inspect=sudo%3Asreq_01");
  });

  test("invalid deep-link values are dropped, not trusted", async () => {
    stubLogs([entry(1)], [sudoRequest()]);
    window.history.replaceState(null, "", "/logs?family=bogus&outcome=bogus&method=bogus&errors=1");
    const container = await openPage();

    const family = container.querySelector("[role='radio'][aria-checked='true']");
    expect(family?.textContent).toContain("All");
    expect(
      container.querySelector<HTMLSelectElement>('select[aria-label="Filter by outcome"]')?.value,
    ).toBe("");
    expect(
      container.querySelector<HTMLSelectElement>('select[aria-label="Filter by method"]')?.value,
    ).toBe("");
    expect(
      container.querySelector<HTMLButtonElement>(".logs-triage")?.getAttribute("aria-pressed"),
    ).toBe("true");
  });

  test("an unknown exclave gets a removable chip and a fallback option", async () => {
    stubLogs([entry(1)], []);
    window.history.replaceState(null, "", "/logs?exclave=ex_ghost");
    const container = await openPage();

    const chip = container.querySelector(".logs-unknown-exclave");
    expect(chip?.textContent).toContain("ex_ghost");
    const select = container.querySelector<HTMLSelectElement>(
      'select[aria-label="Filter by exclave"]',
    );
    expect(select?.value).toBe("ex_ghost");
    expect(select?.textContent).toContain("ex_ghost (unknown)");

    clickButton(container, "Clear exclave");
    await settle();
    expect(container.querySelector(".logs-unknown-exclave")).toBeNull();
    expect(rowUids(container)).toEqual(["op:1"]);
  });

  test("a method under the Sudo family is cleared on read", async () => {
    stubLogs([entry(1)], [sudoRequest()]);
    window.history.replaceState(null, "", "/logs?family=sudo&method=secrets.get");
    const container = await openPage();

    expect(
      container.querySelector<HTMLSelectElement>('select[aria-label="Filter by method"]')?.value,
    ).toBe("");
    expect(rowUids(container)).toEqual(["sudo:sreq_01"]);
  });

  test("the inspect param survives until both first-page reads settle", async () => {
    const stub = stubLogs([entry(1)], [sudoRequest()]);
    window.history.replaceState(null, "", "/logs?inspect=sudo:sreq_01");
    installStubWebSocket();
    const held = stub.holdNext();
    const { container } = renderLive(<LogsPage />);
    await settle();
    act(() => {
      lastSocket().fireOpen();
    });
    await settle();
    fire(snapshotFrame());
    await settle();

    // Ops resolved, sudo still held: the link is pending, not abandoned.
    expect(window.location.search).toContain("inspect=sudo%3Asreq_01");
    expect(document.querySelector(".log-inspector")).toBeNull();

    held.release();
    await settle();
    expect(document.querySelector(".log-inspector")).not.toBeNull();
    expect(inspector().textContent).toContain("systemctl");
    expect(rowUids(container)).toContain("sudo:sreq_01");
  });

  test("an unresolvable inspect link is abandoned and stripped from the URL", async () => {
    stubLogs([entry(1)], []);
    window.history.replaceState(null, "", "/logs?inspect=op:999");
    const container = await openPage();

    expect(rowUids(container)).toEqual(["op:1"]);
    expect(document.querySelector(".log-inspector")).toBeNull();
    expect(window.location.search).not.toContain("inspect");
  });
});

describe("LogsPage — inspector", () => {
  test("clicking the row body opens the inspector; focus returns to its button", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    const row = container.querySelector<HTMLElement>("tr[data-uid='op:1']");
    interact(() => row?.click());
    await settle();
    expect(document.querySelector(".log-inspector")).not.toBeNull();

    pressKey("Escape");
    await settle();
    expect(document.querySelector(".log-inspector")).toBeNull();
    expect(document.activeElement).toBe(
      container.querySelector("tr[data-uid='op:1'] .log-row__inspect"),
    );
  });

  test("the overlay is a real modal: inert background, scroll lock, focus trap", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    interact(() => {
      container.querySelector<HTMLButtonElement>("tr[data-uid] .log-row__inspect")?.click();
    });
    await settle();

    // Background marked inert for assistive tech; body scroll locked.
    const background = Array.from(document.body.children).find(
      (child) => !child.querySelector(".log-inspector"),
    );
    expect(background?.getAttribute("aria-hidden")).toBe("true");
    expect(document.body.style.overflow).toBe("hidden");

    // Focus starts inside the drawer.
    const drawer = inspector();
    expect(drawer.contains(document.activeElement)).toBe(true);

    // Tab from the last control wraps to the first.
    const focusable = Array.from(
      drawer.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])',
      ),
    );
    const last = focusable.at(-1);
    const first = focusable[0];
    if (!last || !first) throw new Error("no focusable controls");
    interact(() => last.focus());
    pressKey("Tab", last);
    expect(document.activeElement).toBe(first);

    // "/" does not reach the background search while the modal is open.
    pressKey("/");
    await settle();
    expect(document.activeElement).not.toBe(container.querySelector(".logs-search input"));

    pressKey("Escape");
    await settle();
    expect(background?.getAttribute("aria-hidden")).toBeNull();
    expect(document.body.style.overflow).not.toBe("hidden");
  });

  test("the sudo inspector fetches the full argv on demand", async () => {
    const stub = stubLogs([], [sudoRequest()]);
    const container = await openPage();

    interact(() => {
      container.querySelector<HTMLButtonElement>("tr[data-uid] .log-row__inspect")?.click();
    });
    await settle();

    const detail = stub.sudoCalls.find((url) => url.searchParams.has("requestId"));
    expect(detail?.searchParams.get("requestId")).toBe("sreq_01");

    const drawer = inspector();
    expect(drawer.textContent).toContain("Decision: approved");
    const args = Array.from(drawer.querySelectorAll("code")).map((el) => el.textContent);
    expect(args).toEqual(["restart", "nginx"]);
  });

  test("j/k and arrows move the selection; Enter and Space open the inspector", async () => {
    stubLogs([entry(1), entry(2), entry(3)], []);
    const container = await openPage();

    pressKey("j");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:3",
    );

    pressKey("j");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:2",
    );

    pressKey("k");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:3",
    );

    pressKey("ArrowDown");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:2",
    );

    pressKey("ArrowUp");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:3",
    );

    pressKey("Enter");
    await settle();
    expect(document.querySelector(".log-inspector")).not.toBeNull();
    expect(inspector().textContent).toContain("secrets.list");

    // The overlay is modal: row shortcuts do not reach the page while open.
    pressKey("j");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:3",
    );

    pressKey("Escape");
    await settle();
    expect(document.querySelector(".log-inspector")).toBeNull();

    pressKey(" ");
    await settle();
    expect(document.querySelector(".log-inspector")).not.toBeNull();
  });

  test("Filter to this exclave applies the exclave filter", async () => {
    const stub = stubLogs([], [sudoRequest()]);
    const container = await openPage();

    interact(() => {
      container.querySelector<HTMLButtonElement>("tr[data-uid] .log-row__inspect")?.click();
    });
    await settle();
    clickButton(document, "Filter to this exclave");
    await settle();

    expect(stub.opsCalls.at(-1)?.searchParams.get("exclaveId")).toBe("ex_2");
  });
});

describe("LogsPage — keyboard", () => {
  test("/ focuses the search input", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    pressKey("/");
    await settle();
    expect(document.activeElement).toBe(container.querySelector(".logs-search input"));
  });

  test("p toggles the pause and r refreshes", async () => {
    const stub = stubLogs([entry(1)], []);
    const container = await openPage();
    const opsBefore = stub.opsCalls.length;

    pressKey("p");
    await settle();
    expect(container.textContent).toContain("Resume tail");

    pressKey("p");
    await settle();
    expect(container.textContent).toContain("Pause tail");

    pressKey("r");
    await settle();
    expect(stub.opsCalls.length).toBeGreaterThan(opsBefore);
  });

  test("typing in the search field never triggers shortcuts", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    const input = container.querySelector<HTMLInputElement>(".logs-search input");
    interact(() => {
      input?.dispatchEvent(new KeyboardEvent("keydown", { key: "p", bubbles: true }));
    });
    await settle();
    expect(container.textContent).toContain("Pause tail");
    expect(container.textContent).not.toContain("Resume tail");
  });

  test("Escape clears a focused search before anything else", async () => {
    stubLogs(
      [
        entry(1, { method: "secrets.get", params: '{"key":"alpha"}' }),
        entry(2, { method: "secrets.get", params: '{"key":"beta"}' }),
      ],
      [],
    );
    const container = await openPage();

    typeInSearch(container, "alpha");
    await settle();
    expect(rowUids(container)).toEqual(["op:1"]);

    const input = container.querySelector<HTMLInputElement>(".logs-search input");
    interact(() => input?.focus());
    pressKey("Escape", input ?? document.body);
    await settle();
    expect(rowUids(container)).toEqual(["op:2", "op:1"]);
    expect(input?.value).toBe("");
  });
});

describe("LogsPage — empty, error and honesty states", () => {
  test("a true empty history says no activity recorded yet", async () => {
    stubLogs([], []);
    const container = await openPage();
    expect(container.textContent).toContain("No activity recorded yet");
  });

  test("an error without data shows banners only — no table shell, no empty state", async () => {
    stubLogs([], [], { opsDown: true, sudoDown: true });
    const container = await openPage();

    expect(container.textContent).toContain("Ops stream: The log store is unavailable.");
    expect(container.textContent).toContain("Sudo stream: The sudo store is unavailable.");
    expect(container.textContent).not.toContain("No activity recorded yet");
    expect(container.querySelector(".logs-table")).toBeNull();
    // The end-of-history note hides under a stream error too.
    expect(container.textContent).not.toContain("End of 30-day history");
  });

  test("a sudo stream that never loaded keeps the ops rows and the lifecycle ops visible", async () => {
    stubLogs(
      [
        entry(1, { method: "secrets.get", params: '{"key":"alpha"}' }),
        entry(2, {
          method: "sudo.request",
          params: '{"requestId":"sreq_01","command":"systemctl"}',
        }),
      ],
      [sudoRequest()],
      { sudoDown: true },
    );
    const container = await openPage();

    expect(container.textContent).toContain("Sudo stream: The sudo store is unavailable.");
    expect(rowUids(container)).toEqual(["op:2", "op:1"]);

    clickButton(container, "Refresh");
    await settle();
    expect(rowUids(container)).toEqual(["op:2", "op:1"]);
  });

  test("a failed refresh keeps the last successful read", async () => {
    const stub = stubLogs([entry(1)], []);
    const container = await openPage();

    stub.failNextOps();
    clickButton(container, "Refresh");
    await settle();

    expect(container.textContent).toContain("The log store is unavailable.");
    expect(container.textContent).toContain("Showing the last successful read.");
    expect(rowUids(container)).toEqual(["op:1"]);
  });

  test("stream errors are not double-announced in the polite region", async () => {
    const stub = stubLogs([entry(1)], []);
    const container = await openPage();

    stub.failNextOps();
    clickButton(container, "Refresh");
    await settle();
    const status = container.querySelector("[role='status']");
    expect(status?.textContent ?? "").not.toContain("log store");

    // Pause/resume announcements still work after the error.
    clickButton(container, "Pause tail");
    await settle();
    expect(status?.textContent).toContain("Live tail paused");
  });

  test("a refused watch surfaces as an error and keeps the rows", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    fire({
      type: "admin.error",
      for: "logs.watch",
      code: "bad_request",
      message: 'logs.watch status must be "ok" or "err".',
    });
    await settle();

    expect(container.textContent).toContain('logs.watch status must be "ok" or "err".');
    expect(rowUids(container)).toEqual(["op:1"]);
  });

  test("garbage frames never kill the page", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    act(() => {
      lastSocket().fireRaw("{oops");
      lastSocket().fireMessage({ type: "logs.entry" });
    });
    await settle();
    expect(rowUids(container)).toEqual(["op:1"]);
  });
});

describe("LogsPage — live contract, accessibility and responsive", () => {
  test("asks the hub to watch the tail once live and unwatches on unmount", async () => {
    stubLogs([entry(1)], []);
    installStubWebSocket();

    const { container } = renderLive(<HideableLogs />);
    await settle();
    act(() => {
      lastSocket().fireOpen();
    });
    await settle();
    fire(snapshotFrame());
    await settle();

    const watched = sentPayloads().filter((payload) => payload.type === "logs.watch");
    expect(watched.length).toBeGreaterThanOrEqual(1);
    expect(watched[0]).toEqual({ type: "logs.watch", exclaveId: null, method: null, status: null });

    interact(() => container.querySelector<HTMLButtonElement>("#hide")?.click());
    await settle();
    expect(sentPayloads().some((payload) => payload.type === "logs.unwatch")).toBe(true);
  });

  test("the header shows a healthy Live cue and a continuous Paused state", async () => {
    stubLogs([entry(1)], []);
    const container = await openPage();

    // Healthy live tail: a green Live pill, no connecting/offline pill.
    const livePill = Array.from(
      container.querySelectorAll(".logs-head__actions .status-pill"),
    ).find((el) => el.textContent === "Live");
    expect(livePill).toBeDefined();
    expect(livePill?.classList.contains("status-pill--active")).toBe(true);
    expect(container.textContent).not.toContain("Reconnecting");

    // Paused with an empty buffer still states the state continuously.
    clickButton(container, "Pause tail");
    await settle();
    expect(container.textContent).toContain("Paused");
    expect(container.textContent).not.toContain("Live\n");

    // Buffering one event moves the count into the pill.
    act(() => {
      lastSocket().fireMessage({ type: "logs.entry", entry: entry(9) });
    });
    await settle();
    expect(container.textContent).toContain("Paused · 1 buffered");

    clickButton(container, "Resume tail");
    await settle();
    expect(container.textContent).toContain("Live");
  });

  test("a search or category change never re-sends logs.watch", async () => {
    stubLogs([entry(1), entry(2, { method: "secrets.get", params: '{"key":"alpha"}' })], []);
    const container = await openPage();

    const watchedBefore = sentPayloads().filter((payload) => payload.type === "logs.watch").length;
    expect(watchedBefore).toBeGreaterThanOrEqual(1);

    // Client-side only changes: the watch frame carries no search or family.
    typeInSearch(container, "alpha");
    await settle();
    clickButton(container, "Secrets");
    await settle();
    typeInSearch(container, "");
    await settle();

    const watchedAfter = sentPayloads().filter((payload) => payload.type === "logs.watch").length;
    expect(watchedAfter).toBe(watchedBefore);

    // A server-scope change does re-send, with the routed status.
    setSelect(container, "Filter by outcome", "err");
    await settle();
    const watched = sentPayloads().filter((payload) => payload.type === "logs.watch");
    expect(watched.length).toBe(watchedBefore + 1);
    expect(watched.at(-1)).toEqual({
      type: "logs.watch",
      exclaveId: null,
      method: null,
      status: "err",
    });
  });

  test("every row carries a real Inspect button with an accessible name", async () => {
    stubLogs([entry(1), entry(2)], [sudoRequest()]);
    const container = await openPage();

    const buttons = container.querySelectorAll(".log-row__inspect");
    expect(buttons).toHaveLength(3);
    for (const button of buttons) {
      expect(button.getAttribute("aria-label")).toMatch(/^Inspect /);
    }
  });

  test("the page reads both sources exactly twice and does not poll", async () => {
    const stub = stubLogs([entry(1)], []);
    await openPage();
    await new Promise((resolve) => setTimeout(resolve, 80));

    // Mount read + the baseline that follows the first snapshot. Nothing
    // periodic: the socket is the tail.
    expect(stub.opsCalls).toHaveLength(2);
    expect(stub.sudoCalls).toHaveLength(2);
  });

  test("a wide viewport docks the inspector beside the feed", async () => {
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      value: (query: string) => ({
        matches: query === DOCKED_INSPECTOR_QUERY,
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }),
    });
    stubLogs(
      [
        entry(1, { method: "secrets.get", params: '{"key":"alpha"}' }),
        entry(2, { method: "update.check", params: null }),
      ],
      [],
    );
    const container = await openPage();

    interact(() => {
      container.querySelector<HTMLButtonElement>("tr[data-uid] .log-row__inspect")?.click();
    });
    await settle();

    const docked = document.querySelector(".log-inspector--docked");
    expect(docked).not.toBeNull();
    expect(docked?.tagName).toBe("ASIDE");
    expect(document.querySelector(".inspector-overlay")).toBeNull();
    // Docked inside the split, next to the feed.
    expect(container.querySelector(".logs-split")?.contains(docked)).toBe(true);

    // Docked is not modal: j/k still move the selection and the inspector
    // follows the newly selected row live.
    const firstSubject = inspector().querySelector(".inspector__subject")?.textContent;
    pressKey("j");
    await settle();
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:1",
    );
    const nextSubject = inspector().querySelector(".inspector__subject")?.textContent;
    expect(nextSubject).not.toBe(firstSubject);
  });

  test("the docked inspector keeps focus inside across j/k selection moves", async () => {
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      value: (query: string) => ({
        matches: query === DOCKED_INSPECTOR_QUERY,
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }),
    });
    stubLogs([entry(1), entry(2)], []);
    const container = await openPage();

    interact(() => {
      container.querySelector<HTMLButtonElement>("tr[data-uid] .log-row__inspect")?.click();
    });
    await settle();

    // Focus rests inside the docked shell; j/k moves the selection without
    // remounting the aside, so the focus never drops to the body.
    const closeButton = document.querySelector<HTMLButtonElement>(
      ".log-inspector--docked .inspector__top button",
    );
    expect(closeButton).not.toBeNull();
    interact(() => closeButton?.focus());
    expect(document.activeElement).toBe(closeButton);

    pressKey("j");
    await settle();

    const docked = document.querySelector(".log-inspector--docked");
    expect(docked?.contains(document.activeElement)).toBe(true);
    expect(container.querySelector("tr[aria-current='true']")?.getAttribute("data-uid")).toBe(
      "op:1",
    );
  });

  test("a narrow viewport overlays the inspector", async () => {
    Object.defineProperty(window, "matchMedia", {
      configurable: true,
      value: () => ({
        matches: false,
        media: "",
        addEventListener: () => {},
        removeEventListener: () => {},
      }),
    });
    stubLogs([entry(1)], []);
    const container = await openPage();

    interact(() => {
      container.querySelector<HTMLButtonElement>("tr[data-uid] .log-row__inspect")?.click();
    });
    await settle();

    expect(document.querySelector(".log-inspector--overlay")).not.toBeNull();
    expect(document.querySelector(".log-inspector--docked")).toBeNull();
  });

  test("says history is kept for 30 days (up to 1 GB) per exclave", async () => {
    stubLogs([], []);
    const container = await openPage();
    expect(container.textContent).toContain("30 days");
    expect(container.textContent).toContain("1 GB");
  });
});

/** Unmounts the page while the provider (and its socket) stays mounted. */
function HideableLogs() {
  const [shown, setShown] = useState(true);
  return (
    <>
      {shown ? <LogsPage /> : null}
      <button type="button" id="hide" onClick={() => setShown(false)}>
        hide
      </button>
    </>
  );
}
