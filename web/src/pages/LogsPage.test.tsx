import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { act, useState } from "react";
import { exclave, json, opLogEntry, settle } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup, interact } from "../../test/render";
import {
  installStubWebSocket,
  lastSocket,
  restoreStubs,
  StubWebSocket,
} from "../../test/stub-websocket";
import type { ExclaveRecord, OpLogEntry, SudoRequestRecord } from "../shared/types";
import { LogsPage, logCategory } from "./LogsPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
});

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

const LOGS: OpLogEntry[] = [
  opLogEntry({
    id: 30,
    opId: 42,
    method: "secrets.inject",
    params: '{"key":"worker_pass","command":"worker-daemon","env":{"WORKER_PASS":"value"}}',
    status: "err",
    errorCode: "mode_forbidden",
  }),
  opLogEntry({
    id: 20,
    ts: "2026-11-28T10:00:45.000Z",
    opId: 41,
    // Cut by the gateway mid-string, so it is not parseable JSON anymore.
    params: '{"key":"very_long_key_that_makes_the_serialized_payload_run_on',
    paramsTruncated: true,
    durationMs: 7,
  }),
  opLogEntry({
    id: 10,
    ts: "2026-11-28T10:00:30.000Z",
    exclaveName: null,
    sessionId: "sess-0",
    opId: 7,
    method: "secrets.list",
    durationMs: 2,
  }),
];

/** A complete approved-and-reported sudo record; a test overrides its fields. */
function sudoRequest(overrides: Partial<SudoRequestRecord> = {}): SudoRequestRecord {
  return {
    id: "sreq_01",
    exclaveId: "ex_2",
    sessionId: "sess-1",
    hostId: "host-prod-01",
    callerUid: 1000,
    profile: "default",
    command: "systemctl",
    execPath: "/usr/bin/systemctl",
    binarySha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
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
    durationMs: 84,
    stdoutBytes: 64,
    stderrBytes: 0,
    truncated: false,
    outputSha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    createdAt: "2026-12-12T09:59:00.000Z",
    reportedAt: "2026-12-12T09:59:00.084Z",
    ...overrides,
  };
}

/** The sudo history the stub serves on `GET /api/sudo/requests`. */
const SUDO_ROWS: SudoRequestRecord[] = [sudoRequest()];

function entry(id: number, overrides: Partial<OpLogEntry> = {}): OpLogEntry {
  return opLogEntry({
    id,
    ts: new Date(Date.parse("2026-11-28T10:00:00.000Z") + id * 1000).toISOString(),
    opId: id,
    method: "secrets.list",
    durationMs: 1,
    ...overrides,
  });
}

interface LogsStub {
  calls: URL[];
  /** Every `GET /api/sudo/requests` the page made (only from the Sudo tab). */
  sudoCalls: URL[];
  /** Replace the backing rows for subsequent reads. */
  setRows(rows: OpLogEntry[]): void;
  /** Make the next `/api/logs` read fail with this status/body. */
  failNext(status?: number, body?: unknown): void;
  /** Hold the next `/api/logs` read until `release()` is called. */
  holdNext(): { release: () => void };
}

/**
 * REST stub for `GET /api/logs` and `GET /api/sudo/requests`: filters,
 * applies the exclusive cursor and the limit exactly like the server (a
 * returned row count over the page size is how the client learns about
 * `hasMore`). The sudo endpoint answers a single page (`nextBefore: null`).
 */
function stubLogs(initial: OpLogEntry[] = LOGS): LogsStub {
  let rows = initial;
  let failure: { status: number; body: unknown } | null = null;
  let held: Promise<void> | null = null;
  let release: (() => void) | null = null;
  const calls: URL[] = [];
  const sudoCalls: URL[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    if (url.pathname === "/api/sudo/requests") {
      sudoCalls.push(url);
      if (held) await held;
      const exclaveId = url.searchParams.get("exclaveId");
      const status = url.searchParams.get("status");
      const limit = Number(url.searchParams.get("limit") ?? "200");
      const filtered = SUDO_ROWS.filter((row) =>
        exclaveId === null ? true : row.exclaveId === exclaveId,
      )
        .filter((row) => (status === null ? true : row.status === status))
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      return json({ requests: filtered.slice(0, limit), nextBefore: null });
    }
    calls.push(url);
    if (url.pathname !== "/api/logs") return json({ error: "not found" }, 404);
    if (held) await held;
    if (failure) {
      const { status, body } = failure;
      failure = null;
      return json(body, status);
    }
    const before = url.searchParams.get("before");
    const exclaveId = url.searchParams.get("exclaveId");
    const method = url.searchParams.get("method");
    const status = url.searchParams.get("status");
    const limit = Number(url.searchParams.get("limit") ?? "200");
    const filtered = rows
      .filter((row) => (before === null ? true : row.id < Number(before)))
      .filter((row) => (exclaveId === null ? true : row.exclaveId === exclaveId))
      .filter((row) => (method === null ? true : row.method === method))
      .filter((row) => (status === null ? true : row.status === status))
      .sort((a, b) => b.id - a.id);
    return json(filtered.slice(0, limit));
  }) as typeof fetch;

  return {
    calls,
    sudoCalls,
    setRows(next) {
      rows = next;
    },
    failNext(status = 500, body = { error: "The log store is unavailable." }) {
      failure = { status, body };
    },
    holdNext() {
      held = new Promise<void>((resolve) => {
        release = () => {
          held = null;
          resolve();
        };
      });
      return { release: () => release?.() };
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

function snapshotFrame(exclaves: unknown[] = EXCLAVES): unknown {
  return { type: "snapshot", stats: {}, exclaves, sessions: [] };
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

/** Mounts the page, lands the hub's snapshot, and lets the REST page settle. */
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

function setStatusFilter(container: HTMLElement, value: string): void {
  const select = container.querySelectorAll("select")[2] as HTMLSelectElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  interact(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

function setMethodFilter(container: HTMLElement, value: string): void {
  const select = container.querySelectorAll("select")[1] as HTMLSelectElement;
  const setter = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, "value")?.set;
  interact(() => {
    setter?.call(select, value);
    select.dispatchEvent(new Event("change", { bubbles: true }));
  });
}

function setExclaveFilter(container: HTMLElement, value: string): void {
  const select = container.querySelectorAll("select")[0] as HTMLSelectElement;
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

/** Method-cell text without the opId suffix; skeleton cells come back empty. */
function rowMethods(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll(".logs-table tbody tr td:nth-child(3)"))
    .map((td) => td.querySelector(".mono-muted")?.textContent ?? "")
    .filter((text) => text.length > 0);
}

/** Key-column text per row: the badge's key, or the "—" of a keyless op. */
function rowKeys(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll(".logs-table tbody tr td:nth-child(4)")).map((td) =>
    (td.textContent ?? "").trim(),
  );
}

function logsCalls(stub: LogsStub): URL[] {
  return stub.calls.filter((url) => url.pathname === "/api/logs");
}

function tabButton(container: HTMLElement, id: string): HTMLButtonElement {
  const button = container.querySelector<HTMLButtonElement>(`#${id}`);
  if (!button) throw new Error(`no tab #${id}`);
  return button;
}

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

describe("logCategory", () => {
  test("maps the secrets.* prefix to secrets", () => {
    expect(logCategory("secrets.list")).toBe("secrets");
    expect(logCategory("secrets.get")).toBe("secrets");
    expect(logCategory("secrets.inject")).toBe("secrets");
  });

  test("maps the sudo.* prefix to sudo", () => {
    expect(logCategory("sudo.request")).toBe("sudo");
    expect(logCategory("sudo.status")).toBe("sudo");
    expect(logCategory("sudo.report")).toBe("sudo");
  });

  test("null, empty and foreign methods are other", () => {
    expect(logCategory(null)).toBe("other");
    expect(logCategory(undefined)).toBe("other");
    expect(logCategory("")).toBe("other");
    expect(logCategory("secrets")).toBe("other");
    expect(logCategory("sudo")).toBe("other");
    expect(logCategory("exclave.connected")).toBe("other");
  });
});

describe("LogsPage", () => {
  test("renders rows with exclave, method, params and outcome", async () => {
    stubLogs();
    const container = await openPage();

    expect(rowMethods(container)).toEqual(["secrets.inject", "secrets.get", "secrets.list"]);
    expect(container.textContent).toContain("deleted exclave");
    expect(container.textContent).toContain("mode_forbidden");
    expect(container.textContent).toContain("worker_pass");
  });

  test("shows stored params text as-is, even when the cut left invalid JSON", async () => {
    stubLogs();
    const container = await openPage();

    expect(container.textContent).toContain("very_long_key_that_makes_the_serialized_payload");
    expect(container.textContent).toContain("The gateway cut this payload to 4 KiB.");
  });

  test("the Key column names the secret each op asked for", async () => {
    stubLogs();
    const container = await openPage();

    // secrets.inject carries its key in params.
    expect(rowKeys(container)[0]).toBe("worker_pass");
    // The clipped row's key is cut mid-string: no complete pair, no claim.
    expect(rowKeys(container)[1]).toBe("—");
    // secrets.list carries no key at all.
    expect(rowKeys(container)[2]).toBe("—");
  });

  test("a secrets row gets the secrets stripe, the Secret badge and the key badge", async () => {
    stubLogs([entry(1, { method: "secrets.get", params: '{"key":"worker_pass"}' })]);
    const container = await openPage();

    const row = container.querySelector(".logs-table tbody tr");
    expect(row?.classList.contains("log-row--secrets")).toBe(true);
    expect(row?.querySelector(".log-kind--secrets")?.textContent).toBe("Secret");
    expect(rowKeys(container)[0]).toBe("worker_pass");
  });

  test("a sudo.request row gets the sudo stripe, the Sudo badge and the command badge", async () => {
    stubLogs([entry(1, { method: "sudo.request", params: '{"command":"uname","args":["-a"]}' })]);
    const container = await openPage();

    const row = container.querySelector(".logs-table tbody tr");
    expect(row?.classList.contains("log-row--sudo")).toBe(true);
    expect(row?.querySelector(".log-kind--sudo")?.textContent).toBe("Sudo");

    const badge = row?.querySelector(".col-key .token-badge");
    expect(badge?.textContent).toBe("uname");
    // The shield icon: its first path is the shield outline, not the key glyph.
    expect(row?.querySelector(".col-key .token-badge svg path")?.getAttribute("d")).toContain(
      "M12 3",
    );
  });

  test("sudo.status and sudo.report carry the Sudo badge but no command", async () => {
    stubLogs([
      entry(2, { method: "sudo.report", params: '{"exitCode":0}' }),
      entry(1, { method: "sudo.status" }),
    ]);
    const container = await openPage();

    const rows = Array.from(container.querySelectorAll(".logs-table tbody tr"));
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(row.classList.contains("log-row--sudo")).toBe(true);
      expect(row.querySelector(".log-kind--sudo")?.textContent).toBe("Sudo");
    }
    expect(rowKeys(container)).toEqual(["—", "—"]);
  });

  test("a method outside the vocabulary stays neutral: no badge, no stripe", async () => {
    stubLogs([entry(1, { method: "future.op" })]);
    const container = await openPage();

    const row = container.querySelector(".logs-table tbody tr");
    expect(row?.querySelector(".log-kind")).toBeNull();
    expect(row?.classList.contains("log-row--secrets")).toBe(false);
    expect(row?.classList.contains("log-row--sudo")).toBe(false);
  });

  test("the clipped-payload regex rescues a key that survived the cut", async () => {
    // The gateway cut this inside `args`, so the pair is invalid JSON but the
    // `"key":"…"` pair itself is complete — the fallback must still claim it.
    stubLogs([
      opLogEntry({
        id: 50,
        method: "secrets.inject",
        params: `{"key":"worker_pass","command":"curl","args":["--cookie","bb=${"x".repeat(300)}`,
        paramsTruncated: true,
      }),
    ]);
    const container = await openPage();

    expect(rowKeys(container)[0]).toBe("worker_pass");
  });

  test("pretty-prints parseable params JSON", async () => {
    stubLogs();
    const container = await openPage();

    const pre = container.querySelector(".params-cell pre");
    // The indented form: the raw stored text has no spaces after the colons.
    expect(pre?.textContent).toContain('"key": "worker_pass"');
  });

  test("says history is kept for 30 days (up to 1 GB) per exclave", async () => {
    stubLogs();
    const container = await openPage();
    expect(container.textContent).toContain("30 days");
    expect(container.textContent).toContain("1 GB");
  });

  test("reads the first page over REST without waiting for the socket", async () => {
    const stub = stubLogs();
    installStubWebSocket();
    const { container } = renderLive(<LogsPage />);
    await settle();

    // No snapshot, no open: the rows are a REST read and must be there.
    expect(rowMethods(container)).toEqual(["secrets.inject", "secrets.get", "secrets.list"]);
    expect(logsCalls(stub)).toHaveLength(1);
    expect(container.textContent).toContain("Connecting…");
  });

  test("the page reads once and does not poll", async () => {
    const stub = stubLogs();
    await openPage();
    await new Promise((resolve) => setTimeout(resolve, 80));

    // One mount read, plus the baseline refetch that follows the first
    // snapshot. Nothing periodic: the socket is the tail.
    expect(logsCalls(stub).length).toBeLessThanOrEqual(2);
  });

  test("asks the hub to watch the tail once live and unwatches when hidden", async () => {
    stubLogs();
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

    // The socket outlives the page (it belongs to the provider), so the page
    // must explicitly stop its tail.
    interact(() => container.querySelector<HTMLButtonElement>("#hide")?.click());
    await settle();
    expect(sentPayloads().some((payload) => payload.type === "logs.unwatch")).toBe(true);
  });

  test("streams a live entry on top of the page", async () => {
    stubLogs();
    const container = await openPage();

    fire({ type: "logs.entry", entry: entry(40, { method: "secrets.inject", status: "ok" }) });
    await settle();

    expect(rowMethods(container)[0]).toBe("secrets.inject");
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(4);
  });

  test("a duplicate live entry never renders the row twice", async () => {
    stubLogs();
    const container = await openPage();

    fire({ type: "logs.entry", entry: entry(30, { method: "secrets.inject" }) });
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });

  test("a live entry of another filter is ignored", async () => {
    stubLogs();
    const container = await openPage();

    setStatusFilter(container, "err");
    await settle();
    fire({ type: "logs.entry", entry: entry(41, { status: "ok" }) });
    await settle();

    expect(container.textContent).not.toContain("#41");
  });

  test("a malformed live entry is dropped", async () => {
    stubLogs();
    const container = await openPage();

    fire({ type: "logs.entry", entry: { id: "nope" } });
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });

  test("a malformed row in a full page does not hide the pages behind it", async () => {
    // 201 rows: a full page plus one, and the extra row is one the shape check
    // drops. Paging must follow what the server sent, not what survived it.
    const rows = Array.from({ length: 201 }, (_unused, index) => entry(201 - index));
    rows[rows.length - 1] = { ...entry(1), ts: 42 } as unknown as OpLogEntry;
    stubLogs(rows);
    const container = await openPage();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(200);
    expect(container.textContent).toContain("200+");
  });

  test("Load older pages with the exclusive before cursor", async () => {
    const rows = Array.from({ length: 250 }, (_unused, index) => entry(250 - index));
    const stub = stubLogs(rows);
    const container = await openPage();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(200);
    expect(container.textContent).toContain("200+");

    clickButton(container, "Load older");
    await settle();

    const older = logsCalls(stub).find((url) => url.searchParams.has("before"));
    expect(older?.searchParams.get("before")).toBe("51");
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(250);
    expect(container.textContent).not.toContain("200+");
    expect(
      Array.from(container.querySelectorAll("button")).some((el) =>
        el.textContent?.includes("Load older"),
      ),
    ).toBe(false);
  });

  test("a filter change clears the table before the new page lands", async () => {
    const stub = stubLogs();
    const container = await openPage();

    const held = stub.holdNext();
    setStatusFilter(container, "err");
    await settle();

    // The old rows must not linger under the new label while the read is in
    // flight; the skeleton is all that is left. Scoped to the body: the
    // method dropdown always lists the vocabulary as options.
    expect(rowMethods(container)).toEqual([]);
    expect(container.querySelector(".logs-table tbody")?.textContent ?? "").not.toContain(
      "secrets.list",
    );

    held.release();
    await settle();
    expect(rowMethods(container)).toEqual(["secrets.inject"]);
  });

  test("a late answer for the old filter cannot repaint the new table", async () => {
    const stub = stubLogs();
    const container = await openPage();

    // Hold every read, change the filter twice so two answers race, then
    // release in reverse order: the older request must be dropped.
    const first = stub.holdNext();
    setStatusFilter(container, "ok");
    await settle();
    const second = stub.holdNext();
    setStatusFilter(container, "err");
    await settle();

    second.release();
    await settle();
    first.release();
    await settle();

    expect(rowMethods(container)).toEqual(["secrets.inject"]);
  });

  test("a reconnect rebuilds the table from a fresh page", async () => {
    const rows = Array.from({ length: 250 }, (_unused, index) => entry(250 - index));
    const stub = stubLogs(rows);
    const container = await openPage();

    clickButton(container, "Load older");
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(250);

    // The feed drops, three new ops land, the feed returns.
    act(() => {
      lastSocket().fireClose();
    });
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(250);

    stub.setRows([...rows, entry(251), entry(252), entry(253)]);
    const replacement = await nextSocket();
    act(() => {
      replacement.fireOpen();
    });
    await settle();
    act(() => {
      replacement.fireMessage(snapshotFrame());
    });
    await settle();

    // Old retained rows are gone (a middle gap would be invisible and
    // unpaginatable); the fresh page is the honest baseline.
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(200);
    expect(rowMethods(container)[0]).toBe("secrets.list");
    expect(container.textContent).toContain("#253");
  });

  test("rows survive a dropped feed and the label says reconnecting", async () => {
    stubLogs();
    const container = await openPage();

    act(() => {
      lastSocket().fireClose();
    });
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
    expect(container.textContent).toContain("Reconnecting…");
  });

  test("REST paging still works while the socket is dead", async () => {
    const rows = Array.from({ length: 250 }, (_unused, index) => entry(250 - index));
    const stub = stubLogs(rows);
    installStubWebSocket();
    const { container } = renderLive(<LogsPage />);
    await settle();

    clickButton(container, "Load older");
    await settle();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(250);
    expect(logsCalls(stub).some((url) => url.searchParams.has("before"))).toBe(true);
  });

  test("a refresh re-reads the first page and keeps loaded history", async () => {
    const rows = Array.from({ length: 250 }, (_unused, index) => entry(250 - index));
    stubLogs(rows);
    const container = await openPage();

    clickButton(container, "Load older");
    await settle();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(250);

    clickButton(container, "Refresh");
    await settle();

    // Merge, not replace: an operator refresh is not a disconnect.
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(250);
  });

  test("a malformed page is an error, not an empty log", async () => {
    stubLogs([{ bogus: true } as unknown as OpLogEntry]);
    const container = await openPage();

    expect(container.textContent).toContain("The log history came back malformed.");
    expect(container.textContent).not.toContain("No ops logged yet");
  });

  test("an empty result says no ops logged", async () => {
    stubLogs([]);
    const container = await openPage();
    expect(container.textContent).toContain("No ops logged yet");
  });

  test("a failed refresh keeps the last successful read", async () => {
    const stub = stubLogs();
    const container = await openPage();

    stub.failNext();
    clickButton(container, "Refresh");
    await settle();

    expect(container.textContent).toContain("The log store is unavailable.");
    expect(container.textContent).toContain("Showing the last successful read.");
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });

  test("the exclave dropdown comes from the hub snapshot", async () => {
    stubLogs();
    const container = await openPage();

    const options = Array.from(
      container.querySelectorAll("select")[0]?.querySelectorAll("option") ?? [],
    );
    expect(options.map((option) => option.textContent)).toEqual([
      "All exclaves",
      "laptop",
      "drone",
    ]);
  });

  test("the exclave filter rides the watch frame and the REST read", async () => {
    const stub = stubLogs();
    const container = await openPage();

    setExclaveFilter(container, "ex_2");
    await settle();

    const watched = sentPayloads().filter((payload) => payload.type === "logs.watch");
    expect(watched.at(-1)).toEqual({
      type: "logs.watch",
      exclaveId: "ex_2",
      method: null,
      status: null,
    });
    expect(logsCalls(stub).at(-1)?.searchParams.get("exclaveId")).toBe("ex_2");
  });

  test("the method dropdown lists the ops vocabulary", async () => {
    stubLogs();
    const container = await openPage();

    const options = Array.from(
      container.querySelectorAll("select")[1]?.querySelectorAll("option") ?? [],
    );
    expect(options.map((option) => option.textContent)).toEqual([
      "All methods",
      "secrets.list",
      "secrets.get",
      "secrets.inject",
      "sudo.request",
      "sudo.status",
      "sudo.report",
      "sudo.execdDownloadToken",
      "update.check",
      "update.fetch",
    ]);
  });

  test("the method filter rides the watch frame and the REST read", async () => {
    const stub = stubLogs();
    const container = await openPage();

    setMethodFilter(container, "secrets.get");
    await settle();

    const watched = sentPayloads().filter((payload) => payload.type === "logs.watch");
    expect(watched.at(-1)).toEqual({
      type: "logs.watch",
      exclaveId: null,
      method: "secrets.get",
      status: null,
    });
    expect(logsCalls(stub).at(-1)?.searchParams.get("method")).toBe("secrets.get");
    // Only the secrets.get row of the fixture survives the filter.
    expect(rowMethods(container)).toEqual(["secrets.get"]);
  });

  test("a live entry of another method is ignored under a method filter", async () => {
    stubLogs();
    const container = await openPage();

    setMethodFilter(container, "secrets.get");
    await settle();
    fire({ type: "logs.entry", entry: entry(42, { method: "secrets.inject" }) });
    await settle();

    expect(rowMethods(container)).toEqual(["secrets.get"]);
  });

  test("a refused watch surfaces as an error and keeps the rows", async () => {
    stubLogs();
    const container = await openPage();

    fire({
      type: "admin.error",
      for: "logs.watch",
      code: "bad_request",
      message: 'logs.watch status must be "ok" or "err".',
    });
    await settle();

    expect(container.textContent).toContain('logs.watch status must be "ok" or "err".');
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });

  test("garbage frames never kill the page", async () => {
    const warn = spyOn(console, "warn").mockImplementation(() => {});
    stubLogs();
    const container = await openPage();

    act(() => {
      lastSocket().fireRaw("{oops");
      lastSocket().fireMessage({ type: "logs.entry" });
      lastSocket().fireMessage({ type: "exclave.connected" });
    });
    await settle();
    warn.mockRestore();

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(3);
  });

  test("a baseline rebuild keeps the tail whatever order the page arrives in", async () => {
    stubLogs();
    const container = await openPage();

    // A tail row that no page will contain.
    fire({ type: "logs.entry", entry: entry(99, { method: "secrets.get" }) });
    await settle();

    // The hub drops, and the read that heals the outage answers *oldest
    // first* — the server's sort is not part of the contract, ids are.
    act(() => {
      lastSocket().fireClose();
    });
    globalThis.fetch = (async () => json([entry(10), entry(20)])) as unknown as typeof fetch;

    await nextSocket();
    act(() => {
      lastSocket().fireOpen();
    });
    fire(snapshotFrame());
    await settle();

    // The rebuild keeps every row newer than the page — the id order, not the
    // array order, decides what is "newer" — so the live tail survives.
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(4);
    expect(container.textContent).toContain("#99");
  });

  test("an older page that loses the race never repaints the table", async () => {
    const stub = stubLogs(
      Array.from({ length: 250 }, (_, index) => entry(index + 1, { status: "ok" })),
    );
    const container = await openPage();
    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(200);

    // "Load older" goes out, then the operator changes the filter: the answer
    // to the first read describes a table that no longer exists.
    const held = stub.holdNext();
    clickButton(container, "Load older");
    await settle();

    setStatusFilter(container, "err");
    await settle();

    held.release();
    await settle();

    // Nothing of the abandoned page: the filter says err, and err has no rows.
    expect(rowMethods(container)).toEqual([]);
    expect(container.textContent).toContain("No ops logged yet");
  });

  // Ten pages of React reconciliation over a table that grows to 2 000 rows is
  // cheap locally and slow under CI's coverage instrumentation: the run
  // measured 5.3s against the 5s default and failed on both runners. The
  // assertion is worth the seconds; the timeout is what was wrong.
  test("the table stops at MAX_ROWS and drops the Load older button", async () => {
    stubLogs(Array.from({ length: 2_300 }, (_, index) => entry(index + 1)));
    const container = await openPage();

    // Keep paging until the button retires itself: 200 rows a page, 2 000 is
    // the ceiling, so the tenth page never gets asked for.
    for (let page = 0; page < 12; page += 1) {
      const loadOlder = Array.from(container.querySelectorAll("button")).find((el) =>
        el.textContent?.includes("Load older"),
      );
      if (!loadOlder) break;
      clickButton(container, "Load older");
      await settle();
    }

    expect(container.querySelectorAll(".logs-table tbody tr")).toHaveLength(2_000);
    const loadOlder = Array.from(container.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Load older"),
    );
    expect(loadOlder).toBeUndefined();
  }, 20_000);

  // --- Ops | Sudo tabs ------------------------------------------------------

  test("Ops is the default tab and the sudo panel never mounts", async () => {
    const stub = stubLogs();
    const container = await openPage();

    expect(tabButton(container, "logs-tab-ops").getAttribute("aria-selected")).toBe("true");
    expect(tabButton(container, "logs-tab-sudo").getAttribute("aria-selected")).toBe("false");
    expect(container.querySelector("#logs-panel-sudo")).toBeNull();
    expect(container.querySelector("#logs-panel-ops")?.hasAttribute("hidden")).toBe(false);
    expect(container.textContent).not.toContain("Sudo requests");
    // Lazy: nothing reads the sudo history until its tab is active.
    expect(stub.sudoCalls).toHaveLength(0);
  });

  test("the Sudo tab lazily mounts the panel and reads its history", async () => {
    const stub = stubLogs();
    const container = await openPage();

    interact(() => tabButton(container, "logs-tab-sudo").click());
    await settle();

    expect(tabButton(container, "logs-tab-sudo").getAttribute("aria-selected")).toBe("true");
    const panel = container.querySelector("#logs-panel-sudo");
    expect(panel).not.toBeNull();
    expect(panel?.textContent).toContain("Sudo requests");
    expect(panel?.textContent).toContain("systemctl");
    const call = stub.sudoCalls[0];
    expect(call?.pathname).toBe("/api/sudo/requests");
    expect(call?.searchParams.get("limit")).toBe("200");

    // Ops stays mounted, hidden: the loaded rows survive the switch.
    const opsPanel = container.querySelector("#logs-panel-ops");
    expect(opsPanel?.hasAttribute("hidden")).toBe(true);
    expect(opsPanel?.querySelector(".logs-table tbody tr")).not.toBeNull();
  });

  test("ArrowRight and ArrowLeft switch tabs and move the focus", async () => {
    stubLogs();
    const container = await openPage();
    const opsTab = tabButton(container, "logs-tab-ops");
    const sudoTab = tabButton(container, "logs-tab-sudo");

    interact(() => {
      opsTab.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    });
    await settle();
    expect(sudoTab.getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(sudoTab);

    interact(() => {
      sudoTab.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
    });
    await settle();
    expect(opsTab.getAttribute("aria-selected")).toBe("true");
    expect(document.activeElement).toBe(opsTab);
  });

  test("the tabs rove: only the active one is tabbable and names a panel", async () => {
    stubLogs();
    const container = await openPage();
    const opsTab = tabButton(container, "logs-tab-ops");
    const sudoTab = tabButton(container, "logs-tab-sudo");

    // Ops is active: it is the only tab in the tab order, and only it carries
    // aria-controls — the inactive Sudo tab's would dangle over a panel that
    // is not even mounted.
    expect(opsTab.tabIndex).toBe(0);
    expect(sudoTab.tabIndex).toBe(-1);
    expect(opsTab.getAttribute("aria-controls")).toBe("logs-panel-ops");
    expect(sudoTab.getAttribute("aria-controls")).toBeNull();

    interact(() => sudoTab.click());
    await settle();

    expect(sudoTab.tabIndex).toBe(0);
    expect(opsTab.tabIndex).toBe(-1);
    expect(sudoTab.getAttribute("aria-controls")).toBe("logs-panel-sudo");
    expect(opsTab.getAttribute("aria-controls")).toBeNull();

    // The roving order follows the arrow keys: the focused tab is the tabbable
    // one, so Tab lands on the selection, not on a dead neighbour.
    interact(() => {
      sudoTab.dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true }));
    });
    await settle();
    expect(opsTab.tabIndex).toBe(0);
    expect(document.activeElement).toBe(opsTab);
  });

  test("Refresh on the Sudo tab re-reads sudo requests, not the ops log", async () => {
    const stub = stubLogs();
    const container = await openPage();

    interact(() => tabButton(container, "logs-tab-sudo").click());
    await settle();
    const sudoBefore = stub.sudoCalls.length;
    const logsBefore = logsCalls(stub).length;
    expect(sudoBefore).toBe(1);

    clickButton(container, "Refresh");
    await settle();

    // The shared Refresh button follows the active tab.
    expect(stub.sudoCalls.length).toBe(sudoBefore + 1);
    expect(logsCalls(stub).length).toBe(logsBefore);
  });

  test("View exclave ops returns to the Ops tab filtered to that exclave", async () => {
    const stub = stubLogs();
    const container = await openPage();

    interact(() => tabButton(container, "logs-tab-sudo").click());
    await settle();
    clickButton(container, "Details");
    await settle();

    // The detail dialog is portaled to the body, not the page container.
    const viewOps = Array.from<HTMLButtonElement>(
      document.querySelectorAll(".dialog__actions button"),
    ).find((el) => el.textContent?.includes("View exclave ops"));
    expect(viewOps).toBeDefined();
    interact(() => viewOps?.click());
    await settle();

    expect(tabButton(container, "logs-tab-ops").getAttribute("aria-selected")).toBe("true");
    expect(container.querySelector("#logs-panel-sudo")).toBeNull();
    // The cross-link rides a fresh ops read filtered to the request's exclave.
    expect(logsCalls(stub).at(-1)?.searchParams.get("exclaveId")).toBe("ex_2");
    const exclaveSelect = container.querySelectorAll("select")[0] as HTMLSelectElement;
    expect(exclaveSelect.value).toBe("ex_2");
  });
});
