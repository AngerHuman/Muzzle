import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { exclave, json, settle } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
import { formatDateTime } from "../format";
import type { AdminOperationProjection, OperationSnapshot } from "../shared/types";
import { ApprovalsPage } from "./ApprovalsPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
});

const OP_PENDING = "op_0123456789abcdef0123456789abcdef0123456789abcdef";
const OP_DENIED = "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/** A complete projection row; tests override what they assert. */
function projection(overrides: Partial<AdminOperationProjection> = {}): AdminOperationProjection {
  return {
    operationId: OP_PENDING,
    exclaveId: "ex_1",
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "sudo systemctl restart nginx",
    createdAt: "2026-12-12T09:59:00.000Z",
    updatedAt: "2026-12-12T09:59:00.000Z",
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
    ...overrides,
  };
}

function snapshotOf(overrides: Partial<OperationSnapshot> = {}): OperationSnapshot {
  return {
    operationId: OP_PENDING,
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "sudo systemctl restart nginx",
    details: { command: "systemctl", execPath: "/usr/bin/systemctl", cwd: "/srv/app" },
    createdAt: "2026-12-12T09:59:00.000Z",
    updatedAt: "2026-12-12T09:59:00.000Z",
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
    ...overrides,
  };
}

interface Call {
  url: string;
  method: string;
  body: Record<string, unknown> | null;
}

interface Queue {
  pending: AdminOperationProjection[];
  all: AdminOperationProjection[];
}

/** Recording fetch router for the endpoints the page and its dialog touch. */
function stubApi(
  queue: Queue,
  overrides: {
    detail?: () => Response | Promise<Response>;
    decide?: (body: Record<string, unknown> | null) => Response | Promise<Response>;
    listFails?: boolean;
  } = {},
): { calls: Call[] } {
  const calls: Call[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const raw = typeof init?.body === "string" ? init.body : null;
    const body = raw === null ? null : (JSON.parse(raw) as Record<string, unknown>);
    calls.push({ url, method, body });

    if (method === "GET" && url === "/api/approvals?status=waiting_human") {
      return overrides.listFails === true
        ? json({ error: "unavailable" }, 503)
        : json({ approvals: queue.pending, nextBefore: null });
    }
    if (method === "GET" && url === "/api/approvals") {
      return overrides.listFails === true
        ? json({ error: "unavailable" }, 503)
        : json({ approvals: queue.all, nextBefore: null });
    }
    if (method === "GET" && url.startsWith("/api/approvals/")) {
      return overrides.detail !== undefined ? await overrides.detail() : json(snapshotOf());
    }
    if (method === "POST" && url.endsWith("/decide")) {
      return overrides.decide !== undefined
        ? await overrides.decide(body)
        : json(snapshotOf({ status: "ready", decisionActor: "Ops" }));
    }
    if (method === "GET" && url.startsWith("/api/sudo/requests")) {
      return json({ requests: [], nextBefore: null });
    }
    return json({ error: "not found" }, 404);
  }) as typeof fetch;

  return { calls };
}

function fire(message: unknown): void {
  act(() => {
    lastSocket().fireMessage(message);
  });
}

/** Mounts the page under the real provider, paints the fleet, settles the read. */
async function mountPage(queue: Queue): Promise<{ container: HTMLElement; calls: Call[] }> {
  installStubWebSocket();
  const { calls } = stubApi(queue);
  const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
  act(() => {
    lastSocket().fireOpen();
  });
  fire({
    type: "snapshot",
    stats: {},
    exclaves: [exclave({ id: "ex_1", name: "laptop" })],
    sessions: [],
    pendingApprovals: queue.pending,
  });
  await settle();
  return { container, calls };
}

function rowTexts(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll("tbody tr")).map((row) => row.textContent ?? "");
}

function chip(label: string): HTMLButtonElement {
  const found = Array.from(document.querySelectorAll<HTMLButtonElement>(".filter-chip")).find(
    (element) => element.textContent?.includes(label),
  );
  if (!found) throw new Error(`no chip labeled ${label}`);
  return found;
}

function clickEl(element: HTMLElement): void {
  act(() => {
    element.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
  });
}

describe("ApprovalsPage queue", () => {
  test("the pending tab renders kind, exclave, summary, countdown and status", async () => {
    const { container } = await mountPage({
      pending: [projection()],
      all: [projection()],
    });

    const rows = rowTexts(container);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toContain("Sudo exec");
    expect(rows[0]).toContain("laptop");
    expect(rows[0]).toContain("sudo systemctl restart nginx");
    // A live countdown in m:ss form, not a raw ISO string.
    expect(rows[0]).toMatch(/\d+:\d{2}/);
    expect(rows[0]).toContain("waiting_human");
    expect(chip("Pending").textContent).toContain("1");
    expect(container.querySelector("tbody tr")?.classList.contains("is-activatable")).toBe(true);
    // The count pill states that it counts loaded rows, not a server total.
    expect(container.querySelector(".count-pill")?.textContent).toBe("1 loaded");
  });

  test("kind badges use human labels and category tones; unknown kinds keep their wire name", async () => {
    const kinds = [
      ["sudo.exec", "Sudo exec", "type-badge--warn"],
      ["secret.plain", "Secret read", "type-badge--violet"],
      ["secret.inject", "Secret inject", "type-badge--violet"],
      ["secret.browser", "Browser fill", "type-badge--blue"],
      ["browser.takeover", "Browser takeover", "type-badge--blue"],
      ["custom.kind", "custom.kind", null],
    ] as const;
    const rows = kinds.map(([kind]) => projection({ operationId: `op_${kind}`, kind }));
    const { container } = await mountPage({ pending: rows, all: rows });

    const badges = Array.from(container.querySelectorAll("tbody tr .type-badge")).map((badge) => ({
      text: badge.textContent,
      className: badge.className,
      title: badge.getAttribute("title"),
    }));
    for (const [kind, label, tone] of kinds) {
      const badge = badges.find((item) => item.text === label);
      expect(badge).toBeDefined();
      if (tone === null) {
        expect(badge?.className).toBe("type-badge");
      } else {
        expect(badge?.className).toContain(tone);
      }
      expect(badge?.className).toContain("type-badge");
      // The exact wire kind stays available in the tooltip.
      expect(badge?.title).toBe(kind);
    }
  });

  test("History shows the local expiry time and adapts the column header", async () => {
    const expiresAt = "2026-12-12T10:04:00.000Z";
    const expired = projection({
      operationId: OP_DENIED,
      status: "expired",
      expiresAt,
    });
    const withoutExpiry = projection({
      operationId: "op_eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      status: "denied",
      expiresAt: null,
    });
    const { container } = await mountPage({
      pending: [projection()],
      all: [expired, withoutExpiry, projection()],
    });

    const headers = () =>
      Array.from(container.querySelectorAll("thead th")).map((th) => th.textContent);
    expect(headers()).toContain("Expires in");

    clickEl(chip("History"));
    expect(headers()).toContain("Expires at");
    const cells = Array.from(container.querySelectorAll("tbody tr time")).map((time) => ({
      dateTime: time.getAttribute("dateTime"),
      text: time.textContent,
    }));
    expect(cells).toContainEqual({ dateTime: expiresAt, text: formatDateTime(expiresAt) });
    // The denied row without an expiry keeps the dash instead of a date.
    const rows = rowTexts(container);
    const deniedRow = rows.find((text) => text.includes("denied"));
    expect(deniedRow).toBeDefined();
    expect(deniedRow).toContain("—");
  });

  test("the pending countdown carries the absolute local expiry in its tooltip", async () => {
    const expiresAt = new Date(Date.now() + 300_000).toISOString();
    const { container } = await mountPage({
      pending: [projection({ expiresAt })],
      all: [projection({ expiresAt })],
    });

    const time = container.querySelector("tbody tr time");
    expect(time?.getAttribute("dateTime")).toBe(expiresAt);
    expect(time?.getAttribute("title")).toBe(formatDateTime(expiresAt));
    expect(time?.textContent).toMatch(/\d+:\d{2}/);
  });

  test("the history tab shows terminal rows and hides the pending ones", async () => {
    const denied = projection({
      operationId: OP_DENIED,
      status: "denied",
      decisionNote: "Not during the incident.",
      expiresAt: null,
    });
    const { container } = await mountPage({
      pending: [projection()],
      all: [projection(), denied],
    });

    clickEl(chip("History"));
    const rows = rowTexts(container);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toContain("denied");
    expect(rows[0]).not.toContain("waiting_human");
    expect(chip("History").textContent).toContain("1");
  });

  test("0.10.7 T4: a consumed row with an errorCode renders as failed, never ok", async () => {
    const clean = projection({
      operationId: "op_cccccccccccccccccccccccccccccccccccccccccccccccc",
      status: "consumed",
      expiresAt: null,
    });
    const matfail = projection({
      operationId: "op_dddddddddddddddddddddddddddddddddddddddddddd",
      status: "consumed",
      errorCode: "materialization_failed",
      expiresAt: null,
    });
    const { container } = await mountPage({ pending: [], all: [clean, matfail] });

    clickEl(chip("History"));
    const pills = Array.from(container.querySelectorAll("tbody tr .status-pill")).map((pill) => ({
      className: pill.className,
      label: (pill.textContent ?? "").trim(),
    }));
    expect(pills).toHaveLength(2);

    // The materialization-failed row: an error tone labeled "failed".
    const failedPill = pills.find((pill) => pill.label === "failed");
    expect(failedPill).toBeDefined();
    expect(failedPill?.className).toContain("status-pill--err");
    expect(failedPill?.className).not.toContain("status-pill--ok");

    // The cleanly consumed row still renders as before (no regression).
    const cleanPill = pills.find((pill) => pill.label === "consumed");
    expect(cleanPill).toBeDefined();
    expect(cleanPill?.className).toContain("status-pill--ok");
  });

  test("empty states name each tab honestly", async () => {
    const { container } = await mountPage({ pending: [], all: [] });
    expect(container.textContent).toContain("No pending approvals");

    clickEl(chip("History"));
    expect(container.textContent).toContain("No decisions yet");
  });

  test("a slow first read shows the skeleton, then the rows", async () => {
    installStubWebSocket();
    let release: (response: Response) => void = () => {};
    const held = new Promise<Response>((resolve) => {
      release = resolve;
    });
    const { calls } = stubApi({ pending: [], all: [] });
    // Hold only the unfiltered read; the pending read answers at once.
    const realStub = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input) === "/api/approvals") return held;
      return realStub(input, init);
    }) as typeof fetch;
    void calls;

    const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
    expect(container.querySelectorAll(".skeleton-row").length).toBeGreaterThan(0);

    release(json({ approvals: [projection()], nextBefore: null }));
    await settle();
    expect(container.querySelectorAll(".skeleton-row")).toHaveLength(0);
    expect(rowTexts(container)).toHaveLength(1);
  });

  test("a failed first read states the error and retry recovers", async () => {
    installStubWebSocket();
    const { calls } = stubApi({ pending: [], all: [] }, { listFails: true });
    const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
    await settle();

    expect(container.textContent).toContain("Couldn’t load this view");
    expect(container.textContent).toContain("unavailable");

    // Retry: the stub starts answering.
    stubApi({ pending: [projection()], all: [projection()] });
    const retry = Array.from(container.querySelectorAll("button")).find((button) =>
      button.textContent?.includes("Retry"),
    );
    expect(retry).toBeDefined();
    clickEl(retry as HTMLElement);
    await settle();

    expect(container.textContent).not.toContain("Couldn’t load this view");
    expect(rowTexts(container)).toHaveLength(1);
    expect(calls.length).toBeGreaterThan(0);
  });
});

describe("ApprovalsPage live updates", () => {
  test("operation.created adds a pending row; sync always operations never appear", async () => {
    const { container } = await mountPage({ pending: [], all: [] });
    expect(rowTexts(container)).toHaveLength(1); // the empty-state row

    fire({
      type: "operation.created",
      operation: projection({ requiresApproval: false, status: "consumed" }),
    });
    await settle();
    expect(container.textContent).toContain("No pending approvals");

    fire({ type: "operation.created", operation: projection() });
    await settle();
    const rows = rowTexts(container);
    expect(rows).toHaveLength(1);
    expect(rows[0]).toContain("waiting_human");
    expect(chip("Pending").textContent).toContain("1");
  });

  test("operation.updated moves a row from Pending to History", async () => {
    const { container } = await mountPage({
      pending: [projection()],
      all: [projection()],
    });
    expect(chip("Pending").textContent).toContain("1");

    fire({
      type: "operation.updated",
      operation: projection({ status: "denied", decisionActor: "Ops", expiresAt: null }),
    });
    await settle();

    expect(chip("Pending").textContent).toContain("0");
    expect(chip("History").textContent).toContain("1");
    expect(container.textContent).toContain("No pending approvals");

    clickEl(chip("History"));
    expect(rowTexts(container)[0]).toContain("denied");
  });

  test("an expired countdown reads as expired, not a negative timer", async () => {
    const { container } = await mountPage({
      pending: [projection({ expiresAt: new Date(Date.now() - 60_000).toISOString() })],
      all: [],
    });
    expect(rowTexts(container)[0]).toContain("expired");
  });
});

describe("ApprovalsPage detail and decisions", () => {
  test("activating a row opens the detail dialog with the sanitized details", async () => {
    const { container } = await mountPage({
      pending: [projection()],
      all: [projection()],
    });

    const row = container.querySelector("tbody tr");
    expect(row).not.toBeNull();
    clickEl(row as HTMLElement);
    await settle();

    const dialog = document.querySelector('[role="dialog"]');
    expect(dialog?.textContent).toContain("Sudo: systemctl");
    expect(dialog?.textContent).toContain("/usr/bin/systemctl");
  });

  test("a 409 on decide states the conflict and refreshes the queue", async () => {
    installStubWebSocket();
    const queue = { pending: [projection()], all: [projection()] };
    // The first detail read shows the waiting row; the post-conflict refresh
    // shows the state someone else committed.
    let detailReads = 0;
    const { calls } = stubApi(queue, {
      decide: () =>
        json(
          { error: "Operation left waiting_human.", code: "operation_conflict", status: "denied" },
          409,
        ),
      detail: () => {
        detailReads += 1;
        return detailReads === 1
          ? json(snapshotOf())
          : json(snapshotOf({ status: "denied", decisionActor: "SomeoneElse" }));
      },
    });
    const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
    act(() => {
      lastSocket().fireOpen();
    });
    fire({
      type: "snapshot",
      stats: {},
      exclaves: [exclave({ id: "ex_1", name: "laptop" })],
      sessions: [],
      pendingApprovals: queue.pending,
    });
    await settle();

    const listReadsBefore = calls.filter(
      (call) => call.method === "GET" && call.url.startsWith("/api/approvals"),
    ).length;

    clickEl(container.querySelector("tbody tr") as HTMLElement);
    await settle();
    const approve = Array.from(document.querySelectorAll("button")).find(
      (button) => button.textContent?.trim() === "Approve",
    );
    expect(approve).toBeDefined();
    clickEl(approve as HTMLElement);
    await settle();

    // The page states the conflict inline…
    expect(container.textContent).toContain("already decided or expired");
    // …and re-read the queue.
    const listReadsAfter = calls.filter(
      (call) => call.method === "GET" && call.url.startsWith("/api/approvals"),
    ).length;
    expect(listReadsAfter).toBeGreaterThan(listReadsBefore);
  });
});

describe("ApprovalsPage review button and read races (PR 4 review)", () => {
  /** A fetch stub with a mutable queue and an optional per-call hang factory. */
  function mutableStub(initial: Queue) {
    const calls: Call[] = [];
    const state: {
      queue: Queue;
      hangFactory: (() => Promise<Response>) | null;
    } = { queue: initial, hangFactory: null };

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      const raw = typeof init?.body === "string" ? init.body : null;
      const body = raw === null ? null : (JSON.parse(raw) as Record<string, unknown>);
      calls.push({ url, method, body });

      const hang = state.hangFactory;
      if (method === "GET" && url === "/api/approvals?status=waiting_human") {
        return hang !== null
          ? await hang()
          : json({ approvals: state.queue.pending, nextBefore: null });
      }
      if (method === "GET" && url === "/api/approvals") {
        return hang !== null
          ? await hang()
          : json({ approvals: state.queue.all, nextBefore: null });
      }
      if (method === "GET" && url.startsWith("/api/approvals/")) return json(snapshotOf());
      if (method === "GET" && url.startsWith("/api/sudo/requests")) {
        return json({ requests: [], nextBefore: null });
      }
      return json({ error: "not found" }, 404);
    }) as typeof fetch;

    return { calls, state };
  }

  function listReads(calls: Call[]): number {
    return calls.filter(
      (call) =>
        call.method === "GET" &&
        (call.url === "/api/approvals" || call.url === "/api/approvals?status=waiting_human"),
    ).length;
  }

  function fireSnapshot(pendingApprovals: AdminOperationProjection[] = []): void {
    fire({
      type: "snapshot",
      stats: {},
      exclaves: [exclave({ id: "ex_1", name: "laptop" })],
      sessions: [],
      pendingApprovals,
    });
  }

  test("the Review button opens the detail dialog (keyboard/AT path)", async () => {
    const { container } = await mountPage({ pending: [projection()], all: [projection()] });

    const button = container.querySelector<HTMLButtonElement>(
      'button[aria-label^="Review operation"]',
    );
    expect(button).not.toBeNull();
    // A real, focusable button — Enter/Space activate it natively.
    expect(button?.tagName).toBe("BUTTON");
    expect(button?.type).toBe("button");
    expect(button?.disabled).toBe(false);
    expect(button?.getAttribute("aria-label")).toContain(OP_PENDING);

    clickEl(button as HTMLElement);
    await settle();
    expect(document.querySelector('[role="dialog"]')?.textContent).toContain("Sudo: systemctl");
  });

  test("a stale pending snapshot cannot overwrite a newer terminal row", async () => {
    const stale = projection({ updatedAt: "2026-12-12T09:59:00.000Z" }); // waiting_human
    const fresh = projection({
      status: "denied",
      updatedAt: "2026-12-12T10:00:00.000Z",
      expiresAt: null,
    });
    // The status-filtered read was taken before the decide; the unfiltered
    // read after it. The merge must keep the newer terminal row.
    const { container } = await mountPage({ pending: [stale], all: [fresh] });

    expect(chip("Pending").textContent).toContain("0");
    expect(chip("History").textContent).toContain("1");
    clickEl(chip("History"));
    expect(rowTexts(container)[0]).toContain("denied");
  });

  test("a socket update that lands mid-read is not overwritten by the read", async () => {
    installStubWebSocket();
    const { state } = mutableStub({ pending: [], all: [] });
    const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
    act(() => lastSocket().fireOpen());
    fireSnapshot();
    await settle();
    expect(chip("Pending").textContent).toContain("0");

    // Refresh hangs; a socket event lands while the read is in flight.
    const releases: Array<(response: Response) => void> = [];
    state.hangFactory = () =>
      new Promise<Response>((resolve) => {
        releases.push(resolve);
      });
    const refresh = Array.from(container.querySelectorAll("button")).find((button) =>
      button.textContent?.includes("Refresh"),
    );
    expect(refresh).toBeDefined();
    clickEl(refresh as HTMLElement);
    await settle();

    fire({
      type: "operation.updated",
      operation: projection({
        status: "denied",
        updatedAt: "2026-12-12T10:05:00.000Z",
        expiresAt: null,
      }),
    });
    await settle();
    expect(chip("History").textContent).toContain("1");

    // The held read answers with an OLDER waiting_human version of the row.
    state.hangFactory = null;
    for (const release of releases) {
      release(
        json({
          approvals: [projection({ updatedAt: "2026-12-12T09:59:00.000Z" })],
          nextBefore: null,
        }),
      );
    }
    await settle();

    // The fresher socket state wins the merge.
    expect(chip("Pending").textContent).toContain("0");
    expect(chip("History").textContent).toContain("1");
  });

  test("a slower earlier load cannot overwrite a newer read", async () => {
    installStubWebSocket();
    const { state } = mutableStub({ pending: [], all: [] });
    const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
    act(() => lastSocket().fireOpen());
    fireSnapshot();
    await settle();

    // Reconnect #1 starts a read that hangs (both endpoints).
    const releases: Array<(response: Response) => void> = [];
    state.hangFactory = () =>
      new Promise<Response>((resolve) => {
        releases.push(resolve);
      });
    fireSnapshot();
    await settle();
    expect(releases.length).toBe(2);

    // Reconnect #2 starts a newer read that answers at once.
    state.hangFactory = null;
    state.queue = {
      pending: [projection({ summary: "newest read" })],
      all: [projection({ summary: "newest read" })],
    };
    fireSnapshot();
    await settle();
    expect(container.textContent).toContain("newest read");

    // The older read finally answers with different data: it must not paint.
    for (const release of releases) {
      release(
        json({
          approvals: [projection({ summary: "stale read" })],
          nextBefore: null,
        }),
      );
    }
    await settle();
    expect(container.textContent).toContain("newest read");
    expect(container.textContent).not.toContain("stale read");
  });

  test("a snapshot after the first read reconciles; the first snapshot does not double-load", async () => {
    installStubWebSocket();
    const { calls, state } = mutableStub({ pending: [], all: [] });
    const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
    act(() => lastSocket().fireOpen());
    fireSnapshot();
    await settle();

    // The mount read ran once (two endpoints); the first snapshot added none.
    expect(listReads(calls)).toBe(2);

    // A reconnect snapshot triggers a reconciling read that picks up new rows.
    state.queue = { pending: [projection()], all: [projection()] };
    fireSnapshot();
    await settle();
    expect(listReads(calls)).toBe(4);
    expect(rowTexts(container)[0]).toContain("waiting_human");
  });
});

describe("ApprovalsPage pagination (Load older)", () => {
  const OP_OLD = "op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  /** A fetch stub that routes the list reads by exact URL to a handler. */
  function pagingStub(handler: (url: string) => Response | Promise<Response>): { calls: Call[] } {
    const calls: Call[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ url, method, body: null });
      if (method === "GET" && url.startsWith("/api/approvals/")) return json(snapshotOf());
      if (method === "GET" && (url === "/api/approvals" || url.startsWith("/api/approvals?"))) {
        return handler(url);
      }
      if (method === "GET" && url.startsWith("/api/sudo/requests")) {
        return json({ requests: [], nextBefore: null });
      }
      return json({ error: "not found" }, 404);
    }) as typeof fetch;
    return { calls };
  }

  /** Mounts the page against the paging stub and settles the first read. */
  async function mountPaging(
    handler: (url: string) => Response | Promise<Response>,
  ): Promise<{ container: HTMLElement; calls: Call[] }> {
    installStubWebSocket();
    const { calls } = pagingStub(handler);
    const { container } = renderLive(<ApprovalsPage notify={() => {}} />);
    act(() => {
      lastSocket().fireOpen();
    });
    fire({
      type: "snapshot",
      stats: {},
      exclaves: [exclave({ id: "ex_1", name: "laptop" })],
      sessions: [],
      pendingApprovals: [],
    });
    await settle();
    return { container, calls };
  }

  function loadOlderButton(container: HTMLElement): HTMLButtonElement | null {
    return (
      Array.from(container.querySelectorAll<HTMLButtonElement>("button")).find((button) =>
        button.textContent?.includes("Load older"),
      ) ?? null
    );
  }

  /** An older waiting_human row that a second page would carry. */
  function olderRow(): AdminOperationProjection {
    return projection({
      operationId: OP_OLD,
      summary: "sudo older request",
      createdAt: "2026-12-12T09:00:00.000Z",
      updatedAt: "2026-12-12T09:00:00.000Z",
    });
  }

  test("Load older pages the pending queue under its cursor and ends at nextBefore null", async () => {
    const { container, calls } = await mountPaging((url) => {
      if (url === "/api/approvals?status=waiting_human") {
        return json({ approvals: [projection()], nextBefore: "cursor-p1" });
      }
      if (url === "/api/approvals?status=waiting_human&before=cursor-p1") {
        return json({ approvals: [olderRow()], nextBefore: null });
      }
      if (url === "/api/approvals") {
        return json({ approvals: [projection()], nextBefore: null });
      }
      return json({ error: "not found" }, 404);
    });

    expect(rowTexts(container)).toHaveLength(1);
    const button = loadOlderButton(container);
    expect(button).not.toBeNull();

    clickEl(button as HTMLElement);
    await settle();

    // The older page rode the opaque cursor verbatim and merged below the
    // first page (newest first ordering is kept by the createdAt sort).
    expect(
      calls.some((call) => call.url === "/api/approvals?status=waiting_human&before=cursor-p1"),
    ).toBe(true);
    const rows = rowTexts(container);
    expect(rows).toHaveLength(2);
    expect(rows[1]).toContain("sudo older request");
    expect(chip("Pending").textContent).toContain("2");
    // nextBefore null ends the list: the button is gone.
    expect(loadOlderButton(container)).toBeNull();
  });

  test("Load older pages the history tab under the unfiltered cursor", async () => {
    const decided = projection({
      operationId: OP_DENIED,
      status: "denied",
      expiresAt: null,
      createdAt: "2026-12-12T09:30:00.000Z",
      updatedAt: "2026-12-12T09:30:00.000Z",
    });
    const oldest = projection({
      operationId: OP_OLD,
      status: "consumed",
      summary: "sudo oldest request",
      expiresAt: null,
      createdAt: "2026-12-12T08:00:00.000Z",
      updatedAt: "2026-12-12T08:00:00.000Z",
    });
    const { container, calls } = await mountPaging((url) => {
      if (url === "/api/approvals?status=waiting_human") {
        return json({ approvals: [], nextBefore: null });
      }
      if (url === "/api/approvals") {
        return json({ approvals: [decided], nextBefore: "cursor-h1" });
      }
      if (url === "/api/approvals?before=cursor-h1") {
        return json({ approvals: [oldest], nextBefore: null });
      }
      return json({ error: "not found" }, 404);
    });

    // The pending tab's own cursor is null (its read ended), so the button
    // belongs to the History tab only.
    expect(loadOlderButton(container)).toBeNull();
    clickEl(chip("History"));
    expect(rowTexts(container)).toHaveLength(1);
    const button = loadOlderButton(container);
    expect(button).not.toBeNull();

    clickEl(button as HTMLElement);
    await settle();

    expect(calls.some((call) => call.url === "/api/approvals?before=cursor-h1")).toBe(true);
    const rows = rowTexts(container);
    expect(rows).toHaveLength(2);
    expect(rows[1]).toContain("sudo oldest request");
    expect(loadOlderButton(container)).toBeNull();
  });

  test("a socket update that lands mid-page-read is not overwritten by the older page", async () => {
    let release: (response: Response) => void = () => {};
    const held = new Promise<Response>((resolve) => {
      release = resolve;
    });
    // The stale waiting_human copy of the first row an older page could carry.
    const staleCopy = projection({ updatedAt: "2026-12-12T09:59:00.000Z" });
    const { container } = await mountPaging((url) => {
      if (url === "/api/approvals?status=waiting_human") {
        return json({ approvals: [projection()], nextBefore: "cursor-p1" });
      }
      if (url === "/api/approvals?status=waiting_human&before=cursor-p1") return held;
      if (url === "/api/approvals") {
        return json({ approvals: [projection()], nextBefore: null });
      }
      return json({ error: "not found" }, 404);
    });
    expect(chip("Pending").textContent).toContain("1");

    clickEl(loadOlderButton(container) as HTMLElement);
    await settle();

    // The decide lands over the socket while the older page is in flight.
    fire({
      type: "operation.updated",
      operation: projection({
        status: "denied",
        decisionActor: "Ops",
        updatedAt: "2026-12-12T10:05:00.000Z",
        expiresAt: null,
      }),
    });
    await settle();
    expect(chip("Pending").textContent).toContain("0");
    expect(chip("History").textContent).toContain("1");

    // The older page answers with the STALE copy of the same row plus a
    // genuinely older row: the merge keeps the fresher socket state.
    release(json({ approvals: [staleCopy, olderRow()], nextBefore: null }));
    await settle();

    expect(chip("Pending").textContent).toContain("1");
    expect(chip("History").textContent).toContain("1");
    clickEl(chip("History"));
    expect(rowTexts(container)[0]).toContain("denied");
    clickEl(chip("Pending"));
    expect(rowTexts(container)[0]).toContain("sudo older request");
  });

  test("a refresh re-reads the first pages and resets the cursors", async () => {
    let pendingCursor: string | null = "cursor-p1";
    const { container, calls } = await mountPaging((url) => {
      if (url === "/api/approvals?status=waiting_human") {
        return json({ approvals: [projection()], nextBefore: pendingCursor });
      }
      if (url === "/api/approvals?status=waiting_human&before=cursor-p1") {
        return json({ approvals: [olderRow()], nextBefore: null });
      }
      if (url === "/api/approvals") {
        return json({ approvals: [projection()], nextBefore: null });
      }
      return json({ error: "not found" }, 404);
    });

    // Page once: the older row merges in and that page ended the list.
    clickEl(loadOlderButton(container) as HTMLElement);
    await settle();
    expect(rowTexts(container)).toHaveLength(2);
    expect(loadOlderButton(container)).toBeNull();

    // The refresh re-reads the FIRST pages (no before param) and resets the
    // cursors to the fresh answers.
    pendingCursor = null;
    const refresh = Array.from(container.querySelectorAll("button")).find((button) =>
      button.textContent?.includes("Refresh"),
    );
    expect(refresh).toBeDefined();
    const listCallsBefore = calls.filter((call) => call.url.startsWith("/api/approvals")).length;
    clickEl(refresh as HTMLElement);
    await settle();

    const refreshCalls = calls
      .slice(listCallsBefore)
      .filter((call) => call.method === "GET" && call.url.startsWith("/api/approvals"));
    expect(refreshCalls.map((call) => call.url).sort()).toEqual([
      "/api/approvals",
      "/api/approvals?status=waiting_human",
    ]);
    // The fresh first page ended the pending list: no Load older button.
    expect(loadOlderButton(container)).toBeNull();
  });
});
