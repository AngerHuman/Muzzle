import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { exclave, json, settle } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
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
    expect(rows[0]).toContain("Sudo");
    expect(rows[0]).toContain("laptop");
    expect(rows[0]).toContain("sudo systemctl restart nginx");
    // A live countdown in m:ss form, not a raw ISO string.
    expect(rows[0]).toMatch(/\d+:\d{2}/);
    expect(rows[0]).toContain("waiting_human");
    expect(chip("Pending").textContent).toContain("1");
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
    expect(dialog?.textContent).toContain("sudo systemctl restart nginx");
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
    expect(document.querySelector('[role="dialog"]')?.textContent).toContain(
      "sudo systemctl restart nginx",
    );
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
