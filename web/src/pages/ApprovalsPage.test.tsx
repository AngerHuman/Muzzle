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
