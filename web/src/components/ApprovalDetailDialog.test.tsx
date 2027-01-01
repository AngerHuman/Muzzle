import { afterEach, describe, expect, test } from "bun:test";
import { DECISION_NOTE_MAX_CHARS } from "@muzzle/protocol/admin";
import { act, type ReactElement } from "react";
import { createRoot } from "react-dom/client";
import { json, settle, sudoRequest } from "../../test/fixtures";
import { cleanup, render, type } from "../../test/render";
import { formatDateTime } from "../format";
import type { OperationSnapshot } from "../shared/types";
import { ApprovalDetailDialog } from "./ApprovalDetailDialog";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

const OP_ID = "op_0123456789abcdef0123456789abcdef0123456789abcdef";

/** A complete waiting_human operation snapshot; tests override what they assert. */
function snapshot(overrides: Partial<OperationSnapshot> = {}): OperationSnapshot {
  return {
    operationId: OP_ID,
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "sudo systemctl restart nginx",
    details: {
      command: "systemctl",
      execPath: "/usr/bin/systemctl",
      hostId: "host-prod-01",
      callerUid: 1000,
      argsCount: 2,
      cwd: "/srv/app",
      reason: "Reload nginx after cert update",
      timeoutMs: 30_000,
    },
    createdAt: "2026-12-12T09:59:00.000Z",
    updatedAt: "2026-12-12T09:59:00.000Z",
    expiresAt: "2026-12-12T10:04:00.000Z",
    ...overrides,
  };
}

interface Call {
  url: string;
  method: string;
  body: Record<string, unknown> | null;
}

interface Handlers {
  detail: () => Response | Promise<Response>;
  audit: () => Response | Promise<Response>;
  decide: (body: Record<string, unknown> | null) => Response | Promise<Response>;
}

/** Recording fetch router for the three endpoints the dialog touches. */
function stubApi(overrides: Partial<Handlers> = {}): { calls: Call[] } {
  const calls: Call[] = [];
  const handlers: Handlers = {
    detail: () => json(snapshot()),
    audit: () => json({ requests: [sudoRequest({ id: OP_ID })], nextBefore: null }),
    decide: () => json(snapshot({ status: "ready", decisionActor: "Ops" })),
    ...overrides,
  };

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const raw = typeof init?.body === "string" ? init.body : null;
    const body = raw === null ? null : (JSON.parse(raw) as Record<string, unknown>);
    calls.push({ url, method, body });

    if (method === "GET" && url === `/api/approvals/${OP_ID}`) return await handlers.detail();
    if (method === "GET" && url.startsWith("/api/sudo/requests")) return await handlers.audit();
    if (method === "POST" && url === `/api/approvals/${OP_ID}/decide`) {
      return await handlers.decide(body);
    }
    return json({ error: "not found" }, 404);
  }) as typeof fetch;

  return { calls };
}

function callsTo(api: { calls: Call[] }, method: string, suffix: string): Call[] {
  return api.calls.filter((call) => call.method === method && call.url.endsWith(suffix));
}

interface Mounted {
  decided: OperationSnapshot[];
  closed: () => number;
  conflicts: () => number;
}

function mountDialog(overrides: Partial<Parameters<typeof ApprovalDetailDialog>[0]> = {}): Mounted {
  const decided: OperationSnapshot[] = [];
  let closed = 0;
  let conflicts = 0;
  render(
    <ApprovalDetailDialog
      operationId={OP_ID}
      exclaveName="laptop"
      onClose={() => {
        closed += 1;
      }}
      onDecided={(next) => decided.push(next)}
      onConflict={() => {
        conflicts += 1;
      }}
      {...overrides}
    />,
  );
  return { decided, closed: () => closed, conflicts: () => conflicts };
}

function dialogText(): string {
  return document.querySelector('[role="dialog"]')?.textContent ?? "";
}

function button(label: string): HTMLButtonElement {
  const found = Array.from(document.querySelectorAll<HTMLButtonElement>("button")).find(
    (element) => element.textContent?.trim() === label,
  );
  if (!found) throw new Error(`no button labeled ${label}`);
  return found;
}

/** Clicks a located element (the shared `click` helper takes selectors). */
function clickEl(element: HTMLElement): void {
  act(() => {
    element.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
  });
}

describe("ApprovalDetailDialog details", () => {
  test("a sudo operation shows the sanitized context and the full argv from the audit read", async () => {
    const api = stubApi();
    mountDialog();
    await settle();

    const text = dialogText();
    expect(text).toContain("Sudo: systemctl");
    expect(text).toContain("waiting_human");
    expect(text).toContain("laptop");
    // From the audit record: the full argv, never a secret or grant.
    expect(text).toContain("/usr/bin/systemctl");
    expect(text).toContain("restart nginx");
    expect(text).toContain("/srv/app");
    expect(text).toContain("host-prod-01");
    expect(text).toContain("1000");
    expect(text).toContain("Reload nginx after cert update");
    expect(api.calls.some((call) => call.url.startsWith("/api/sudo/requests"))).toBe(true);
    // The title is built from the structured kind + details, with the command
    // in monospace, and the dialog carries its scoped readability class.
    expect(document.querySelector('[role="dialog"]')?.classList.contains("dialog--approval")).toBe(
      true,
    );
    const title = document.querySelector("#approval-detail-title");
    expect(title?.textContent).toBe("Sudo: systemctl");
    expect(title?.querySelector("code")?.textContent).toBe("systemctl");
    // Expires renders as local time while the raw ISO stays in title/dateTime.
    const expires = document.querySelector('[role="dialog"] time');
    expect(expires?.getAttribute("dateTime")).toBe("2026-12-12T10:04:00.000Z");
    expect(expires?.getAttribute("title")).toBe("2026-12-12T10:04:00.000Z");
    expect(expires?.textContent).toBe(formatDateTime("2026-12-12T10:04:00.000Z"));
  });

  test("a secret operation shows its metadata keys only", async () => {
    const api = stubApi({
      detail: () =>
        json(
          snapshot({
            kind: "secret.plain",
            summary: 'Read secret "media_key" (plain)',
            details: { secretId: "sec_1", key: "media_key", mode: "plain", field: "value" },
          }),
        ),
    });
    mountDialog();
    await settle();

    const text = dialogText();
    expect(text).toContain("media_key");
    expect(text).toContain("plain");
    // Non-sudo kinds never read the sudo audit endpoint.
    expect(api.calls.some((call) => call.url.startsWith("/api/sudo/requests"))).toBe(false);

    // The title is structured, the key is monospace and the trailing period is gone.
    const title = document.querySelector("#approval-detail-title");
    expect(title?.textContent).toBe("Plain read of secret media_key");
    expect(title?.textContent).not.toContain("requires approval");
    expect(title?.querySelector("code")?.textContent).toBe("media_key");

    // Kind shows the human label + tone and keeps the exact wire kind visible.
    const badge = document.querySelector(".approval-kind .type-badge");
    expect(badge?.textContent).toBe("Secret read");
    expect(badge?.className).toContain("type-badge--violet");
    expect(document.querySelector(".approval-kind__wire")?.textContent).toBe("secret.plain");
    expect(text).toContain("Two-phase plaintext reveal");
  });

  test("a browser fill shows the expected host and field", async () => {
    stubApi({
      detail: () =>
        json(
          snapshot({
            kind: "secret.browser",
            summary: 'Fill login secret "ext_vault" on app.example.com',
            details: {
              secretId: "sec_2",
              secretKey: "ext_vault",
              sessionId: "sess-1",
              expectedHost: "app.example.com",
              field: "password",
            },
          }),
        ),
    });
    mountDialog();
    await settle();

    const text = dialogText();
    expect(text).toContain("app.example.com");
    expect(text).toContain("password");
    const title = document.querySelector("#approval-detail-title");
    expect(title?.textContent).toBe("Browser fill of secret ext_vault");
    expect(title?.querySelector("code")?.textContent).toBe("ext_vault");
    const badge = document.querySelector(".approval-kind .type-badge");
    expect(badge?.textContent).toBe("Browser fill");
    expect(badge?.className).toContain("type-badge--blue");
    expect(text).toContain("fills a browser login form");
  });

  test("a browser takeover shows the session id in the title", async () => {
    stubApi({
      detail: () =>
        json(
          snapshot({
            kind: "browser.takeover",
            summary: "Operator takeover requested for browser session bs_123",
            details: { sessionId: "bs_123", reason: "Complete the checkout" },
          }),
        ),
    });
    mountDialog();
    await settle();

    const text = dialogText();
    expect(text).toContain("bs_123");
    expect(text).toContain("Complete the checkout");
    const title = document.querySelector("#approval-detail-title");
    expect(title?.textContent).toBe("Browser takeover of session bs_123");
    expect(title?.querySelector("code")?.textContent).toBe("bs_123");
    const badge = document.querySelector(".approval-kind .type-badge");
    expect(badge?.textContent).toBe("Browser takeover");
    expect(badge?.className).toContain("type-badge--blue");
    expect(text).toContain("exclusive operator control");
  });

  test("an unknown kind falls back to the summary title and the wire name", async () => {
    stubApi({
      detail: () =>
        json(
          snapshot({
            kind: "custom.kind",
            summary: "Custom approval summary",
            details: {},
          }),
        ),
    });
    mountDialog();
    await settle();

    const title = document.querySelector("#approval-detail-title");
    expect(title?.textContent).toBe("Custom approval summary");
    expect(title?.querySelector("code")).toBeNull();
    const badge = document.querySelector(".approval-kind .type-badge");
    expect(badge?.textContent).toBe("custom.kind");
    expect(badge?.className).toBe("type-badge");
  });

  test("a failed detail read states the error inline", async () => {
    stubApi({ detail: () => json({ error: "Operation not found." }, 404) });
    mountDialog();
    await settle();

    expect(dialogText()).toContain("Operation not found.");
  });

  test("the decision note uses the shared protocol max-length bound", async () => {
    stubApi();
    mountDialog();
    await settle();

    const note = document.querySelector<HTMLTextAreaElement>("#approval-note");
    expect(note?.maxLength).toBe(DECISION_NOTE_MAX_CHARS);
    expect(dialogText()).toContain(`At most ${DECISION_NOTE_MAX_CHARS} characters.`);
  });
});

describe("ApprovalDetailDialog decisions", () => {
  test("approve sends the decision with the note and reports the confirmed snapshot", async () => {
    const api = stubApi();
    const mounted = mountDialog();
    await settle();

    type("#approval-note", "  Verified with the on-call engineer.  ");
    clickEl(button("Approve"));
    await settle();

    const decide = callsTo(api, "POST", "/decide");
    expect(decide).toHaveLength(1);
    expect(decide[0]?.body).toEqual({
      decision: "approve",
      note: "Verified with the on-call engineer.",
    });
    expect(mounted.decided).toHaveLength(1);
    expect(mounted.decided[0]?.status).toBe("ready");
    expect(mounted.closed()).toBe(1);
  });

  test("deny without a note sends no note key", async () => {
    const api = stubApi({
      decide: () => json(snapshot({ status: "denied", decisionActor: "Ops" })),
    });
    const mounted = mountDialog();
    await settle();

    clickEl(button("Deny"));
    await settle();

    const decide = callsTo(api, "POST", "/decide");
    expect(decide).toHaveLength(1);
    expect(decide[0]?.body).toEqual({ decision: "deny" });
    expect(mounted.decided[0]?.status).toBe("denied");
  });

  test("a double click in one tick sends exactly one decide", async () => {
    let release: (response: Response) => void = () => {};
    const held = new Promise<Response>((resolve) => {
      release = resolve;
    });
    const api = stubApi({ decide: () => held });
    mountDialog();
    await settle();

    const approve = button("Approve");
    clickEl(approve);
    clickEl(approve);
    // Both buttons disable while the decision is in flight.
    expect(button("Approve").disabled).toBe(true);
    expect(button("Deny").disabled).toBe(true);
    expect(callsTo(api, "POST", "/decide")).toHaveLength(1);

    release(json(snapshot({ status: "ready" })));
    await settle();
    expect(callsTo(api, "POST", "/decide")).toHaveLength(1);
  });

  test("a 409 states the conflict inline, refreshes the snapshot and notifies the parent", async () => {
    // The first read shows the waiting row; the post-conflict refresh shows
    // the state someone else committed.
    let detailReads = 0;
    const api = stubApi({
      decide: () =>
        json(
          { error: "Operation left waiting_human.", code: "operation_conflict", status: "denied" },
          409,
        ),
      detail: () => {
        detailReads += 1;
        return detailReads === 1
          ? json(snapshot())
          : json(snapshot({ status: "denied", decisionActor: "SomeoneElse" }));
      },
    });
    const mounted = mountDialog();
    await settle();

    clickEl(button("Approve"));
    await settle();

    expect(dialogText()).toContain("already decided or expired");
    expect(mounted.conflicts()).toBe(1);
    expect(mounted.decided).toHaveLength(0);
    expect(mounted.closed()).toBe(0);
    // The dialog re-read the committed state instead of retrying blindly.
    expect(callsTo(api, "GET", `/api/approvals/${OP_ID}`)).toHaveLength(2);
    // The refreshed row is no longer decidable: no decision buttons remain.
    expect(dialogText()).toContain("denied");
    expect(dialogText()).toContain("SomeoneElse");
  });

  test("a decided operation shows its outcome and no decision buttons", async () => {
    stubApi({
      detail: () =>
        json(
          snapshot({
            status: "denied",
            decisionActor: "Ops",
            decisionNote: "Not during the incident.",
            decidedAt: "2026-12-12T10:00:00.000Z",
          }),
        ),
    });
    mountDialog();
    await settle();

    const text = dialogText();
    expect(text).toContain("denied");
    expect(text).toContain("Ops");
    expect(text).toContain("Not during the incident.");
    expect(text).not.toContain("Approve");
    expect(document.querySelector("#approval-note")).toBeNull();
  });

  test("an expired operation shows the missed-claim guidance and no decision buttons", async () => {
    stubApi({
      detail: () =>
        json(
          snapshot({
            status: "expired",
            errorCode: "operation_expired",
            decidedAt: "2026-12-12T10:00:00.000Z",
            decisionActor: "Ops",
            expiresAt: "2026-12-12T10:01:00.000Z",
          }),
        ),
    });
    mountDialog();
    await settle();

    const text = dialogText();
    expect(text).toContain("expired");
    expect(text).toContain("operation_expired");
    // The operator sees why the claim was missed and what to do next.
    expect(text).toContain("expired before the exclave claimed it");
    expect(text).toContain("60 s");
    expect(text).toContain("ask the agent to send a fresh request");
    expect(text).not.toContain("Approve");
    expect(document.querySelector("#approval-note")).toBeNull();
    // The explanation uses the readable dialog note class, not the tiny field hint.
    const notes = Array.from(document.querySelectorAll('[role="dialog"] .dialog__note')).map(
      (note) => note.textContent ?? "",
    );
    expect(notes.some((note) => note.includes("expired before the exclave claimed it"))).toBe(true);
    expect(document.querySelector('[role="dialog"] .field__hint')).toBeNull();
  });

  test("0.10.7 T4: a consumed operation whose materialization failed renders as an error with the failure surfaced", async () => {
    stubApi({
      detail: () =>
        json(
          snapshot({
            status: "consumed",
            errorCode: "materialization_failed",
            errorMessage: "signing key unavailable",
            consumedAt: "2026-12-12T10:00:00.000Z",
            decidedAt: "2026-12-12T10:00:00.000Z",
            decisionActor: "Ops",
          }),
        ),
    });
    mountDialog();
    await settle();

    const text = dialogText();
    // The error code and the error message are both surfaced.
    expect(text).toContain("materialization_failed");
    expect(text).toContain("signing key unavailable");
    // The remediation hint states the truth: the run never happened.
    expect(text).toContain("the run never happened");
    expect(text).toContain("no grant or value was minted");
    expect(text).toContain("Ask the agent to send a fresh request");
    expect(text).not.toContain("Approve");
    const failedNote = Array.from(document.querySelectorAll('[role="dialog"] .dialog__note')).find(
      (note) => note.textContent?.includes("materialization failed") === true,
    );
    expect(failedNote).toBeDefined();

    // The status pill renders as an error labeled "failed", never a clean "ok".
    const pill = document.querySelector('[role="dialog"] .status-pill');
    expect(pill?.className).toContain("status-pill--err");
    expect(pill?.className).not.toContain("status-pill--ok");
    expect((pill?.textContent ?? "").trim()).toBe("failed");
  });

  test("0.10.7 T4: a cleanly consumed operation still renders as ok (no regression)", async () => {
    stubApi({
      detail: () =>
        json(
          snapshot({
            status: "consumed",
            consumedAt: "2026-12-12T10:00:00.000Z",
            decidedAt: "2026-12-12T10:00:00.000Z",
            decisionActor: "Ops",
          }),
        ),
    });
    mountDialog();
    await settle();

    const pill = document.querySelector('[role="dialog"] .status-pill');
    expect(pill?.className).toContain("status-pill--ok");
    expect((pill?.textContent ?? "").trim()).toBe("consumed");
    const text = dialogText();
    expect(text).not.toContain("materialization");
    expect(text).not.toContain("Error detail");
    expect(text).not.toContain("Approve");
  });

  test("a 401 rides the global unauthorized event", async () => {
    stubApi({ decide: () => json({ error: "unauthenticated" }, 401) });
    mountDialog();
    await settle();

    let unauthorized = 0;
    window.addEventListener("muzzle:unauthorized", () => {
      unauthorized += 1;
    });
    clickEl(button("Approve"));
    await settle();

    expect(unauthorized).toBe(1);
  });
});

describe("ApprovalDetailDialog races and focus (PR 4 review)", () => {
  const OP_B = "op_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

  /** Renders with rerender support (the shared helper mounts once). */
  function renderRerender(element: ReactElement) {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    act(() => root.render(element));
    return {
      rerender(next: ReactElement) {
        act(() => root.render(next));
      },
      unmount() {
        act(() => root.unmount());
        container.remove();
      },
    };
  }

  function dialogJsx(operationId: string | null): ReactElement {
    return (
      <ApprovalDetailDialog
        operationId={operationId}
        exclaveName="laptop"
        onClose={() => {}}
        onDecided={() => {}}
        onConflict={() => {}}
      />
    );
  }

  test("a late answer for a previous operation never overwrites the current one", async () => {
    let releaseA: (response: Response) => void = () => {};
    const heldA = new Promise<Response>((resolve) => {
      releaseA = resolve;
    });
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === `/api/approvals/${OP_ID}`) return heldA; // A's read hangs
      if (url === `/api/approvals/${OP_B}`) {
        return json(snapshot({ operationId: OP_B, details: { command: "operation-b-command" } }));
      }
      if (url.startsWith("/api/sudo/requests")) return json({ requests: [], nextBefore: null });
      return json({ error: "not found" }, 404);
    }) as typeof fetch;

    const view = renderRerender(dialogJsx(OP_ID));
    await settle();
    view.rerender(dialogJsx(OP_B));
    await settle();
    expect(dialogText()).toContain("operation-b-command");

    // A's late answer arrives now: it must not repaint B's dialog.
    releaseA(json(snapshot({ operationId: OP_ID, details: { command: "operation-a-command" } })));
    await settle();
    expect(dialogText()).toContain("operation-b-command");
    expect(dialogText()).not.toContain("operation-a-command");
    view.unmount();
  });

  test("a late answer after close cannot repaint the closed dialog", async () => {
    let releaseA: (response: Response) => void = () => {};
    const heldA = new Promise<Response>((resolve) => {
      releaseA = resolve;
    });
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === `/api/approvals/${OP_ID}`) return heldA;
      if (url.startsWith("/api/sudo/requests")) return json({ requests: [], nextBefore: null });
      return json({ error: "not found" }, 404);
    }) as typeof fetch;

    const view = renderRerender(dialogJsx(OP_ID));
    await settle();
    view.rerender(dialogJsx(null)); // closed while the read is in flight
    await settle();
    expect(document.querySelector('[role="dialog"]')).toBeNull();

    releaseA(json(snapshot()));
    await settle();
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    view.unmount();
  });

  test("the note textarea takes focus once the snapshot mounts it", async () => {
    stubApi();
    mountDialog();
    await settle();

    const note = document.querySelector("#approval-note");
    expect(note).not.toBeNull();
    expect(document.activeElement).toBe(note);
  });

  test("an empty sudo argv renders an em dash, not a blank value", async () => {
    stubApi({
      audit: () =>
        json({ requests: [sudoRequest({ id: OP_ID, args: [], argsCount: 0 })], nextBefore: null }),
    });
    mountDialog();
    await settle();

    expect(dialogText()).toContain("Arguments—");
  });
});
