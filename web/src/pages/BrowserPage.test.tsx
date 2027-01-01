import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { json, settle } from "../../test/fixtures";
import { renderLive } from "../../test/live";
import { cleanup } from "../../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../../test/stub-websocket";
import type { BrowserSessionProjection } from "../shared/types";
import { BrowserPage } from "./BrowserPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
});

const SESSION_ID = "bs_0123456789abcdef0123456789abcdef";

/** A complete session row; tests override what they assert. */
function browserSession(
  overrides: Partial<BrowserSessionProjection> = {},
): BrowserSessionProjection {
  return {
    sessionId: SESSION_ID,
    exclaveId: "ex_1",
    status: "active",
    urlHost: "login.poc.test",
    createdAt: "2026-12-12T09:59:00.000Z",
    grantExpiresAt: "2026-12-12T10:59:00.000Z",
    takeover: {
      status: "none",
      operationId: null,
      reason: null,
      claimedBy: null,
      expiresAt: null,
      viewerCount: 0,
    },
    ...overrides,
  };
}

interface Call {
  url: string;
  method: string;
  body: unknown;
}

/** Recording fetch router for the endpoints the page and its modal touch. */
function stubApi(
  sessions: BrowserSessionProjection[],
  overrides: { listFails?: boolean; malformed?: unknown } = {},
): Call[] {
  const calls: Call[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const raw = typeof init?.body === "string" ? init.body : null;
    calls.push({ url, method, body: raw === null ? null : JSON.parse(raw) });

    if (method === "GET" && url === "/api/browser/sessions") {
      if (overrides.listFails === true) return json({ error: "unavailable" }, 503);
      if (overrides.malformed !== undefined) return json(overrides.malformed);
      return json({ sessions });
    }
    if (method === "POST" && url.endsWith("/live-ticket")) {
      return json({ ticket: "ab".repeat(32), expiresAt: "2026-12-12T10:00:30.000Z" });
    }
    return json({ error: "not found" }, 404);
  }) as typeof fetch;
  return calls;
}

/** Fires one admin-socket event (the provider owns that socket). */
function fireAdmin(message: unknown): void {
  act(() => {
    lastSocket().fireMessage(message);
  });
}

/** Mounts the page under the real provider and settles the first read. */
async function mountPage(
  sessions: BrowserSessionProjection[],
  overrides: { listFails?: boolean; malformed?: unknown } = {},
): Promise<{ calls: Call[] }> {
  installStubWebSocket();
  const calls = stubApi(sessions, overrides);
  renderLive(<BrowserPage notify={() => {}} />);
  act(() => {
    lastSocket().fireOpen();
  });
  fireAdmin({ type: "snapshot", stats: {}, exclaves: [], sessions: [] });
  await settle();
  return { calls };
}

function text(): string {
  return document.body.textContent ?? "";
}

describe("BrowserPage list", () => {
  test("renders the session rows with their safe projection", async () => {
    await mountPage([
      browserSession(),
      browserSession({
        sessionId: "bs_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        urlHost: null,
        takeover: {
          status: "requested",
          operationId: "op_1",
          reason: "Complete the CAPTCHA",
          claimedBy: null,
          expiresAt: "2026-12-12T10:04:00.000Z",
          viewerCount: 2,
        },
      }),
    ]);

    const body = text();
    expect(body).toContain("login.poc.test");
    expect(body).toContain("ex_1");
    // The short id, never the full one in the cell text (the title carries it).
    expect(body).toContain("bs_0123456789abc…");
    expect(body).not.toContain(SESSION_ID);
    expect(body).toContain("Takeover requested");
    expect(body).toContain("Complete the CAPTCHA");
    expect(body).toContain("2 watching");
    // The null host renders as a dash, not "null".
    expect(body).toContain("—");
  });

  test("the empty state names when sessions appear", async () => {
    await mountPage([]);
    expect(text()).toContain("No active browser sessions");
    expect(text()).toContain("browser.open");
  });

  test("a failed first read states the error and Refresh recovers", async () => {
    installStubWebSocket();
    const calls = stubApi([], { listFails: true });
    renderLive(<BrowserPage notify={() => {}} />);
    await settle();
    expect(text()).toContain("Couldn’t load this view");

    // Refresh re-reads; the stub now answers.
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url === "/api/browser/sessions") return json({ sessions: [browserSession()] });
      return json({ error: "not found" }, 404);
    }) as typeof fetch;
    const refresh = [...document.querySelectorAll("button")].find(
      (button) => button.textContent === "Refresh",
    );
    expect(refresh).toBeDefined();
    act(() => {
      refresh?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    await settle();
    expect(text()).toContain("login.poc.test");
    expect(calls.some((call) => call.url === "/api/browser/sessions")).toBe(true);
  });

  test("a malformed list reply is an error, never an empty list", async () => {
    for (const malformed of [{}, { sessions: "nope" }, { sessions: [{ sessionId: 42 }] }]) {
      cleanup();
      restoreStubs();
      await mountPage([], { malformed });
      expect(text()).toContain("Couldn’t load this view");
      expect(text()).not.toContain("No active browser sessions");
    }
  });

  test("Refresh re-reads the list", async () => {
    const { calls } = await mountPage([browserSession()]);
    const before = calls.filter((call) => call.url === "/api/browser/sessions").length;
    const refresh = [...document.querySelectorAll("button")].find(
      (button) => button.textContent === "Refresh",
    );
    act(() => {
      refresh?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    await settle();
    const after = calls.filter((call) => call.url === "/api/browser/sessions").length;
    expect(after).toBe(before + 1);
  });
});

describe("BrowserPage live takeover events", () => {
  test("a browser.takeover.updated event patches its row in place", async () => {
    await mountPage([browserSession()]);
    expect(text()).toContain("None");

    fireAdmin({
      type: "browser.takeover.updated",
      takeover: {
        sessionId: SESSION_ID,
        status: "active",
        operationId: "op_1",
        reason: "Need a human",
        claimedBy: "Ops",
        expiresAt: "2026-12-12T10:14:00.000Z",
      },
    });
    await settle();

    expect(text()).toContain("Operator in control");
    expect(text()).toContain("Controlled by Ops");
  });

  test("a malformed event payload and unknown events are ignored without crashing", async () => {
    await mountPage([browserSession()]);
    fireAdmin({ type: "browser.takeover.updated", takeover: { sessionId: 42 } });
    fireAdmin({ type: "secret.created", secret: {} });
    fireAdmin({ type: "completely.unknown" });
    await settle();
    // The row is untouched and the page still renders.
    expect(text()).toContain("login.poc.test");
    expect(text()).toContain("None");
  });

  test("an event for another session leaves the rows alone", async () => {
    await mountPage([browserSession()]);
    fireAdmin({
      type: "browser.takeover.updated",
      takeover: {
        sessionId: "bs_other",
        status: "active",
        operationId: null,
        reason: null,
        claimedBy: "Ops",
        expiresAt: null,
      },
    });
    await settle();
    expect(text()).toContain("None");
    expect(text()).not.toContain("Operator in control");
  });
});

describe("BrowserPage live view", () => {
  test("Open mints a ticket and opens the live-view modal on its own socket", async () => {
    const { calls } = await mountPage([browserSession()]);
    const open = document.querySelector("button[aria-label^='Open live view']");
    expect(open).not.toBeNull();
    act(() => {
      open?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    await settle();

    // The ticket mint rode a JSON POST with an empty object body.
    const mint = calls.find((call) => call.url.endsWith("/live-ticket"));
    expect(mint?.method).toBe("POST");
    expect(mint?.body).toEqual({});

    // The modal opened: the dialog is portaled to the body, and the live
    // socket is the SECOND stub socket (the first is the admin feed).
    expect(document.querySelector(".dialog.browser-live")).not.toBeNull();
    expect(text()).toContain("Browser live view");
    const liveSocket = lastSocket();
    expect(liveSocket.url).toBe(`ws://localhost/ws/browser/sessions/${SESSION_ID}/live`);
    expect(liveSocket.binaryType).toBe("arraybuffer");
  });
});
