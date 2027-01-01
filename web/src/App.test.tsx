import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { json, settle } from "../test/fixtures";
import { cleanup, click, render } from "../test/render";
import { installStubWebSocket, lastSocket, restoreStubs } from "../test/stub-websocket";
import { App } from "./App";
import { UNAUTHORIZED_EVENT } from "./api";
import type { AdminOperationProjection, SessionUser } from "./shared/types";

const realFetch = globalThis.fetch;
const realPath = window.location.pathname;

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
  window.history.replaceState(null, "", realPath);
});

const USER: SessionUser = { name: "Ops", role: "owner" };

interface Call {
  path: string;
  method: string;
}

/**
 * REST stub for the shell. `session: null` answers 401, which is how the server
 * says "not signed in"; `logoutFails` makes POST /api/auth/logout fail with a
 * status (a refusal, not an unreachable server).
 */
function stubApi({
  session = USER as SessionUser | null,
  logoutFails = false,
  mock = false,
}: {
  session?: SessionUser | null;
  logoutFails?: boolean;
  mock?: boolean;
} = {}): Call[] {
  const calls: Call[] = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = init?.method ?? "GET";
    calls.push({ path: url.pathname, method });

    if (url.pathname === "/api/auth/session") {
      if (!session) return json({ error: "unauthenticated" }, 401);
      return json({ authenticated: true, user: session, expiresAt: "2027-01-01T00:00:00.000Z" });
    }
    if (url.pathname === "/api/health") {
      return json({ ok: true, mock, version: "0.2.0", commit: "abc1234" });
    }
    if (url.pathname === "/api/auth/logout" && method === "POST") {
      return logoutFails
        ? json({ error: "The session store is unavailable." }, 500)
        : json({ ok: true });
    }
    if (url.pathname === "/api/exclaves") return json([]);
    if (url.pathname === "/api/approvals") return json({ approvals: [], nextBefore: null });
    if (url.pathname === "/api/browser/sessions") return json({ sessions: [] });
    return json({ error: "not found" }, 404);
  }) as typeof fetch;

  return calls;
}

/** A complete approval-gated operation projection for the live-event tests. */
function operation(overrides: Partial<AdminOperationProjection> = {}): AdminOperationProjection {
  return {
    operationId: "op_0123456789abcdef0123456789abcdef0123456789abcdef",
    exclaveId: "ex_1",
    kind: "sudo.exec",
    status: "waiting_human",
    requiresApproval: true,
    summary: "sudo systemctl restart nginx",
    createdAt: "2026-12-12T09:59:00.000Z",
    updatedAt: "2026-12-12T09:59:00.000Z",
    expiresAt: "2026-12-12T10:04:00.000Z",
    ...overrides,
  };
}

/** Opens the stub socket and paints an empty fleet snapshot. */
function goLive(pendingApprovals: AdminOperationProjection[] = []): void {
  act(() => {
    lastSocket().fireOpen();
  });
  act(() => {
    lastSocket().fireMessage({
      type: "snapshot",
      stats: {},
      exclaves: [],
      sessions: [],
      pendingApprovals,
    });
  });
}

function fireOperation(
  type: "operation.created" | "operation.updated",
  op: AdminOperationProjection,
): void {
  act(() => {
    lastSocket().fireMessage({ type, operation: op });
  });
}

function text(): string {
  return document.body.textContent ?? "";
}

function bootScreen(): boolean {
  return document.querySelector(".boot") !== null;
}

function loginForm(): boolean {
  return document.querySelector(".login-form") !== null;
}

async function mount(): Promise<void> {
  render(<App />);
  await settle();
}

describe("App shell", () => {
  test("the boot screen covers the session probe, then the shell takes over", async () => {
    stubApi();
    installStubWebSocket();
    render(<App />);

    // Before the session answers there is no page yet, and the title is the
    // pre-auth default rather than a page the app has not rendered.
    expect(bootScreen()).toBe(true);
    expect(document.title).toBe("Sign in · Muzzle");

    await settle();

    expect(bootScreen()).toBe(false);
    expect(document.title).toBe("Exclaves · Muzzle");
    expect(text()).toContain("Issued exclaves");
  });

  test("an anonymous session lands on the pairing form", async () => {
    stubApi({ session: null });
    installStubWebSocket();
    await mount();

    expect(loginForm()).toBe(true);
    expect(document.title).toBe("Sign in · Muzzle");
    expect(text()).toContain("Sign in with a pairing code");
  });

  test("the shell shows the version /api/health reports, not a bundle constant", async () => {
    stubApi();
    installStubWebSocket();
    await mount();

    const footer = document.querySelector(".sidebar__version");
    expect(footer?.textContent).toContain("Muzzle v0.2.0");
  });

  test("the pre-auth page gets the version too: health is a public probe", async () => {
    const calls = stubApi({ session: null });
    installStubWebSocket();
    await mount();

    expect(calls.some((call) => call.path === "/api/health")).toBe(true);
    const footer = document.querySelector(".login__story-foot");
    expect(footer?.textContent).toContain("Muzzle · v0.2.0");
  });

  test("a failed health probe shows the brand without inventing a version", async () => {
    stubApi();
    installStubWebSocket();
    const stubbed = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).includes("/api/health")) {
        return json({ error: "unavailable" }, 503);
      }
      return stubbed(input, init);
    }) as typeof fetch;
    await mount();

    const footer = document.querySelector(".sidebar__version");
    expect(footer?.textContent).toContain("Muzzle");
    expect(footer?.textContent).not.toContain("v0.");
  });

  test("the URL picks the page, the title and the active nav item", async () => {
    stubApi();
    installStubWebSocket();
    window.history.replaceState(null, "", "/logs");
    await mount();

    expect(document.title).toBe("Logs · Muzzle");
    expect(text()).toContain("Unified chronological ledger");
    const active = document.querySelector(".nav-item.is-active");
    expect(active?.getAttribute("href")).toBe("/logs");
  });

  test("an unknown path falls back to the exclaves page", async () => {
    stubApi();
    installStubWebSocket();
    window.history.replaceState(null, "", "/nope");
    await mount();

    expect(document.title).toBe("Exclaves · Muzzle");
    expect(window.location.pathname).toBe("/exclaves");
  });

  test("the /browser deep link renders the browser page, title and nav item", async () => {
    stubApi();
    installStubWebSocket();
    window.history.replaceState(null, "", "/browser");
    await mount();

    expect(document.title).toBe("Browser · Muzzle");
    expect(text()).toContain("Live browser sessions");
    expect(text()).toContain("No active browser sessions");
    const active = document.querySelector(".nav-item.is-active");
    expect(active?.getAttribute("href")).toBe("/browser");
  });

  test("UNAUTHORIZED_EVENT drops the shell and moves the URL to /login", async () => {
    stubApi();
    installStubWebSocket();
    window.history.replaceState(null, "", "/secrets");
    await mount();
    expect(loginForm()).toBe(false);

    act(() => {
      window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    });
    await settle();

    expect(loginForm()).toBe(true);
    expect(window.location.pathname).toBe("/login");
    expect(document.title).toBe("Sign in · Muzzle");
  });

  test("signing out returns to the form and says the session ended", async () => {
    const calls = stubApi();
    installStubWebSocket();
    await mount();

    click("button[aria-label='Sign out']");
    await settle();

    expect(calls.some((call) => call.path === "/api/auth/logout" && call.method === "POST")).toBe(
      true,
    );
    expect(loginForm()).toBe(true);
    expect(text()).toContain("Signed out");
    expect(text()).toContain("Your gateway session has ended.");
  });

  test("a logout the gateway refused does not claim the session ended", async () => {
    stubApi({ logoutFails: true });
    installStubWebSocket();
    await mount();

    click("button[aria-label='Sign out']");
    await settle();

    expect(loginForm()).toBe(true);
    expect(text()).toContain("Sign out failed");
    expect(text()).toContain("The gateway did not confirm it.");
    expect(text()).not.toContain("Your gateway session has ended.");
  });

  test("the mock badge follows the health answer, not the build", async () => {
    stubApi({ mock: true });
    installStubWebSocket();
    await mount();

    expect(text()).toContain("Mock API");

    cleanup();
    stubApi({ mock: false });
    installStubWebSocket();
    await mount();
    expect(document.querySelector(".env-pill")).toBeNull();
  });

  test("bootstrap answers that land after unmount are cancelled, not applied", async () => {
    // Both probes stay in flight past the unmount; their late answers must be
    // swallowed by the shared cancelled flag instead of repainting a dead tree.
    const pending = new Map<string, (response: Response) => void>();
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = new URL(String(input), "http://localhost");
      return new Promise<Response>((resolve) => {
        pending.set(url.pathname, resolve);
      });
    }) as typeof fetch;

    render(<App />);
    expect(pending.has("/api/auth/session")).toBe(true);
    expect(pending.has("/api/health")).toBe(true);
    cleanup();

    pending.get("/api/auth/session")?.(
      json({ authenticated: true, user: USER, expiresAt: "2027-01-01T00:00:00.000Z" }),
    );
    pending.get("/api/health")?.(
      json({ ok: true, mock: false, version: "0.2.0", commit: "abc1234" }),
    );
    await settle();

    expect(document.body.textContent).toBe("");
  });
});

describe("App live approvals (PR 4)", () => {
  test("a new approval-gated operation toasts with a Review action on another page", async () => {
    stubApi();
    installStubWebSocket();
    await mount();
    goLive();

    fireOperation("operation.created", operation());
    await settle();

    const toast = document.querySelector(".toast--info");
    expect(toast?.textContent).toContain("Approval requested");
    expect(toast?.textContent).toContain("sudo systemctl restart nginx");
    const review = toast?.querySelector(".toast__action");
    expect(review?.textContent).toBe("Review");

    // The action navigates to the queue.
    act(() => {
      review?.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    await settle();
    expect(window.location.pathname).toBe("/approvals");
    expect(document.title).toBe("Approvals · Muzzle");
  });

  test("sync always operations never toast", async () => {
    stubApi();
    installStubWebSocket();
    await mount();
    goLive();

    fireOperation("operation.created", operation({ requiresApproval: false, status: "consumed" }));
    await settle();

    expect(document.querySelector(".toast")).toBeNull();
  });

  test("a created event already past waiting_human never toasts", async () => {
    stubApi();
    installStubWebSocket();
    await mount();
    goLive();

    // requiresApproval is true, but the operation is already decided: no
    // queue row, no badge, no toast (PR 4 review — shared isPendingApproval).
    fireOperation("operation.created", operation({ status: "ready" }));
    fireOperation("operation.created", operation({ status: "consumed" }));
    await settle();

    expect(document.querySelector(".toast")).toBeNull();
    expect(document.querySelector(".nav-item__badge")).toBeNull();
  });

  test("a re-delivered created event toasts only once per operation", async () => {
    stubApi();
    installStubWebSocket();
    await mount();
    goLive();

    fireOperation("operation.created", operation());
    fireOperation("operation.created", operation());
    await settle();

    expect(document.querySelectorAll(".toast")).toHaveLength(1);
  });

  test("a burst of approval requests caps the toast stack", async () => {
    stubApi();
    installStubWebSocket();
    await mount();
    goLive();

    for (let index = 0; index < 8; index += 1) {
      fireOperation(
        "operation.created",
        operation({
          operationId: `op_${String(index).padStart(48, "0")}`,
          summary: `request ${index}`,
        }),
      );
    }
    await settle();

    // The viewport keeps the newest few, never an unbounded stack.
    expect(document.querySelectorAll(".toast").length).toBeLessThanOrEqual(5);
    expect(document.querySelectorAll(".toast").length).toBeGreaterThan(0);
  });

  test("the approvals page itself stays quiet: no toast while on /approvals", async () => {
    stubApi();
    installStubWebSocket();
    window.history.replaceState(null, "", "/approvals");
    await mount();
    goLive();

    fireOperation("operation.created", operation());
    await settle();

    expect(document.querySelector(".toast")).toBeNull();
    expect(document.title).toBe("Approvals · Muzzle");
  });

  test("the sidebar badge follows the pending queue live", async () => {
    stubApi();
    installStubWebSocket();
    await mount();
    goLive([operation()]);
    await settle();

    const badge = () => document.querySelector(".nav-item__badge");
    expect(badge()?.textContent).toBe("1");
    expect(badge()?.closest("a")?.getAttribute("href")).toBe("/approvals");

    // A second pending operation joins; a decide removes the first.
    fireOperation(
      "operation.created",
      operation({ operationId: "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }),
    );
    await settle();
    expect(badge()?.textContent).toBe("2");

    fireOperation("operation.updated", operation({ status: "ready", decisionActor: "Ops" }));
    await settle();
    expect(badge()?.textContent).toBe("1");

    fireOperation(
      "operation.updated",
      operation({
        operationId: "op_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        status: "denied",
      }),
    );
    await settle();
    expect(badge()).toBeNull();
  });
});

describe("App mobile drawer", () => {
  test("the trigger exposes aria-expanded/aria-controls and the sidebar carries the id", async () => {
    stubApi();
    await mount();
    const trigger = document.querySelector(".topbar__menu");
    expect(trigger?.getAttribute("aria-expanded")).toBe("false");
    expect(trigger?.getAttribute("aria-controls")).toBe("app-sidebar");
    expect(document.getElementById("app-sidebar")).not.toBeNull();
  });

  test("opening moves focus into the drawer and makes the background inert", async () => {
    stubApi();
    await mount();
    click(".topbar__menu");
    const sidebar = document.getElementById("app-sidebar");
    expect(sidebar?.classList.contains("is-open")).toBe(true);
    expect(document.querySelector(".topbar__menu")?.getAttribute("aria-expanded")).toBe("true");
    expect(document.querySelector(".app-main")?.hasAttribute("inert")).toBe(true);
    const active = document.activeElement;
    expect(active !== null && sidebar?.contains(active)).toBe(true);
  });

  test("Escape closes the drawer, releases inert and restores focus to the trigger", async () => {
    stubApi();
    await mount();
    click(".topbar__menu");
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }),
      );
    });
    expect(document.getElementById("app-sidebar")?.classList.contains("is-open")).toBe(false);
    expect(document.querySelector(".app-main")?.hasAttribute("inert")).toBe(false);
    expect(document.activeElement).toBe(document.querySelector(".topbar__menu"));
  });

  test("Escape dispatched directly on window closes the drawer and restores focus too", async () => {
    // The consolidated listener sits on window, so a keydown targeted at
    // window itself (not bubbled from document) must take the same path.
    stubApi();
    await mount();
    click(".topbar__menu");
    act(() => {
      window.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }),
      );
    });
    expect(document.getElementById("app-sidebar")?.classList.contains("is-open")).toBe(false);
    expect(document.querySelector(".app-main")?.hasAttribute("inert")).toBe(false);
    expect(document.activeElement).toBe(document.querySelector(".topbar__menu"));
  });

  test("Tab wraps within the drawer while it is open", async () => {
    stubApi();
    await mount();
    click(".topbar__menu");
    const sidebar = document.getElementById("app-sidebar");
    if (!sidebar) throw new Error("no sidebar");
    const focusables = Array.from(
      sidebar.querySelectorAll<HTMLElement>("a[href], button:not(:disabled)"),
    );
    const last = focusables[focusables.length - 1];
    if (!last) throw new Error("no focusables");
    act(() => last.focus());
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent("keydown", { key: "Tab", bubbles: true, cancelable: true }),
      );
    });
    // DOM order puts the scrim first, so Tab from the last control wraps to it.
    expect(document.activeElement).toBe(document.querySelector(".sidebar-scrim"));
  });

  test("Tab from the scrim backwards wraps to the last drawer control", async () => {
    stubApi();
    await mount();
    click(".topbar__menu");
    const scrim = document.querySelector<HTMLElement>(".sidebar-scrim");
    if (!scrim) throw new Error("no scrim");
    act(() => scrim.focus());
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent("keydown", {
          key: "Tab",
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    const sidebar = document.getElementById("app-sidebar");
    const focusables = Array.from(
      sidebar?.querySelectorAll<HTMLElement>("a[href], button:not(:disabled)") ?? [],
    );
    expect(document.activeElement).toBe(focusables[focusables.length - 1] ?? null);
  });
});
