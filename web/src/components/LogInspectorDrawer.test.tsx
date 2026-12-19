import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { json, opLogEntry, settle, sudoRequest } from "../../test/fixtures";
import { cleanup, interact, render } from "../../test/render";
import { COPY_FEEDBACK_MS } from "../shared/limits";
import type { OpLogEntry, SudoRequestRecord } from "../shared/types";
import { normalizeOpLog, normalizeSudoRequest, type UnifiedLogItem } from "../shared/unified-logs";
import { LogInspectorDrawer } from "./LogInspectorDrawer";

const realFetch = globalThis.fetch;
const realClipboard = Object.getOwnPropertyDescriptor(navigator, "clipboard");

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
  if (realClipboard) {
    Object.defineProperty(navigator, "clipboard", realClipboard);
  } else {
    delete (navigator as unknown as Record<string, unknown>).clipboard;
  }
  document.body.style.overflow = "";
});

function opEntry(overrides: Partial<OpLogEntry> = {}): OpLogEntry {
  return opLogEntry({
    id: 42,
    method: "secrets.inject",
    params: '{"key":"worker_pass","command":"curl"}',
    ...overrides,
  });
}

function sudoItem(record: SudoRequestRecord = sudoRequest()): UnifiedLogItem {
  return normalizeSudoRequest(record, "laptop");
}

function opItem(entry: OpLogEntry = opEntry()): UnifiedLogItem {
  return normalizeOpLog(entry);
}

interface DrawerCalls {
  close: number;
  filtered: string[];
}

function renderDrawer(
  item: UnifiedLogItem | null,
  options: { docked?: boolean; open?: boolean } = {},
): DrawerCalls {
  const calls: DrawerCalls = { close: 0, filtered: [] };
  render(
    <LogInspectorDrawer
      item={item}
      open={options.open ?? true}
      docked={options.docked ?? false}
      exclaveName="laptop"
      onClose={() => {
        calls.close += 1;
      }}
      onFilterExclave={(id) => {
        calls.filtered.push(id);
      }}
    />,
  );
  return calls;
}

function drawer(): HTMLElement {
  const element = document.querySelector<HTMLElement>(".log-inspector");
  if (!element) throw new Error("no drawer rendered");
  return element;
}

/** Stubs the sudo detail read; returns the calls made. `hold` gates the answer. */
function stubDetail(
  record: SudoRequestRecord | null,
  options: { failure?: boolean; hold?: boolean } = {},
): { calls: URL[]; release: () => void } {
  const calls: URL[] = [];
  let release: () => void = () => {};
  let gate: Promise<void> | null = null;
  if (options.hold) {
    gate = new Promise<void>((resolve) => {
      release = () => {
        gate = null;
        resolve();
      };
    });
  }
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input), "http://localhost");
    calls.push(url);
    if (gate) await gate;
    if (options.failure) return json({ error: "The sudo store is unavailable." }, 500);
    return json({ requests: record ? [record] : [], nextBefore: null });
  }) as typeof fetch;
  return {
    calls,
    release: () => {
      const run = release;
      release = () => {};
      run();
    },
  };
}

function stubClipboard(behavior: "resolve" | "reject" | "throw" | "missing"): string[] {
  const written: string[] = [];
  if (behavior === "missing") {
    Object.defineProperty(navigator, "clipboard", { configurable: true, value: undefined });
    return written;
  }
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    value: {
      writeText: (text: string) => {
        if (behavior === "throw") throw new Error("denied");
        written.push(text);
        return behavior === "reject" ? Promise.reject(new Error("denied")) : Promise.resolve();
      },
    },
  });
  return written;
}

describe("LogInspectorDrawer — shell", () => {
  test("renders nothing when closed or without an item", () => {
    renderDrawer(sudoItem(), { open: false });
    expect(document.querySelector(".log-inspector")).toBeNull();
    renderDrawer(null);
    expect(document.querySelector(".log-inspector")).toBeNull();
  });

  test("overlay mode is a modal dialog with a backdrop", async () => {
    stubDetail(sudoRequest());
    renderDrawer(sudoItem(), { docked: false });
    await settle();
    const element = drawer();
    expect(element.getAttribute("role")).toBe("dialog");
    expect(element.getAttribute("aria-modal")).toBe("true");
    expect(document.querySelector(".inspector-overlay__backdrop")).not.toBeNull();
  });

  test("docked mode is a complementary region beside the feed", async () => {
    stubDetail(sudoRequest());
    renderDrawer(sudoItem(), { docked: true });
    await settle();
    const element = drawer();
    // <aside> carries the complementary role implicitly — no redundant attribute.
    expect(element.tagName).toBe("ASIDE");
    expect(element.getAttribute("role")).toBeNull();
    expect(element.getAttribute("aria-modal")).toBeNull();
    expect(document.querySelector(".inspector-overlay")).toBeNull();
  });

  test("the close button and the backdrop both close", async () => {
    stubDetail(sudoRequest());
    const calls = renderDrawer(sudoItem());
    await settle();
    interact(() => {
      document.querySelector<HTMLButtonElement>(".inspector__top button")?.click();
    });
    expect(calls.close).toBe(1);

    interact(() => {
      document.querySelector<HTMLButtonElement>(".inspector-overlay__backdrop")?.click();
    });
    expect(calls.close).toBe(2);
  });

  test("Filter to this exclave reports the item's exclave", async () => {
    stubDetail(sudoRequest());
    const calls = renderDrawer(sudoItem());
    await settle();
    const button = Array.from(document.querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Filter to this exclave"),
    );
    interact(() => button?.click());
    expect(calls.filtered).toEqual(["ex_1"]);
  });

  test("the overlay hides the background, locks scroll and traps focus", async () => {
    stubDetail(sudoRequest());
    renderDrawer(sudoItem());
    await settle();

    // Every body child except the overlay portal is hidden from AT.
    const background = Array.from(document.body.children).find(
      (child) => !child.querySelector(".log-inspector"),
    );
    expect(background?.getAttribute("aria-hidden")).toBe("true");
    expect(document.body.style.overflow).toBe("hidden");

    // Focus starts inside; Tab from the last control wraps to the first.
    const element = drawer();
    expect(element.contains(document.activeElement)).toBe(true);
    const focusable = Array.from(
      element.querySelectorAll<HTMLElement>(
        'a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])',
      ),
    );
    const first = focusable[0];
    const last = focusable.at(-1);
    if (!first || !last) throw new Error("no focusable controls");
    interact(() => last.focus());
    interact(() => {
      last.dispatchEvent(new KeyboardEvent("keydown", { key: "Tab", bubbles: true }));
    });
    expect(document.activeElement).toBe(first);
  });

  test("closing the overlay restores the background and the scroll", async () => {
    stubDetail(sudoRequest());
    const calls = renderDrawer(sudoItem());
    await settle();
    interact(() => {
      document.querySelector<HTMLButtonElement>(".inspector__top button")?.click();
    });
    expect(calls.close).toBe(1);
    // The parent controls `open`; unmount to run the cleanup.
    cleanup();
    const background = Array.from(document.body.children).find((child) => child.tagName === "DIV");
    expect(background?.getAttribute("aria-hidden") ?? null).toBeNull();
    expect(document.body.style.overflow).not.toBe("hidden");
  });
});

describe("LogInspectorDrawer — sudo content", () => {
  test("shows the list row immediately and the full argv once the detail lands", async () => {
    const detail = stubDetail(sudoRequest(), { hold: true });
    renderDrawer(sudoItem());

    // While the detail is in flight: the bounded preview, honestly labelled.
    expect(drawer().textContent).toContain("restart nginx");
    expect(drawer().textContent).toContain("loading full argv");

    detail.release();
    await settle();
    expect(detail.calls.some((url) => url.searchParams.get("requestId") === "sreq_01")).toBe(true);
    const args = Array.from(drawer().querySelectorAll("code")).map((el) => el.textContent);
    expect(args).toEqual(["restart", "nginx"]);
  });

  test("no detail fetch happens when the row carries no args", async () => {
    const detail = stubDetail(sudoRequest({ argsCount: 0, argsPreview: "", args: [] }));
    renderDrawer(sudoItem(sudoRequest({ argsCount: 0, argsPreview: "", args: [] })));
    await settle();
    expect(detail.calls).toHaveLength(0);
    expect(drawer().textContent).toContain("None");
  });

  test("the lifecycle stepper states only what the row carries", async () => {
    stubDetail(sudoRequest());
    renderDrawer(sudoItem());
    await settle();

    const text = drawer().textContent ?? "";
    expect(text).toContain("Requested");
    expect(text).toContain("Decision: approved");
    expect(text).toContain("Reported");
  });

  test("the Decision subline tells the grant truth per status", async () => {
    // A reported approved row keeps grantExpiresAt in real data: the grant was
    // consumed by the run, not still counting down.
    stubDetail(sudoRequest());
    renderDrawer(sudoItem());
    await settle();
    let steps = drawer().querySelectorAll(".lifecycle__step");
    expect(steps[1]?.textContent).toContain("grant consumed");
    expect(steps[1]?.textContent).not.toContain("grant exp.");
    cleanup();

    // An unspent approved grant counts down to its expiry.
    const unspent = sudoRequest({
      exitCode: null,
      signal: null,
      reportedAt: null,
      durationMs: null,
      stdoutBytes: null,
      stderrBytes: null,
      outputSha256: null,
      grantExpiresAt: new Date(Date.now() + 42_000).toISOString(),
    });
    stubDetail(unspent);
    renderDrawer(sudoItem(unspent));
    await settle();
    steps = drawer().querySelectorAll(".lifecycle__step");
    expect(steps[1]?.textContent).toMatch(/grant exp\. in \d+s/);
    cleanup();

    // Denied never issued a grant; revoked and expired had one.
    for (const [status, wording] of [
      ["denied", "no grant issued"],
      ["revoked", "grant revoked"],
      ["expired", "grant expired"],
    ] as const) {
      const row = sudoRequest({
        status,
        exitCode: null,
        signal: null,
        reportedAt: null,
        durationMs: null,
        stdoutBytes: null,
        stderrBytes: null,
        outputSha256: null,
        jti: null,
        grantExpiresAt: null,
      });
      stubDetail(row);
      renderDrawer(sudoItem(row));
      await settle();
      steps = drawer().querySelectorAll(".lifecycle__step");
      expect(steps[1]?.textContent).toContain(wording);
      cleanup();
    }

    // Pending claims nothing about a grant.
    const pending = sudoRequest({
      status: "pending",
      exitCode: null,
      signal: null,
      reportedAt: null,
      durationMs: null,
      stdoutBytes: null,
      stderrBytes: null,
      outputSha256: null,
      jti: null,
      grantExpiresAt: null,
    });
    stubDetail(pending);
    renderDrawer(sudoItem(pending));
    await settle();
    steps = drawer().querySelectorAll(".lifecycle__step");
    expect(steps[1]?.textContent).toContain("Decision pending");
    expect(steps[1]?.textContent).not.toContain("grant");
  });

  test("a pending request shows no decision and no report", async () => {
    const pending = sudoRequest({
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
    });
    stubDetail(pending);
    renderDrawer(sudoItem(pending));
    await settle();

    const text = drawer().textContent ?? "";
    expect(text).toContain("Decision pending");
    expect(text).toContain("Not reported");
    expect(text).toContain("awaiting report");
    expect(text).toContain("pending");
  });

  test("a denied request reads red, not amber-waiting", async () => {
    const denied = sudoRequest({
      status: "denied",
      exitCode: null,
      signal: null,
      durationMs: null,
      stdoutBytes: null,
      stderrBytes: null,
      reportedAt: null,
      outputSha256: null,
      jti: null,
      grantExpiresAt: null,
    });
    stubDetail(denied);
    renderDrawer(sudoItem(denied));
    await settle();

    const steps = drawer().querySelectorAll(".lifecycle__step");
    expect(steps[1]?.classList.contains("lifecycle__step--err")).toBe(true);
    // Terminal and unreported: neutral, not an amber wait.
    expect(steps[2]?.classList.contains("lifecycle__step--muted")).toBe(true);
    expect(drawer().textContent).toContain("denied");
  });

  test("a reported row without exit code or signal reads muted, never pulsing", async () => {
    const reported = sudoRequest({
      exitCode: null,
      signal: null,
      reportedAt: "2026-12-12T09:59:01.200Z",
      outputSha256: null,
    });
    stubDetail(reported);
    renderDrawer(sudoItem(reported));
    await settle();

    const pill = drawer().querySelector(".inspector__head .status-pill");
    expect(pill?.textContent).toContain("reported");
    expect(pill?.classList.contains("status-pill--offline")).toBe(true);
    expect(pill?.classList.contains("status-pill--pulse")).toBe(false);
  });

  test("an unspent grant pulses and counts down to its expiry", async () => {
    const unspent = sudoRequest({
      exitCode: null,
      signal: null,
      durationMs: null,
      stdoutBytes: null,
      stderrBytes: null,
      reportedAt: null,
      outputSha256: null,
      grantExpiresAt: new Date(Date.now() + 42_000).toISOString(),
    });
    stubDetail(unspent);
    renderDrawer(sudoItem(unspent));
    await settle();

    const pill = drawer().querySelector(".inspector__head .status-pill");
    expect(pill?.classList.contains("status-pill--pulse")).toBe(true);
    expect(drawer().textContent).toMatch(/in \d+s/);
    expect(drawer().textContent).not.toContain("just now");
  });

  test("a detail failure is stated with a retry that recovers", async () => {
    const detail = stubDetail(null, { failure: true });
    renderDrawer(sudoItem());
    await settle();
    // The ApiError message wins over the fallback.
    expect(drawer().textContent).toContain("The sudo store is unavailable.");

    // Retry re-fetches; a success replaces the error and shows the argv.
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = new URL(String(input), "http://localhost");
      detail.calls.push(url);
      return json({ requests: [sudoRequest()], nextBefore: null });
    }) as typeof fetch;
    const retry = Array.from(drawer().querySelectorAll("button")).find((el) =>
      el.textContent?.includes("Retry"),
    );
    expect(retry).toBeDefined();
    await act(async () => {
      retry?.click();
    });
    await settle();
    expect(drawer().textContent).not.toContain("The sudo store is unavailable.");
    const args = Array.from(drawer().querySelectorAll("code")).map((el) => el.textContent);
    expect(args).toEqual(["restart", "nginx"]);
  });

  test("a malformed detail is stated, not hidden", async () => {
    stubDetail(null);
    renderDrawer(sudoItem());
    await settle();
    expect(drawer().textContent).toContain("came back malformed");
  });

  test("a new selection never shows the previous request's record", async () => {
    const first = sudoRequest({ id: "sreq_01", command: "systemctl" });
    const second = sudoRequest({
      id: "sreq_02",
      command: "apt-get",
      args: ["update"],
      argsCount: 1,
      argsPreview: "update",
    });
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = new URL(String(input), "http://localhost");
      const id = url.searchParams.get("requestId");
      return json({ requests: [id === "sreq_02" ? second : first], nextBefore: null });
    }) as typeof fetch;

    renderDrawer(sudoItem(first));
    await settle();
    expect(drawer().textContent).toContain("systemctl");
    expect(Array.from(drawer().querySelectorAll("code")).map((el) => el.textContent)).toEqual([
      "restart",
      "nginx",
    ]);

    // Re-render with a different item: before the new fetch lands, the
    // previous record's argv must not leak through — only the new list row.
    cleanup();
    renderDrawer(sudoItem(second));
    expect(drawer().textContent).toContain("apt-get");
    expect(drawer().querySelectorAll("code")).toHaveLength(0);
    await settle();
    const args = Array.from(drawer().querySelectorAll("code")).map((el) => el.textContent);
    expect(args).toEqual(["update"]);
  });

  test("integrity hashes carry copy buttons", async () => {
    stubDetail(sudoRequest());
    renderDrawer(sudoItem());
    await settle();

    const labels = Array.from(document.querySelectorAll(".copy-button")).map((el) =>
      el.getAttribute("aria-label"),
    );
    expect(labels).toContain("Copy request ID");
    expect(labels).toContain("Copy binary SHA-256");
    expect(labels).toContain("Copy output SHA-256");
    expect(labels).toContain("Copy grant JTI");
  });

  test("the outcome block says command output is never stored", async () => {
    stubDetail(sudoRequest());
    renderDrawer(sudoItem());
    await settle();
    expect(drawer().textContent).toContain("never stored by the gateway");
  });
});

describe("LogInspectorDrawer — op content", () => {
  test("shows the request meta and pretty-printed params", () => {
    renderDrawer(opItem());
    const text = drawer().textContent ?? "";
    expect(text).toContain("secrets.inject");
    expect(text).toContain("#42");
    expect(text).toContain("worker_pass");
    expect(drawer().querySelector(".inspector__params")?.textContent).toContain(
      '"key": "worker_pass"',
    );
  });

  test("a clipped payload keeps the raw text and the truncation callout", () => {
    renderDrawer(
      opItem(
        opEntry({
          params: '{"key":"very_long_key_that_runs_on',
          paramsTruncated: true,
        }),
      ),
    );
    const text = drawer().textContent ?? "";
    expect(text).toContain("raw stored text");
    expect(text).toContain("The gateway cut this payload to 4 KiB");
    expect(drawer().querySelector(".inspector__params")?.textContent).toContain(
      "very_long_key_that_runs_on",
    );
  });

  test("an op without params says so", () => {
    renderDrawer(opItem(opEntry({ params: null })));
    expect(drawer().textContent).toContain("No params were stored for this op.");
  });

  test("an err op shows its error code", () => {
    renderDrawer(opItem(opEntry({ status: "err", errorCode: "mode_forbidden" })));
    expect(drawer().textContent).toContain("mode_forbidden");
  });
});

describe("LogInspectorDrawer — copy feedback", () => {
  test("a successful copy swaps the label to Copied and announces it", async () => {
    const written = stubClipboard("resolve");
    renderDrawer(opItem());

    const button = document.querySelector<HTMLButtonElement>('[aria-label="Copy params"]');
    expect(button?.textContent).toBe("Copy");
    await act(async () => {
      button?.click();
    });

    expect(written).toEqual(['{"key":"worker_pass","command":"curl"}']);
    expect(button?.textContent).toContain("Copied");
    expect(button?.getAttribute("aria-label")).toBe("Copied params");
    expect(button?.querySelector("[aria-live='polite']")).not.toBeNull();

    // The feedback retires after COPY_FEEDBACK_MS.
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, COPY_FEEDBACK_MS + 100));
    });
    expect(button?.textContent).toBe("Copy");
  });

  test("a rejected, throwing or missing clipboard says Copy failed, never Copied", async () => {
    for (const behavior of ["reject", "throw", "missing"] as const) {
      stubClipboard(behavior);
      renderDrawer(opItem());
      const button = document.querySelector<HTMLButtonElement>('[aria-label="Copy params"]');
      await act(async () => {
        button?.click();
      });
      // The failure is visible and announced, and the name never claims success.
      expect(button?.textContent).toBe("Copy failed");
      expect(button?.getAttribute("aria-label")).toBe("Copy params");
      expect(button?.querySelector("[aria-live='polite']")?.textContent).toBe("Copy failed");
      cleanup();
    }
  });

  test("the feedback resets when the value changes", async () => {
    stubClipboard("resolve");
    renderDrawer(opItem());
    const button = document.querySelector<HTMLButtonElement>('[aria-label="Copy params"]');
    await act(async () => {
      button?.click();
    });
    expect(button?.textContent).toContain("Copied");

    // A new item (new params value) retires the stale feedback.
    cleanup();
    renderDrawer(opItem(opEntry({ params: '{"key":"other"}' })));
    const fresh = document.querySelector<HTMLButtonElement>('[aria-label="Copy params"]');
    expect(fresh?.textContent).toBe("Copy");
  });
});
