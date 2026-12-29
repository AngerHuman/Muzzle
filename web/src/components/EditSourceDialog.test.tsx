import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { json } from "../../test/fixtures";
import { cleanup, render, submitFormAsync, type } from "../../test/render";
import type { SourceSummary } from "../shared/types";
import { EditSourceDialog } from "./EditSourceDialog";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

interface Call {
  url: string;
  method: string;
  body?: unknown;
}

function stubFetch(response: { status?: number; body?: unknown } = {}): Call[] {
  const calls: Call[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method ?? "GET",
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    return json(response.body ?? source(), response.status ?? 200);
  }) as typeof fetch;
  return calls;
}

function source(overrides: Partial<SourceSummary> = {}): SourceSummary {
  return {
    id: "src_1",
    name: "home-vault",
    kind: "vaultwarden",
    baseUrl: "https://vault.example.com/",
    enabled: true,
    decryptable: true,
    freshness: { mode: "op", syncedAt: null },
    refreshTtlMs: null,
    maxConcurrent: 4,
    defaultModes: { plain: false, inject: true, browser: false },
    lastError: null,
    credentialRef: null,
    config: { email: "ops@example.com", hasMasterPassword: true },
    status: "ready",
    createdAt: "2026-11-29T00:00:00.000Z",
    updatedAt: "2026-11-29T00:00:00.000Z",
    ...overrides,
  };
}

function renderDialog(
  options: { source?: SourceSummary; onClose?: () => void; onSaved?: () => void } = {},
) {
  return render(
    <EditSourceDialog
      open
      source={options.source ?? source()}
      onClose={options.onClose ?? (() => {})}
      onSaved={options.onSaved ?? (() => {})}
    />,
  );
}

function modeButton(label: string): HTMLButtonElement {
  const button = Array.from(
    document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
  ).find((entry) => entry.textContent?.includes(label));
  if (!button) throw new Error(`no mode button "${label}"`);
  return button;
}

async function clickMode(label: string): Promise<void> {
  await act(async () => {
    modeButton(label).dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

describe("EditSourceDialog", () => {
  test("starts from the row's current name and patches only that name", async () => {
    const calls = stubFetch();
    let saved = 0;
    const { container } = renderDialog({ onSaved: () => (saved += 1) });

    expect(document.querySelector<HTMLInputElement>("#source-rename")?.value).toBe("home-vault");

    type("#source-rename", "home-vault-2");
    await submitFormAsync(container);

    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({
      url: "/api/sources/src_1",
      method: "PATCH",
      body: { name: "home-vault-2" },
    });
    expect(saved).toBe(1);
  });

  test("a name the server would refuse is caught before the request", async () => {
    const calls = stubFetch();
    const { container } = renderDialog();

    type("#source-rename", "Not_Valid");
    await submitFormAsync(container);

    expect(calls).toHaveLength(0);
    expect(document.querySelector(".form-error")?.textContent).toContain("lowercase letters");
  });

  test("a taken name is reported with the server's own wording", async () => {
    stubFetch({ status: 409, body: { error: 'A source named "taken" already exists.' } });
    let saved = 0;
    const { container } = renderDialog({ onSaved: () => (saved += 1) });

    type("#source-rename", "taken");
    await submitFormAsync(container);

    expect(document.querySelector(".form-error")?.textContent).toContain(
      'A source named "taken" already exists.',
    );
    expect(saved).toBe(0);
  });

  test("submitting the unchanged name just closes, with no request", async () => {
    const calls = stubFetch();
    let closed = 0;
    const { container } = renderDialog({ onClose: () => (closed += 1) });

    await submitFormAsync(container);

    expect(calls).toHaveLength(0);
    expect(closed).toBe(1);
  });

  test("default modes alone can be patched, without touching the name", async () => {
    const calls = stubFetch();
    const { container } = renderDialog();

    // Toggle `plain` on; the name stays as it is.
    const plain = Array.from(
      document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
    ).find((button) => button.textContent?.includes("Plain"));
    await act(async () => {
      plain?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await submitFormAsync(container);

    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({
      url: "/api/sources/src_1",
      method: "PATCH",
      body: { defaultModes: { plain: true, inject: true, browser: false } },
    });
  });

  test("name and default modes are patched together when both changed", async () => {
    const calls = stubFetch();
    const { container } = renderDialog();

    type("#source-rename", "home-vault-2");
    const browser = Array.from(
      document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
    ).find((button) => button.textContent?.includes("Browser"));
    await act(async () => {
      browser?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await submitFormAsync(container);

    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({
      url: "/api/sources/src_1",
      method: "PATCH",
      body: {
        name: "home-vault-2",
        defaultModes: { plain: false, inject: true, browser: true },
      },
    });
  });

  test("a row with the browser default mode opens with Browser pressed", async () => {
    const calls = stubFetch();
    let closed = 0;
    const { container } = renderDialog({
      source: source({ defaultModes: { plain: false, inject: true, browser: true } }),
      onClose: () => (closed += 1),
    });

    // The dialog initializes from the row's stored flags, browser included.
    expect(modeButton("Plain").getAttribute("aria-pressed")).toBe("false");
    expect(modeButton("Inject").getAttribute("aria-pressed")).toBe("true");
    expect(modeButton("Browser").getAttribute("aria-pressed")).toBe("true");

    // Nothing changed: submitting closes without a PATCH.
    await submitFormAsync(container);
    expect(calls).toHaveLength(0);
    expect(closed).toBe(1);
  });

  test("turning the browser default mode off rides in the patch", async () => {
    const calls = stubFetch();
    const { container } = renderDialog({
      source: source({ defaultModes: { plain: false, inject: true, browser: true } }),
    });

    await clickMode("Browser");
    expect(modeButton("Browser").getAttribute("aria-pressed")).toBe("false");
    await submitFormAsync(container);

    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({
      url: "/api/sources/src_1",
      method: "PATCH",
      body: { defaultModes: { plain: false, inject: true, browser: false } },
    });
  });

  test("enabling plain access shows the danger callout", async () => {
    stubFetch();
    renderDialog();

    expect(document.querySelector(".callout")).toBeNull();

    const plain = Array.from(
      document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
    ).find((button) => button.textContent?.includes("Plain"));
    await act(async () => {
      plain?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(document.querySelector(".callout")?.textContent).toContain("Plain access is dangerous");
  });

  test("an unchanged name with unchanged modes closes with no request", async () => {
    const calls = stubFetch();
    let closed = 0;
    const { container } = renderDialog({ onClose: () => (closed += 1) });

    // Toggle a mode twice: back to the stored state, so nothing changed.
    const plain = Array.from(
      document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
    ).find((button) => button.textContent?.includes("Plain"));
    await act(async () => {
      plain?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await act(async () => {
      plain?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await submitFormAsync(container);

    expect(calls).toHaveLength(0);
    expect(closed).toBe(1);
  });

  test("toggling each mode flips aria-pressed and rides in the patch payload", async () => {
    const calls = stubFetch();
    const { container } = renderDialog();

    // The row's stored modes: plain off, inject on, browser off.
    expect(modeButton("Plain").getAttribute("aria-pressed")).toBe("false");
    expect(modeButton("Inject").getAttribute("aria-pressed")).toBe("true");
    expect(modeButton("Browser").getAttribute("aria-pressed")).toBe("false");

    await clickMode("Plain");
    await clickMode("Inject");
    await clickMode("Browser");

    expect(modeButton("Plain").getAttribute("aria-pressed")).toBe("true");
    expect(modeButton("Inject").getAttribute("aria-pressed")).toBe("false");
    expect(modeButton("Browser").getAttribute("aria-pressed")).toBe("true");

    await submitFormAsync(container);

    expect(calls).toHaveLength(1);
    expect(calls[0]).toEqual({
      url: "/api/sources/src_1",
      method: "PATCH",
      body: { defaultModes: { plain: true, inject: false, browser: true } },
    });
  });

  test("toggling a mode clears a shown validation error", async () => {
    stubFetch();
    const { container } = renderDialog();

    type("#source-rename", "Not_Valid");
    await submitFormAsync(container);
    expect(document.querySelector(".form-error")?.textContent).toContain("lowercase letters");

    await clickMode("Browser");
    expect(document.querySelector(".form-error")?.textContent ?? "").toBe("");
  });

  test("the plain warning callout hides again when plain is toggled off", async () => {
    stubFetch();
    renderDialog();

    await clickMode("Plain");
    expect(document.querySelector(".callout")?.textContent).toContain("Plain access is dangerous");

    await clickMode("Plain");
    expect(document.querySelector(".callout")).toBeNull();
  });

  test("renders the edit-flow hint text under the picker", () => {
    stubFetch();
    renderDialog();
    expect(document.querySelector(".field--modes .field__hint")?.textContent).toContain(
      "Applied to newly imported items only. Existing secrets keep their current modes.",
    );
  });
});
