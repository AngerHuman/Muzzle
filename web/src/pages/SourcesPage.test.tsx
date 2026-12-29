import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { json, settle } from "../../test/fixtures";
import { cleanup, render, submitFormAsync, type } from "../../test/render";
import type { SourceKindDescriptor, SourceSummary } from "../shared/types";
import { SourcesPage } from "./SourcesPage";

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

/** Copied from server/src/features/sources/drivers/vaultwarden-config.ts. */
const KIND: SourceKindDescriptor = {
  kind: "vaultwarden",
  requiresBaseUrl: true,
  config: {
    fields: [
      {
        name: "email",
        type: "email",
        required: true,
        maxLength: 255,
        label: "Account email",
        hint: "The email of the Bitwarden/Vaultwarden account that owns the vault.",
      },
      {
        name: "masterPassword",
        type: "secret",
        required: true,
        label: "Master password",
        hint: "Master password used to unlock the vault.",
      },
      {
        name: "clientId",
        type: "string",
        required: false,
        label: "API client ID",
        hint: "Optional personal API client_id (for accounts with 2FA).",
      },
      {
        name: "clientSecret",
        type: "secret",
        required: false,
        label: "API client secret",
        hint: "Optional personal API client_secret matching clientId.",
      },
      {
        name: "timeoutMs",
        type: "int",
        required: false,
        min: 100,
        max: 120_000,
        label: "Timeout (ms)",
      },
      {
        name: "outputCapBytes",
        type: "int",
        required: false,
        min: 1_024,
        max: 16_777_216,
        label: "Response cap (bytes)",
      },
    ],
    together: [["clientId", "clientSecret"]],
    atLeastOneOf: [],
  },
};

function stubSources(
  rows: SourceSummary[] | null,
  failure?: { status: number; body: unknown },
  kindsFailure?: { status: number; body: unknown },
): Call[] {
  const calls: Call[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({
      url,
      method,
      body: init?.body ? JSON.parse(String(init.body)) : undefined,
    });
    if (url.endsWith("/api/sources/kinds")) {
      return kindsFailure ? json(kindsFailure.body, kindsFailure.status) : json({ kinds: [KIND] });
    }
    if (failure) return json(failure.body, failure.status);
    return json({ sources: rows ?? [] });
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
    freshness: { mode: "op", syncedAt: new Date(Date.now() - 3 * 3_600_000).toISOString() },
    refreshTtlMs: null,
    maxConcurrent: 4,
    defaultModes: { plain: false, inject: true, browser: false },
    lastError: null,
    // The current vaultwarden driver declares no credential field, so the
    // server emits null. A legacy row is covered by a separate test.
    credentialRef: null,
    config: {
      email: "ops@example.com",
      hasMasterPassword: true,
      timeoutMs: 15_000,
      outputCapBytes: 4_194_304,
    },
    status: "ready",
    createdAt: "2026-11-29T00:00:00.000Z",
    updatedAt: "2026-11-29T00:00:00.000Z",
    ...overrides,
  };
}

async function renderPage(): Promise<{ container: HTMLElement }> {
  const { container } = render(<SourcesPage />);
  await settle();
  return { container };
}

async function openAddDialog(container: HTMLElement): Promise<void> {
  const addButton = Array.from(container.querySelectorAll(".page-head__actions button")).find(
    (button) => button.textContent?.includes("Add source"),
  );
  if (!addButton) throw new Error("no Add source button");
  await act(async () => {
    addButton.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

describe("SourcesPage", () => {
  test("lists a source with its health and sync age", async () => {
    const calls = stubSources([source()]);
    const { container } = await renderPage();

    // The descriptors for the create form are not needed to paint the table,
    // so a plain visit asks for the list only.
    expect(calls.map((call) => call.url)).toEqual(["/api/sources"]);
    const row = container.querySelector("tbody tr");
    const text = row?.textContent ?? "";
    expect(text).toContain("home-vault");
    expect(text).toContain("vaultwarden");
    expect(text).toContain("3h ago");
    // Current vaultwarden rows have no credential reference.
    expect(row?.querySelector(".token-badge")).toBeNull();
  });

  test("the create form's descriptors are read when it opens, not before", async () => {
    const calls = stubSources([source()]);
    const { container } = await renderPage();

    expect(calls.map((call) => call.url)).not.toContain("/api/sources/kinds");

    await openAddDialog(container);
    expect(calls.map((call) => call.url)).toContain("/api/sources/kinds");
    expect(document.body.textContent).toContain("home-vault");
    expect(container.querySelector(".panel")).not.toBeNull();
  });

  test("a legacy row still shows its environment-variable credential name", async () => {
    stubSources([source({ credentialRef: "LEGACY_CRED" })]);
    const { container } = await renderPage();

    expect(container.querySelector(".token-badge")?.textContent).toBe("LEGACY_CRED");
  });

  test("a source that cannot be read and one disabled are both visible", async () => {
    stubSources([
      source({
        id: "src_2",
        name: "shared",
        enabled: false,
        decryptable: false,
        status: "disabled",
        freshness: { mode: "op", syncedAt: null },
      }),
    ]);
    const { container } = await renderPage();

    const row = container.querySelector("tbody tr");
    const states = Array.from(row?.querySelectorAll(".mode-state") ?? []).map(
      (state) => state.textContent ?? "",
    );
    expect(states.length).toBe(2);
    expect(states[0]).toContain("Enabled");
    expect(states[0]).toContain("Off");
    expect(states[1]).toContain("Decryptable");
    expect(states[1]).toContain("Off");
    expect(row?.textContent).toContain("never");
  });

  test("the last error is shown verbatim so the operator can act on it", async () => {
    stubSources([source({ lastError: "upstream_auth: BW_SESSION is not set" })]);
    const { container } = await renderPage();

    const cell = container.querySelector("tbody tr td:nth-child(7) span");
    expect(cell?.textContent).toBe("upstream_auth: BW_SESSION is not set");
    expect(cell?.getAttribute("title")).toBe("upstream_auth: BW_SESSION is not set");
  });

  test("an empty list offers a working create action", async () => {
    stubSources([]);
    const { container } = await renderPage();

    const empty = container.querySelector(".empty-state");
    expect(empty?.textContent).toContain("No sources configured");
    const action = container.querySelector(".empty-state__action button");
    expect(action?.textContent).toContain("Add source");
    await act(async () => {
      action?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull();
  });

  test("the create dialog renders the fields the server describes", async () => {
    stubSources([]);
    const { container } = await renderPage();

    await openAddDialog(container);

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog?.getAttribute("aria-modal")).toBe("true");
    const labels = Array.from(dialog?.querySelectorAll(".field__label") ?? []).map(
      (label) => label.textContent ?? "",
    );
    expect(labels).toEqual([
      "Name *",
      "Kind",
      "Server URL *",
      "Account email *",
      "Master password *",
      "API client ID",
      "API client secret",
      "Timeout (ms)",
      "Response cap (bytes)",
      "Default access modes",
    ]);
    // Server hints are rendered as visible text, not only placeholders.
    expect(dialog?.querySelector(".field__hint")?.textContent).toContain("1–32 lowercase letters");
    expect(dialog?.textContent).toContain("Master password used to unlock the vault.");
    const secret = dialog?.querySelector("#source-config-masterPassword") as HTMLInputElement;
    expect(secret?.type).toBe("password");
    expect(secret?.getAttribute("autocomplete")).toBe("new-password");
    const timeout = dialog?.querySelector("#source-config-timeoutMs") as HTMLInputElement;
    expect(timeout?.min).toBe("100");
    expect(timeout?.max).toBe("120000");
    expect(container.querySelector(".panel__padded form")).toBeNull();
  });

  test("a 404 on /api/sources/kinds is reported inside the dialog", async () => {
    const calls = stubSources([source()], undefined, {
      status: 404,
      body: { error: "Not found." },
    });
    const { container } = await renderPage();

    await openAddDialog(container);

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog).not.toBeNull();
    const error = dialog?.querySelector('.form-error[role="alert"]');
    expect(error?.textContent).toContain("404");
    expect(error?.textContent).toContain("/api/sources/kinds");
    expect(dialog?.getAttribute("aria-describedby")).toBe("add-source-dialog-title-error");
    expect(dialog?.querySelector('button[type="submit"]')).toBeNull();
    expect(container.querySelector(".panel__padded form")).toBeNull();
    // The list is still usable while kinds fail.
    expect(container.querySelector("tbody tr")?.textContent).toContain("home-vault");

    // Even a programmatic submit must not post: the 404 is a dead end.
    await submitFormAsync(document.body);
    expect(calls.filter((call) => call.method === "POST")).toEqual([]);
  });

  test("a gateway older than the console explains the missing sources API", async () => {
    const notFound = { status: 404, body: { error: "Not found." } };
    stubSources(null, notFound, notFound);
    const { container } = await renderPage();

    expect(container.querySelector(".inline-error")?.textContent).toContain(
      "does not expose the sources API",
    );
    await openAddDialog(container);
    expect(document.body.querySelector(".form-error")?.textContent).toContain("404");
  });

  test("a non-404 kinds failure surfaces the server message", async () => {
    stubSources([], undefined, { status: 500, body: { error: "gateway exploded" } });
    const { container } = await renderPage();

    await openAddDialog(container);
    expect(document.body.querySelector(".form-error")?.textContent).toContain("gateway exploded");
  });

  test("Retry recovers the dialog when kinds become available", async () => {
    let kindsAttempt = 0;
    const calls: Call[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = init?.method ?? "GET";
      calls.push({ url, method, body: init?.body ? JSON.parse(String(init.body)) : undefined });
      if (url.endsWith("/api/sources/kinds")) {
        kindsAttempt += 1;
        return kindsAttempt === 1 ? json({ error: "Not found." }, 404) : json({ kinds: [KIND] });
      }
      return json({ sources: [] });
    }) as typeof fetch;
    const { container } = await renderPage();

    await openAddDialog(container);
    expect(document.body.querySelector(".form-error")).not.toBeNull();

    const retry = document.body.querySelector('[role="dialog"] .dialog__actions button');
    await act(async () => {
      retry?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(calls.filter((call) => call.url.endsWith("/api/sources/kinds"))).toHaveLength(2);
    expect(document.body.querySelector('[role="dialog"] .form-error')).toBeNull();
    expect(document.body.querySelector("#source-kind")).not.toBeNull();
  });

  test("malformed kinds are named as malformed while valid ones survive", async () => {
    const broken = { kind: "broken", requiresBaseUrl: true, config: { fields: [null] } };
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/sources/kinds")) return json({ kinds: [broken] });
      return json({ sources: [] });
    }) as typeof fetch;
    const { container } = await renderPage();
    await openAddDialog(container);
    expect(document.body.querySelector(".form-error")?.textContent).toContain("malformed");

    cleanup();
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/sources/kinds")) return json({ kinds: [broken, KIND] });
      return json({ sources: [] });
    }) as typeof fetch;
    const second = await renderPage();
    await openAddDialog(second.container);
    const options = Array.from(document.body.querySelectorAll("#source-kind option")).map(
      (option) => option.textContent,
    );
    expect(options).toEqual(["vaultwarden"]);
    expect(document.body.querySelector(".form-error")).toBeNull();
  });

  test("Escape closes the create dialog", async () => {
    stubSources([]);
    const { container } = await renderPage();

    await openAddDialog(container);
    expect(document.body.querySelector('[role="dialog"]')).not.toBeNull();

    await act(async () => {
      window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(document.body.querySelector('[role="dialog"]')).toBeNull();
  });

  test("a refused read is an error, not an empty table", async () => {
    stubSources(null, { status: 403, body: { error: "admin role required" } });
    const { container } = await renderPage();

    const error = container.querySelector(".inline-error");
    expect(error?.textContent).toContain("admin role required");
    expect(container.querySelector(".empty-state")).toBeNull();
  });

  test("a malformed list is reported instead of shown as empty", async () => {
    stubSources([{ id: 1 } as unknown as SourceSummary]);
    const { container } = await renderPage();

    expect(container.querySelector(".inline-error")?.textContent).toContain("malformed");
  });

  test("a row is edited from its action, then the list is read again", async () => {
    const calls = stubSources([source()]);
    const { container } = await renderPage();

    const edit = container.querySelector<HTMLButtonElement>('button[aria-label="Edit home-vault"]');
    expect(edit).not.toBeNull();
    await act(async () => {
      edit?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    // The dialog opens on the row it was invoked from.
    expect(document.querySelector<HTMLInputElement>("#source-rename")?.value).toBe("home-vault");

    type("#source-rename", "home-vault-2");
    await submitFormAsync(container);

    const patch = calls.find((call) => call.method === "PATCH");
    expect(patch?.url).toBe("/api/sources/src_1");
    expect(patch?.body).toEqual({ name: "home-vault-2" });
    // Closing and re-reading keeps the table on the server's truth rather than
    // on the name the operator typed.
    expect(document.querySelector('[role="dialog"]')).toBeNull();
    expect(calls.filter((call) => call.url === "/api/sources")).toHaveLength(2);
  });

  test("editing stays available on a disabled row, syncing does not", async () => {
    stubSources([source({ enabled: false, decryptable: false, status: "disabled" })]);
    const { container } = await renderPage();

    const edit = container.querySelector<HTMLButtonElement>('button[aria-label="Edit home-vault"]');
    expect(edit).not.toBeNull();
    expect(edit?.hasAttribute("disabled")).toBe(false);

    const sync = container.querySelector<HTMLButtonElement>('button[aria-label="Sync home-vault"]');
    expect(sync).not.toBeNull();
    expect(sync?.hasAttribute("disabled")).toBe(true);
  });

  test("the manual bind flow is gone; the table shows default modes instead", async () => {
    stubSources([source()]);
    const { container } = await renderPage();

    const buttons = Array.from(container.querySelectorAll("tbody button")).map(
      (button) => button.textContent ?? "",
    );
    expect(buttons).not.toContain("Bind");

    // The default-modes column shows the source's active modes.
    const header = Array.from(container.querySelectorAll("thead th")).map(
      (cell) => cell.textContent ?? "",
    );
    expect(header).toContain("Default modes");
    const chips = Array.from(container.querySelectorAll("tbody tr .scope-chip")).map(
      (chip) => chip.textContent,
    );
    expect(chips).toEqual(["inject"]);
  });

  test("a row with no default modes renders none instead of an empty cell", async () => {
    stubSources([source({ defaultModes: { plain: false, inject: false, browser: false } })]);
    const { container } = await renderPage();

    const cell = container.querySelector("tbody tr td:nth-child(9)");
    expect(cell?.textContent).toContain("none");
  });

  test("a source with the browser default mode shows the browser chip", async () => {
    stubSources([
      source({ defaultModes: { plain: false, inject: false, browser: true } }),
      source({
        id: "src_2",
        name: "shared",
        defaultModes: { plain: false, inject: true, browser: true },
      }),
    ]);
    const { container } = await renderPage();

    const rows = Array.from(container.querySelectorAll("tbody tr"));
    const chipsOf = (row: Element | undefined) =>
      Array.from(row?.querySelectorAll(".scope-chip") ?? []).map((chip) => chip.textContent);
    // Lowercase mode keys, same chip convention as the other modes.
    expect(chipsOf(rows[0])).toEqual(["browser"]);
    expect(chipsOf(rows[1])).toEqual(["inject", "browser"]);
  });

  test("Sync reconciles the source and reads the list again", async () => {
    const calls = stubSources([source()]);
    const { container } = await renderPage();

    const sync = container.querySelector<HTMLButtonElement>('button[aria-label="Sync home-vault"]');
    expect(sync).not.toBeNull();
    await act(async () => {
      sync?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    const syncCall = calls.find((call) => call.method === "POST" && call.url.endsWith("/sync"));
    expect(syncCall?.url).toBe("/api/sources/src_1/sync");
    // The row is re-read after the reconcile, so imported items show up.
    expect(calls.filter((call) => call.url === "/api/sources")).toHaveLength(2);
  });
});
