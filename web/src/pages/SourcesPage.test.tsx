import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, render } from "../../test/render";
import type { SourceKindDescriptor, SourceSummary } from "../shared/types";
import { SourcesPage } from "./SourcesPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

/**
 * Mirrors the real `describeSourceKinds()` payload: direct masterPassword,
 * clientId/clientSecret as a `together` pair, no env-var credential field.
 */
const KIND: SourceKindDescriptor = {
  kind: "vaultwarden",
  requiresBaseUrl: true,
  config: {
    fields: [
      {
        name: "email",
        type: "email",
        required: true,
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
      { name: "clientId", type: "string", required: false, label: "API client ID" },
      { name: "clientSecret", type: "secret", required: false, label: "API client secret" },
      { name: "timeoutMs", type: "int", required: false, label: "Timeout (ms)" },
      { name: "outputCapBytes", type: "int", required: false, label: "Response cap (bytes)" },
    ],
    together: [["clientId", "clientSecret"]],
    atLeastOneOf: [],
  },
};

function stubSources(
  rows: SourceSummary[] | null,
  failure?: { status: number; body: unknown },
  kindsFailure?: { status: number; body: unknown },
) {
  const calls: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    // The console renders its create form from the server's descriptors.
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
    lastError: null,
    credentialRef: "VW_MASTER_PW",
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

async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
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
  await act(async () => {
    addButton?.dispatchEvent(new MouseEvent("click", { bubbles: true }));
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

describe("SourcesPage", () => {
  test("lists a source with its health, sync age and credential variable", async () => {
    const calls = stubSources([source()]);
    const { container } = await renderPage();

    expect(calls[0]).toBe("/api/sources");
    const row = container.querySelector("tbody tr");
    const text = row?.textContent ?? "";
    expect(text).toContain("home-vault");
    expect(text).toContain("vaultwarden");
    expect(text).toContain("3h ago");
    // The credential column is an env variable name, never its value.
    expect(row?.querySelector(".token-badge")?.textContent).toBe("VW_MASTER_PW");
    // Two plain reads: the list, plus the descriptors that drive the form.
    expect(calls).toEqual(["/api/sources", "/api/sources/kinds"]);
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
    // Never synced is stated, not left as a blank cell.
    expect(row?.textContent).toContain("never");
  });

  test("the last error is shown verbatim so the operator can act on it", async () => {
    stubSources([source({ lastError: "upstream_auth: BW_SESSION is not set" })]);
    const { container } = await renderPage();

    const cell = container.querySelector("tbody tr td:nth-child(7) span");
    expect(cell?.textContent).toBe("upstream_auth: BW_SESSION is not set");
    expect(cell?.getAttribute("title")).toBe("upstream_auth: BW_SESSION is not set");
  });

  test("an empty list offers the create action", async () => {
    stubSources([]);
    const { container } = await renderPage();

    const empty = container.querySelector(".empty-state");
    expect(empty?.textContent).toContain("No sources configured");
    expect(container.querySelector(".page-head__actions button")?.textContent).toContain(
      "Add source",
    );
    expect(container.querySelector(".empty-state__action")?.textContent).toContain("Add source");
  });

  test("the create dialog renders the fields the server describes", async () => {
    stubSources([]);
    const { container } = await renderPage();

    await openAddDialog(container);

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog?.getAttribute("aria-modal")).toBe("true");
    const labels = Array.from(document.body.querySelectorAll(".field__label")).map(
      (label) => label.textContent ?? "",
    );
    expect(labels).toEqual([
      "Name",
      "Kind",
      "Server URL",
      "Account email *",
      "Master password *",
      "API client ID",
      "API client secret",
      "Timeout (ms)",
      "Response cap (bytes)",
    ]);
    // The hint the server sent is the input's placeholder, not web-side copy.
    const hintInput = Array.from(document.body.querySelectorAll(".field input")).find(
      (input) =>
        (input as HTMLInputElement).placeholder === "Master password used to unlock the vault.",
    );
    expect(hintInput).toBeDefined();
    expect(container.querySelector(".panel__padded form")).toBeNull();
  });

  test("a 404 on /api/sources/kinds is reported inside the dialog", async () => {
    const calls = stubSources([], undefined, { status: 404, body: { error: "Not found." } });
    const { container } = await renderPage();

    await openAddDialog(container);

    const dialog = document.body.querySelector('[role="dialog"]');
    expect(dialog).not.toBeNull();
    const error = dialog?.querySelector('.form-error[role="alert"]');
    expect(error?.textContent).toContain("404");
    expect(error?.textContent).toContain("/api/sources/kinds");
    // No inline panel and no create request: the 404 is a dead end, not a
    // silently empty form that still posts.
    expect(container.querySelector(".panel__padded form")).toBeNull();
    expect(calls.filter((url) => url === "/api/sources")).toHaveLength(1);
  });

  test("a partial kind descriptor without relations is rejected", async () => {
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/sources/kinds")) {
        return json({
          kinds: [{ kind: "vaultwarden", requiresBaseUrl: true, config: { fields: [] } }],
        });
      }
      return json({ sources: [] });
    }) as typeof fetch;
    const { container } = await renderPage();

    await openAddDialog(container);

    expect(document.body.querySelector('[role="dialog"] .form-error')?.textContent).toContain(
      "no source kinds",
    );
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
    // The panel above already says what is wrong; it must not also claim
    // that no sources are configured.
    expect(container.querySelector(".empty-state")).toBeNull();
  });

  test("a malformed list is reported instead of shown as empty", async () => {
    stubSources([{ id: 1 } as unknown as SourceSummary]);
    const { container } = await renderPage();

    expect(container.querySelector(".inline-error")?.textContent).toContain("malformed");
  });
});
