import { afterEach, describe, expect, test } from "bun:test";
import { settle } from "../../test/fixtures";
import { cleanup, click, render, submitFormAsync, type } from "../../test/render";
import { BOUND_FIELD_ABSENT, BOUND_FIELD_PRESENT, type SecretRecord } from "../shared/types";
import { SecretsPage } from "./SecretsPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

interface Call {
  url: string;
  method: string;
  body: Record<string, unknown> | null;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

/**
 * REST stub for the two endpoints the page talks to. PATCHed rows are merged
 * back into the list, so a policy save is visible the way it is on a real
 * server.
 */
function stubSecrets(initial: SecretRecord[]): { calls: Call[] } {
  const calls: Call[] = [];
  let rows = initial;

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    calls.push({
      url,
      method,
      body: init?.body === undefined ? null : (JSON.parse(String(init.body)) as Call["body"]),
    });

    if (url === "/api/secrets" && method === "GET") return json(rows);

    if (method === "PATCH" && url.startsWith("/api/secrets/")) {
      const id = decodeURIComponent(url.slice("/api/secrets/".length));
      const patch = calls[calls.length - 1]?.body ?? {};
      const updated = { ...(rows.find((row) => row.id === id) as SecretRecord), ...patch };
      rows = rows.map((row) => (row.id === id ? updated : row));
      return json(updated);
    }

    return json({ error: "not found" }, 404);
  }) as typeof fetch;

  return { calls };
}

/** Past `hours` hours, so relative ages in the table are deterministic. */
function hoursAgo(hours: number): string {
  return new Date(Date.now() - hours * 3_600_000).toISOString();
}

function localSecret(overrides: Partial<SecretRecord> = {}): SecretRecord {
  return {
    id: "sec_local",
    key: "media_api_key",
    type: "login",
    maskedFields: {
      username: "alice@example.com",
      password: "sk-proj-••••••••",
      uris: [{ uri: "https://media.example.com", match: "host" }],
    },
    modes: { plain: false, inject: true, browser: true },
    allowedDomains: [],
    allowedBins: ["curl"],
    note: "http://media.example.com:8096",
    updatedAt: "2026-11-28T09:00:00.000Z",
    origin: "local",
    source: null,
    externalRef: null,
    freshness: { mode: "local" },
    ...overrides,
  };
}

/** A bound secret: presence only, the value itself never reaches the browser. */
function boundSecret(overrides: Partial<SecretRecord> = {}): SecretRecord {
  return {
    id: "sec_ext",
    key: "ext_home_vault_api_key",
    type: "text",
    maskedFields: { type: "text", value: BOUND_FIELD_PRESENT },
    modes: { plain: false, inject: true, browser: false },
    allowedDomains: ["api.example.com"],
    allowedBins: [],
    note: "",
    updatedAt: "2026-11-28T09:00:00.000Z",
    origin: "external",
    source: "home-vault",
    externalRef: "bw-item-1",
    freshness: { mode: "cache", syncedAt: hoursAgo(2) },
    sourceEnabled: true,
    decryptable: true,
    externalDeletedAt: null,
    ...overrides,
  };
}

/** Mounts the page; `stubSecrets` must already answer `GET /api/secrets`. */
async function renderPage(): Promise<{ container: HTMLElement }> {
  const { container } = render(<SecretsPage notify={() => {}} />);
  await settle();
  return { container };
}

function rowTexts(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll("tbody tr")).map((row) => row.textContent ?? "");
}

describe("SecretsPage local secrets", () => {
  test("a local row keeps the masked subtitle and claims no source", async () => {
    stubSecrets([localSecret()]);
    const { container } = await renderPage();

    const text = rowTexts(container).join(" ");
    expect(text).toContain("media_api_key");
    // The mask, not a value; and no provenance line for a local secret.
    expect(text).toContain("••••••••");
    expect(text).not.toContain("managed by");
  });

  test("editing a local secret still sends type and data", async () => {
    const stub = stubSecrets([localSecret()]);
    await renderPage();

    click('button[aria-label="Edit media_api_key"]');
    type("#secret-field-password", "sk-proj-new-value");
    await submitFormAsync(document.body);

    const patch = stub.calls.find((call) => call.method === "PATCH");
    expect(patch).toBeDefined();
    expect(patch?.body?.type).toBe("login");
    const data = patch?.body?.data as Record<string, unknown> | undefined;
    expect(data?.password).toBe("sk-proj-new-value");
  });
});

describe("SecretsPage identity icons", () => {
  test("every row is a key; the bound tile carries the provenance mark", async () => {
    stubSecrets([localSecret(), boundSecret()]);
    const { container } = await renderPage();

    const rows = Array.from(container.querySelectorAll("tbody tr"));
    const localIcon = rows[0]?.querySelector<HTMLElement>(".secret-cell__icon");
    const boundIcon = rows[1]?.querySelector<HTMLElement>(".secret-cell__icon");

    // The shape says "secret" on every row; only the tile class differs.
    for (const icon of [localIcon, boundIcon]) {
      expect(icon?.querySelector("rect")).toBeNull();
      expect(icon?.querySelector("svg")).not.toBeNull();
    }
    expect(localIcon?.classList.contains("secret-cell__icon--bound")).toBe(false);
    expect(boundIcon?.classList.contains("secret-cell__icon--bound")).toBe(true);
    expect(localIcon?.getAttribute("title")).toBe("Stored locally in the vault");
    expect(boundIcon?.getAttribute("title")).toBe("Synced from the home-vault source");
  });

  test("a bound secret without a source name still says where it lives", async () => {
    stubSecrets([boundSecret({ source: null })]);
    const { container } = await renderPage();

    const icon = container.querySelector<HTMLElement>(".secret-cell__icon");
    expect(icon?.getAttribute("title")).toBe("Synced from an external source");
    expect(icon?.classList.contains("secret-cell__icon--bound")).toBe(true);
  });
});

describe("SecretsPage bound secrets", () => {
  test("the row names the owning source and the age of the served copy", async () => {
    stubSecrets([boundSecret()]);
    const { container } = await renderPage();

    const text = rowTexts(container).join(" ");
    expect(text).toContain("managed by home-vault");
    expect(text).toContain("synced 2h ago");
    // Presence markers are not content and must never be rendered as one.
    expect(text).not.toContain(BOUND_FIELD_PRESENT);
    expect(text).not.toContain(BOUND_FIELD_ABSENT);
  });

  test("a trashed upstream item and a disabled source are both badged", async () => {
    const row = boundSecret({
      sourceEnabled: false,
      externalDeletedAt: "2026-11-27T08:00:00.000Z",
    });
    stubSecrets([row]);
    const { container } = await renderPage();

    const pills = Array.from(container.querySelectorAll(".secret-cell .status-pill")).map(
      (pill) => pill.textContent ?? "",
    );
    expect(pills).toContain("Deleted upstream");
    expect(pills).toContain("Source disabled");
  });

  test("a healthy bound row carries no badge", async () => {
    stubSecrets([boundSecret()]);
    const { container } = await renderPage();

    expect(container.querySelectorAll(".secret-cell .status-pill").length).toBe(0);
  });

  test("a pending imported row is badged with the reason in the tooltip", async () => {
    stubSecrets([
      boundSecret({
        pending: true,
        pendingReason: "unknown_type",
        providerItemType: "ssh-key",
      }),
    ]);
    const { container } = await renderPage();

    const pill = container.querySelector(".secret-cell .status-pill--warn");
    expect(pill?.textContent).toContain("Pending");
    expect(pill?.getAttribute("title")).toContain("ssh-key");
    expect(pill?.getAttribute("title")).toContain("cannot map");
  });

  test("an undecryptable or empty imported item explains itself in the tooltip", async () => {
    stubSecrets([
      boundSecret({
        id: "sec_a",
        key: "ext_locked",
        pending: true,
        pendingReason: "not_decryptable",
      }),
      boundSecret({ id: "sec_b", key: "ext_empty", pending: true, pendingReason: "empty_fields" }),
    ]);
    const { container } = await renderPage();

    const titles = Array.from(container.querySelectorAll(".secret-cell .status-pill--warn")).map(
      (pill) => pill.getAttribute("title") ?? "",
    );
    expect(titles).toHaveLength(2);
    expect(titles[0]).toContain("cannot be decrypted");
    expect(titles[1]).toContain("no readable fields");
  });

  test("a missing upstream item is badged, and the trash badge wins over it", async () => {
    stubSecrets([
      boundSecret({
        id: "sec_a",
        key: "ext_gone",
        missing: true,
        missingSince: "2026-11-29T10:00:00.000Z",
      }),
      boundSecret({
        id: "sec_b",
        key: "ext_trashed",
        missing: true,
        missingSince: "2026-11-29T10:00:00.000Z",
        externalDeletedAt: "2026-11-29T09:00:00.000Z",
      }),
    ]);
    const { container } = await renderPage();

    const rowA = Array.from(container.querySelectorAll("tbody tr")).find((row) =>
      (row.textContent ?? "").includes("ext_gone"),
    );
    const pillsA = Array.from(rowA?.querySelectorAll(".status-pill") ?? []).map(
      (pill) => pill.textContent ?? "",
    );
    expect(pillsA).toEqual(["Missing upstream"]);
    expect(rowA?.querySelector(".status-pill--err")?.getAttribute("title")).toContain(
      "2026-11-29T10:00:00.000Z",
    );

    const rowB = Array.from(container.querySelectorAll("tbody tr")).find((row) =>
      (row.textContent ?? "").includes("ext_trashed"),
    );
    const pillsB = Array.from(rowB?.querySelectorAll(".status-pill") ?? []).map(
      (pill) => pill.textContent ?? "",
    );
    // The stronger fact answers: the item is trashed, not merely unreported.
    expect(pillsB).toEqual(["Deleted upstream"]);
  });

  test("a pending or missing badge clears on the next read", async () => {
    stubSecrets([boundSecret({ pending: true, pendingReason: "empty_fields" })]);
    const first = await renderPage();
    expect(first.container.querySelector(".secret-cell .status-pill--warn")).not.toBeNull();

    stubSecrets([boundSecret({ missing: true, missingSince: "2026-11-29T10:00:00.000Z" })]);
    cleanup();
    const second = await renderPage();
    expect(second.container.querySelector(".secret-cell .status-pill--err")).not.toBeNull();

    // The flags are facts from the wire, not sticky UI state: a fresh list
    // without them paints a clean row.
    stubSecrets([boundSecret()]);
    cleanup();
    const third = await renderPage();
    expect(third.container.querySelectorAll(".secret-cell .status-pill").length).toBe(0);
  });

  test("deleting a live imported secret warns about the re-import", async () => {
    stubSecrets([boundSecret()]);
    await renderPage();

    click('button[aria-label="Delete ext_home_vault_api_key"]');
    await settle();

    // The confirm dialog is portaled to the body, so read it from there.
    const text = document.body.textContent ?? "";
    expect(text).toContain("still exists upstream");
    expect(text).toContain("re-imports it with the source's default access modes");
  });

  test("deleting a missing imported secret explains the policy removal", async () => {
    stubSecrets([boundSecret({ missing: true, missingSince: "2026-11-29T10:00:00.000Z" })]);
    await renderPage();

    click('button[aria-label="Delete ext_home_vault_api_key"]');
    await settle();

    const text = document.body.textContent ?? "";
    expect(text).toContain("saved policy row");
    expect(text).toContain("nothing re-imports it");
  });

  test("editing a bound secret is read-only and saves policy only", async () => {
    const stub = stubSecrets([boundSecret()]);
    await renderPage();

    click('button[aria-label="Edit ext_home_vault_api_key"]');

    // Opens the dedicated BoundSecretDialog: no payload inputs or type select,
    // and presence markers never leak into the read-only preview.
    expect(document.querySelector(".dialog--external")).not.toBeNull();
    expect(document.querySelector("#bound-secret-dialog-title")?.textContent).toBe(
      "Edit bound secret",
    );
    expect(document.querySelector("#secret-field-value")).toBeNull();
    expect(document.querySelector("#secret-type")).toBeNull();
    expect(document.querySelector(".bound-preview")?.textContent ?? "").not.toContain(
      BOUND_FIELD_PRESENT,
    );

    type("#secret-note", "rotated by ops");
    await submitFormAsync(document.body);

    const patch = stub.calls.find((call) => call.method === "PATCH");
    expect(patch).toBeDefined();
    // The server ignores these on a bound row; the body must not claim them.
    expect(patch?.body).not.toHaveProperty("type");
    expect(patch?.body).not.toHaveProperty("data");
    expect(patch?.body?.note).toBe("rotated by ops");
    expect(patch?.body?.modes).toEqual({ plain: false, inject: true, browser: false });
  });

  test("editing a local secret opens LocalSecretDialog", async () => {
    stubSecrets([localSecret()]);
    await renderPage();

    click('button[aria-label="Edit media_api_key"]');

    expect(document.querySelector(".dialog--external")).toBeNull();
    expect(document.querySelector("#local-secret-dialog-title")?.textContent).toBe("Edit secret");
    expect(document.querySelector("#secret-field-username")).not.toBeNull();
  });
});

describe("SecretsPage access modes", () => {
  test("the legend and the form describe a mode with the same words", async () => {
    stubSecrets([localSecret()]);
    const { container } = await renderPage();

    const legend = Array.from(container.querySelectorAll(".mode-legend__item > span")).map(
      (item) => item.textContent ?? "",
    );

    click(".page-head__actions button");
    await settle();

    const picker = Array.from(
      document.querySelectorAll(".field--modes .mode-picker__copy > span"),
    ).map((item) => item.textContent ?? "");

    // One list feeds both surfaces: a mode cannot be "returned to the agent"
    // on the page and "handed to the agent" in the form. The approval toggle
    // lives outside the modes fieldset and is not a mode.
    expect(legend.length).toBe(3);
    expect(picker).toEqual(legend);
  });

  test("editing a gated secret opens the dialog with the toggle already pressed", async () => {
    // The dialog mounts fresh per opening and initializes from the record on
    // its first render — no post-mount sync frame (PR 4 CI fix).
    stubSecrets([localSecret({ requireApproval: true })]);
    await renderPage();

    click('button[aria-label="Edit media_api_key"]');
    await settle();

    const toggle = document.querySelector("#secret-require-approval");
    expect(toggle?.getAttribute("aria-pressed")).toBe("true");
  });

  test("the form offers the require-approval toggle outside the mode list", async () => {
    stubSecrets([localSecret()]);
    await renderPage();

    click(".page-head__actions button");
    await settle();

    const toggle = Array.from(document.querySelectorAll(".mode-picker__option")).find(
      (option) => option.textContent?.includes("Require approval") ?? false,
    );
    expect(toggle).toBeDefined();
    expect(toggle?.getAttribute("aria-pressed")).toBe("false");
  });
});

describe("SecretsPage malformed rows", () => {
  test("a row the table cannot render is dropped, the rest survive", async () => {
    stubSecrets([localSecret(), { id: "sec_broken" } as unknown as SecretRecord]);
    const { container } = await renderPage();

    expect(rowTexts(container)).toHaveLength(1);
    expect(container.textContent).toContain("media_api_key");
    // A half-typed row is not a reason to claim the vault is empty.
    expect(container.textContent).not.toContain("No secrets in the vault");
  });

  test("a list where nothing survives is an error, not an empty vault", async () => {
    stubSecrets([{ id: "sec_broken" } as unknown as SecretRecord]);
    const { container } = await renderPage();

    expect(container.textContent).toContain("The secret list came back malformed.");
    expect(container.textContent).not.toContain("No secrets in the vault");
  });
});
