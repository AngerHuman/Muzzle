import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, click, render, type } from "../../test/render";
import { type SecretRecord } from "../shared/types";
import { SecretsPage } from "./SecretsPage";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

function stubSecrets(rows: SecretRecord[]): void {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input) === "/api/secrets" && (init?.method ?? "GET") === "GET") return json(rows);
    return json({ error: "not found" }, 404);
  }) as typeof fetch;
}

function secret(overrides: Partial<SecretRecord> = {}): SecretRecord {
  return {
    id: "sec_local",
    key: "media_api_key",
    type: "text",
    maskedFields: { value: "sk-••••" },
    modes: { plain: false, inject: true, rest: true },
    allowedDomains: [],
    allowedBins: [],
    note: "",
    updatedAt: "2026-11-28T09:00:00.000Z",
    origin: "local",
    source: null,
    externalRef: null,
    freshness: { mode: "local" },
    ...overrides,
  };
}

const ROWS: SecretRecord[] = [
  secret({ id: "s1", key: "media_api_key", note: "http://media.example.com:8096" }),
  secret({
    id: "s2",
    key: "openai_key",
    modes: { plain: true, inject: false, rest: false },
    allowedDomains: ["api.openai.com"],
  }),
  secret({
    id: "s3",
    key: "curl_token",
    modes: { plain: false, inject: false, rest: true },
    allowedBins: ["curl"],
  }),
];

async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

async function renderPage(): Promise<HTMLElement> {
  const { container } = render(<SecretsPage notify={() => {}} />);
  await settle();
  return container;
}

function rowKeys(container: HTMLElement): string[] {
  return Array.from(container.querySelectorAll<HTMLElement>(".secret-cell__key")).map(
    (cell) => cell.childNodes[0]?.textContent ?? "",
  );
}

function chip(container: HTMLElement, label: string): HTMLButtonElement {
  const button = Array.from(container.querySelectorAll<HTMLButtonElement>(".filter-chip")).find(
    (el) => el.textContent?.startsWith(label),
  );
  if (!button) throw new Error(`no chip "${label}"`);
  return button;
}

function pressChip(container: HTMLElement, label: string): void {
  const button = chip(container, label);
  act(() => button.click());
}

function search(container: HTMLElement, value: string): void {
  const input = container.querySelector<HTMLInputElement>(".search__input");
  if (!input) throw new Error("no search input");
  type(".search__input", value);
}

describe("SecretsPage filters", () => {
  test("the search reads keys, notes, domains and binaries", async () => {
    stubSecrets(ROWS);
    const container = await renderPage();
    expect(rowKeys(container)).toEqual(["media_api_key", "openai_key", "curl_token"]);

    // A note, not the key.
    search(container, "media.example.com");
    expect(rowKeys(container)).toEqual(["media_api_key"]);

    search(container, "openai.com");
    expect(rowKeys(container)).toEqual(["openai_key"]);

    search(container, "curl");
    expect(rowKeys(container)).toEqual(["curl_token"]);
  });

  test("a search that matches nothing says so and offers a way back", async () => {
    stubSecrets(ROWS);
    const container = await renderPage();

    search(container, "no such secret");
    expect(rowKeys(container)).toEqual([]);
    expect(container.textContent).toContain("No secrets match");

    click(".empty-state__action button");
    await settle();
    expect(rowKeys(container)).toHaveLength(3);
  });

  test("the mode chips show the count per mode and narrow the table", async () => {
    stubSecrets(ROWS);
    const container = await renderPage();

    expect(chip(container, "Plain").textContent).toContain("1");
    expect(chip(container, "Inject").textContent).toContain("1");
    expect(chip(container, "REST").textContent).toContain("2");

    pressChip(container, "REST");
    expect(rowKeys(container)).toEqual(["media_api_key", "curl_token"]);
    expect(chip(container, "REST").getAttribute("aria-pressed")).toBe("true");

    pressChip(container, "Plain");
    expect(rowKeys(container)).toEqual(["openai_key"]);

    pressChip(container, "All");
    expect(rowKeys(container)).toHaveLength(3);
  });

  test("search and a chip narrow together, and clear filters resets both", async () => {
    stubSecrets(ROWS);
    const container = await renderPage();

    pressChip(container, "REST");
    search(container, "curl");
    expect(rowKeys(container)).toEqual(["curl_token"]);

    // Same needle, one mode away: the intersection is empty.
    pressChip(container, "Plain");
    expect(rowKeys(container)).toEqual([]);

    click(".empty-state__action button");
    await settle();
    expect(rowKeys(container)).toHaveLength(3);
    const input = container.querySelector<HTMLInputElement>(".search__input");
    expect(input?.value).toBe("");
    expect(chip(container, "All").getAttribute("aria-pressed")).toBe("true");
  });

  test("the clear button appears only with a query and empties it", async () => {
    stubSecrets(ROWS);
    const container = await renderPage();

    expect(container.querySelector(".search__clear")).toBeNull();
    search(container, "media");
    expect(container.querySelector(".search__clear")).not.toBeNull();

    click(".search__clear");
    await settle();
    expect(container.querySelector(".search__clear")).toBeNull();
    expect(rowKeys(container)).toHaveLength(3);
  });
});
