import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, render } from "../../test/render";
import type { SourceItem, SourceSummary } from "../shared/types";
import { SourceItemsDialog } from "./SourceItemsDialog";

const realFetch = globalThis.fetch;

afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status });
}

/** Stubs the one endpoint the dialog reads. */
function stubItems(items: SourceItem[]): void {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    if (String(input) === "/api/sources/src_1/items") return json({ items, total: items.length });
    return json({ error: "not found" }, 404);
  }) as typeof fetch;
}

async function settle(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

const source = { id: "src_1", name: "vaultwarden" } as SourceSummary;

function item(overrides: Partial<SourceItem> = {}): SourceItem {
  return {
    externalRef: "live-1",
    type: "login",
    label: "RuTracker",
    fieldPresence: { username: true, password: true },
    decryptable: true,
    ...overrides,
  };
}

function rows(): HTMLElement[] {
  return [...document.querySelectorAll("tbody tr")] as HTMLElement[];
}

describe("SourceItemsDialog upstream trash", () => {
  test("an item in the source's trash is badged and cannot be bound", async () => {
    stubItems([
      item(),
      item({
        externalRef: "trash-1",
        type: "note",
        label: "CF_API_KEY",
        fieldPresence: { value: true },
        deletedAt: "2026-11-30T18:16:42.908Z",
      }),
    ]);

    render(<SourceItemsDialog open source={source} onClose={() => {}} onBound={() => {}} />);
    await settle();

    const [live, trashed] = rows();
    expect(rows().length).toBe(2);
    if (!live || !trashed) throw new Error("expected one live and one trashed row");

    expect(live.textContent).not.toContain("In trash");
    expect((live.querySelector("button") as HTMLButtonElement).disabled).toBe(false);

    // The source still lists a trashed item; the operator has to see why.
    expect(trashed.textContent).toContain("In trash");
    expect((trashed.querySelector("button") as HTMLButtonElement).disabled).toBe(true);
  });

  test("a source that reports nothing renders the empty state, not a table", async () => {
    stubItems([]);
    render(<SourceItemsDialog open source={source} onClose={() => {}} onBound={() => {}} />);
    await settle();

    expect(rows().length).toBe(0);
    expect(document.body.textContent).toContain("This source reported no items.");
  });
});
