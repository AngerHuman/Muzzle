import { afterEach, describe, expect, test } from "bun:test";
import { act, useState } from "react";
import { cleanup, click, render } from "../../test/render";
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
const otherSource = { id: "src_2", name: "second-store" } as SourceSummary;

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

/** Two sources with one item each, and the bind endpoint recording its body. */
function stubTwoSources(): Array<{ url: string; body: unknown }> {
  const calls: Array<{ url: string; body: unknown }> = [];

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "/api/sources/src_1/items") {
      return json({ items: [item({ externalRef: "first-1", label: "From the first" })], total: 1 });
    }
    if (url === "/api/sources/src_2/items") {
      return json({
        items: [item({ externalRef: "second-1", label: "From the second" })],
        total: 1,
      });
    }
    if (url.endsWith("/bind")) {
      calls.push({ url, body: init?.body ? JSON.parse(String(init.body)) : null });
      return json({ secret: {}, binding: {} });
    }
    return json({ error: "not found" }, 404);
  }) as typeof fetch;

  return calls;
}

/** The page swaps `source` under an open dialog, as the bind flow does. */
function Harness() {
  const [current, setCurrent] = useState<SourceSummary>(source);

  return (
    <>
      <button type="button" data-action="switch" onClick={() => setCurrent(otherSource)}>
        switch
      </button>
      <SourceItemsDialog open source={current} onClose={() => {}} onBound={() => {}} />
    </>
  );
}

describe("SourceItemsDialog source changes", () => {
  test("the rows of the previous source never outlive the switch", async () => {
    stubTwoSources();
    render(<Harness />);
    await settle();

    expect(rows().length).toBe(1);
    expect(rows()[0]?.textContent).toContain("From the first");

    act(() => {
      (document.querySelector("[data-action='switch']") as HTMLButtonElement).click();
    });

    // Not settled yet: showing the old row here is what let Bind pair an
    // externalRef from one store with the id of another.
    expect(rows().length).toBe(0);

    await settle();
    expect(rows().length).toBe(1);
    expect(rows()[0]?.textContent).toContain("From the second");
    expect(document.body.textContent).not.toContain("From the first");
  });

  test("a bind after the switch posts to the new source", async () => {
    const calls = stubTwoSources();
    render(<Harness />);
    await settle();

    act(() => {
      (document.querySelector("[data-action='switch']") as HTMLButtonElement).click();
    });
    await settle();

    click("tbody tr button");
    await settle();

    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("/api/sources/src_2/bind");
    expect(calls[0]?.body).toEqual({ externalRef: "second-1" });
  });

  test("the dialog cannot be closed while a bind is out", async () => {
    stubItems([item()]);
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      if (String(input) === "/api/sources/src_1/items") {
        return json({ items: [item()], total: 1 });
      }
      await gate;
      return json({ ok: true });
    }) as unknown as typeof fetch;

    render(<SourceItemsDialog open source={source} onClose={() => {}} onBound={() => {}} />);
    await settle();

    click("tbody tr button");
    await settle();

    // `blocked` holds Escape, the backdrop and the head button; the dialog's
    // own Close came from the caller's `actions` and has to hold too.
    const close = [...document.querySelectorAll("button")].find(
      (button) => button.textContent === "Close",
    ) as HTMLButtonElement | undefined;
    expect(close?.disabled).toBe(true);

    await act(async () => {
      release();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(close?.disabled).toBe(false);
  });

  test("a failed read states the error instead of claiming there are no items", async () => {
    globalThis.fetch = (async () =>
      json({ error: "the source is unreachable" }, 503)) as unknown as typeof fetch;

    render(<SourceItemsDialog open source={source} onClose={() => {}} onBound={() => {}} />);
    await settle();

    expect(rows().length).toBe(0);
    expect(document.body.textContent).toContain("the source is unreachable");
    expect(document.body.textContent).not.toContain("This source reported no items.");
  });
});
