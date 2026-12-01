import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, click, render } from "../../test/render";
import { ApiError } from "../api";
import { useConfirmDelete } from "./useConfirmDelete";

afterEach(cleanup);

async function tick(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

interface Row {
  id: string;
}

function Probe({ onRemove }: { onRemove: (row: Row) => Promise<void> }) {
  const deletion = useConfirmDelete({ remove: onRemove, fallback: "it failed" });

  return (
    <p>
      <span data-state="target">{deletion.target?.id ?? "none"}</span>
      <span data-state="pending">{String(deletion.pending)}</span>
      <span data-state="error">{deletion.error ?? "none"}</span>
      <button type="button" data-action="request" onClick={() => deletion.request({ id: "row-1" })}>
        request
      </button>
      <button
        type="button"
        data-action="confirm"
        onClick={() => {
          void deletion.confirm();
        }}
      >
        confirm
      </button>
      <button type="button" data-action="dismiss" onClick={deletion.dismiss}>
        dismiss
      </button>
    </p>
  );
}

function read(state: string): string | null {
  return document.querySelector(`[data-state='${state}']`)?.textContent ?? null;
}

function failing(): Promise<void> {
  throw new ApiError("The row is in use.", 409);
}

describe("useConfirmDelete", () => {
  test("arming names the row and a successful delete closes the dialog", async () => {
    const seen: string[] = [];
    render(
      <Probe
        onRemove={async (row) => {
          seen.push(row.id);
        }}
      />,
    );

    expect(read("target")).toBe("none");
    click("[data-action='request']");
    expect(read("target")).toBe("row-1");

    click("[data-action='confirm']");
    await tick();

    expect(seen).toEqual(["row-1"]);
    expect(read("target")).toBe("none");
    expect(read("error")).toBe("none");
  });

  test("a failed delete keeps the dialog open so the message has a home", async () => {
    render(<Probe onRemove={failing} />);

    click("[data-action='request']");
    click("[data-action='confirm']");
    await tick();

    expect(read("target")).toBe("row-1");
    expect(read("error")).toBe("The row is in use.");
    expect(read("pending")).toBe("false");
  });

  test("re-arming clears the previous failure", async () => {
    render(<Probe onRemove={failing} />);

    click("[data-action='request']");
    click("[data-action='confirm']");
    await tick();
    expect(read("error")).toBe("The row is in use.");

    click("[data-action='dismiss']");
    click("[data-action='request']");
    expect(read("error")).toBe("none");
    expect(read("target")).toBe("row-1");
  });

  test("the dialog cannot be dismissed while the delete is out", async () => {
    let release = (): void => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    render(<Probe onRemove={() => gate} />);

    click("[data-action='request']");
    click("[data-action='confirm']");
    expect(read("pending")).toBe("true");

    click("[data-action='dismiss']");
    expect(read("target")).toBe("row-1");

    await act(async () => {
      release();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });

    expect(read("pending")).toBe("false");
    expect(read("target")).toBe("none");
  });
});
