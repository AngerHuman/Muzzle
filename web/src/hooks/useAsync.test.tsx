import { afterEach, describe, expect, test } from "bun:test";
import { act, useState } from "react";
import { cleanup, click, render } from "../../test/render";
import { ApiError, MalformedReply } from "../api";
import { useAsync } from "./useAsync";

afterEach(cleanup);

async function tick(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function Probe({ load }: { load: () => Promise<string> }) {
  const resource = useAsync(load, { fallback: "the fallback" });

  return (
    <p>
      <span data-state="data">{resource.data ?? "none"}</span>
      <span data-state="error">{resource.error ?? "none"}</span>
      <span data-state="loading">{String(resource.loading)}</span>
      <button type="button" data-action="reload" onClick={resource.reload}>
        reload
      </button>
      <button type="button" data-action="set" onClick={() => resource.setData("local")}>
        set
      </button>
    </p>
  );
}

/** The mapper may be inline: the hook keeps it in a ref, so its identity does
 * not re-trigger the read. `load` may not be inline, by design. */
function Mapped({ load }: { load: () => Promise<string> }) {
  const resource = useAsync(load, {
    fallback: "the fallback",
    mapError: (cause) => (cause instanceof MalformedReply ? cause.message : "not mapped"),
  });

  return <span data-state="error">{resource.error ?? "none"}</span>;
}

/** Swaps the read while the first one is still in flight. */
function Swapping({
  first,
  second,
}: {
  first: () => Promise<string>;
  second: () => Promise<string>;
}) {
  const [read, setRead] = useState<() => Promise<string>>(() => first);

  return (
    <>
      <button type="button" data-action="swap" onClick={() => setRead(() => second)}>
        swap
      </button>
      <Probe load={read} />
    </>
  );
}

/** Switches the read off while it is still in flight. */
function Togglable({ load }: { load: () => Promise<string> }) {
  const [on, setOn] = useState(true);
  const resource = useAsync(load, { fallback: "the fallback", enabled: on });

  return (
    <p>
      <span data-state="data">{resource.data ?? "none"}</span>
      <span data-state="loading">{String(resource.loading)}</span>
      <button type="button" data-action="off" onClick={() => setOn(false)}>
        off
      </button>
    </p>
  );
}

async function malformed(): Promise<string> {
  throw new MalformedReply("The list came back malformed.");
}

function read(state: string): string | null {
  return document.querySelector(`[data-state='${state}']`)?.textContent ?? null;
}

describe("useAsync", () => {
  test("starts loading, then exposes the answer", async () => {
    render(<Probe load={async () => "rows"} />);
    expect(read("loading")).toBe("true");

    await tick();
    expect(read("data")).toBe("rows");
    expect(read("error")).toBe("none");
    expect(read("loading")).toBe("false");
  });

  test("an ApiError message wins over the fallback", async () => {
    render(
      <Probe
        load={async () => {
          throw new ApiError("The vault is locked.", 423);
        }}
      />,
    );
    await tick();
    expect(read("error")).toBe("The vault is locked.");
    expect(read("loading")).toBe("false");
  });

  test("any other failure reads as the fallback", async () => {
    render(
      <Probe
        load={async () => {
          throw new TypeError("Failed to fetch");
        }}
      />,
    );
    await tick();
    expect(read("error")).toBe("the fallback");
  });

  test("mapError gives a domain failure its own text", async () => {
    render(<Mapped load={malformed} />);
    await tick();
    expect(read("error")).toBe("The list came back malformed.");
  });

  test("reload reads again", async () => {
    let calls = 0;
    render(
      <Probe
        load={async () => {
          calls += 1;
          return `read ${calls}`;
        }}
      />,
    );
    await tick();
    expect(read("data")).toBe("read 1");

    click("[data-action='reload']");
    await tick();
    expect(read("data")).toBe("read 2");
  });

  test("an answer for a superseded read cannot paint over the newer one", async () => {
    const pending: Array<(value: string) => void> = [];
    const slow = () =>
      new Promise<string>((resolve) => {
        pending.push(resolve);
      });

    const first = () => slow();
    const second = () => slow();

    render(<Swapping first={first} second={second} />);
    act(() => {
      (document.querySelector("[data-action='swap']") as HTMLButtonElement).click();
    });
    expect(pending).toHaveLength(2);

    // The newer read answers first, the older one lands after it.
    act(() => pending[1]?.("the new answer"));
    await tick();
    act(() => pending[0]?.("the old answer"));
    await tick();

    expect(read("data")).toBe("the new answer");
  });

  test("switching the read off mid-flight releases the spinner", async () => {
    const pending: Array<(value: string) => void> = [];
    render(
      <Togglable
        load={() =>
          new Promise<string>((resolve) => {
            pending.push(resolve);
          })
        }
      />,
    );
    expect(read("loading")).toBe("true");

    // The effect cleanup burns the generation, so the answer's `finally` can
    // no longer clear `loading`; nothing else would.
    click("[data-action='off']");
    await tick();
    expect(read("loading")).toBe("false");

    act(() => pending[0]?.("late"));
    await tick();
    expect(read("data")).toBe("none");
    expect(read("loading")).toBe("false");
  });

  test("setData writes a value that arrived outside the read", async () => {
    render(<Probe load={async () => "server"} />);
    await tick();
    click("[data-action='set']");
    expect(read("data")).toBe("local");
  });
});
