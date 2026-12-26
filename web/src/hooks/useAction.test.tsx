import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, click, render } from "../../test/render";
import { ApiError } from "../api";
import { useAction } from "./useAction";

afterEach(cleanup);

async function tick(): Promise<void> {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

function Probe({ act: run }: { act: (name: string) => Promise<boolean> }) {
  const action = useAction(run, { fallback: "it failed" });

  return (
    <p>
      <span data-state="pending">{String(action.pending)}</span>
      <span data-state="error">{action.error ?? "none"}</span>
      <button
        type="button"
        data-action="run"
        onClick={() => {
          void action.run("row");
        }}
      >
        run
      </button>
      <button type="button" data-action="reset" onClick={action.reset}>
        reset
      </button>
    </p>
  );
}

/** Lets a test start two runs over the same action. */
function Concurrent({
  act: run,
  singleFlight,
  results,
}: {
  act: () => Promise<boolean>;
  singleFlight?: boolean;
  /** Every settled run's result, in settlement order. */
  results?: Array<boolean | null>;
}) {
  const action = useAction(run, { fallback: "it failed", singleFlight });

  return (
    <p>
      <span data-state="pending">{String(action.pending)}</span>
      <button
        type="button"
        data-action="run"
        onClick={() => {
          void action.run().then((result) => {
            results?.push(result);
          });
        }}
      >
        run
      </button>
    </p>
  );
}

async function conflict(): Promise<boolean> {
  throw new ApiError("The exclave could not be deleted.", 409);
}

function read(state: string): string | null {
  return document.querySelector(`[data-state='${state}']`)?.textContent ?? null;
}

describe("useAction", () => {
  test("passes the arguments through and clears pending", async () => {
    const seen: string[] = [];
    render(
      <Probe
        act={async (name) => {
          seen.push(name);
          return true;
        }}
      />,
    );

    click("[data-action='run']");
    expect(read("pending")).toBe("true");
    await tick();

    expect(seen).toEqual(["row"]);
    expect(read("pending")).toBe("false");
    expect(read("error")).toBe("none");
  });

  test("an ApiError message becomes the error, other failures the fallback", async () => {
    render(<Probe act={conflict} />);
    click("[data-action='run']");
    await tick();
    expect(read("error")).toBe("The exclave could not be deleted.");
  });

  test("overlapping runs keep pending until the last one settles", async () => {
    const gates: Array<() => void> = [];
    render(
      <Concurrent
        act={() =>
          new Promise<boolean>((resolve) => {
            gates.push(() => resolve(true));
          })
        }
      />,
    );

    click("[data-action='run']");
    click("[data-action='run']");
    expect(gates).toHaveLength(2);
    expect(read("pending")).toBe("true");

    // The first run settles; the second is still out, so the spinner stays.
    await act(async () => {
      gates[0]?.();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(read("pending")).toBe("true");

    await act(async () => {
      gates[1]?.();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(read("pending")).toBe("false");
  });

  test("singleFlight suppresses a second run while one is in flight", async () => {
    const gates: Array<() => void> = [];
    const results: Array<boolean | null> = [];
    let calls = 0;
    render(
      <Concurrent
        singleFlight
        results={results}
        act={() => {
          calls += 1;
          return new Promise<boolean>((resolve) => {
            gates.push(() => resolve(true));
          });
        }}
      />,
    );

    click("[data-action='run']");
    click("[data-action='run']");
    // The second run never reached the action and resolved null.
    expect(calls).toBe(1);
    expect(gates).toHaveLength(1);
    expect(read("pending")).toBe("true");
    await tick();
    expect(results).toEqual([null]);

    await act(async () => {
      gates[0]?.();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(read("pending")).toBe("false");
    expect(results).toEqual([null, true]);
  });

  test("singleFlight allows a new run once the previous one settled", async () => {
    const results: Array<boolean | null> = [];
    let calls = 0;
    render(
      <Concurrent
        singleFlight
        results={results}
        act={async () => {
          calls += 1;
          return true;
        }}
      />,
    );

    click("[data-action='run']");
    await tick();
    click("[data-action='run']");
    await tick();

    expect(calls).toBe(2);
    expect(results).toEqual([true, true]);
    expect(read("pending")).toBe("false");
  });

  test("singleFlight releases the lock after a rejected run", async () => {
    const results: Array<boolean | null> = [];
    let calls = 0;
    render(
      <Concurrent
        singleFlight
        results={results}
        act={async () => {
          calls += 1;
          if (calls === 1) throw new ApiError("The exclave could not be deleted.", 409);
          return true;
        }}
      />,
    );

    click("[data-action='run']");
    await tick();
    click("[data-action='run']");
    await tick();

    // The rejected first run resolved null; the lock was released, so the
    // second click reached the action and succeeded.
    expect(calls).toBe(2);
    expect(results).toEqual([null, true]);
    expect(read("pending")).toBe("false");
  });

  test("runs still overlap when singleFlight is false", async () => {
    const gates: Array<() => void> = [];
    render(
      <Concurrent
        singleFlight={false}
        act={() =>
          new Promise<boolean>((resolve) => {
            gates.push(() => resolve(true));
          })
        }
      />,
    );

    click("[data-action='run']");
    click("[data-action='run']");
    expect(gates).toHaveLength(2);
  });

  test("any other failure reads as the fallback, and reset clears it", async () => {
    render(
      <Probe
        act={async () => {
          throw new TypeError("Failed to fetch");
        }}
      />,
    );

    click("[data-action='run']");
    await tick();
    expect(read("error")).toBe("it failed");

    click("[data-action='reset']");
    expect(read("error")).toBe("none");
  });
});
