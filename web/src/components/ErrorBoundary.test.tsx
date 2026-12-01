import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { act } from "react";
import { cleanup, click, render } from "../../test/render";
import { ErrorBoundary } from "./ErrorBoundary";

afterEach(cleanup);

function Boom(): never {
  throw new Error("kaboom");
}

/** Throws while the test says so; a retry can then succeed. */
let shouldThrow = true;
function Flaky() {
  if (shouldThrow) throw new Error("kaboom");
  return <p>recovered</p>;
}

function text(): string {
  return document.querySelector(".inline-error")?.textContent ?? "";
}

function quietConsole() {
  return spyOn(console, "error").mockImplementation(() => {});
}

describe("ErrorBoundary", () => {
  test("a child that throws while rendering becomes a message, not a blank page", () => {
    const quiet = quietConsole();
    render(
      <ErrorBoundary>
        <Boom />
      </ErrorBoundary>,
    );

    expect(text()).toContain("kaboom");
    expect(text()).toContain("could not be drawn");
    quiet.mockRestore();
  });

  test("a healthy child is untouched", () => {
    render(
      <ErrorBoundary>
        <p>all good</p>
      </ErrorBoundary>,
    );

    expect(document.body.textContent).toContain("all good");
    expect(document.querySelector(".inline-error")).toBeNull();
  });

  test("a retry asks for one and mounts the children again", () => {
    const quiet = quietConsole();
    let retries = 0;
    shouldThrow = true;

    render(
      <ErrorBoundary
        onRetry={() => {
          retries += 1;
        }}
      >
        <Flaky />
      </ErrorBoundary>,
    );
    expect(text()).toContain("kaboom");

    // The page can be drawn now; the retry has to throw the failed tree away
    // instead of handing it the same props.
    shouldThrow = false;
    click(".inline-error button");
    act(() => {});

    expect(retries).toBe(1);
    expect(document.body.textContent).toContain("recovered");
    quiet.mockRestore();
  });

  test("the failure is reported, not swallowed", () => {
    const quiet = quietConsole();
    render(
      <ErrorBoundary>
        <Boom />
      </ErrorBoundary>,
    );

    expect(quiet).toHaveBeenCalled();
    quiet.mockRestore();
  });
});
