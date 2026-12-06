import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { exclave } from "../../test/fixtures";
import { cleanup, render, submitForm, submitFormAsync, type } from "../../test/render";
import type { BuildExclaveInput, BuildExclaveResponse } from "../shared/types";
import { BuildExclaveDialog } from "./BuildExclaveDialog";

afterEach(cleanup);

/**
 * `hold` keeps the build promise pending, which is the only way to observe the
 * "building" phase: a resolving `onBuild` passes through it in one tick.
 */
function renderDialog({
  mockApi = false,
  hold = false,
}: {
  mockApi?: boolean;
  hold?: boolean;
} = {}) {
  const built: BuildExclaveInput[] = [];
  let release = () => {};
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });

  render(
    <BuildExclaveDialog
      open
      mockApi={mockApi}
      onClose={() => {}}
      onBuild={async (input) => {
        built.push(input);
        if (hold) await gate;
        return {
          exclave: exclave({
            name: input.name,
            token: "ex_live_abc",
            baseUrl: input.baseUrl,
            target: input.target,
            createdAt: "2026-01-01T00:00:00.000Z",
            sizeBytes: 100,
            downloads: 0,
          }),
          fileName: `muzzle-${input.name}.bin`,
        } satisfies BuildExclaveResponse;
      }}
      onBuilt={() => {}}
      onDownload={async () => {}}
    />,
  );
  return { built, release };
}

describe("BuildExclaveDialog", () => {
  test("empty name blocks the build with an error", () => {
    const { built } = renderDialog();
    type("#exclave-name", "");
    submitForm(document.body as unknown as HTMLElement);
    expect(built.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toBeTruthy();
  });

  test("the form starts with no server address filled in", () => {
    renderDialog();
    const url = document.querySelector<HTMLInputElement>("#server-url");
    expect(url?.value).toBe("");
  });

  test("a build with no server URL is refused before it reaches the server", () => {
    const { built } = renderDialog();
    type("#exclave-name", "hermes-anime");
    submitForm(document.body as unknown as HTMLElement);
    expect(built.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain("Server URL is required");
  });

  test("valid form calls onBuild with parsed input", async () => {
    const { built } = renderDialog();
    type("#exclave-name", "hermes-anime");
    type("#server-url", "https://muzzle.example.com");
    type("#server-port", "8443");
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(built.length).toBe(1);
    expect(built[0]).toMatchObject({
      name: "hermes-anime",
      baseUrl: "https://muzzle.example.com",
      port: 8443,
      target: "bun-linux-x64",
    });
    expect(document.querySelector(".download-note")?.textContent).toContain("Downloaded");
  });

  test("non-integer port is rejected", () => {
    const { built } = renderDialog();
    type("#exclave-name", "valid-name");
    type("#server-url", "https://muzzle.example.com");
    type("#server-port", "abc");
    submitForm(document.body as unknown as HTMLElement);
    expect(built.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain("whole number");
  });

  test("a mock build says it is a mock", async () => {
    const { release } = renderDialog({ mockApi: true, hold: true });
    type("#exclave-name", "hermes-anime");
    type("#server-url", "https://muzzle.example.com");
    await submitFormAsync(document.body as unknown as HTMLElement);

    expect(document.querySelector(".build-progress")).not.toBeNull();
    expect(document.querySelector(".dialog__footnote")?.textContent).toContain("Mock build");

    await act(async () => {
      release();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  });

  test("a real build does not claim to be a mock", async () => {
    const { release } = renderDialog({ mockApi: false, hold: true });
    type("#exclave-name", "hermes-anime");
    type("#server-url", "https://muzzle.example.com");
    await submitFormAsync(document.body as unknown as HTMLElement);

    expect(document.querySelector(".build-progress")).not.toBeNull();
    expect(document.querySelector(".dialog__footnote")).toBeNull();

    await act(async () => {
      release();
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  });
});
