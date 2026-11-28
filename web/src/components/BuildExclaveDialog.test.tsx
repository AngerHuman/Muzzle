import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render, submitForm, submitFormAsync, type } from "../../test/render";
import type { BuildExclaveInput, BuildExclaveResponse } from "../shared/types";
import { BuildExclaveDialog } from "./BuildExclaveDialog";

afterEach(cleanup);

function renderDialog() {
  const built: BuildExclaveInput[] = [];
  render(
    <BuildExclaveDialog
      open
      onClose={() => {}}
      onBuild={async (input) => {
        built.push(input);
        return {
          exclave: {
            id: "ex_1",
            name: input.name,
            token: "ex_live_abc",
            baseUrl: input.baseUrl,
            target: input.target,
            createdAt: "2026-01-01T00:00:00.000Z",
            status: "active",
            sizeBytes: 100,
            downloads: 0,
          },
          fileName: `muzzle-${input.name}.bin`,
        } satisfies BuildExclaveResponse;
      }}
      onBuilt={() => {}}
      onDownload={async () => {}}
    />,
  );
  return { built };
}

describe("BuildExclaveDialog", () => {
  test("empty name blocks the build with an error", () => {
    const { built } = renderDialog();
    type("#exclave-name", "");
    submitForm(document.body as unknown as HTMLElement);
    expect(built.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toBeTruthy();
  });

  test("valid form calls onBuild with parsed input", async () => {
    const { built } = renderDialog();
    type("#exclave-name", "hermes-anime");
    type("#server-port", "8443");
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(built.length).toBe(1);
    expect(built[0]).toMatchObject({ name: "hermes-anime", port: 8443, target: "bun-linux-x64" });
    expect(document.querySelector(".download-note")?.textContent).toContain("Downloaded");
  });

  test("non-integer port is rejected", () => {
    const { built } = renderDialog();
    type("#exclave-name", "valid-name");
    type("#server-port", "abc");
    submitForm(document.body as unknown as HTMLElement);
    expect(built.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain("whole number");
  });
});
