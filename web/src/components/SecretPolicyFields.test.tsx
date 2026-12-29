import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render } from "../../test/render";
import type { SecretModes } from "../shared/types";
import { SecretPolicyFields } from "./SecretPolicyFields";

afterEach(cleanup);

function renderFields(modes: SecretModes = { plain: false, inject: true, browser: true }) {
  return render(
    <SecretPolicyFields
      modes={modes}
      onToggleMode={() => {}}
      domains="app.example.com"
      onDomainsChange={() => {}}
      bins="curl"
      onBinsChange={() => {}}
      note=""
      onNoteChange={() => {}}
    />,
  );
}

describe("SecretPolicyFields mode wording (0.10.1 rest -> browser rename)", () => {
  test("the mode picker offers Plain, Inject and Browser, never the old REST name", () => {
    const { container } = renderFields();

    const labels = Array.from(container.querySelectorAll(".mode-picker__copy strong")).map(
      (label) => label.textContent ?? "",
    );
    expect(labels).toEqual(["Plain", "Inject", "Browser"]);
    expect(container.textContent ?? "").not.toMatch(/rest mode/i);
  });

  test("the allowed-domains hint references Browser mode, not REST mode", () => {
    const { container } = renderFields();

    const hint = container
      .querySelector("#secret-domains")
      ?.closest(".field")
      ?.querySelector(".field__hint");
    expect(hint?.textContent).toBe("Comma-separated, used by Browser mode.");

    // Regression guard for the 0.10.0 rename leftover (regression A05): no
    // user-facing rest-mode wording may survive anywhere in the policy fields.
    expect(container.textContent ?? "").not.toMatch(/rest mode/i);
  });
});
