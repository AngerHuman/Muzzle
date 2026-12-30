import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render } from "../../test/render";
import { MAX_KEY_LENGTH, MAX_SCOPE_ITEMS, type SecretModes } from "../shared/types";
import { SecretPolicyFields, validatePolicyFields, validateSecretKey } from "./SecretPolicyFields";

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

describe("secret key and scope validation use the shared protocol limits (DRY-17)", () => {
  test("validateSecretKey trims and applies the shared KEY_RE / MAX_KEY_LENGTH", () => {
    expect(validateSecretKey("  media_key  ")).toEqual({ key: "media_key" });
    expect(validateSecretKey("a".repeat(MAX_KEY_LENGTH))).toEqual({
      key: "a".repeat(MAX_KEY_LENGTH),
    });
    const tooLong = validateSecretKey("a".repeat(MAX_KEY_LENGTH + 1));
    expect("error" in tooLong).toBe(true);
    if ("error" in tooLong) {
      expect(tooLong.error).toContain(String(MAX_KEY_LENGTH));
    }
    expect("error" in validateSecretKey("bad key")).toBe(true);
    expect("error" in validateSecretKey("")).toBe(true);
  });

  test("validatePolicyFields caps scope lists at the shared MAX_SCOPE_ITEMS", () => {
    const atCap = Array.from({ length: MAX_SCOPE_ITEMS }, (_, index) => `host${index}`).join(",");
    const okResult = validatePolicyFields({ domains: atCap, bins: "", note: "" });
    expect("allowedDomains" in okResult).toBe(true);

    const overCap = `${atCap},one-more`;
    const capped = validatePolicyFields({ domains: overCap, bins: "", note: "" });
    expect("error" in capped).toBe(true);
    if ("error" in capped) {
      expect(capped.error).toContain(String(MAX_SCOPE_ITEMS));
    }
  });
});
