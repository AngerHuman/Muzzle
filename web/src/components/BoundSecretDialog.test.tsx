import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { cleanup, click, render, submitForm, submitFormAsync, type } from "../../test/render";
import {
  BOUND_FIELD_ABSENT,
  BOUND_FIELD_PRESENT,
  MAX_URIS,
  type SecretDraft,
  type SecretRecord,
} from "../shared/types";
import { BoundSecretDialog } from "./BoundSecretDialog";

afterEach(cleanup);

/** The "Require approval" toggle button inside the policy fields. */
function approvalToggle(): HTMLButtonElement {
  const found = Array.from(
    document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
  ).find((option) => option.textContent?.includes("Require approval") ?? false);
  if (!found) throw new Error("no require-approval toggle rendered");
  return found;
}

const baseBound: SecretRecord = {
  id: "sec_ext",
  key: "vault_login",
  type: "login",
  origin: "external",
  source: "vaultwarden",
  externalRef: "item-42",
  freshness: { mode: "op" },
  maskedFields: {},
  uris: [{ uri: "https://app.vaultwarden.example", match: "host" }],
  modes: { plain: false, inject: true, browser: true },
  allowedDomains: [],
  allowedBins: [],
  note: "",
  updatedAt: "2026-01-01T00:00:00.000Z",
};

function renderDialog(secret: SecretRecord = baseBound): { submitted: SecretDraft[] } {
  const submitted: SecretDraft[] = [];
  render(
    <BoundSecretDialog
      open
      secret={secret}
      onClose={() => {}}
      onSubmit={async (draft) => {
        submitted.push(draft);
      }}
    />,
  );
  return { submitted };
}

describe("BoundSecretDialog provenance and preview", () => {
  test("renders external dialog chrome, provenance, and read-only payload preview without inputs", () => {
    renderDialog();
    expect(document.querySelector(".dialog--external")).not.toBeNull();
    expect(document.querySelector(".dialog__eyebrow")?.textContent).toBe("External secret");
    expect(document.querySelector("#bound-secret-dialog-title")?.textContent).toBe(
      "Edit bound secret",
    );

    const origin = document.querySelector(".bound-origin");
    expect(origin?.textContent).toContain("vaultwarden");
    expect(origin?.textContent).toContain("item-42");
    expect(origin?.textContent).toContain("read from the source per op");

    // No fake disabled/readOnly inputs for payload or URIs.
    expect(document.querySelector("#secret-field-username")).toBeNull();
    expect(document.querySelector("#secret-field-password")).toBeNull();
    expect(document.querySelector("#secret-uris")).toBeNull();

    const preview = document.querySelector(".bound-preview");
    expect(preview?.textContent).toContain("Synced from vaultwarden");
    expect(preview?.textContent).toContain("Username");
    expect(preview?.textContent).toContain("Password");
    expect(preview?.textContent).toContain("https://app.vaultwarden.example");
    expect(preview?.textContent).toContain("host");
  });

  test("falls back to 'the external source' when source is absent", () => {
    const { source: _source, ...withoutSource } = baseBound;
    renderDialog(withoutSource);
    expect(document.querySelector(".bound-preview")?.textContent).toContain(
      "Synced from the external source",
    );
  });

  test("never renders raw presence markers and distinguishes Empty from Stored in source", () => {
    renderDialog({
      ...baseBound,
      maskedFields: {
        username: BOUND_FIELD_PRESENT,
        password: BOUND_FIELD_PRESENT,
        totp: BOUND_FIELD_ABSENT,
      },
    });
    const text = document.querySelector(".bound-preview")?.textContent ?? "";
    expect(text).not.toContain(BOUND_FIELD_PRESENT);
    expect(text).not.toContain(BOUND_FIELD_ABSENT);
    expect(text).toContain("Stored in source");
    expect(text).toContain("Empty");
  });

  test("reads presence markers from the wire `fields` projection, not maskedFields", () => {
    renderDialog({
      ...baseBound,
      maskedFields: {},
      fields: {
        username: BOUND_FIELD_PRESENT,
        password: BOUND_FIELD_PRESENT,
        totp: BOUND_FIELD_ABSENT,
      },
    });
    const text = document.querySelector(".bound-preview")?.textContent ?? "";
    expect(text).not.toContain(BOUND_FIELD_PRESENT);
    expect(text).not.toContain(BOUND_FIELD_ABSENT);
    expect(text).toContain("Stored in source");
    expect(text).toContain("Empty");
  });

  test("custom type shows providerItemType and muted fallback instead of an empty list", () => {
    renderDialog({
      ...baseBound,
      type: "custom",
      providerItemType: "SSH Key",
      uris: undefined,
    });
    expect(document.querySelector(".bound-origin .type-badge")?.textContent).toBe(
      "Custom · SSH Key",
    );
    expect(document.querySelector(".bound-preview__list")).toBeNull();
    expect(document.querySelector(".bound-preview__empty")?.textContent).toContain(
      "Fields are managed by vaultwarden",
    );
  });

  test("empty or missing presence markers show Unknown without a lock icon", () => {
    renderDialog({ ...baseBound, fields: undefined, maskedFields: {} });
    const states = Array.from(document.querySelectorAll(".bound-preview__state"));
    expect(states.length).toBeGreaterThan(0);
    for (const state of states) {
      expect(state.textContent).toBe("Unknown");
      expect(state.querySelector("svg")).toBeNull();
    }
    expect(document.querySelector(".bound-preview")?.textContent).not.toContain("Stored in source");
  });

  test("shows cache freshness with ISO timestamp in title", () => {
    renderDialog({
      ...baseBound,
      freshness: { mode: "cache", syncedAt: "2026-04-01T12:00:00.000Z" },
    });
    const dd = Array.from(document.querySelectorAll(".bound-origin__meta dd")).find((el) =>
      (el.getAttribute("title") ?? "").includes("2026-04-01T12:00:00.000Z"),
    );
    expect(dd).toBeDefined();
  });

  test("shows upstream callouts without duplicate status pills for pending and disabled source", () => {
    renderDialog({
      ...baseBound,
      pending: true,
      pendingReason: "unknown_type",
      providerItemType: "Identity",
      sourceEnabled: false,
    });
    expect(document.querySelector(".bound-origin .status-pill")).toBeNull();
    const bodyText = document.body.textContent ?? "";
    expect(bodyText).toContain("Pending");
    expect(bodyText).toContain("Identity");
    expect(bodyText).toContain("Source disabled");
  });

  test("shows missing upstream callout with missingSince date", () => {
    renderDialog({
      ...baseBound,
      missing: true,
      missingSince: "2026-04-02T08:30:00Z",
    });
    const callout = document.querySelector(".callout--danger")?.textContent ?? "";
    expect(callout).toContain("Missing upstream");
    expect(callout).toContain("2026-04-02T08:30:00Z");
  });

  test("shows deleted upstream callout when externalDeletedAt is set", () => {
    renderDialog({
      ...baseBound,
      externalDeletedAt: "2026-04-01T12:00:00Z",
    });
    expect(document.querySelector(".callout--danger")?.textContent).toContain("Deleted upstream");
  });
});

describe("BoundSecretDialog policy editing", () => {
  test("the allowed-domains hint says Browser mode, with no REST leftover", () => {
    renderDialog();

    const hint = document
      .querySelector("#secret-domains")
      ?.closest(".field")
      ?.querySelector(".field__hint");
    expect(hint?.textContent).toBe("Comma-separated, used by Browser mode.");
    // Regression guard for the 0.10.0 rest -> browser rename (A05).
    expect(document.body.textContent ?? "").not.toMatch(/rest mode/i);
  });

  test("vault key and policy fields stay editable and submit cleanly", async () => {
    const { submitted } = renderDialog();
    type("#secret-key", "vault_login_renamed");
    type("#secret-note", "synced from Vaultwarden");
    type("#secret-domains", "app.vaultwarden.example");
    type("#secret-bins", "curl");
    click(".mode-picker__option");
    await submitFormAsync(document.body as unknown as HTMLElement);

    expect(submitted.length).toBe(1);
    expect(submitted[0]?.key).toBe("vault_login_renamed");
    expect(submitted[0]?.note).toBe("synced from Vaultwarden");
    expect(submitted[0]?.allowedDomains).toEqual(["app.vaultwarden.example"]);
    expect(submitted[0]?.allowedBins).toEqual(["curl"]);
    expect(submitted[0]?.modes.plain).toBe(true);
  });

  test("invalid vault key blocks submit", () => {
    const { submitted } = renderDialog();
    type("#secret-key", "bad key!");
    submitForm(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain("Key must be");
  });

  test("allowed binaries containing a path slash block submit", () => {
    const { submitted } = renderDialog();
    type("#secret-bins", "/usr/bin/curl");
    submitForm(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain(
      "Allowed binaries must be bare names",
    );
  });

  test("submitting succeeds even when upstream synced more URIs than MAX_URIS", async () => {
    const manyUris = Array.from({ length: MAX_URIS + 1 }, (_, index) => ({
      uri: `https://host-${index}.example`,
      match: "host",
    }));
    const { submitted } = renderDialog({ ...baseBound, uris: manyUris });
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(1);
    expect(document.querySelector(".form-error")?.textContent ?? "").not.toContain("URIs");
  });
});

describe("BoundSecretDialog require approval (PR 4)", () => {
  test("the toggle prefills the stored state and joins the policy-only draft", async () => {
    const { submitted } = renderDialog({ ...baseBound, requireApproval: true });
    expect(approvalToggle().getAttribute("aria-pressed")).toBe("true");

    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted).toHaveLength(1);
    expect(submitted[0]?.requireApproval).toBe(true);
  });

  test("toggling it on submits requireApproval true; absent reads as off", async () => {
    const { submitted } = renderDialog();
    expect(approvalToggle().getAttribute("aria-pressed")).toBe("false");

    act(() => {
      approvalToggle().dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
    });
    expect(approvalToggle().getAttribute("aria-pressed")).toBe("true");

    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted[0]?.requireApproval).toBe(true);
  });
});

describe("BoundSecretDialog first-render state (PR 4 CI fix)", () => {
  test("the toggle shows the stored state on the FIRST paint, before any effect", () => {
    // Same guard as LocalSecretDialog: flushSync commits the render without
    // running passive effects, so this reads the first paint. The dialog must
    // initialize from the record by construction, not via a post-mount effect.
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    // Holder object: TS does not track assignments inside the act closure, so
    // a plain `let` would be narrowed to `null` at the assertion.
    const observed: { firstPaint: string | null } = { firstPaint: null };
    act(() => {
      flushSync(() => {
        root.render(
          <BoundSecretDialog
            open
            secret={{ ...baseBound, requireApproval: true }}
            onClose={() => {}}
            onSubmit={async () => {}}
          />,
        );
      });
      observed.firstPaint =
        document.querySelector("#secret-require-approval")?.getAttribute("aria-pressed") ?? null;
    });
    expect(observed.firstPaint).toBe("true");
    act(() => root.unmount());
    container.remove();
  });
});
