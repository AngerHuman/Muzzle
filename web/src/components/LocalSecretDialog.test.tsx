import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { cleanup, render, submitForm, submitFormAsync, type } from "../../test/render";
import { MAX_URIS, type SecretDraft, type SecretRecord } from "../shared/types";
import { LocalSecretDialog } from "./LocalSecretDialog";

afterEach(cleanup);

/** The "Require approval" toggle button inside the policy fields. */
function approvalToggle(): HTMLButtonElement {
  const found = Array.from(
    document.querySelectorAll<HTMLButtonElement>(".mode-picker__option"),
  ).find((option) => option.textContent?.includes("Require approval") ?? false);
  if (!found) throw new Error("no require-approval toggle rendered");
  return found;
}

function toggleApproval(): void {
  const toggle = approvalToggle();
  act(() => {
    toggle.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
  });
}

function renderDialog(props: Partial<Parameters<typeof LocalSecretDialog>[0]> = {}): {
  submitted: SecretDraft[];
} {
  const submitted: SecretDraft[] = [];
  render(
    <LocalSecretDialog
      open
      secret={null}
      onClose={() => {}}
      onSubmit={async (draft) => {
        submitted.push(draft);
      }}
      {...props}
    />,
  );
  return { submitted };
}

describe("LocalSecretDialog validation", () => {
  test("invalid key blocks submit and shows an error", () => {
    const { submitted } = renderDialog();
    type("#secret-key", "bad key!");
    type("#secret-field-value", "sk-proj-abc123");
    submitForm(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain("Key must be");
  });

  test("create without the required value blocks submit", () => {
    const { submitted } = renderDialog();
    type("#secret-key", "media_key");
    submitForm(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain("needs a value");
  });

  test("valid create submits a trimmed draft with note", async () => {
    const { submitted } = renderDialog();
    type("#secret-key", "  media_key  ");
    type("#secret-field-value", "sk-proj-abc123");
    type("#secret-note", "  http://media.example.com:8096 ");
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(1);
    expect(submitted[0]?.key).toBe("media_key");
    expect(submitted[0]?.note).toBe("http://media.example.com:8096");
    expect(submitted[0]?.fields.value).toBe("sk-proj-abc123");
  });
});

describe("LocalSecretDialog edit mode", () => {
  const existing: SecretRecord = {
    id: "sec_1",
    key: "media_key",
    type: "login",
    maskedFields: {
      username: "alice@example.com",
      password: "sk-proj-••••••••",
      uris: [{ uri: "https://media.example.com", match: "host" }],
    },
    modes: { plain: false, inject: true, browser: true },
    allowedDomains: [],
    allowedBins: ["curl"],
    note: "http://media.example.com:8096",
    updatedAt: "2026-01-01T00:00:00.000Z",
  };

  test("prefills only visible fields; masked password stays blank", () => {
    renderDialog({ secret: existing });
    const username = document.querySelector<HTMLInputElement>("#secret-field-username");
    const password = document.querySelector<HTMLInputElement>("#secret-field-password");
    expect(username?.value).toBe("alice@example.com");
    expect(password?.value).toBe("");
    expect(document.querySelector<HTMLTextAreaElement>("#secret-note")?.value).toBe(
      "http://media.example.com:8096",
    );
  });

  test("local login secret prefills URIs from maskedFields and stays editable", () => {
    renderDialog({ secret: existing });
    const uris = document.querySelector<HTMLTextAreaElement>("#secret-uris");
    expect(uris?.value).toBe("https://media.example.com");
    expect(uris?.readOnly).toBe(false);
    const hint = uris?.closest(".field")?.querySelector(".field__hint");
    expect(hint?.textContent).toContain("One per line; used for autofill matching.");
  });

  test("erasing a prefilled visible field keeps it in initialFields so patch deletes it", async () => {
    const { submitted } = renderDialog({ secret: existing });
    type("#secret-field-username", "");
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(1);
    expect(submitted[0]?.fields.username).toBe("");
    expect(submitted[0]?.initialFields.username).toBe("alice@example.com");
  });

  test("corrupt local secret shows a danger callout", () => {
    renderDialog({ secret: { ...existing, corrupt: true } });
    expect(document.querySelector(".callout--danger")?.textContent).toContain(
      "The stored payload is unreadable.",
    );
  });

  test("too many URIs on a local login blocks submit", () => {
    const { submitted } = renderDialog({ secret: existing });
    const manyUris = Array.from({ length: MAX_URIS + 1 }, (_, i) => `https://h${i}.example`).join(
      "\n",
    );
    type("#secret-uris", manyUris);
    submitForm(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(0);
    expect(document.querySelector(".form-error")?.textContent).toContain(`at most ${MAX_URIS}`);
  });
});

describe("LocalSecretDialog require approval (PR 4)", () => {
  const existing: SecretRecord = {
    id: "sec_1",
    key: "media_key",
    type: "text",
    maskedFields: { value: "sk-proj-••••••••" },
    modes: { plain: false, inject: true, browser: true },
    allowedDomains: [],
    allowedBins: [],
    note: "",
    updatedAt: "2026-01-01T00:00:00.000Z",
  };

  test("the toggle defaults off on create and joins the submitted draft when on", async () => {
    const { submitted } = renderDialog();
    expect(approvalToggle().getAttribute("aria-pressed")).toBe("false");

    type("#secret-key", "media_key");
    type("#secret-field-value", "sk-proj-abc123");
    toggleApproval();
    expect(approvalToggle().getAttribute("aria-pressed")).toBe("true");

    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted).toHaveLength(1);
    expect(submitted[0]?.requireApproval).toBe(true);
  });

  test("create without touching the toggle submits requireApproval false", async () => {
    const { submitted } = renderDialog();
    type("#secret-key", "media_key");
    type("#secret-field-value", "sk-proj-abc123");
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted[0]?.requireApproval).toBe(false);
  });

  test("edit prefills the stored requireApproval state", async () => {
    const { submitted } = renderDialog({ secret: { ...existing, requireApproval: true } });
    expect(approvalToggle().getAttribute("aria-pressed")).toBe("true");

    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted[0]?.requireApproval).toBe(true);
  });

  test("a record without the field (older server) reads as off", () => {
    renderDialog({ secret: existing });
    expect(approvalToggle().getAttribute("aria-pressed")).toBe("false");
  });
});

describe("LocalSecretDialog policy hint wording (0.10.1)", () => {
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
});

describe("LocalSecretDialog first-render state (PR 4 CI fix)", () => {
  const existing: SecretRecord = {
    id: "sec_1",
    key: "media_key",
    type: "text",
    maskedFields: { value: "sk-proj-••••••••" },
    modes: { plain: false, inject: true, browser: true },
    allowedDomains: [],
    allowedBins: [],
    note: "",
    updatedAt: "2026-01-01T00:00:00.000Z",
    requireApproval: true,
  };

  test("the toggle shows the stored state on the FIRST paint, before any effect", () => {
    // flushSync commits the render but NOT passive effects, so reading the DOM
    // inside the same act batch observes the first paint. The old post-mount
    // sync effect painted defaults first (aria-pressed="false") and corrected
    // them after paint — the race CI caught. Initializing from props in the
    // useState initializer makes the first paint correct by construction.
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    // Holder object: TS does not track assignments inside the act closure, so
    // a plain `let` would be narrowed to `null` at the assertion.
    const observed: { firstPaint: string | null } = { firstPaint: null };
    act(() => {
      flushSync(() => {
        root.render(
          <LocalSecretDialog open secret={existing} onClose={() => {}} onSubmit={async () => {}} />,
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
