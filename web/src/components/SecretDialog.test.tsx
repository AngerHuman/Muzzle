import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render, submitForm, submitFormAsync, type } from "../../test/render";
import type { SecretDraft, SecretRecord } from "../shared/types";
import { SecretDialog } from "./SecretDialog";

afterEach(cleanup);

function renderDialog(props: Partial<Parameters<typeof SecretDialog>[0]> = {}): {
  submitted: SecretDraft[];
} {
  const submitted: SecretDraft[] = [];
  render(
    <SecretDialog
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

describe("SecretDialog validation", () => {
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

describe("SecretDialog edit mode", () => {
  const existing: SecretRecord = {
    id: "sec_1",
    key: "media_key",
    type: "login",
    maskedFields: {
      username: "alice@example.com",
      password: "sk-proj-••••••••",
      uris: [{ uri: "https://media.example.com", match: "host" }],
    },
    modes: { plain: false, inject: true, rest: true },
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
    // note is prefilled
    expect(document.querySelector<HTMLTextAreaElement>("#secret-note")?.value).toBe(
      "http://media.example.com:8096",
    );
  });
});
