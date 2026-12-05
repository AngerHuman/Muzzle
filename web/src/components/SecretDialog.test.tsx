import { afterEach, describe, expect, test } from "bun:test";
import { cleanup, render, submitForm, submitFormAsync, type } from "../../test/render";
import { MAX_URIS, type SecretDraft, type SecretRecord } from "../shared/types";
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

  test("local login secret prefills URIs from maskedFields and stays editable", () => {
    renderDialog({ secret: existing });
    const uris = document.querySelector<HTMLTextAreaElement>("#secret-uris");
    expect(uris?.value).toBe("https://media.example.com");
    expect(uris?.readOnly).toBe(false);
    const hint = uris?.closest(".field")?.querySelector(".field__hint");
    expect(hint?.textContent).toContain("One per line; used for autofill matching.");
  });
});

describe("SecretDialog bound secret", () => {
  // Real wire shape of a bound row: maskedFields is empty (no local payload)
  // and the synced URIs arrive at the top level via the read-model enricher.
  const bound: SecretRecord = {
    id: "sec_ext",
    key: "vault_login",
    type: "login",
    origin: "external",
    source: "vaultwarden",
    maskedFields: {},
    uris: [{ uri: "https://app.vaultwarden.example", match: "host" }],
    modes: { plain: false, inject: true, rest: true },
    allowedDomains: [],
    allowedBins: [],
    note: "",
    updatedAt: "2026-01-01T00:00:00.000Z",
  };

  test("URIs textarea is read-only, prefilled with synced URIs and points at the source", () => {
    renderDialog({ secret: bound });
    const uris = document.querySelector<HTMLTextAreaElement>("#secret-uris");
    expect(uris?.readOnly).toBe(true);
    expect(uris?.placeholder).toBe("stored in the source");
    expect(uris?.value).toBe("https://app.vaultwarden.example");
    const hint = uris?.closest(".field")?.querySelector(".field__hint");
    expect(hint?.textContent).toContain("Synced from vaultwarden");
  });

  test("URIs hint falls back to 'the external source' when the record has no source", () => {
    const { source: _source, ...withoutSource } = bound;
    renderDialog({ secret: withoutSource });
    const uris = document.querySelector<HTMLTextAreaElement>("#secret-uris");
    const hint = uris?.closest(".field")?.querySelector(".field__hint");
    expect(hint?.textContent).toContain("the external source");
  });

  test("payload fields are read-only with the stored-in-the-source placeholder", () => {
    renderDialog({ secret: bound });
    for (const id of ["#secret-field-username", "#secret-field-password"]) {
      const field = document.querySelector<HTMLInputElement>(id);
      expect(field?.readOnly).toBe(true);
      expect(field?.placeholder).toBe("stored in the source");
    }
  });

  test("policy fields stay editable and submitting succeeds", async () => {
    const { submitted } = renderDialog({ secret: bound });
    const note = document.querySelector<HTMLTextAreaElement>("#secret-note");
    const domains = document.querySelector<HTMLInputElement>("#secret-domains");
    const bins = document.querySelector<HTMLInputElement>("#secret-bins");
    expect(note?.readOnly).toBe(false);
    expect(domains?.readOnly).toBe(false);
    expect(bins?.readOnly).toBe(false);
    type("#secret-note", "synced from Vaultwarden");
    type("#secret-domains", "app.vaultwarden.example");
    type("#secret-bins", "curl");
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(1);
    expect(submitted[0]?.note).toBe("synced from Vaultwarden");
    expect(submitted[0]?.allowedDomains).toEqual(["app.vaultwarden.example"]);
    expect(submitted[0]?.allowedBins).toEqual(["curl"]);
  });

  test("submitting succeeds even when upstream synced more URIs than MAX_URIS", async () => {
    const manyUris = Array.from({ length: MAX_URIS + 1 }, (_, index) => ({
      uri: `https://host-${index}.example`,
      match: "host",
    }));
    const { submitted } = renderDialog({
      secret: { ...bound, uris: manyUris },
    });
    await submitFormAsync(document.body as unknown as HTMLElement);
    expect(submitted.length).toBe(1);
    expect(document.querySelector(".form-error")?.textContent ?? "").not.toContain("URIs");
  });
});
