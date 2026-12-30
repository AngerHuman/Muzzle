import { describe, expect, test } from "bun:test";
import { relationRuleTexts, validateSourceConfigForm } from "./source-config";
import type { SourceConfigDescriptor } from "./types";

/**
 * 0.10.14 T42 (DRY-03): the console adapter over the shared source-config
 * interpreter. The interpreter owns the rules; these tests pin the form-side
 * normalization (what the dialog sends) and the dialog wording for each
 * structured issue, so the console cannot drift from the server.
 */

const descriptor = (overrides: Partial<SourceConfigDescriptor> = {}): SourceConfigDescriptor => ({
  fields: [],
  together: [],
  atLeastOneOf: [],
  ...overrides,
});

describe("validateSourceConfigForm — normalization", () => {
  test("whitespace-only input is absent and never sent", () => {
    const d = descriptor({
      fields: [
        { name: "note", type: "string", required: false, label: "Note" },
        { name: "pw", type: "secret", required: true, label: "Password" },
      ],
    });
    expect(validateSourceConfigForm(d, { note: "   ", pw: "x" })).toEqual({
      error: null,
      config: { pw: "x" },
    });
    expect(validateSourceConfigForm(d, { note: "", pw: " " })).toEqual({
      error: "Password is required.",
      config: {},
    });
  });

  test("int fields are coerced with Number() like the JSON payload the server receives", () => {
    const d = descriptor({
      fields: [
        {
          name: "timeoutMs",
          type: "int",
          required: false,
          min: 100,
          max: 120_000,
          label: "Timeout",
        },
      ],
    });
    expect(validateSourceConfigForm(d, { timeoutMs: " 15000 " })).toEqual({
      error: null,
      config: { timeoutMs: 15_000 },
    });
    expect(validateSourceConfigForm(d, { timeoutMs: "1e999" })).toEqual({
      error: "Timeout must be a whole number between 100 and 120000.",
      config: {},
    });
    expect(validateSourceConfigForm(d, { timeoutMs: "abc" })).toEqual({
      error: "Timeout must be a whole number between 100 and 120000.",
      config: {},
    });
  });

  test("email is trimmed; env, enum, secret and string go verbatim", () => {
    const d = descriptor({
      fields: [
        { name: "email", type: "email", required: false, label: "Email" },
        { name: "tokenEnv", type: "env", required: false, label: "Token env" },
        { name: "format", type: "enum", required: false, values: ["kv", "cli"], label: "Format" },
        { name: "pw", type: "secret", required: false, maxLength: 8, label: "Password" },
        { name: "note", type: "string", required: false, maxLength: 8, label: "Note" },
      ],
    });
    expect(
      validateSourceConfigForm(d, {
        email: "  ops@example.com  ",
        tokenEnv: "MY_TOKEN",
        format: "cli",
        pw: " 123456 ",
        note: " 123456 ",
      }),
    ).toEqual({
      error: null,
      config: {
        email: "ops@example.com",
        tokenEnv: "MY_TOKEN",
        format: "cli",
        pw: " 123456 ",
        note: " 123456 ",
      },
    });
  });
});

describe("validateSourceConfigForm — dialog wording per shared issue", () => {
  test("required", () => {
    const d = descriptor({
      fields: [{ name: "email", type: "email", required: true, label: "Account email" }],
    });
    expect(validateSourceConfigForm(d, {}).error).toBe("Account email is required.");
  });

  test("email format and length use the shared 255 default", () => {
    const d = descriptor({
      fields: [{ name: "contact", type: "email", required: false, label: "Contact email" }],
    });
    expect(validateSourceConfigForm(d, { contact: "not-an-email" }).error).toBe(
      "Contact email must be a valid email address.",
    );
    expect(validateSourceConfigForm(d, { contact: `${"a".repeat(251)}@b.co` }).error).toBe(
      "Contact email must be at most 255 characters.",
    );
    expect(validateSourceConfigForm(d, { contact: `${"a".repeat(250)}@b.co` })).toEqual({
      error: null,
      config: { contact: `${"a".repeat(250)}@b.co` },
    });
  });

  test("env names are tested verbatim against the shared source-env rule", () => {
    const d = descriptor({
      fields: [{ name: "tokenEnv", type: "env", required: true, label: "Token env" }],
    });
    expect(validateSourceConfigForm(d, { tokenEnv: " MY_TOKEN" }).error).toBe(
      "Token env must be an environment variable name.",
    );
    expect(validateSourceConfigForm(d, { tokenEnv: "A".repeat(129) }).error).toBe(
      "Token env must be an environment variable name.",
    );
    expect(validateSourceConfigForm(d, { tokenEnv: "A".repeat(128) })).toEqual({
      error: null,
      config: { tokenEnv: "A".repeat(128) },
    });
  });

  test("enum membership is checked against the descriptor, not the rendered options", () => {
    const d = descriptor({
      fields: [
        { name: "format", type: "enum", required: false, values: ["kv", "cli"], label: "Format" },
      ],
    });
    expect(validateSourceConfigForm(d, { format: "json" }).error).toBe(
      "Format must be one of: kv, cli.",
    );
  });

  test("a valueless enum fails closed like the server (intentional tightening)", () => {
    // The old console accepted any value here while the server rejected
    // everything; the shared interpreter keeps the server's fail-closed rule.
    const d = descriptor({
      fields: [{ name: "format", type: "enum", required: false, label: "Format" }],
    });
    expect(validateSourceConfigForm(d, { format: "kv" }).error).toBe("Format must be one of: .");
  });

  test("string and secret maxLength is enforced on the verbatim value", () => {
    const d = descriptor({
      fields: [
        { name: "note", type: "string", required: false, maxLength: 8, label: "Note" },
        { name: "pw", type: "secret", required: false, maxLength: 8, label: "API secret" },
      ],
    });
    expect(validateSourceConfigForm(d, { note: "123456789" }).error).toBe(
      "Note must be at most 8 characters.",
    );
    expect(validateSourceConfigForm(d, { pw: "123456789" }).error).toBe(
      "API secret must be at most 8 characters.",
    );
  });

  test("relation issues render with the field labels", () => {
    const d = descriptor({
      fields: [
        { name: "clientId", type: "string", required: false, label: "API client ID" },
        { name: "clientSecret", type: "secret", required: false, label: "API client secret" },
        { name: "a", type: "string", required: false, label: "A" },
        { name: "b", type: "secret", required: false, label: "B" },
      ],
      together: [["clientId", "clientSecret"]],
      atLeastOneOf: ["a", "b"],
    });
    expect(validateSourceConfigForm(d, { clientId: "only-id", a: "x" }).error).toBe(
      "Provide all of API client ID, API client secret or none of them.",
    );
    expect(validateSourceConfigForm(d, { clientId: "id", clientSecret: "pw" }).error).toBe(
      "Provide one of: A, B.",
    );
    expect(validateSourceConfigForm(d, { clientId: "id", clientSecret: "pw", a: "x" })).toEqual({
      error: null,
      config: { clientId: "id", clientSecret: "pw", a: "x" },
    });
  });
});

describe("relationRuleTexts — hint wording", () => {
  test("lists atLeastOneOf first, then the together groups, with labels", () => {
    const d = descriptor({
      fields: [
        { name: "a", type: "string", required: false, label: "A" },
        { name: "b", type: "string", required: false, label: "B" },
        { name: "clientId", type: "string", required: false, label: "API client ID" },
        { name: "clientSecret", type: "secret", required: false, label: "API client secret" },
      ],
      together: [["clientId", "clientSecret"]],
      atLeastOneOf: ["a", "b"],
    });
    expect(relationRuleTexts(d)).toEqual([
      "Provide one of: A, B.",
      "Provide all of API client ID, API client secret or none of them.",
    ]);
  });

  test("falls back to the field name when the descriptor declares no label for it", () => {
    const d = descriptor({
      fields: [{ name: "a", type: "string", required: false, label: "A" }],
      atLeastOneOf: ["a", "missing"],
    });
    expect(relationRuleTexts(d)).toEqual(["Provide one of: A, missing."]);
  });
});
