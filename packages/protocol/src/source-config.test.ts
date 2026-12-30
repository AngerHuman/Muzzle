import { describe, expect, test } from "bun:test";
import {
  DEFAULT_EMAIL_MAX_LENGTH,
  interpretSourceConfig,
  type SourceConfigIssue,
  type SourceConfigRuleSet,
} from "./source-config";

/**
 * DRY-03 (0.10.14 T42): the shared source-config interpreter is the ONE place
 * the field rules (email/env/enum/int/string/secret) and the relation rules
 * (`together`, `atLeastOneOf`) are interpreted. The server adapter
 * (server/src/features/sources/config-schema.ts) and the console adapter
 * (web/src/shared/source-config.ts) only map these structured issues to their
 * own wording, so these tests pin the codes, the normalization and the
 * fail-closed edges both surfaces inherit.
 */

const rules = (overrides: Partial<SourceConfigRuleSet> = {}): SourceConfigRuleSet => ({
  fields: [],
  together: [],
  atLeastOneOf: [],
  ...overrides,
});

const firstIssue = (result: ReturnType<typeof interpretSourceConfig>): SourceConfigIssue => {
  if (result.ok) throw new Error("expected issues, got a normalized record");
  const issue = result.issues[0];
  if (issue === undefined) throw new Error("expected at least one issue");
  return issue;
};

describe("interpretSourceConfig — input shape", () => {
  test("rejects non-objects with not_an_object", () => {
    for (const raw of [null, undefined, 42, "config", ["a"], true]) {
      expect(firstIssue(interpretSourceConfig(rules(), raw))).toEqual({ code: "not_an_object" });
    }
  });

  test("drops unknown keys — the schema is an allow-list", () => {
    const result = interpretSourceConfig(rules({ fields: [{ name: "a", type: "string" }] }), {
      a: "x",
      smuggled: "y",
    });
    expect(result).toEqual({ ok: true, value: { a: "x" } });
  });
});

describe("interpretSourceConfig — presence and required", () => {
  const schema = rules({
    fields: [
      { name: "req", type: "string", required: true },
      { name: "opt", type: "string" },
    ],
  });

  test("an absent required field yields required; absent optional is omitted", () => {
    expect(firstIssue(interpretSourceConfig(schema, {}))).toEqual({
      code: "required",
      field: "req",
    });
    expect(interpretSourceConfig(schema, { req: "x" })).toEqual({ ok: true, value: { req: "x" } });
  });

  test("undefined, null and the empty string all count as absent", () => {
    for (const raw of [{ req: undefined }, { req: null }, { req: "" }]) {
      expect(firstIssue(interpretSourceConfig(schema, raw))).toEqual({
        code: "required",
        field: "req",
      });
    }
  });

  test("a whitespace-only string is present, not absent (server semantics)", () => {
    // The server stores what it receives; only the console adapter maps
    // whitespace-only input to absent before calling the interpreter.
    expect(interpretSourceConfig(schema, { req: " " })).toEqual({ ok: true, value: { req: " " } });
  });
});

describe("interpretSourceConfig — email", () => {
  const schema = rules({ fields: [{ name: "email", type: "email", required: true }] });

  test("accepts a valid address and trims it", () => {
    expect(interpretSourceConfig(schema, { email: "  ops@example.com  " })).toEqual({
      ok: true,
      value: { email: "ops@example.com" },
    });
  });

  test("rejects a missing @ and non-strings with email_format", () => {
    expect(firstIssue(interpretSourceConfig(schema, { email: "nope" }))).toEqual({
      code: "email_format",
      field: "email",
    });
    expect(firstIssue(interpretSourceConfig(schema, { email: 42 }))).toEqual({
      code: "email_format",
      field: "email",
    });
  });

  test("enforces maxLength with the shared 255 default", () => {
    expect(DEFAULT_EMAIL_MAX_LENGTH).toBe(255);
    const over = `${"a".repeat(251)}@b.co`; // 256 chars
    expect(firstIssue(interpretSourceConfig(schema, { email: over }))).toEqual({
      code: "email_too_long",
      field: "email",
      maxLength: 255,
    });
    const at = `${"a".repeat(250)}@b.co`; // exactly 255
    expect(interpretSourceConfig(schema, { email: at })).toEqual({
      ok: true,
      value: { email: at },
    });
  });

  test("honours a declared maxLength", () => {
    const capped = rules({
      fields: [{ name: "email", type: "email", maxLength: 10 }],
    });
    expect(firstIssue(interpretSourceConfig(capped, { email: "a@longdomain.co" }))).toEqual({
      code: "email_too_long",
      field: "email",
      maxLength: 10,
    });
    expect(interpretSourceConfig(capped, { email: "a@b.co" })).toEqual({
      ok: true,
      value: { email: "a@b.co" },
    });
  });
});

describe("interpretSourceConfig — env", () => {
  const schema = rules({ fields: [{ name: "tokenEnv", type: "env", required: true }] });

  test("accepts the shared source-env rule and stores the value verbatim", () => {
    expect(interpretSourceConfig(schema, { tokenEnv: "MY_TOKEN" })).toEqual({
      ok: true,
      value: { tokenEnv: "MY_TOKEN" },
    });
    expect(interpretSourceConfig(schema, { tokenEnv: "A".repeat(128) })).toEqual({
      ok: true,
      value: { tokenEnv: "A".repeat(128) },
    });
  });

  test("rejects bad names, over-length names and padded values with env_name", () => {
    for (const raw of ["1BAD", "A".repeat(129), " MY_TOKEN", "MY TOKEN", 42]) {
      expect(firstIssue(interpretSourceConfig(schema, { tokenEnv: raw }))).toEqual({
        code: "env_name",
        field: "tokenEnv",
      });
    }
  });
});

describe("interpretSourceConfig — secret and string", () => {
  test("secret rejects non-strings and over-length values, stores verbatim", () => {
    const schema = rules({
      fields: [{ name: "pw", type: "secret", required: true, maxLength: 8 }],
    });
    expect(firstIssue(interpretSourceConfig(schema, { pw: 42 }))).toEqual({
      code: "secret_empty",
      field: "pw",
    });
    expect(firstIssue(interpretSourceConfig(schema, { pw: "123456789" }))).toEqual({
      code: "too_long",
      field: "pw",
      maxLength: 8,
    });
    expect(interpretSourceConfig(schema, { pw: " 123456 " })).toEqual({
      ok: true,
      value: { pw: " 123456 " },
    });
  });

  test("string rejects non-strings and over-length values", () => {
    const schema = rules({ fields: [{ name: "note", type: "string", maxLength: 4 }] });
    expect(firstIssue(interpretSourceConfig(schema, { note: 42 }))).toEqual({
      code: "not_string",
      field: "note",
    });
    expect(firstIssue(interpretSourceConfig(schema, { note: "too long" }))).toEqual({
      code: "too_long",
      field: "note",
      maxLength: 4,
    });
    expect(interpretSourceConfig(schema, { note: "four" })).toEqual({
      ok: true,
      value: { note: "four" },
    });
  });
});

describe("interpretSourceConfig — int", () => {
  const schema = rules({
    fields: [{ name: "timeoutMs", type: "int", min: 100, max: 120_000 }],
  });

  test("accepts a safe integer inside the declared bounds", () => {
    expect(interpretSourceConfig(schema, { timeoutMs: 15_000 })).toEqual({
      ok: true,
      value: { timeoutMs: 15_000 },
    });
  });

  test("rejects non-numbers, floats, NaN, Infinity and out-of-range values", () => {
    for (const raw of ["15000", 1.5, Number.NaN, Number.POSITIVE_INFINITY, 99, 120_001, true]) {
      expect(firstIssue(interpretSourceConfig(schema, { timeoutMs: raw }))).toEqual({
        code: "int_range",
        field: "timeoutMs",
        min: 100,
        max: 120_000,
      });
    }
  });

  test("falls back to the safe-integer bounds when none are declared", () => {
    const unbounded = rules({ fields: [{ name: "n", type: "int" }] });
    expect(firstIssue(interpretSourceConfig(unbounded, { n: "x" }))).toEqual({
      code: "int_range",
      field: "n",
      min: Number.MIN_SAFE_INTEGER,
      max: Number.MAX_SAFE_INTEGER,
    });
    expect(interpretSourceConfig(unbounded, { n: 0 })).toEqual({ ok: true, value: { n: 0 } });
  });
});

describe("interpretSourceConfig — enum", () => {
  test("accepts a listed value and rejects anything else", () => {
    const schema = rules({
      fields: [{ name: "format", type: "enum", values: ["kv", "cli"] }],
    });
    expect(interpretSourceConfig(schema, { format: "cli" })).toEqual({
      ok: true,
      value: { format: "cli" },
    });
    expect(firstIssue(interpretSourceConfig(schema, { format: "json" }))).toEqual({
      code: "enum_membership",
      field: "format",
      values: ["kv", "cli"],
    });
    expect(firstIssue(interpretSourceConfig(schema, { format: 42 }))).toEqual({
      code: "enum_membership",
      field: "format",
      values: ["kv", "cli"],
    });
  });

  test("fails closed when the schema declares no values", () => {
    // Intentional tightening (0.10.14 T42): the old console accepted any
    // value for a valueless enum while the server rejected everything. A
    // valueless enum is a schema bug; the shared rule is the server's
    // fail-closed one.
    const schema = rules({ fields: [{ name: "format", type: "enum" }] });
    expect(firstIssue(interpretSourceConfig(schema, { format: "kv" }))).toEqual({
      code: "enum_membership",
      field: "format",
      values: [],
    });
  });
});

describe("interpretSourceConfig — relation rules", () => {
  const schema = rules({
    fields: [
      { name: "clientId", type: "string" },
      { name: "clientSecret", type: "secret" },
      { name: "a", type: "string" },
      { name: "b", type: "string" },
    ],
    together: [["clientId", "clientSecret"]],
    atLeastOneOf: ["a", "b"],
  });

  test("accepts a complete together group and one atLeastOneOf field", () => {
    expect(interpretSourceConfig(schema, { clientId: "id", clientSecret: "pw", a: "x" })).toEqual({
      ok: true,
      value: { clientId: "id", clientSecret: "pw", a: "x" },
    });
  });

  test("rejects a partial together group with together_partial", () => {
    expect(firstIssue(interpretSourceConfig(schema, { clientId: "id", a: "x" }))).toEqual({
      code: "together_partial",
      group: ["clientId", "clientSecret"],
    });
  });

  test("rejects an empty atLeastOneOf with at_least_one_missing", () => {
    expect(
      firstIssue(interpretSourceConfig(schema, { clientId: "id", clientSecret: "pw" })),
    ).toEqual({ code: "at_least_one_missing", fields: ["a", "b"] });
  });

  test("accepts none of a together group", () => {
    expect(interpretSourceConfig(schema, { a: "x" })).toEqual({ ok: true, value: { a: "x" } });
  });

  test("field issues suppress relation issues (fail-fast order)", () => {
    const result = interpretSourceConfig(schema, { clientId: 42 });
    if (result.ok) throw new Error("expected issues");
    expect(result.issues.map((issue) => issue.code)).toEqual(["not_string"]);
  });

  test("issues follow declaration order: fields, then together, then atLeastOneOf", () => {
    const multi = rules({
      fields: [
        { name: "p", type: "string" },
        { name: "q", type: "string" },
        { name: "a", type: "string" },
        { name: "b", type: "string" },
      ],
      together: [["p", "q"]],
      atLeastOneOf: ["a", "b"],
    });
    const result = interpretSourceConfig(multi, { p: "x" });
    if (result.ok) throw new Error("expected issues");
    expect(result.issues.map((issue) => issue.code)).toEqual([
      "together_partial",
      "at_least_one_missing",
    ]);
  });
});
