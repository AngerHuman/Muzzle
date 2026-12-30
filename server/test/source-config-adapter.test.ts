import { describe, expect, test } from "bun:test";
import { type ConfigSchema, validateConfig } from "../src/features/sources/config-schema";

/**
 * 0.10.14 T42 (DRY-03): the server adapter over the shared source-config
 * interpreter (@muzzle/protocol/source-config). The interpreter owns the
 * rules; these tests pin that the adapter still renders the exact API wording
 * the server has always returned for every structured issue code, so wiring
 * the shared interpreter in cannot silently change the wire contract.
 */

const schema = (overrides: Partial<ConfigSchema> = {}): ConfigSchema => ({
  fields: [],
  together: [],
  atLeastOneOf: [],
  ...overrides,
});

describe("validateConfig — server wording per shared issue code", () => {
  test("not_an_object", () => {
    expect(() => validateConfig(schema(), null)).toThrow('Field "config" must be an object.');
    expect(() => validateConfig(schema(), [1])).toThrow('Field "config" must be an object.');
  });

  test("required", () => {
    const s = schema({ fields: [{ name: "email", type: "email", required: true }] });
    expect(() => validateConfig(s, {})).toThrow('Field "config.email" is required.');
  });

  test("email_format and email_too_long both render the email wording", () => {
    const s = schema({ fields: [{ name: "email", type: "email", required: true }] });
    expect(() => validateConfig(s, { email: "nope" })).toThrow(
      'Field "config.email" must be a valid email address.',
    );
    expect(() => validateConfig(s, { email: `${"a".repeat(251)}@b.co` })).toThrow(
      'Field "config.email" must be a valid email address.',
    );
  });

  test("env_name", () => {
    const s = schema({ fields: [{ name: "tokenEnv", type: "env", required: true }] });
    expect(() => validateConfig(s, { tokenEnv: "1BAD" })).toThrow(
      'Field "config.tokenEnv" must be an environment variable name.',
    );
  });

  test("secret_empty and too_long", () => {
    const s = schema({ fields: [{ name: "pw", type: "secret", required: true, maxLength: 8 }] });
    expect(() => validateConfig(s, { pw: 42 })).toThrow(
      'Field "config.pw" must be a non-empty string.',
    );
    expect(() => validateConfig(s, { pw: "123456789" })).toThrow(
      'Field "config.pw" must be at most 8 characters.',
    );
  });

  test("not_string and too_long for string fields", () => {
    const s = schema({ fields: [{ name: "note", type: "string", maxLength: 4 }] });
    expect(() => validateConfig(s, { note: 42 })).toThrow('Field "config.note" must be a string.');
    expect(() => validateConfig(s, { note: "too long" })).toThrow(
      'Field "config.note" must be at most 4 characters.',
    );
  });

  test("int_range renders the effective bounds", () => {
    const s = schema({ fields: [{ name: "timeoutMs", type: "int", min: 100, max: 120_000 }] });
    expect(() => validateConfig(s, { timeoutMs: 99 })).toThrow(
      'Field "config.timeoutMs" must be an integer between 100 and 120000.',
    );
    const unbounded = schema({ fields: [{ name: "n", type: "int" }] });
    expect(() => validateConfig(unbounded, { n: "x" })).toThrow(
      `Field "config.n" must be an integer between ${Number.MIN_SAFE_INTEGER} and ${Number.MAX_SAFE_INTEGER}.`,
    );
  });

  test("enum_membership", () => {
    const s = schema({ fields: [{ name: "format", type: "enum", values: ["kv", "cli"] }] });
    expect(() => validateConfig(s, { format: "json" })).toThrow(
      'Field "config.format" must be one of: kv, cli.',
    );
  });

  test("together_partial", () => {
    const s = schema({
      fields: [
        { name: "clientId", type: "string" },
        { name: "clientSecret", type: "secret" },
      ],
      together: [["clientId", "clientSecret"]],
    });
    expect(() => validateConfig(s, { clientId: "id" })).toThrow(
      'Provide both "config.clientId" and "config.clientSecret", or neither.',
    );
  });

  test("at_least_one_missing", () => {
    const s = schema({
      fields: [
        { name: "a", type: "string" },
        { name: "b", type: "string" },
      ],
      atLeastOneOf: ["a", "b"],
    });
    expect(() => validateConfig(s, {})).toThrow('Provide either "config.a" or "config.b".');
  });
});

describe("validateConfig — normalization is unchanged", () => {
  test("trims email, stores env/secret/string verbatim, drops unknown keys", () => {
    const s = schema({
      fields: [
        { name: "email", type: "email", required: true },
        { name: "tokenEnv", type: "env" },
        { name: "pw", type: "secret" },
        { name: "note", type: "string" },
        { name: "timeoutMs", type: "int" },
      ],
    });
    expect(
      validateConfig(s, {
        email: "  ops@example.com  ",
        tokenEnv: "MY_TOKEN",
        pw: "  pw  ",
        note: "  note  ",
        timeoutMs: 15_000,
        smuggled: "drop-me",
      }),
    ).toEqual({
      email: "ops@example.com",
      tokenEnv: "MY_TOKEN",
      pw: "  pw  ",
      note: "  note  ",
      timeoutMs: 15_000,
    });
  });
});
