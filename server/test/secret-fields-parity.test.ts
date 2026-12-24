import { describe, expect, test } from "bun:test";
import { SECRET_FIELDS_BY_TYPE, SECRET_TYPES, type SecretType } from "@muzzle/protocol/vocabulary";
import { parseStoredData } from "../src/features/secrets/types";
import { validateSecretData } from "../src/features/secrets/validation";

/**
 * F15 contract parity: the protocol's SECRET_FIELDS_BY_TYPE is the single
 * field vocabulary; the server's per-type data DTOs, the stored-data reader
 * and the web form must not drift from it. These generator-free checks pin
 * the parity behaviorally.
 */

/** A valid value for every protocol field name (uris has its own DTO shape). */
function validValueFor(field: string): unknown {
  if (field === "uris") return [{ uri: "https://example.com/", match: "host" }];
  return "x";
}

/** A data payload carrying every protocol field of the type. */
function fullData(type: SecretType): Record<string, unknown> {
  const data: Record<string, unknown> = {};
  for (const spec of SECRET_FIELDS_BY_TYPE[type]) {
    data[spec.name] = validValueFor(spec.name);
  }
  return data;
}

describe("secret field vocabulary parity (F15)", () => {
  test("every protocol field is accepted by the server data DTOs", () => {
    for (const type of SECRET_TYPES) {
      if (type === "custom") continue; // bound upstream, no local data DTO
      const data = validateSecretData(type, fullData(type));
      for (const spec of SECRET_FIELDS_BY_TYPE[type]) {
        if (spec.name === "uris") continue; // normalized: empty arrays drop the key
        expect(data, `${type}.${spec.name}`).toHaveProperty(spec.name);
      }
    }
  });

  test("protocol required fields are exactly the DTO-enforced ones", () => {
    for (const type of SECRET_TYPES) {
      if (type === "custom") continue;
      const required = SECRET_FIELDS_BY_TYPE[type]
        .filter((spec) => spec.required)
        .map((spec) => spec.name);
      // All required present, every optional absent: validates.
      const minimal: Record<string, unknown> = {};
      for (const spec of SECRET_FIELDS_BY_TYPE[type]) {
        if (spec.required) minimal[spec.name] = validValueFor(spec.name);
      }
      expect(() => validateSecretData(type, minimal), `${type} minimal`).not.toThrow();
      // Each required field omitted alone: rejected.
      for (const name of required) {
        const missing = { ...minimal };
        delete missing[name];
        expect(() => validateSecretData(type, missing), `${type} missing ${name}`).toThrow();
      }
      // Each optional field omitted alone: still validates.
      for (const spec of SECRET_FIELDS_BY_TYPE[type]) {
        if (spec.required) continue;
        const without = { ...fullData(type) };
        delete without[spec.name];
        expect(
          () => validateSecretData(type, without),
          `${type} without ${spec.name}`,
        ).not.toThrow();
      }
    }
  });

  test("the DTOs reject fields outside the protocol vocabulary (strict)", () => {
    for (const type of SECRET_TYPES) {
      if (type === "custom") continue;
      const bogus = { ...fullData(type), notAField: "x" };
      expect(() => validateSecretData(type, bogus), `${type} bogus field`).toThrow();
    }
  });

  test("custom secrets carry no local fields and no local data", () => {
    expect(SECRET_FIELDS_BY_TYPE.custom).toEqual([]);
    expect(() => validateSecretData("custom", {})).toThrow();
  });

  test("parseStoredData reads blobs carrying exactly the protocol fields", () => {
    for (const type of SECRET_TYPES) {
      if (type === "custom") continue;
      const blob = JSON.stringify({ type, ...fullData(type) });
      const { data, corrupt } = parseStoredData({ type, data: blob });
      expect(corrupt, `${type} corrupt`).toBe(false);
      // Every key the reader returns is the discriminator or a protocol field.
      const vocabulary = new Set(["type", ...SECRET_FIELDS_BY_TYPE[type].map((spec) => spec.name)]);
      for (const key of Object.keys(data)) {
        expect(vocabulary.has(key), `${type} unexpected key ${key}`).toBe(true);
      }
    }
  });

  test("parseStoredData fails closed on a type-mismatched blob", () => {
    const blob = JSON.stringify({ type: "login", password: "x" });
    expect(parseStoredData({ type: "card", data: blob }).corrupt).toBe(true);
    expect(parseStoredData({ type: "login", data: "not json" }).corrupt).toBe(true);
  });

  test("parseStoredData stays lenient about keys outside the vocabulary (documented)", () => {
    // Deliberate forward/backward compatibility: a row written by a newer (or
    // older) vocabulary keeps readable — reveal reads the fields it knows and
    // ignores the rest. Tightening this would corrupt existing rows.
    const blob = JSON.stringify({ type: "text", value: "x", futureField: "y" });
    const { data, corrupt } = parseStoredData({ type: "text", data: blob });
    expect(corrupt).toBe(false);
    expect(data).toHaveProperty("value");
  });
});
