import { describe, expect, test } from "bun:test";
import { DEFAULT_SECRET_MODES } from "@muzzle/protocol";
import { Validator } from "@muzzle/validator";
import { SecretModesDto, SecretUriDto, validateSecretCreate } from "./validation";

/**
 * SSOT-16 (0.10.12): the structured-input DTOs of the secrets feature are
 * `Validator` subclasses — they inherit the static `validate` /
 * `validatePartial` semantics instead of relying on a parallel compilation
 * path — while keeping their existing decorators, defaults, messages and
 * strict unknown-key policy.
 */
describe("SecretUriDto and SecretModesDto extend Validator (SSOT-16)", () => {
  test("both classes inherit the Validator statics", () => {
    expect(SecretUriDto.prototype instanceof Validator).toBe(true);
    expect(SecretModesDto.prototype instanceof Validator).toBe(true);
    expect(typeof SecretUriDto.validate).toBe("function");
    expect(typeof SecretModesDto.validate).toBe("function");
    expect(typeof SecretUriDto.validatePartial).toBe("function");
    expect(typeof SecretModesDto.validatePartial).toBe("function");
  });

  test("SecretUriDto keeps its decorators: uri required, match defaults, strict keys", () => {
    const ok = SecretUriDto.validate({ uri: "https://example.com" });
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.value.uri).toBe("https://example.com");
      expect(ok.value.match).toBe("default");
    }

    // An absent uri fails; an explicit null match is rejected, not defaulted.
    expect(SecretUriDto.validate({ match: "default" }).ok).toBe(false);
    expect(SecretUriDto.validate({ uri: "" }).ok).toBe(false);
    expect(SecretUriDto.validate({ uri: "https://example.com", match: null }).ok).toBe(false);
    expect(SecretUriDto.validate({ uri: "https://example.com", match: "bogus" }).ok).toBe(false);
    // Strict options: an unknown key is rejected, not silently stripped.
    expect(SecretUriDto.validate({ uri: "https://example.com", extra: 1 }).ok).toBe(false);
  });

  test("SecretModesDto defaults to the protocol fail-closed modes and rejects bad shapes", () => {
    const result = SecretModesDto.validate({});
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.value).toEqual(DEFAULT_SECRET_MODES);
    }

    expect(SecretModesDto.validate({ plain: "yes" }).ok).toBe(false);
    // Strict options: a typo'd mode key is rejected, not stripped.
    expect(SecretModesDto.validate({ plain: true, injects: true }).ok).toBe(false);
  });

  test("the create envelope still nests both DTOs with the same behavior as before", () => {
    const created = validateSecretCreate({ key: "dto_key", value: "v" });
    expect(created.modes).toEqual(DEFAULT_SECRET_MODES);
    expect(created.requireApproval).toBe(true);

    const opened = validateSecretCreate({
      key: "dto_key",
      value: "v",
      modes: { inject: true },
    });
    expect(opened.modes).toEqual({ plain: false, inject: true, browser: false });

    // The envelope's strict unknown-key policy still reaches the nested DTO.
    expect(() =>
      validateSecretCreate({ key: "dto_key", value: "v", modes: { injects: true } }),
    ).toThrow();
  });
});
