import { describe, expect, test } from "bun:test";
import {
  FlagEnvDto,
  isProductionNodeEnv,
  NodeEnvDto,
  PortEnvDto,
  parseFlagEnv,
  parsePortEnv,
  parseStrictBooleanEnv,
  StrictBooleanEnvDto,
} from "./env";
import { MAX_PORT } from "./vocabulary";

/**
 * DRY-06 / SSOT-14 (0.10.12): the shared env contracts are the ONE parse every
 * runtime (Hub, navigator, exclave client) delegates to. These matrices pin
 * the semantics — case, blank, junk and explicit false for the strict boolean
 * security opt-in; the strict flag; the port bounds and coercion quirks; the
 * NODE_ENV signal — so no caller can drift back to a local copy.
 */

describe("parseStrictBooleanEnv — the security opt-in contract", () => {
  test("explicit truthy keywords enable, any case, trimmed", () => {
    for (const raw of ["1", "true", "TRUE", "True", "yes", "YES", " true ", "\tyes\n"]) {
      expect(parseStrictBooleanEnv(raw), JSON.stringify(raw)).toEqual({ value: true, junk: null });
    }
  });

  test("explicit falsy keywords read as false without junk", () => {
    for (const raw of ["0", "false", "FALSE", "no", "No", " false "]) {
      expect(parseStrictBooleanEnv(raw), JSON.stringify(raw)).toEqual({ value: false, junk: null });
    }
  });

  test("absent and blank read as false without junk", () => {
    expect(parseStrictBooleanEnv(undefined)).toEqual({ value: false, junk: null });
    expect(parseStrictBooleanEnv("")).toEqual({ value: false, junk: null });
    expect(parseStrictBooleanEnv("   ")).toEqual({ value: false, junk: null });
  });

  test("junk fails closed and is reported for the caller's warning", () => {
    for (const raw of ["yep", "2", "on", "off", "tru", "1.0", "truee"]) {
      expect(parseStrictBooleanEnv(raw), JSON.stringify(raw)).toEqual({ value: false, junk: raw });
    }
  });

  test("the DTO class itself is a Validator subclass with the strict options", () => {
    expect(StrictBooleanEnvDto.validate({ value: "maybe" }).ok).toBe(false);
    expect(StrictBooleanEnvDto.validate({ value: "yes" }).ok).toBe(true);
  });
});

describe("parseFlagEnv — the strict 0/1 flag", () => {
  test("only the exact string 1 enables", () => {
    expect(parseFlagEnv("1")).toBe(true);
    for (const raw of ["0", "", "  ", "true", "yes", "2", " 1", "1 ", "01", undefined]) {
      expect(parseFlagEnv(raw), JSON.stringify(raw)).toBe(false);
    }
  });

  test("the DTO rejects junk instead of trimming it into validity", () => {
    expect(FlagEnvDto.validate({ value: " 1" }).ok).toBe(false);
    expect(FlagEnvDto.validate({ value: "1" }).ok).toBe(true);
  });
});

describe("parsePortEnv — the shared port contract", () => {
  test("valid ports parse, bounded by the shared MAX_PORT", () => {
    expect(parsePortEnv("1")).toBe(1);
    expect(parsePortEnv("8443")).toBe(8443);
    expect(parsePortEnv(String(MAX_PORT))).toBe(MAX_PORT);
    expect(parsePortEnv(" 8444 ")).toBe(8444);
  });

  test("Number() coercion quirks are part of the contract", () => {
    expect(parsePortEnv("0x20f0")).toBe(8432);
    expect(parsePortEnv("1e4")).toBe(10_000);
  });

  test("absent, blank, junk and out-of-range read as absent (caller fallback)", () => {
    for (const raw of [
      undefined,
      "",
      "   ",
      "abc",
      "0",
      "-1",
      "1.5",
      String(MAX_PORT + 1),
      "9".repeat(30),
    ]) {
      expect(parsePortEnv(raw), JSON.stringify(raw)).toBeUndefined();
    }
  });

  test("the DTO class is the shared Validator subclass", () => {
    expect(PortEnvDto.validate({ value: "65536" }).ok).toBe(false);
    expect(PortEnvDto.validate({ value: "8443" }).ok).toBe(true);
  });
});

describe("isProductionNodeEnv — the NODE_ENV signal", () => {
  test("only the exact string production signals production", () => {
    expect(isProductionNodeEnv("production")).toBe(true);
    for (const raw of ["development", "test", "Production", " production", "", undefined]) {
      expect(isProductionNodeEnv(raw), JSON.stringify(raw)).toBe(false);
    }
  });

  test("the DTO class is a Validator subclass", () => {
    expect(NodeEnvDto.validate({ value: "production" }).ok).toBe(true);
    expect(NodeEnvDto.validate({ value: 42 }).ok).toBe(false);
  });
});
