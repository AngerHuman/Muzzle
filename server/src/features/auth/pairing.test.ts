import { describe, expect, test } from "bun:test";
import { PAIRING_TTL_MS, PairingCodes } from "./pairing";

describe("PairingCodes", () => {
  test("issues unique codes that redeem once", () => {
    const pairing = new PairingCodes();
    const first = pairing.issue();
    const second = pairing.issue();

    expect(first.code).not.toBe(second.code);
    expect(first.expiresIn).toBe(PAIRING_TTL_MS / 1000);
    expect(pairing.consume(first.code)).toBe(true);
    expect(pairing.consume(first.code)).toBe(false);
    expect(pairing.consume(second.code)).toBe(true);
  });

  test("expired codes are rejected and pruned", () => {
    const pairing = new PairingCodes();
    const { code } = pairing.issue(1_000);

    expect(pairing.consume(code, 1_000 + PAIRING_TTL_MS)).toBe(false);

    const fresh = pairing.issue(1_000 + PAIRING_TTL_MS).code;
    expect(pairing.consume(fresh, 1_000 + PAIRING_TTL_MS)).toBe(true);
  });

  test("caps outstanding codes", () => {
    const pairing = new PairingCodes();
    const codes = Array.from({ length: 40 }, () => pairing.issue().code);

    // The oldest were evicted; the newest still work.
    expect(pairing.consume(codes[0] ?? "")).toBe(false);
    expect(pairing.consume(codes[39] ?? "")).toBe(true);
  });
});
