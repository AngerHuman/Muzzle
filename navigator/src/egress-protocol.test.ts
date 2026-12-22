/**
 * Unit tests for the navigator egress wire helpers
 * (navigator/src/egress-protocol.ts): the LineReader framing (split,
 * overflow fail-closed, data-phase pending bytes) and the HELLO DTO
 * validation (every field shape the ingress relies on).
 */
import { describe, expect, test } from "bun:test";
import { LineReader, parseEgressHello } from "./egress-protocol";

const VALID_HELLO = {
  v: 1,
  sessionId: "bs_abc-123",
  exclaveId: "ex_1",
  token: "a".repeat(64),
  grantExpiresAt: 1_800_000_000_000,
  hubBootId: "123e4567-e89b-42d3-a456-426614174000",
};

describe("LineReader", () => {
  test("splits newline-delimited lines across chunks", () => {
    const reader = new LineReader();
    expect(reader.push(Buffer.from('READY\nOPEN {"a":1}\n'))).toEqual(["READY", 'OPEN {"a":1}']);
    expect(reader.push(Buffer.from("par"))).toEqual([]);
    expect(reader.push(Buffer.from("tial\n"))).toEqual(["partial"]);
  });

  test("keeps unterminated bytes as pending (data-phase leftover)", () => {
    const reader = new LineReader();
    reader.push(Buffer.from("OK\nraw"));
    expect(reader.pending.toString()).toBe("raw");
  });

  test("fails closed (null) when a line exceeds the control-line cap", () => {
    const reader = new LineReader();
    const big = Buffer.alloc(64 * 1024 + 1, 0x61);
    expect(reader.push(big)).toBeNull();
  });

  test("accepts a line exactly at the cap", () => {
    const reader = new LineReader();
    const exact = Buffer.concat([Buffer.alloc(64 * 1024 - 1, 0x61), Buffer.from("\n")]);
    const lines = reader.push(exact);
    expect(lines).toHaveLength(1);
    expect(lines?.[0]?.length).toBe(64 * 1024 - 1);
  });
});

describe("parseEgressHello", () => {
  test("accepts a valid HELLO", () => {
    const hello = parseEgressHello(JSON.stringify(VALID_HELLO));
    expect(hello).not.toBeNull();
    expect(hello?.sessionId).toBe("bs_abc-123");
    expect(hello?.token).toBe("a".repeat(64));
  });

  test("rejects non-JSON lines", () => {
    expect(parseEgressHello("not json")).toBeNull();
    expect(parseEgressHello("")).toBeNull();
  });

  test("rejects a wrong protocol version", () => {
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, v: 2 }))).toBeNull();
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, v: 0 }))).toBeNull();
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, v: "1" }))).toBeNull();
  });

  test("rejects malformed ids, tokens and boot ids", () => {
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, sessionId: "bad id" }))).toBeNull();
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, exclaveId: "" }))).toBeNull();
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, token: "short" }))).toBeNull();
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, token: "g".repeat(64) }))).toBeNull();
    expect(
      parseEgressHello(JSON.stringify({ ...VALID_HELLO, hubBootId: "not-a-uuid" })),
    ).toBeNull();
  });

  test("rejects a negative or non-integer grantExpiresAt", () => {
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, grantExpiresAt: -1 }))).toBeNull();
    expect(parseEgressHello(JSON.stringify({ ...VALID_HELLO, grantExpiresAt: 1.5 }))).toBeNull();
  });

  test("rejects missing fields", () => {
    const { token: _token, ...noToken } = VALID_HELLO;
    expect(parseEgressHello(JSON.stringify(noToken))).toBeNull();
  });
});
