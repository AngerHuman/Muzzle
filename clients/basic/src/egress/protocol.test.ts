import { describe, expect, test } from "bun:test";
import { LineReader, parseEgressOpen } from "./protocol";

describe("egress LineReader (exclave side)", () => {
  test("splits newline-delimited lines across chunks", () => {
    const reader = new LineReader();
    expect(reader.push(Buffer.from('OPEN {"host":"a.example",'))).toEqual([]);
    expect(reader.push(Buffer.from('"port":443}\nOK\n'))).toEqual([
      'OPEN {"host":"a.example","port":443}',
      "OK",
    ]);
  });

  test("keeps unterminated bytes as pending (data-phase leftover)", () => {
    const reader = new LineReader();
    reader.push(Buffer.from("OK\nraw"));
    expect(reader.pending.toString()).toBe("raw");
  });

  test("fails closed (null) when a line exceeds the control-line cap", () => {
    const reader = new LineReader();
    expect(reader.push(Buffer.alloc(64 * 1024 + 1, 0x61))).toBeNull();
  });
});

describe("parseEgressOpen", () => {
  test("accepts a valid OPEN payload", () => {
    const open = parseEgressOpen('{"host":"example.com","port":443}');
    expect(open).toEqual({ host: "example.com", port: 443 });
  });

  test("rejects non-JSON and wrong shapes", () => {
    expect(parseEgressOpen("not json")).toBeNull();
    expect(parseEgressOpen('{"host":"example.com"}')).toBeNull();
    expect(parseEgressOpen('{"host":"","port":443}')).toBeNull();
    expect(parseEgressOpen('{"host":"example.com","port":0}')).toBeNull();
    expect(parseEgressOpen('{"host":"example.com","port":70000}')).toBeNull();
    expect(parseEgressOpen('{"host":"example.com","port":"443"}')).toBeNull();
    expect(parseEgressOpen(`{"host":"${"a".repeat(254)}","port":443}`)).toBeNull();
  });
});
