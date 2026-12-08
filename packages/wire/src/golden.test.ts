import { describe, expect, test } from "bun:test";
import {
  byeSpec,
  decodeMessage,
  encodeMessage,
  helloSpec,
  opSpec,
  pingSpec,
  type WireFrame,
  WireFrameReader,
} from "./index";

const hex = (bytes: Uint8Array): string =>
  Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

describe("golden frames (16-byte header, big-endian)", () => {
  test("hello seq=0", () => {
    const value = {
      min: 2,
      max: 2,
      tenant: "t",
      agentId: "a",
      instanceId: "i",
      bootId: "b",
      nonce: "n",
      resume: null,
      capabilities: ["x"],
      clientTime: "now",
    };
    const frame = encodeMessage(helloSpec, value, { seq: 0 });
    expect(hex(frame)).toBe(
      "4d5a3200" + // magic
        "02" + // version
        "01" + // type HELLO
        "0000" + // flags
        "00000000" + // seq 0
        "0000008c" + // bodyLen 140
        "7b226d696e223a322c226d6178223a322c2274656e616e74223a2274222c226167656e744964223a2261222c22696e7374616e63654964223a2269222c22626f6f744964223a2262222c226e6f6e6365223a226e222c22726573756d65223a6e756c6c2c226361706162696c6974696573223a5b2278225d2c22636c69656e7454696d65223a226e6f77227d",
    );
    const frames = new WireFrameReader().push(frame);
    expect(decodeMessage(helloSpec, frames[0] as WireFrame)).toEqual(value);
  });

  test("op seq=5", () => {
    const value = { opId: 7, method: "ping", params: { k: 1 }, deadlineMs: 1000 };
    const frame = encodeMessage(opSpec, value, { seq: 5 });
    expect(hex(frame)).toBe(
      "4d5a3200" +
        "02" +
        "10" + // type OP
        "0000" +
        "00000005" + // seq 5
        "0000003d" + // bodyLen 61
        "7b226f704964223a372c226d6574686f64223a2270696e67222c22706172616d73223a7b226b223a317d2c22646561646c696e654d73223a313030307d",
    );
  });

  test("ping seq=9", () => {
    const frame = encodeMessage(pingSpec, { ts: 123 }, { seq: 9 });
    expect(hex(frame)).toBe(
      "4d5a3200" +
        "02" +
        "30" + // type PING
        "0000" +
        "00000009" +
        "0000000a" + // bodyLen 10
        "7b227473223a3132337d",
    );
  });

  test("bye seq=42", () => {
    const frame = encodeMessage(byeSpec, { code: 1001, reason: "shutdown" }, { seq: 42 });
    expect(hex(frame)).toBe(
      "4d5a3200" +
        "02" +
        "7f" + // type BYE
        "0000" +
        "0000002a" + // seq 42
        "00000021" + // bodyLen 33
        "7b22636f6465223a313030312c22726561736f6e223a2273687574646f776e227d",
    );
  });
});
