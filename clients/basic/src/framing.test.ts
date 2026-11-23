import { describe, expect, test } from "bun:test";
import { MAX_MESSAGE_BYTES, readLines } from "./framing";

async function* chunks(...parts: (string | Uint8Array)[]): AsyncGenerator<Uint8Array> {
  for (const part of parts) {
    yield typeof part === "string" ? Buffer.from(part) : part;
  }
}

async function collect(stream: AsyncIterable<Uint8Array>, maxBytes?: number) {
  const lines: string[] = [];
  const oversized: number[] = [];

  for await (const line of readLines(stream, {
    maxBytes,
    onOversized: (bytes) => oversized.push(bytes),
  })) {
    lines.push(line);
  }

  return { lines, oversized };
}

describe("readLines", () => {
  test("reassembles lines split across chunks", async () => {
    const { lines } = await collect(chunks("hel", "lo\nwor", "ld\n"));
    expect(lines).toEqual(["hello", "world"]);
  });

  test("keeps carriage returns for the caller to trim", async () => {
    const { lines } = await collect(chunks("abc\r\n"));
    expect(lines).toEqual(["abc\r"]);
  });

  test("accepts a line exactly at the limit", async () => {
    const { lines, oversized } = await collect(chunks("abcd\n"), 4);
    expect(lines).toEqual(["abcd"]);
    expect(oversized).toEqual([]);
  });

  test("drops an oversized line and resynchronises", async () => {
    const { lines, oversized } = await collect(chunks("0123456789\nok\n"), 4);
    expect(lines).toEqual(["ok"]);
    expect(oversized).toEqual([4]);
  });

  test("drops an oversized line spanning several chunks", async () => {
    const { lines, oversized } = await collect(chunks("01234", "56789\nok\n"), 4);
    expect(lines).toEqual(["ok"]);
    expect(oversized).toEqual([4]);
  });

  test("drops an oversized final line without a newline", async () => {
    const { lines, oversized } = await collect(chunks("0123456789"), 4);
    expect(lines).toEqual([]);
    expect(oversized).toEqual([]);
  });

  test("yields a trailing line without a newline at eof", async () => {
    const { lines } = await collect(chunks("abc"));
    expect(lines).toEqual(["abc"]);
  });

  test("defaults to 16 MiB", () => {
    expect(MAX_MESSAGE_BYTES).toBe(16 * 1024 * 1024);
  });
});
