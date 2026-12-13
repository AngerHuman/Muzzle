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
    // The report fires on entry into `discarding`, so a line that never ends
    // still reports (F14) — pre-fix it was silently dropped.
    expect(oversized).toEqual([4]);
  });

  test("calls onOversized before the newline that ends the oversized line", async () => {
    const oversized: number[] = [];
    const firedBeforeSecondChunk: number[] = [];
    async function* stream(): AsyncGenerator<Uint8Array> {
      // Crosses the 4-byte cap with no newline in sight.
      yield Buffer.from("0123456789");
      firedBeforeSecondChunk.push(oversized.length);
      yield Buffer.from("xxx\nok\n");
    }

    const lines: string[] = [];
    for await (const line of readLines(stream(), {
      maxBytes: 4,
      onOversized: (bytes) => oversized.push(bytes),
    })) {
      lines.push(line);
    }
    expect(oversized).toEqual([4]);
    expect(firedBeforeSecondChunk).toEqual([1]);
    expect(lines).toEqual(["ok"]);
  });

  test("reports an oversized line that never gets a newline (> cap)", async () => {
    // The execd client's premise (F14): a > 4 MiB response without a newline
    // must classify as `malformed` — `onOversized` fires before EOF, so the
    // client destroys the socket with `oversized` already set instead of
    // falling through to `closed`/`timeout`.
    const cap = 4 * 1024 * 1024;
    const oversized: number[] = [];
    const lines: string[] = [];
    for await (const line of readLines(chunks(Buffer.alloc(cap + 1, 0x61)), {
      maxBytes: cap,
      onOversized: (bytes) => oversized.push(bytes),
    })) {
      lines.push(line);
    }
    expect(oversized).toEqual([cap]);
    expect(lines).toEqual([]);
  });

  test("yields a trailing line without a newline at eof", async () => {
    const { lines } = await collect(chunks("abc"));
    expect(lines).toEqual(["abc"]);
  });

  test("defaults to 16 MiB", () => {
    expect(MAX_MESSAGE_BYTES).toBe(16 * 1024 * 1024);
  });
});
