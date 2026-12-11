import { describe, expect, test } from "bun:test";
import { trySendText } from "../src/core/ws";

describe("admin text frame accounting", () => {
  const text = JSON.stringify({ type: "exclave.presence", note: "café" });
  const bytes = Buffer.byteLength(text, "utf8");

  function socket(accepted: number | boolean) {
    return { send: () => accepted } as unknown as Parameters<typeof trySendText>[0];
  }

  test("compares against bytes, not the string length", () => {
    expect(bytes).toBeGreaterThan(text.length); // multi-byte payload
    expect(trySendText(socket(bytes), text)).toBe(true);
    expect(trySendText(socket(text.length), text)).toBe(false);
    expect(trySendText(socket(bytes - 1), text)).toBe(false);
  });
});
