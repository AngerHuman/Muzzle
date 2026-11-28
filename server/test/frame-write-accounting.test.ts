import { describe, expect, test } from "bun:test";
import { trySendText } from "../src/core/ws";
import { tryWrite } from "../src/features/hub/transport-tcp-exclave";

/**
 * A `send()` that returns true whenever the kernel did not throw is a lie: Bun reports
 * accepted bytes, and a short count means the frame left truncated (or not at all).
 * These numbers are what Bun's TCP/WS writes actually return — full length, a partial
 * count, 0 under saturation, -1 once the peer is gone.
 */
function sink(...returns: Array<number | boolean>): { write(data: Buffer): number | boolean } {
  let call = 0;
  return {
    write(): number | boolean {
      const value = returns[Math.min(call, returns.length - 1)] as number | boolean;
      call += 1;
      return value;
    },
  };
}

describe("exclave frame write accounting", () => {
  const frame = Buffer.alloc(65_536, 0x61);

  test("the whole frame accepted is delivered", () => {
    expect(tryWrite(sink(frame.length), frame)).toBe(true);
  });

  test("a short write is not delivered (the frame is truncated on the wire)", () => {
    expect(tryWrite(sink(36_544), frame)).toBe(false);
  });

  test("a saturated window (0) and a dead socket (-1) are not delivered", () => {
    expect(tryWrite(sink(0), frame)).toBe(false);
    expect(tryWrite(sink(-1), frame)).toBe(false);
  });

  test("a throwing write is not delivered", () => {
    expect(
      tryWrite(
        {
          write() {
            throw new Error("broken pipe");
          },
        },
        frame,
      ),
    ).toBe(false);
  });

  test("boolean-only transports keep working", () => {
    expect(tryWrite(sink(true), frame)).toBe(true);
    expect(tryWrite(sink(false), frame)).toBe(false);
  });
});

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
