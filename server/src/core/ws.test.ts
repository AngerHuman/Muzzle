import { describe, expect, test } from "bun:test";
import { trySendText } from "./ws";

/**
 * trySendText (T20): the honest boolean over Bun's send return values — a
 * partial write or a dead socket is false, but Bun's `-1` backpressure is
 * NOT an error: a slow admin must not be evicted in a storm.
 */

type FakeSocket = { send: (text: string) => number | boolean };

function socketWith(send: FakeSocket["send"]): Parameters<typeof trySendText>[0] {
  return { send } as unknown as Parameters<typeof trySendText>[0];
}

describe("trySendText", () => {
  test("a whole write reads as delivered", () => {
    const text = JSON.stringify({ hello: "world" });
    expect(
      trySendText(
        socketWith(() => text.length),
        text,
      ),
    ).toBe(true);
  });

  test("Bun's -1 backpressure reads as accepted, not as an error", () => {
    expect(
      trySendText(
        socketWith(() => -1),
        "{}",
      ),
    ).toBe(true);
  });

  test("a partial write reads as not delivered", () => {
    expect(
      trySendText(
        socketWith(() => 2),
        '{"longer":true}',
      ),
    ).toBe(false);
  });

  test("an explicit false reads as not delivered", () => {
    expect(
      trySendText(
        socketWith(() => false),
        "{}",
      ),
    ).toBe(false);
  });

  test("a throwing socket reads as not delivered", () => {
    expect(
      trySendText(
        socketWith(() => {
          throw new Error("gone");
        }),
        "{}",
      ),
    ).toBe(false);
  });
});
