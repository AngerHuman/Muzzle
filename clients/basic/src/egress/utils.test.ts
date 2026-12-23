import { describe, expect, test } from "bun:test";
import { messageOf } from "./utils";

describe("messageOf", () => {
  test("renders an Error's message", () => {
    expect(messageOf(new Error("boom"))).toBe("boom");
  });

  test("renders a thrown string", () => {
    expect(messageOf("plain string")).toBe("plain string");
  });

  test("never throws on a null-prototype object (String() would)", () => {
    // Object.create(null) has no toString/valueOf — String() throws on it.
    const hostile = Object.create(null) as Record<string, unknown>;
    expect(() => messageOf(hostile)).not.toThrow();
    expect(typeof messageOf(hostile)).toBe("string");
  });

  test("never throws on an Error whose message getter throws", () => {
    const hostile = new Error("x");
    Object.defineProperty(hostile, "message", {
      get() {
        throw new Error("getter exploded");
      },
    });
    expect(() => messageOf(hostile)).not.toThrow();
    expect(typeof messageOf(hostile)).toBe("string");
  });
});
