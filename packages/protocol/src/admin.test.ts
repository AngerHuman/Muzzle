import { describe, expect, test } from "bun:test";
import { isSudoRequestsResponse } from "./admin";

describe("isSudoRequestsResponse", () => {
  test("accepts a well-formed envelope, empty page included", () => {
    expect(isSudoRequestsResponse({ requests: [], nextBefore: null })).toBe(true);
    expect(isSudoRequestsResponse({ requests: [{ id: "sreq_1" }], nextBefore: "cursor_1" })).toBe(
      true,
    );
  });

  test("rejects malformed envelopes", () => {
    expect(isSudoRequestsResponse(null)).toBe(false);
    expect(isSudoRequestsResponse("requests")).toBe(false);
    expect(isSudoRequestsResponse({ nextBefore: null })).toBe(false);
    expect(isSudoRequestsResponse({ requests: [] })).toBe(false);
    expect(isSudoRequestsResponse({ requests: null, nextBefore: null })).toBe(false);
    expect(isSudoRequestsResponse({ requests: {}, nextBefore: null })).toBe(false);
    expect(isSudoRequestsResponse({ requests: [], nextBefore: 7 })).toBe(false);
  });
});
