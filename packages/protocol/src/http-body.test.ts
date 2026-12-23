/**
 * Unit tests for the shared bounded JSON body reader
 * (packages/protocol/src/http-body.ts) — the single implementation behind
 * the Hub's readJsonObject and the navigator control API's readValidatedBody.
 * Covers the one limit/one error contract: the content-length precheck, the
 * while-streaming overshoot cutoff, invalid JSON, stream failure, empty body
 * detection, and the exact-at-cap boundary.
 */
import { describe, expect, test } from "bun:test";
import { MAX_JSON_BODY_BYTES, readBoundedJsonBody } from "./http-body";

function jsonRequest(body: string, headers: Record<string, string> = {}): Request {
  return new Request("http://test.local/api", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body,
  });
}

/** A chunked body (no content-length) built from fixed-size chunks. */
function chunkedRequest(chunkSize: number, chunks: number): Request {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      const chunk = new Uint8Array(chunkSize).fill(0x61);
      for (let i = 0; i < chunks; i++) controller.enqueue(chunk);
      controller.close();
    },
  });
  return new Request("http://test.local/api", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: stream,
    duplex: "half",
  } as RequestInit);
}

describe("readBoundedJsonBody", () => {
  test("a valid JSON body decodes with empty: false", async () => {
    const result = await readBoundedJsonBody(jsonRequest('{"a":1}'));
    expect(result).toEqual({ ok: true, value: { a: 1 }, empty: false });
  });

  test("a content-length over the cap is payload_too_large (precheck)", async () => {
    const result = await readBoundedJsonBody(
      jsonRequest("{}", { "content-length": String(MAX_JSON_BODY_BYTES + 1) }),
    );
    expect(result).toEqual({ ok: false, error: "payload_too_large" });
  });

  test("a chunked body over the cap is cut off while streaming", async () => {
    // 5 x 256 KiB = 1.25 MiB, no content-length header: the cap must fire
    // mid-stream, not after buffering everything.
    const result = await readBoundedJsonBody(chunkedRequest(256 * 1024, 5));
    expect(result).toEqual({ ok: false, error: "payload_too_large" });
  });

  test("a body exactly at the cap is accepted", async () => {
    // 'a' x cap is not valid JSON, but the size check must not fire first:
    // the result is invalid_json, not payload_too_large.
    const result = await readBoundedJsonBody(
      jsonRequest("a".repeat(MAX_JSON_BODY_BYTES), {
        "content-length": String(MAX_JSON_BODY_BYTES),
      }),
    );
    expect(result).toEqual({ ok: false, error: "invalid_json" });
  });

  test("unparseable JSON is invalid_json", async () => {
    const result = await readBoundedJsonBody(jsonRequest("{not valid json"));
    expect(result).toEqual({ ok: false, error: "invalid_json" });
  });

  test("a stream read failure is invalid_json (fail-closed, never partial)", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array([0x7b])); // '{'
        controller.error(new Error("connection reset"));
      },
    });
    const req = new Request("http://test.local/api", {
      method: "POST",
      body: stream,
      duplex: "half",
    } as RequestInit);
    const result = await readBoundedJsonBody(req);
    expect(result).toEqual({ ok: false, error: "invalid_json" });
  });

  test("an absent body reads as empty", async () => {
    const req = new Request("http://test.local/api", { method: "POST" });
    const result = await readBoundedJsonBody(req);
    expect(result).toEqual({ ok: true, value: undefined, empty: true });
  });

  test("a whitespace-only body reads as empty", async () => {
    const result = await readBoundedJsonBody(jsonRequest("   \n\t "));
    expect(result).toEqual({ ok: true, value: undefined, empty: true });
  });

  test("a non-object JSON value decodes (shape checks are the caller's job)", async () => {
    const result = await readBoundedJsonBody(jsonRequest('"just a string"'));
    expect(result).toEqual({ ok: true, value: "just a string", empty: false });
  });

  test("the maxBytes option overrides the cap (test hook)", async () => {
    const result = await readBoundedJsonBody(jsonRequest('{"pad":"xxxxxxxxxx"}'), {
      maxBytes: 8,
    });
    expect(result).toEqual({ ok: false, error: "payload_too_large" });
  });
});
