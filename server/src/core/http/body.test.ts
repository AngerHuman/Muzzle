/**
 * Unit tests for the Hub's JSON body wrapper (server/src/core/http/body.ts)
 * over the shared @muzzle/protocol/http-body reader: the Hub's error mapping
 * (413 / 400), the empty-body policy (400 unless allowEmpty), and the record
 * shape check. The byte cap and JSON decoding themselves are tested in
 * packages/protocol/src/http-body.test.ts.
 */
import { describe, expect, test } from "bun:test";
import { HttpError } from "../errors";
import { readJsonObject } from "./body";

function jsonRequest(body: string, headers: Record<string, string> = {}): Request {
  return new Request("http://test.local/api", {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body,
  });
}

/** Capture the HttpError a call throws (status + message). */
async function expectHttpError(
  promise: Promise<unknown>,
): Promise<{ status: number; message: string }> {
  try {
    await promise;
  } catch (err) {
    if (err instanceof HttpError) return { status: err.status, message: err.message };
    throw err;
  }
  throw new Error("expected an HttpError, but the call resolved");
}

describe("readJsonObject", () => {
  test("a valid JSON object body parses", async () => {
    await expect(readJsonObject(jsonRequest('{"a":1}'))).resolves.toEqual({ a: 1 });
  });

  test("a content-length over the shared cap is 413", async () => {
    const err = await expectHttpError(
      readJsonObject(jsonRequest("{}", { "content-length": "1000001" })),
    );
    expect(err.status).toBe(413);
    expect(err.message).toBe("Request body is too large.");
  });

  test("a chunked body over the shared cap is 413 while streaming", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const chunk = new Uint8Array(256 * 1024).fill(0x61);
        for (let i = 0; i < 5; i++) controller.enqueue(chunk);
        controller.close();
      },
    });
    const req = new Request("http://test.local/api", {
      method: "POST",
      body: stream,
      duplex: "half",
    } as RequestInit);
    const err = await expectHttpError(readJsonObject(req));
    expect(err.status).toBe(413);
  });

  test("unparseable JSON is 400", async () => {
    const err = await expectHttpError(readJsonObject(jsonRequest("{not json")));
    expect(err.status).toBe(400);
    expect(err.message).toBe("Expected a JSON request body.");
  });

  test("a non-object JSON value is 400 (record shape check)", async () => {
    const err = await expectHttpError(readJsonObject(jsonRequest('"just a string"')));
    expect(err.status).toBe(400);
  });

  test("an absent body is 400 by default", async () => {
    const req = new Request("http://test.local/api", { method: "POST" });
    const err = await expectHttpError(readJsonObject(req));
    expect(err.status).toBe(400);
  });

  test("an absent body reads as {} with allowEmpty", async () => {
    const req = new Request("http://test.local/api", { method: "POST" });
    await expect(readJsonObject(req, { allowEmpty: true })).resolves.toEqual({});
  });

  test("a whitespace-only body is 400 by default and {} with allowEmpty", async () => {
    const err = await expectHttpError(readJsonObject(jsonRequest("  \n ")));
    expect(err.status).toBe(400);
    await expect(readJsonObject(jsonRequest("  \n "), { allowEmpty: true })).resolves.toEqual({});
  });
});
