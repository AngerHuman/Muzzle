import { afterEach, describe, expect, test } from "bun:test";
import { ApiError, buildExclave, fetchHealth, UNAUTHORIZED_EVENT } from "./api";

const realFetch = globalThis.fetch;

interface Call {
  url: string;
  init?: RequestInit;
}

function mockFetch(handler: (call: Call) => Response | Promise<Response>): Call[] {
  const calls: Call[] = [];
  globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
    const call = { url: String(url), init };
    calls.push(call);
    return handler(call);
  }) as typeof fetch;
  return calls;
}

afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("request()", () => {
  test("sends credentials and JSON content-type, parses the body", async () => {
    const calls = mockFetch(() => Response.json({ ok: true, mock: false }));
    const health = await fetchHealth();
    expect(health).toEqual({ ok: true, mock: false });
    expect(calls[0]?.url).toBe("/api/health");
    expect(calls[0]?.init?.credentials).toBe("include");
  });

  test("401 dispatches UNAUTHORIZED_EVENT on window", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: "no" }), { status: 401 }));
    let events = 0;
    const listener = () => {
      events += 1;
    };
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    await expect(fetchHealth()).rejects.toBeInstanceOf(ApiError);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
    expect(events).toBe(1);
  });

  test("ApiError carries the server error message and status", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: "duplicate key" }), { status: 409 }));
    const error = await fetchHealth().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).message).toBe("duplicate key");
    expect((error as ApiError).status).toBe(409);
  });

  test("204 responses resolve to undefined", async () => {
    mockFetch(() => new Response(null, { status: 204 }));
    const { deleteExclave } = await import("./api");
    await expect(deleteExclave("ex_1")).resolves.toBeUndefined();
  });

  test("buildExclave maps the {exclave, fileName} wire response", async () => {
    mockFetch(() =>
      Response.json({
        exclave: { id: "ex_9", name: "hermes" },
        fileName: "muzzle-hermes.bin",
      }),
    );
    const result = await buildExclave({
      name: "hermes",
      baseUrl: "http://gateway",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(result.fileName).toBe("muzzle-hermes.bin");
    expect(result.exclave.id).toBe("ex_9");
  });
});
