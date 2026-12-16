import { afterEach, describe, expect, test } from "bun:test";
import { exclave, sudoState } from "../test/fixtures";
import {
  ApiError,
  buildExclave,
  fetchHealth,
  fetchSudoSigningKeys,
  listSudoRequests,
  mintExecdDownloadToken,
  probeSession,
  revokeExclaveSudo,
  UNAUTHORIZED_EVENT,
  updateExclaveSudo,
} from "./api";
import type {
  ExecdDownloadTokenResponse,
  SudoRequestRecord,
  SudoSigningKeysResponse,
} from "./shared/types";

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
    const calls = mockFetch(() =>
      Response.json({ ok: true, mock: false, version: "0.2.0", commit: "abc1234" }),
    );
    const health = await fetchHealth();
    expect(health).toEqual({ ok: true, mock: false, version: "0.2.0", commit: "abc1234" });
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

  test("probeSession turns a 401 upgrade refusal into the login redirect", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: "no" }), { status: 401 }));
    let events = 0;
    const listener = () => {
      events += 1;
    };
    window.addEventListener(UNAUTHORIZED_EVENT, listener);

    await expect(probeSession()).resolves.toBe(false);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
    // A WebSocket close cannot tell 401 from a network drop; this REST probe
    // is how the app learns to leave for /login.
    expect(events).toBe(1);
  });

  test("probeSession answers true for a live session", async () => {
    mockFetch(() =>
      Response.json({
        authenticated: true,
        user: { name: "operator", role: "admin" },
        expiresAt: "2026-12-01T00:00:00.000Z",
      }),
    );
    await expect(probeSession()).resolves.toBe(true);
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

describe("sudo endpoints", () => {
  test("updateExclaveSudo PATCHes only { enabled } and returns the confirmed record", async () => {
    const record = exclave({ sudo: sudoState({ enabled: true }) });
    const calls = mockFetch(() => Response.json(record));
    const result = await updateExclaveSudo("ex_1", { enabled: true });
    expect(result).toEqual(record);
    expect(calls[0]?.url).toBe("/api/exclaves/ex_1/sudo");
    expect(calls[0]?.init?.method).toBe("PATCH");
    expect(calls[0]?.init?.body).toBe(JSON.stringify({ enabled: true }));
    expect(calls[0]?.init?.credentials).toBe("include");
    expect(new Headers(calls[0]?.init?.headers).get("content-type")).toBe("application/json");
  });

  test("mintExecdDownloadToken POSTs the target and returns the token payload", async () => {
    const payload: ExecdDownloadTokenResponse = {
      token: "exd_abc",
      target: "bun-linux-x64",
      version: "2.0.0",
      sha256: "a".repeat(64),
      url: "/api/execd/download?token=exd_abc",
    };
    const calls = mockFetch(() => Response.json(payload));
    const result = await mintExecdDownloadToken("bun-linux-x64");
    expect(result).toEqual(payload);
    expect(calls[0]?.url).toBe("/api/execd/download-token");
    expect(calls[0]?.init?.method).toBe("POST");
    expect(calls[0]?.init?.body).toBe(JSON.stringify({ target: "bun-linux-x64" }));
    expect(calls[0]?.init?.credentials).toBe("include");
  });

  test("revokeExclaveSudo POSTs killInFlight (true by default) and returns the push flag", async () => {
    const calls = mockFetch(() => Response.json({ revoked: true, pushed: true }));
    const result = await revokeExclaveSudo("ex_1");
    expect(result).toEqual({ revoked: true, pushed: true });
    expect(calls[0]?.url).toBe("/api/exclaves/ex_1/sudo/revoke");
    expect(calls[0]?.init?.method).toBe("POST");
    expect(calls[0]?.init?.body).toBe(JSON.stringify({ killInFlight: true }));
  });

  test("revokeExclaveSudo forwards an explicit killInFlight=false", async () => {
    const calls = mockFetch(() => Response.json({ revoked: true, pushed: false }));
    const result = await revokeExclaveSudo("ex_1", false);
    expect(result.pushed).toBe(false);
    expect(calls[0]?.init?.body).toBe(JSON.stringify({ killInFlight: false }));
  });

  test("fetchSudoSigningKeys GETs the keys, the staged slot and grant-keys.json", async () => {
    const payload: SudoSigningKeysResponse = {
      active: { kid: "a1b2c3d4e5f60708", alg: "ed25519", pubPem: "PEM", spkiSha256: "ab" },
      staged: null,
      grantKeysJson: '{"v":1,"keys":[]}',
    };
    const calls = mockFetch(() => Response.json(payload));
    const result = await fetchSudoSigningKeys();
    expect(result).toEqual(payload);
    expect(calls[0]?.url).toBe("/api/sudo/signing-keys");
    expect(calls[0]?.init?.method).toBeUndefined();
    expect(calls[0]?.init?.credentials).toBe("include");
  });

  test("listSudoRequests GETs /api/sudo/requests with only the set filters", async () => {
    const payload = { requests: [], nextBefore: "eyJjIjoxLCJpIjoifQ" };
    const calls = mockFetch(() => Response.json(payload));
    const result = await listSudoRequests({
      exclaveId: "ex_1",
      status: "approved",
      before: "2026-12-12T09:59:00.000Z|sreq_01",
      limit: 50,
    });
    expect(result).toEqual(payload);
    // The opaque cursor travels verbatim; URLSearchParams does the encoding.
    expect(calls[0]?.url).toBe(
      "/api/sudo/requests?exclaveId=ex_1&status=approved" +
        "&before=2026-12-12T09%3A59%3A00.000Z%7Csreq_01&limit=50",
    );
    expect(calls[0]?.init?.method).toBeUndefined();
    expect(calls[0]?.init?.credentials).toBe("include");
  });

  test("listSudoRequests sends no parameters for an empty query", async () => {
    const calls = mockFetch(() => Response.json({ requests: [], nextBefore: null }));
    const result = await listSudoRequests();
    expect(result).toEqual({ requests: [], nextBefore: null });
    expect(calls[0]?.url).toBe("/api/sudo/requests");
  });

  test("listSudoRequests passes rows and the cursor through untouched", async () => {
    const row = { id: "sreq_01", command: "uname", status: "approved" } as SudoRequestRecord;
    const calls = mockFetch(() => Response.json({ requests: [row], nextBefore: null }));
    const result = await listSudoRequests({ limit: 200 });
    expect(result.requests).toEqual([row]);
    expect(result.nextBefore).toBeNull();
    expect(calls[0]?.url).toBe("/api/sudo/requests?limit=200");
  });
});
