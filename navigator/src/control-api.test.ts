/**
 * Unit tests for the navigator control API (navigator/src/control-api.ts).
 *
 * Starts the real HTTP server on an ephemeral port and exercises:
 * - Bearer token auth (401 missing/wrong, constant-time comparison)
 * - Route matching (404 unknown path, 405 wrong method)
 * - DTO validation (422 bad body, 422 malformed JSON)
 * - Body size limits (413 oversized, enforced WHILE streaming)
 * - Unknown session (404 unknown_session)
 * - Error code propagation (NavigatorError.code → HTTP error field)
 * - Empty token refused at startup (fail-closed)
 *
 * Session-scoped success paths that need a live browser are covered by the
 * compose e2e suite; here we test everything up to the session lookup.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { startControlApi } from "./control-api";
import { SessionService } from "./session-service";

const TOKEN = "test-control-token-12345";
const PORT = 0; // ephemeral

/** No-dependency service: every session-scoped route fails closed/404s. */
function nullService(): SessionService {
  return new SessionService({ egressIngress: null, artifactStore: null, profileStore: null });
}

let server: ReturnType<typeof startControlApi>;
let baseUrl: string;

beforeAll(() => {
  server = startControlApi({ port: PORT, token: TOKEN, service: nullService() });
  baseUrl = `http://127.0.0.1:${server.port}`;
});

afterAll(async () => {
  await server.stop(true);
});

function auth(token = TOKEN): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

// ---------------------------------------------------------------------------
// Startup fail-closed
// ---------------------------------------------------------------------------

describe("startup", () => {
  test("refuses to start with an empty token", () => {
    expect(() => startControlApi({ port: 0, token: "", service: nullService() })).toThrow(
      "control token must not be empty",
    );
  });
});

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------

describe("auth", () => {
  test("rejects requests without an Authorization header (401)", async () => {
    const res = await fetch(`${baseUrl}/health`);
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unauthorized");
  });

  test("rejects requests with a wrong token (401)", async () => {
    const res = await fetch(`${baseUrl}/health`, { headers: auth("wrong-token") });
    expect(res.status).toBe(401);
  });

  test("rejects requests with a malformed Authorization header (401)", async () => {
    // The REAL token with a malformed scheme: the scheme must be exactly
    // "Bearer", so even the correct token is refused under another one.
    const res = await fetch(`${baseUrl}/health`, {
      headers: { authorization: `NotBearer ${TOKEN}` },
    });
    expect(res.status).toBe(401);
  });

  test("rejects a token that is a prefix of the real one (401)", async () => {
    const res = await fetch(`${baseUrl}/health`, { headers: auth(TOKEN.slice(0, -1)) });
    expect(res.status).toBe(401);
  });

  test("accepts the correct token (200)", async () => {
    const res = await fetch(`${baseUrl}/health`, { headers: auth() });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; sessions: number; version: string };
    expect(body.ok).toBe(true);
    expect(typeof body.sessions).toBe("number");
    expect(typeof body.version).toBe("string");
  });
});

// ---------------------------------------------------------------------------
// Route matching
// ---------------------------------------------------------------------------

describe("route matching", () => {
  test("unknown path returns 404 not_found", async () => {
    const res = await fetch(`${baseUrl}/nonexistent`, { headers: auth() });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("not_found");
  });

  test("wrong method on a known route returns 405", async () => {
    const res = await fetch(`${baseUrl}/health`, { method: "POST", headers: auth() });
    expect(res.status).toBe(405);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("method_not_allowed");
  });

  test("unknown session action returns 404", async () => {
    const res = await fetch(`${baseUrl}/sessions/s1/badaction`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
  });

  test("malformed session id in path returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/..%2Fetc/snapshot`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });
});

// ---------------------------------------------------------------------------
// DTO validation
// ---------------------------------------------------------------------------

describe("DTO validation", () => {
  test("malformed JSON body returns 422 bad_request", async () => {
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{not valid json",
    });
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("bad_request");
  });

  test("DTO-invalid body returns 422 bad_request", async () => {
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({
        sessionId: "bad id with spaces",
        exclaveId: "ex_1",
        token: "a".repeat(64),
        grantExpiresAt: 1_800_000_000_000,
        hubBootId: "123e4567-e89b-42d3-a456-426614174000",
      }),
    });
    expect(res.status).toBe(422);
  });

  test("navigate with non-https URL returns 422", async () => {
    const res = await fetch(`${baseUrl}/sessions/s1/navigate`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ url: "http://insecure.example/" }),
    });
    expect(res.status).toBe(422);
  });

  test("fill-secret without expectedHost returns 422", async () => {
    const res = await fetch(`${baseUrl}/sessions/s1/fill-secret`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ username: "alice" }),
    });
    expect(res.status).toBe(422);
  });

  test("act with non-whitelisted action returns 422", async () => {
    const res = await fetch(`${baseUrl}/sessions/s1/act`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ action: "evaluate" }),
    });
    expect(res.status).toBe(422);
  });

  test("SpeedUp Phase 2: act mode-rule violations return 422 (never reach the session)", async () => {
    const badBodies = [
      {}, // neither action nor actions
      { action: "click", ref: "e1", actions: [{ action: "click", ref: "e2" }] }, // both modes
      { actions: [{ action: "click", ref: "e1" }], ref: "e9" }, // batch + companion
      { actions: [] }, // empty batch
      { actions: [{ action: "fill", ref: "e1" }] }, // item missing text
      { actions: [{ action: "evaluate", ref: "e1" }] }, // item off-whitelist
      { actions: "nope" }, // not an array
      { action: "click", ref: "e1", includeSnapshot: "yes" }, // non-boolean
    ];
    for (const body of badBodies) {
      const res = await fetch(`${baseUrl}/sessions/s1/act`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("SpeedUp Phase 2: navigate option violations return 422 (never reach the session)", async () => {
    const badBodies = [
      { url: "https://example.com/", waitUntil: "networkidle" },
      { url: "https://example.com/", waitUntil: "commit" },
      { url: "https://example.com/", includeSnapshot: "yes" },
      { url: "https://example.com/", bogus: 1 },
    ];
    for (const body of badBodies) {
      const res = await fetch(`${baseUrl}/sessions/s1/navigate`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("0.9.3: includeScreenshot/autoScreenshot violations return 422 (never reach the session)", async () => {
    const badNavigateBodies = [
      { url: "https://example.com/", includeScreenshot: "yes" },
      { url: "https://example.com/", includeScreenshot: 1 },
    ];
    for (const body of badNavigateBodies) {
      const res = await fetch(`${baseUrl}/sessions/s1/navigate`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(422);
    }
    const badActBodies = [
      { action: "click", ref: "e1", includeScreenshot: "yes" },
      { actions: [{ action: "click", ref: "e1" }], includeScreenshot: 1 },
    ];
    for (const body of badActBodies) {
      const res = await fetch(`${baseUrl}/sessions/s1/act`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(422);
    }
    // fill_secret is STRICT: includeScreenshot is an unknown key there.
    const fillRes = await fetch(`${baseUrl}/sessions/s1/fill-secret`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({
        password: "x",
        expectedHost: "example.com",
        includeScreenshot: true,
      }),
    });
    expect(fillRes.status).toBe(422);
  });

  test("0.9.3: openSession autoScreenshot violations return 422", async () => {
    const base = {
      sessionId: "bs_s1",
      exclaveId: "ex_s1",
      token: "a".repeat(64),
      grantExpiresAt: Date.now() + 60_000,
      hubBootId: "123e4567-e89b-42d3-a456-426614174000",
    };
    for (const autoScreenshot of ["always", "ON_CHANGE", true, 1]) {
      const res = await fetch(`${baseUrl}/sessions`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify({ ...base, autoScreenshot }),
      });
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("act with missing action companions returns 422 (DTO-level, not a late runtime error)", async () => {
    // The shared browser-act contract enforces the companion rule in the DTO:
    // fill/type without text and press without key used to pass the DTO and
    // fail later at runtime in sessions.ts act() (a 500 navigator_error).
    for (const body of [
      { action: "click" }, // ref missing
      { action: "fill", ref: "e1" }, // text missing
      { action: "type", ref: "e1" }, // text missing
      { action: "press", ref: "e1" }, // key missing
    ]) {
      const res = await fetch(`${baseUrl}/sessions/s1/act`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("act click_at with invalid coordinates returns 422 (never reaches the session)", async () => {
    const badBodies = [
      { action: "click_at" }, // both missing
      { action: "click_at", x: 1 }, // y missing
      { action: "click_at", y: 1 }, // x missing
      { action: "click_at", x: -1, y: 1 }, // negative
      { action: "click_at", x: 1, y: 2.5 }, // float
      { action: "click_at", x: "1", y: 2 }, // string
      { action: "click_at", x: 100_001, y: 2 }, // over cap
      { action: "click_at", x: 1, y: 2, ref: "e1" }, // ref companion conflict
      { action: "click_at", x: 1, y: 2, text: "a" }, // text companion conflict
      { action: "click_at", x: 1, y: 2, key: "Enter" }, // key companion conflict
      { action: "click_at", x: 1, y: 2, extra: 1 }, // unknown key
      { action: "click", ref: "e1", x: 1, y: 2 }, // x/y on a ref action
    ];
    for (const body of badBodies) {
      const res = await fetch(`${baseUrl}/sessions/s1/act`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("non-object body returns 422", async () => {
    const res = await fetch(`${baseUrl}/sessions/s1/snapshot`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify("just a string"),
    });
    expect(res.status).toBe(422);
  });
});

// ---------------------------------------------------------------------------
// Body size limits (enforced while streaming; shared 1 MB cap with the Hub)
// ---------------------------------------------------------------------------

describe("body size limits", () => {
  test("Content-Length over the 1 MB cap returns 413 payload_too_large", async () => {
    const bigBody = JSON.stringify({ data: "a".repeat(1024 * 1024 + 1) });
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: bigBody,
    });
    expect(res.status).toBe(413);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("payload_too_large");
  });

  test("chunked body over the 1 MB cap (no Content-Length) returns 413 while streaming", async () => {
    // Send a chunked body that exceeds the limit. The server must enforce
    // the cap WHILE reading chunks, not after buffering the whole body.
    const chunkSize = 256 * 1024; // 256 KB per chunk
    const totalChunks = 6; // 1.5 MiB total — over the 1 MB cap

    const stream = new ReadableStream({
      start(controller) {
        const chunk = new Uint8Array(chunkSize).fill(0x61);
        for (let i = 0; i < totalChunks; i++) {
          controller.enqueue(chunk);
        }
        controller.close();
      },
    });

    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: stream,
      duplex: "half",
    } as RequestInit);
    expect(res.status).toBe(413);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("payload_too_large");
  });

  test("body just under the 1 MB cap is accepted (not 413)", async () => {
    // A body a few bytes under the shared 1,000,000-byte cap that is valid
    // JSON but DTO-invalid → 422, not 413. This proves the limit check
    // doesn't false-positive at the boundary. (JSON overhead around the
    // padding field is ~192 bytes.)
    const padding = "a".repeat(999_800);
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({
        sessionId: padding,
        exclaveId: "ex_1",
        token: "a".repeat(64),
        grantExpiresAt: 1_800_000_000_000,
        hubBootId: "123e4567-e89b-42d3-a456-426614174000",
      }),
    });
    // DTO-invalid (sessionId too long) → 422, NOT 413.
    expect(res.status).toBe(422);
  });

  test("an empty body reads as {} and fails DTO validation (422, not 413/400)", async () => {
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
    });
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("bad_request");
  });

  test("auth runs before the body read: an unauthenticated oversized body is 401, not 413", async () => {
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ data: "a".repeat(1024 * 1024 + 1) }),
    });
    expect(res.status).toBe(401);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unauthorized");
  });
});

// ---------------------------------------------------------------------------
// Unknown session → 404
// ---------------------------------------------------------------------------

describe("unknown session", () => {
  test("snapshot on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/snapshot`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("navigate on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/navigate`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ url: "https://example.com/" }),
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("fill-secret on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/fill-secret`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ password: "x", expectedHost: "example.com" }),
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("close on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/close`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("screenshot on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/screenshot`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("screenshot-artifact on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/screenshot-artifact`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("screenshot-artifact rejects a wrong method (405)", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/screenshot-artifact`, {
      method: "GET",
      headers: { ...auth() },
    });
    expect(res.status).toBe(405);
  });

  test("url on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/url`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("downloads on an unknown session returns 404 unknown_session", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/downloads`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("downloads rejects a wrong method (405)", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/downloads`, {
      method: "GET",
      headers: { ...auth() },
    });
    expect(res.status).toBe(405);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("method_not_allowed");
  });

  test("downloads validates the body before the session lookup (422 malformed JSON)", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/downloads`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{not json",
    });
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("bad_request");
  });

  test("downloads rejects a non-empty body (422, strict EmptyBodyDto)", async () => {
    const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/downloads`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ unexpected: true }),
    });
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("bad_request");
  });
});

// ---------------------------------------------------------------------------
// Error responses never leak internals
// ---------------------------------------------------------------------------

describe("error response safety", () => {
  test("401 response body is generic", async () => {
    const res = await fetch(`${baseUrl}/health`);
    const text = await res.text();
    expect(text).not.toContain(TOKEN);
    expect(text).not.toContain("Bearer");
  });

  test("422 response body is generic (no DTO issue details)", async () => {
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ sessionId: 12345 }),
    });
    expect(res.status).toBe(422);
    const text = await res.text();
    // Must not echo the raw input value.
    expect(text).not.toContain("12345");
  });
});

// ---------------------------------------------------------------------------
// Hub-startup stale-session revoke (POST /admin/revoke-stale)
// ---------------------------------------------------------------------------

describe("revoke-stale", () => {
  const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

  test("rejects unauthenticated requests (401)", async () => {
    const res = await fetch(`${baseUrl}/admin/revoke-stale`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ hubBootId: BOOT_ID }),
    });
    expect(res.status).toBe(401);
  });

  test("rejects the wrong method (405)", async () => {
    const res = await fetch(`${baseUrl}/admin/revoke-stale`, { headers: auth() });
    expect(res.status).toBe(405);
  });

  test("rejects a missing hubBootId (422)", async () => {
    const res = await fetch(`${baseUrl}/admin/revoke-stale`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(422);
  });

  test("rejects a malformed hubBootId (422)", async () => {
    const res = await fetch(`${baseUrl}/admin/revoke-stale`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ hubBootId: "not-a-uuid" }),
    });
    expect(res.status).toBe(422);
  });

  test("rejects malformed JSON (422)", async () => {
    const res = await fetch(`${baseUrl}/admin/revoke-stale`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{not json",
    });
    expect(res.status).toBe(422);
  });

  test("passes the validated hubBootId to the hook and returns the revoked count", async () => {
    const received: string[] = [];
    const hooked = startControlApi({
      port: 0,
      token: TOKEN,
      service: nullService(),
      onRevokeStale: async (hubBootId: string) => {
        received.push(hubBootId);
        return 3;
      },
    });
    try {
      const res = await fetch(`http://127.0.0.1:${hooked.port}/admin/revoke-stale`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify({ hubBootId: BOOT_ID }),
      });
      expect(res.status).toBe(200);
      const body = (await res.json()) as { ok: boolean; revoked: number };
      expect(body).toEqual({ ok: true, revoked: 3 });
      expect(received).toEqual([BOOT_ID]);
    } finally {
      await hooked.stop(true);
    }
  });
});

// ---------------------------------------------------------------------------
// Phase 1 persistent profiles: profile routes + profile-aware open/close
// ---------------------------------------------------------------------------

describe("persistent profile routes (Phase 1)", () => {
  const openBody = {
    sessionId: "bs_ctrl-profile-1",
    exclaveId: "ex_ctrl-profile-1",
    token: "a".repeat(64),
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: "123e4567-e89b-42d3-a456-426614174000",
  };

  test("DELETE /profiles/:id requires auth (401)", async () => {
    const res = await fetch(`${baseUrl}/profiles/bp_abc`, { method: "DELETE" });
    expect(res.status).toBe(401);
  });

  test("DELETE /profiles/:id is best-effort without a store (200, deleted:false)", async () => {
    // No profile store is configured in this test file: the delete is a
    // best-effort no-op, never an error (the Hub row is already gone).
    const res = await fetch(`${baseUrl}/profiles/bp_abc`, {
      method: "DELETE",
      headers: auth(),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; deleted: boolean };
    expect(body).toEqual({ ok: true, deleted: false });
  });

  test("DELETE /profiles/:id rejects a malformed id (422)", async () => {
    const res = await fetch(`${baseUrl}/profiles/bad%20id`, {
      method: "DELETE",
      headers: auth(),
    });
    expect(res.status).toBe(422);
  });

  test("POST /profiles/:id is method_not_allowed (405)", async () => {
    const res = await fetch(`${baseUrl}/profiles/bp_abc`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(res.status).toBe(405);
  });

  test("POST /admin/gc-profiles answers the removal count for a valid keep list", async () => {
    const res = await fetch(`${baseUrl}/admin/gc-profiles`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ keepProfileIds: ["bp_a", "bp_b"] }),
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; removed: number };
    expect(body.ok).toBe(true);
    expect(typeof body.removed).toBe("number");
  });

  test("POST /admin/gc-profiles rejects malformed keep lists (422)", async () => {
    for (const body of [
      { keepProfileIds: "not-an-array" },
      { keepProfileIds: ["../escape"] },
      { keepProfileIds: ["ok", 42] },
      { keepProfileIds: [], extra: true },
    ]) {
      const res = await fetch(`${baseUrl}/admin/gc-profiles`, {
        method: "POST",
        headers: { ...auth(), "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      expect(res.status).toBe(422);
    }
  });

  test("open with a profileId and no configured store fails closed with profile_storage_disabled", async () => {
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ ...openBody, profileId: "bp_abc" }),
    });
    expect(res.status).toBe(500);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("profile_storage_disabled");
  });

  test("open with a malformed profileId is a 422 (strict DTO)", async () => {
    const res = await fetch(`${baseUrl}/sessions`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ ...openBody, profileId: "../escape" }),
    });
    expect(res.status).toBe(422);
  });

  test("close validates the saveProfile body before the session lookup", async () => {
    const bad = await fetch(`${baseUrl}/sessions/bs_nope/close`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ saveProfile: "yes" }),
    });
    expect(bad.status).toBe(422);
    const unknown = await fetch(`${baseUrl}/sessions/bs_nope/close`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify({ saveProfile: false }),
    });
    expect(unknown.status).toBe(404);
    const body = (await unknown.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });
});

// ---------------------------------------------------------------------------
// 0.9.2 compact snapshot mode: DTO validation on the control API surface
// ---------------------------------------------------------------------------

describe("0.9.2 snapshot mode DTO validation", () => {
  const post = (path: string, body: unknown) =>
    fetch(`${baseUrl}${path}`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify(body),
    });

  test("snapshot rejects an invalid mode / maxDepth / unknown key with 422", async () => {
    for (const body of [
      { mode: "minimal" },
      { mode: 1 },
      { maxDepth: 0 },
      { maxDepth: 33 },
      { maxDepth: 1.5 },
      { selector: ".foo" },
      { mode: "full", bogus: 1 },
    ]) {
      const res = await post("/sessions/bs_nonexistent/snapshot", body);
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("snapshot accepts {} and valid mode/maxDepth bodies (404 on the unknown session)", async () => {
    for (const body of [
      {},
      { mode: "full" },
      { mode: "compact" },
      { mode: "interactive", maxDepth: 4 },
    ]) {
      const res = await post("/sessions/bs_nonexistent/snapshot", body);
      expect(res.status).toBe(404);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("unknown_session");
    }
  });

  test("navigate enforces the snapshotMode companion rule with 422", async () => {
    // 0.9.7: a mode with includeSnapshot omitted is accepted (the mode
    // implies the snapshot; the surface normalizes it to true) — the request
    // passes the DTO and fails only on the unknown session (404).
    const withoutInclude = await post("/sessions/bs_nonexistent/navigate", {
      url: "https://example.com/",
      snapshotMode: "compact",
    });
    expect(withoutInclude.status).toBe(404);
    // An explicit includeSnapshot: false with the mode stays contradictory.
    const explicitFalse = await post("/sessions/bs_nonexistent/navigate", {
      url: "https://example.com/",
      includeSnapshot: false,
      snapshotMode: "compact",
    });
    expect(explicitFalse.status).toBe(422);
    const invalidMode = await post("/sessions/bs_nonexistent/navigate", {
      url: "https://example.com/",
      includeSnapshot: true,
      snapshotMode: "minimal",
    });
    expect(invalidMode.status).toBe(422);
    // Valid companion shape passes the DTO (404 on the unknown session).
    const valid = await post("/sessions/bs_nonexistent/navigate", {
      url: "https://example.com/",
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(valid.status).toBe(404);
  });

  test("act enforces the snapshotMode companion rule with 422", async () => {
    // 0.9.7: omitted includeSnapshot + mode is accepted (404 unknown session).
    const withoutInclude = await post("/sessions/bs_nonexistent/act", {
      action: "click",
      ref: "e1",
      snapshotMode: "compact",
    });
    expect(withoutInclude.status).toBe(404);
    // An explicit includeSnapshot: false with the mode stays rejected.
    const explicitFalse = await post("/sessions/bs_nonexistent/act", {
      action: "click",
      ref: "e1",
      includeSnapshot: false,
      snapshotMode: "compact",
    });
    expect(explicitFalse.status).toBe(422);
    const valid = await post("/sessions/bs_nonexistent/act", {
      action: "click",
      ref: "e1",
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(valid.status).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// 0.9.19: the reload route (POST /sessions/:id/reload)
// ---------------------------------------------------------------------------

describe("reload route (0.9.19)", () => {
  const post = (path: string, body: unknown) =>
    fetch(`${baseUrl}${path}`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify(body),
    });

  test("reload on an unknown session returns 404 unknown_session", async () => {
    const res = await post("/sessions/bs_nonexistent/reload", {});
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });

  test("wrong method on the reload route returns 405", async () => {
    const res = await fetch(`${baseUrl}/sessions/s1/reload`, { headers: auth() });
    expect(res.status).toBe(405);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("method_not_allowed");
  });

  test("reload body violations return 422 (never reach the session)", async () => {
    const badBodies = [
      { url: "https://example.com/" }, // url is NOT a reload field (STRICT)
      { waitUntil: "networkidle" },
      { waitUntil: "commit" },
      { includeSnapshot: "yes" },
      { includeScreenshot: 1 },
      { snapshotMode: "minimal" },
      { bogus: 1 },
      { timeoutMs: 5000 }, // no public timeoutMs on reload
    ];
    for (const body of badBodies) {
      const res = await post("/sessions/s1/reload", body);
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("reload enforces the snapshotMode companion rule with 422", async () => {
    // A mode with includeSnapshot omitted is accepted (the mode implies the
    // snapshot; the surface normalizes it to true) — the request passes the
    // DTO and fails only on the unknown session (404).
    const withoutInclude = await post("/sessions/bs_nonexistent/reload", {
      snapshotMode: "compact",
    });
    expect(withoutInclude.status).toBe(404);
    // An explicit includeSnapshot: false with the mode stays contradictory.
    const explicitFalse = await post("/sessions/bs_nonexistent/reload", {
      includeSnapshot: false,
      snapshotMode: "compact",
    });
    expect(explicitFalse.status).toBe(422);
    // Valid companion shape passes the DTO (404 on the unknown session).
    const valid = await post("/sessions/bs_nonexistent/reload", {
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(valid.status).toBe(404);
    // An empty body is valid (404 on the unknown session).
    const empty = await post("/sessions/bs_nonexistent/reload", {});
    expect(empty.status).toBe(404);
  });
});

// ---------------------------------------------------------------------------
// HITP Phase 1 PR 2: the live-frame / operator-input / takeover-state routes
// (route registration, auth, method, body validation, unknown session — the
// session-scoped success shapes are covered in takeover.test.ts)
// ---------------------------------------------------------------------------

describe("HITP PR 2 routes (live-frame, operator-input, takeover-state)", () => {
  const ROUTES = ["live-frame", "operator-input", "takeover-state"] as const;
  const post = (path: string, body: unknown) =>
    fetch(`${baseUrl}${path}`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
      body: JSON.stringify(body),
    });

  test("the three routes require auth (401)", async () => {
    for (const route of ROUTES) {
      const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/${route}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      expect(res.status).toBe(401);
      const body = (await res.json()) as { error: string };
      expect(body.error).toBe("unauthorized");
    }
  });

  test("the three routes are POST-only (405 on GET)", async () => {
    for (const route of ROUTES) {
      const res = await fetch(`${baseUrl}/sessions/bs_nonexistent/${route}`, { headers: auth() });
      expect(res.status).toBe(405);
      const body = (await res.json()) as { error: string };
      expect(body.error).toBe("method_not_allowed");
    }
  });

  test("a valid body on an unknown session answers 404 unknown_session", async () => {
    const bodies: Record<(typeof ROUTES)[number], unknown> = {
      "live-frame": {},
      "operator-input": { action: "mouse_move", x: 10, y: 20 },
      "takeover-state": { active: true },
    };
    for (const route of ROUTES) {
      const res = await post(`/sessions/bs_nonexistent/${route}`, bodies[route]);
      expect(res.status).toBe(404);
      const body = (await res.json()) as { error: string };
      expect(body.error).toBe("unknown_session");
    }
  });

  test("live-frame accepts an empty body and {} (every field is optional)", async () => {
    // No body at all reads as {} — valid for LiveFrameDto, so the request
    // reaches the session lookup (404 on the unknown session), not 422.
    const noBody = await fetch(`${baseUrl}/sessions/bs_nonexistent/live-frame`, {
      method: "POST",
      headers: { ...auth(), "content-type": "application/json" },
    });
    expect(noBody.status).toBe(404);
    for (const body of [
      {},
      { quality: 20 },
      { quality: 85 },
      { quality: 65, lastSha256: "a".repeat(64) },
    ]) {
      const res = await post("/sessions/bs_nonexistent/live-frame", body);
      expect(res.status).toBe(404);
    }
  });

  test("live-frame rejects invalid bodies with 422 bad_request", async () => {
    for (const body of [
      { quality: 19 }, // under the min
      { quality: 86 }, // over the max
      { quality: 65.5 }, // non-integer
      { quality: "65" }, // non-number
      { lastSha256: "A".repeat(64) }, // uppercase hex
      { lastSha256: "a".repeat(63) }, // wrong length
      { lastSha256: 123 }, // non-string
      { bogus: 1 }, // unknown key (STRICT)
    ]) {
      const res = await post("/sessions/bs_nonexistent/live-frame", body);
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("operator-input accepts every whitelisted action shape (404 on the unknown session)", async () => {
    const validBodies = [
      { action: "mouse_move", x: 10, y: 20 },
      { action: "mouse_down", x: 10, y: 20 },
      { action: "mouse_down", x: 10, y: 20, button: "right" },
      { action: "mouse_up", x: 10, y: 20, button: "middle" },
      { action: "click", x: 10, y: 20 },
      { action: "dblclick", x: 10, y: 20, button: "left" },
      { action: "wheel", x: 10, y: 20, deltaX: 0, deltaY: -120 },
      { action: "key_down", key: "Control" },
      { action: "key_up", key: "Control" },
      { action: "key_press", key: "Enter" },
      { action: "insert_text", text: "hello" },
    ];
    for (const body of validBodies) {
      const res = await post("/sessions/bs_nonexistent/operator-input", body);
      expect(res.status).toBe(404);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("unknown_session");
    }
  });

  test("operator-input rejects invalid bodies with 422 bad_request", async () => {
    for (const body of [
      {}, // action missing
      { action: "evaluate" }, // off-whitelist
      { action: "mouse_move", x: 10 }, // y missing (companion rule)
      { action: "mouse_move", x: 10, y: 20, button: "left" }, // button forbidden
      { action: "click", x: 10, y: 20, key: "a" }, // key forbidden
      { action: "wheel", x: 10, y: 20, deltaX: 0 }, // deltaY missing
      { action: "wheel", x: 10, y: 20, deltaX: 0, deltaY: 10_001 }, // over the delta cap
      { action: "key_down" }, // key missing
      { action: "key_down", key: "" }, // empty key
      { action: "key_down", key: "a".repeat(65) }, // over the key cap
      { action: "key_down", key: "a\u0000b" }, // NUL byte
      { action: "insert_text" }, // text missing
      { action: "insert_text", text: "" }, // empty text
      { action: "insert_text", text: "a".repeat(513) }, // over the text cap
      { action: "mouse_move", x: -1, y: 20 }, // negative coordinate
      { action: "mouse_move", x: 100_001, y: 20 }, // over the coordinate cap
      { action: "click", x: 10, y: 20, bogus: 1 }, // unknown key (STRICT)
    ]) {
      const res = await post("/sessions/bs_nonexistent/operator-input", body);
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });

  test("takeover-state accepts active true/false (404 on the unknown session)", async () => {
    for (const active of [true, false]) {
      const res = await post("/sessions/bs_nonexistent/takeover-state", { active });
      expect(res.status).toBe(404);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("unknown_session");
    }
  });

  test("takeover-state rejects invalid bodies with 422 bad_request", async () => {
    for (const body of [
      {}, // active missing
      { active: "yes" }, // non-boolean
      { active: 1 }, // non-boolean
      { active: true, bogus: 1 }, // unknown key (STRICT)
    ]) {
      const res = await post("/sessions/bs_nonexistent/takeover-state", body);
      expect(res.status).toBe(422);
      const answer = (await res.json()) as { error: string };
      expect(answer.error).toBe("bad_request");
    }
  });
});
