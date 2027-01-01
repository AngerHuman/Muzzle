import { afterEach, describe, expect, test } from "bun:test";
import { exclave, sudoState } from "../test/fixtures";
import {
  ApiError,
  browserLiveWsUrl,
  buildExclave,
  claimBrowserTakeover,
  createBrowserLiveTicket,
  downloadExclaveArtifact,
  fetchHealth,
  fetchSession,
  listApprovals,
  listBrowserSessions,
  listLogs,
  listSourceKinds,
  listSources,
  listSudoRequests,
  logout,
  MalformedReply,
  probeSession,
  redeemPairCode,
  releaseBrowserTakeover,
  revokeExclaveSudo,
  UNAUTHORIZED_EVENT,
  updateExclaveSudo,
} from "./api";
import type { BrowserSessionProjection, SourceSummary, SudoRequestRecord } from "./shared/types";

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
        exclave: { id: "ex_9", name: "agent" },
        fileName: "muzzle-agent.bin",
      }),
    );
    const result = await buildExclave({
      name: "agent",
      baseUrl: "http://gateway",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(result.fileName).toBe("muzzle-agent.bin");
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

describe("sources endpoints", () => {
  test("listSources returns the envelope's array", async () => {
    const rows = [{ id: "s_1", name: "vault" }] as unknown as SourceSummary[];
    mockFetch(() => Response.json({ sources: rows }));
    await expect(listSources()).resolves.toEqual(rows);
  });

  test("listSources throws MalformedReply on a garbage envelope instead of returning []", async () => {
    for (const body of [{}, { sources: "nope" }, { sources: null }, null, 42]) {
      mockFetch(() => Response.json(body));
      await expect(listSources()).rejects.toBeInstanceOf(MalformedReply);
    }
  });

  test("listSourceKinds throws MalformedReply on a garbage envelope, accepts an empty array", async () => {
    mockFetch(() => Response.json({ kinds: 42 }));
    await expect(listSourceKinds()).rejects.toBeInstanceOf(MalformedReply);
    mockFetch(() => Response.json({}));
    await expect(listSourceKinds()).rejects.toBeInstanceOf(MalformedReply);
    mockFetch(() => Response.json({ kinds: [] }));
    await expect(listSourceKinds()).resolves.toEqual([]);
  });
});

describe("auth contract per endpoint (CR17-03)", () => {
  /** Counts UNAUTHORIZED_EVENT dispatches for the duration of one test. */
  function countEvents(): { events: () => number; restore: () => void } {
    let count = 0;
    const listener = () => {
      count += 1;
    };
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    return {
      events: () => count,
      restore: () => window.removeEventListener(UNAUTHORIZED_EVENT, listener),
    };
  }

  test("fetchSession answers null on 401 WITHOUT dispatching UNAUTHORIZED_EVENT", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: "no" }), { status: 401 }));
    const counter = countEvents();
    await expect(fetchSession()).resolves.toBeNull();
    counter.restore();
    // The boot probe must not yank the app to /login; App reads the null.
    expect(counter.events()).toBe(0);
  });

  test("redeemPairCode throws ApiError(401) WITHOUT dispatching UNAUTHORIZED_EVENT", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: "wrong code" }), { status: 401 }));
    const counter = countEvents();
    const error = await redeemPairCode("000000").catch((cause: unknown) => cause);
    counter.restore();
    // A wrong code at the login form is not a expired session.
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(401);
    expect(counter.events()).toBe(0);
  });

  test("downloadExclaveArtifact dispatches UNAUTHORIZED_EVENT exactly once on 401", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: "no" }), { status: 401 }));
    const counter = countEvents();
    await expect(downloadExclaveArtifact("ex_1")).rejects.toBeInstanceOf(ApiError);
    counter.restore();
    expect(counter.events()).toBe(1);
  });

  test("a no-body mutation sends no body and no JSON content-type", async () => {
    const calls = mockFetch(() => Response.json({ ok: true }));
    await logout();
    expect(calls[0]?.init?.method).toBe("POST");
    expect(calls[0]?.init?.body).toBeUndefined();
    expect(new Headers(calls[0]?.init?.headers).has("content-type")).toBe(false);
  });
});

describe("query building (CR17-03)", () => {
  test("listLogs always sends its limit default and skips unset filters", async () => {
    const calls = mockFetch(() => Response.json([]));
    await listLogs();
    expect(calls[0]?.url).toBe("/api/logs?limit=200");
    // before: 0 is a set cursor, not an absent one.
    await listLogs({ exclaveId: "ex_1", before: 0, limit: 50 });
    expect(calls[1]?.url).toBe("/api/logs?exclaveId=ex_1&before=0&limit=50");
  });

  test("listApprovals omits the ? entirely when no filter is set", async () => {
    const calls = mockFetch(() => Response.json({ approvals: [], nextBefore: null }));
    await listApprovals();
    expect(calls[0]?.url).toBe("/api/approvals");
    await listApprovals({ status: "waiting_human", limit: 20 });
    expect(calls[1]?.url).toBe("/api/approvals?status=waiting_human&limit=20");
  });
});

// --- browser live view (HITP Phase 1 PR 5) -----------------------------------------

const SESSION_ID = "bs_0123456789abcdef0123456789abcdef";
const LEASE_ID = `lse_${"ab".repeat(16)}`;

function browserSessionRow(): BrowserSessionProjection {
  return {
    sessionId: SESSION_ID,
    exclaveId: "ex_1",
    status: "active",
    urlHost: "login.poc.test",
    createdAt: "2026-12-12T09:59:00.000Z",
    grantExpiresAt: "2026-12-12T10:59:00.000Z",
    takeover: {
      status: "requested",
      operationId: "op_1",
      reason: "Need a human",
      claimedBy: null,
      expiresAt: "2026-12-12T10:04:00.000Z",
      viewerCount: 1,
    },
  };
}

describe("browser live-view endpoints", () => {
  test("listBrowserSessions GETs /api/browser/sessions and guards every row", async () => {
    const calls = mockFetch(() => Response.json({ sessions: [browserSessionRow()] }));
    const rows = await listBrowserSessions();
    expect(rows).toHaveLength(1);
    expect(rows[0]?.takeover.viewerCount).toBe(1);
    expect(calls[0]?.url).toBe("/api/browser/sessions");
    expect(calls[0]?.init?.credentials).toBe("include");
  });

  test("listBrowserSessions throws MalformedReply on a bad envelope or a bad row", async () => {
    for (const body of [
      {},
      { sessions: "nope" },
      { sessions: [{ sessionId: 42 }] },
      {
        sessions: [
          {
            ...browserSessionRow(),
            takeover: {
              status: "bogus",
              operationId: null,
              reason: null,
              claimedBy: null,
              expiresAt: null,
            },
          },
        ],
      },
    ]) {
      mockFetch(() => Response.json(body));
      await expect(listBrowserSessions()).rejects.toBeInstanceOf(MalformedReply);
    }
  });

  test("createBrowserLiveTicket POSTs an empty JSON object (the CSRF shape)", async () => {
    const calls = mockFetch(() =>
      Response.json({ ticket: "cd".repeat(32), expiresAt: "2026-12-12T10:00:30.000Z" }),
    );
    const ticket = await createBrowserLiveTicket(SESSION_ID);
    expect(ticket.ticket).toBe("cd".repeat(32));
    expect(calls[0]?.url).toBe(`/api/browser/sessions/${SESSION_ID}/live-ticket`);
    expect(calls[0]?.init?.method).toBe("POST");
    expect(calls[0]?.init?.body).toBe("{}");
    expect(new Headers(calls[0]?.init?.headers).get("content-type")).toBe("application/json");
  });

  test("createBrowserLiveTicket throws MalformedReply on a garbage answer", async () => {
    mockFetch(() => Response.json({ ticket: 42 }));
    await expect(createBrowserLiveTicket(SESSION_ID)).rejects.toBeInstanceOf(MalformedReply);
  });

  test("claimBrowserTakeover POSTs {} and guards the answer", async () => {
    const calls = mockFetch(() =>
      Response.json({
        leaseId: LEASE_ID,
        status: "active",
        operationId: "op_1",
        expiresAt: "2026-12-12T10:14:00.000Z",
        claimedBy: "Ops",
        takeover: {
          status: "active",
          operationId: "op_1",
          reason: null,
          claimedBy: "Ops",
          expiresAt: "2026-12-12T10:14:00.000Z",
        },
      }),
    );
    const claim = await claimBrowserTakeover(SESSION_ID);
    expect(claim.leaseId).toBe(LEASE_ID);
    expect(calls[0]?.url).toBe(`/api/browser/sessions/${SESSION_ID}/takeover/claim`);
    expect(calls[0]?.init?.body).toBe("{}");

    mockFetch(() => Response.json({ leaseId: LEASE_ID }));
    await expect(claimBrowserTakeover(SESSION_ID)).rejects.toBeInstanceOf(MalformedReply);
  });

  test("releaseBrowserTakeover POSTs the lease id and guards the answer", async () => {
    const calls = mockFetch(() =>
      Response.json({
        ok: true,
        released: true,
        operationId: "op_1",
        takeover: {
          status: "none",
          operationId: "op_1",
          reason: null,
          claimedBy: null,
          expiresAt: null,
        },
      }),
    );
    const released = await releaseBrowserTakeover(SESSION_ID, LEASE_ID);
    expect(released.released).toBe(true);
    expect(calls[0]?.url).toBe(`/api/browser/sessions/${SESSION_ID}/takeover/release`);
    expect(calls[0]?.init?.body).toBe(JSON.stringify({ leaseId: LEASE_ID }));

    mockFetch(() => Response.json({ ok: "yes" }));
    await expect(releaseBrowserTakeover(SESSION_ID, LEASE_ID)).rejects.toBeInstanceOf(
      MalformedReply,
    );
  });

  test("the browser endpoints dispatch UNAUTHORIZED_EVENT on a 401", async () => {
    mockFetch(() => new Response(JSON.stringify({ error: "no" }), { status: 401 }));
    let events = 0;
    const listener = () => {
      events += 1;
    };
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    await expect(listBrowserSessions()).rejects.toBeInstanceOf(ApiError);
    await expect(createBrowserLiveTicket(SESSION_ID)).rejects.toBeInstanceOf(ApiError);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
    expect(events).toBe(2);
  });

  test("browserLiveWsUrl derives ws:// from the page origin with no query or ticket", () => {
    expect(browserLiveWsUrl(SESSION_ID)).toBe(
      `ws://localhost/ws/browser/sessions/${SESSION_ID}/live`,
    );
    // No query string, no fragment, no ticket in the URL.
    const url = new URL(browserLiveWsUrl(SESSION_ID));
    expect(url.search).toBe("");
    expect(url.hash).toBe("");
  });
});
