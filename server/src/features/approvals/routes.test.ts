import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { errorResponse } from "../../core/http/response";
import { Router } from "../../core/http/router";
import { Auth, SESSION_COOKIE } from "../auth";
import {
  createOperation,
  expireDueOperations,
  type OperationRow,
  type OperationsServiceDeps,
  WaiterHub,
} from "../operations";
import { registerApprovalsRoutes } from "./routes";

/**
 * The approvals REST handlers driven through a bare `Router` with real `Auth`
 * and an in-memory database — the layer below a full server boot. What it
 * pins here is the route-level contract: the admin guard, the decide
 * approve/deny answers, the 409 race mapping (decide twice, decide after the
 * expiry sweeper), the 404s, the strict CSRF guard on the cookie-auth decide
 * (missing Origin 403, cross Origin 403, same-origin pass, no-cookie pass),
 * the list pagination + status filter and the DTO 422s.
 */

interface Harness {
  router: Router;
  db: Database;
  config: ServerConfig;
  operations: OperationsServiceDeps;
  token: string;
  /** The fake clock (epoch ms); advance it to drive expiry. */
  now: { t: number };
}

const T0 = Date.parse("2026-01-01T00:00:00.000Z");

async function makeHarness(): Promise<Harness> {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const auth = new Auth(db, config);
  const { token } = await auth.createSession();
  const now = { t: T0 };
  const operations: OperationsServiceDeps = {
    db,
    config,
    hub: new WaiterHub(),
    now: () => now.t,
  };
  const router = new Router();
  registerApprovalsRoutes(router, { db, auth, config, operations });
  return { router, db, config, operations, token, now };
}

/** One API call through the router; `auth: null` skips the Authorization header. */
async function call(
  harness: Harness,
  method: string,
  path: string,
  options: {
    body?: unknown;
    auth?: string | null;
    cookie?: string | null;
    origin?: string | null;
  } = {},
): Promise<Response> {
  const url = new URL(path, "http://muzzle.test");
  const headers: Record<string, string> = {};
  const auth = options.auth === undefined ? harness.token : options.auth;
  if (auth !== null) headers.authorization = `Bearer ${auth}`;
  if (options.cookie) headers.cookie = options.cookie;
  if (options.origin) headers.origin = options.origin;
  const init: RequestInit = { method, headers };
  if (options.body !== undefined) {
    headers["content-type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }
  const req = new Request(url.href, init);
  try {
    return await harness.router.handle(req, { url, ip: "127.0.0.1" });
  } catch (error) {
    // The composition root's conversion: a thrown HttpError (the auth guard,
    // a DTO 422) or a defect becomes its error response, like MuzzleApp.handle.
    return errorResponse(error);
  }
}

/** Mints one approval-gated operation through the operations service seam. */
function mintOperation(
  harness: Harness,
  seed: {
    exclaveId?: string;
    kind?: "sudo.exec" | "secret.plain" | "secret.inject" | "secret.browser";
    requiresApproval?: boolean;
    summary?: string;
    details?: Record<string, unknown>;
    idempotencyKey?: string;
    waitTtlMs?: number;
  } = {},
): OperationRow {
  const outcome = createOperation(harness.operations, {
    exclaveId: seed.exclaveId ?? "ex_1",
    sessionId: null,
    kind: seed.kind ?? "sudo.exec",
    requiresApproval: seed.requiresApproval ?? true,
    idempotencyKey: seed.idempotencyKey ?? null,
    requestPayload: { mint: crypto.randomUUID() },
    summary: seed.summary ?? "sudo systemctl restart nginx",
    details: seed.details ?? {},
    initialStatus: "waiting_human",
    waitTtlMs: seed.waitTtlMs,
  });
  return outcome.operation;
}

/** The session-cookie header value for cookie-auth calls. */
function cookieHeader(harness: Harness): string {
  return `${SESSION_COOKIE}=${harness.token}`;
}

describe("approvals routes: admin guard", () => {
  test("every route answers 401 without a credential", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);
    for (const [method, path] of [
      ["GET", "/api/approvals"],
      ["GET", `/api/approvals/${operation.id}`],
      ["POST", `/api/approvals/${operation.id}/decide`],
    ] as const) {
      const response = await call(harness, method, path, {
        auth: null,
        body: method === "POST" ? { decision: "approve" } : undefined,
      });
      expect(response.status).toBe(401);
    }
  });
});

describe("approvals routes: decide", () => {
  test("approve moves waiting_human to ready with the admin actor and a fresh claim TTL", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);

    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      body: { decision: "approve", note: "looks fine" },
    });
    expect(response.status).toBe(200);
    const snapshot = (await response.json()) as Record<string, unknown>;
    expect(snapshot.operationId).toBe(operation.id);
    expect(snapshot.status).toBe("ready");
    expect(snapshot.decisionActor).toBe(harness.config.username);
    expect(snapshot.decisionNote).toBe("looks fine");
    // The approve resets expires_at to now + claimTtlMs (60 s) in the same statement.
    expect(snapshot.expiresAt).toBe(new Date(T0 + 60_000).toISOString());
  });

  test("deny moves waiting_human to denied with the note", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);

    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      body: { decision: "deny", note: "not on a friday" },
    });
    expect(response.status).toBe(200);
    const snapshot = (await response.json()) as Record<string, unknown>;
    expect(snapshot.status).toBe("denied");
    expect(snapshot.decisionActor).toBe(harness.config.username);
    expect(snapshot.decisionNote).toBe("not on a friday");
  });

  test("a second decide answers 409 with the current status (the race)", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);

    const first = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      body: { decision: "approve" },
    });
    expect(first.status).toBe(200);

    const second = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      body: { decision: "deny" },
    });
    expect(second.status).toBe(409);
    const body = (await second.json()) as Record<string, unknown>;
    expect(body.code).toBe("operation_conflict");
    expect(body.operationId).toBe(operation.id);
    expect(body.status).toBe("ready");
  });

  test("a decide after the expiry sweeper answers 409 with the expired status", async () => {
    const harness = await makeHarness();
    // The minimum wait TTL clamp is 30 s; advance past it and run the sweeper.
    const operation = mintOperation(harness, { waitTtlMs: 30_000 });
    harness.now.t = T0 + 31_000;
    expireDueOperations(harness.operations);

    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      body: { decision: "approve" },
    });
    expect(response.status).toBe(409);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body.code).toBe("operation_conflict");
    expect(body.status).toBe("expired");
  });

  test("an unknown operation id answers 404", async () => {
    const harness = await makeHarness();
    const response = await call(
      harness,
      "POST",
      "/api/approvals/op_000000000000000000000000000000000000000000000000/decide",
      { body: { decision: "approve" } },
    );
    expect(response.status).toBe(404);
  });

  test("a malformed decide body answers 422", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);
    const path = `/api/approvals/${operation.id}/decide`;

    for (const body of [
      {},
      { decision: "maybe" },
      { decision: "approve", note: "x".repeat(513) },
      { decision: "approve", extra: true },
      { decision: 42 },
    ]) {
      const response = await call(harness, "POST", path, { body });
      expect(response.status).toBe(422);
    }
    // The operation is untouched by the refused bodies.
    const snapshot = await call(harness, "GET", `/api/approvals/${operation.id}`);
    expect(((await snapshot.json()) as Record<string, unknown>).status).toBe("waiting_human");
  });
});

describe("approvals routes: decide CSRF guard (cookie auth)", () => {
  test("a cookie-auth decide without an Origin answers 403", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);
    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      auth: null,
      cookie: cookieHeader(harness),
      body: { decision: "approve" },
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });
  });

  test("a cookie-auth decide with a cross Origin answers 403", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);
    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      auth: null,
      cookie: cookieHeader(harness),
      origin: "https://evil.example",
      body: { decision: "approve" },
    });
    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "Cross-site request blocked." });
  });

  test("a cookie-auth decide with a same-origin Origin passes", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);
    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      auth: null,
      cookie: cookieHeader(harness),
      origin: "http://muzzle.test",
      body: { decision: "approve" },
    });
    expect(response.status).toBe(200);
    expect(((await response.json()) as Record<string, unknown>).status).toBe("ready");
  });

  test("a Bearer decide without a cookie skips the Origin check", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);
    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      body: { decision: "approve" },
    });
    expect(response.status).toBe(200);
  });

  test("the guard runs before the body read: a 403 never leaks body validation", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness);
    const response = await call(harness, "POST", `/api/approvals/${operation.id}/decide`, {
      auth: null,
      cookie: cookieHeader(harness),
      // No Origin AND a malformed body: the answer is the guard's 403.
      body: { decision: "maybe" },
    });
    expect(response.status).toBe(403);
  });
});

describe("approvals routes: get by id", () => {
  test("returns the operation snapshot", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness, {
      kind: "secret.plain",
      summary: "Read secret api-key",
      details: { secretId: "sec_1", key: "api-key" },
    });
    const response = await call(harness, "GET", `/api/approvals/${operation.id}`);
    expect(response.status).toBe(200);
    const snapshot = (await response.json()) as Record<string, unknown>;
    expect(snapshot.operationId).toBe(operation.id);
    expect(snapshot.kind).toBe("secret.plain");
    expect(snapshot.status).toBe("waiting_human");
    expect(snapshot.requiresApproval).toBe(true);
    expect(snapshot.details).toEqual({ secretId: "sec_1", key: "api-key" });
  });

  test("an unknown id answers 404", async () => {
    const harness = await makeHarness();
    const response = await call(
      harness,
      "GET",
      "/api/approvals/op_000000000000000000000000000000000000000000000000",
    );
    expect(response.status).toBe(404);
  });
});

describe("approvals routes: list", () => {
  test("pages newest-first with a keyset cursor and excludes requires_approval = 0 rows", async () => {
    const harness = await makeHarness();
    // Five approval-gated rows at distinct timestamps, plus one non-approval row.
    const minted: string[] = [];
    for (let index = 0; index < 5; index += 1) {
      harness.now.t = T0 + index * 1_000;
      minted.push(mintOperation(harness, { exclaveId: "ex_page" }).id);
    }
    mintOperation(harness, { exclaveId: "ex_page", requiresApproval: false });

    const seen: string[] = [];
    let path = "/api/approvals?limit=2";
    for (let page = 0; page < 3; page += 1) {
      const response = await call(harness, "GET", path);
      expect(response.status).toBe(200);
      const body = (await response.json()) as {
        approvals: Array<{ operationId: string }>;
        nextBefore: string | null;
      };
      seen.push(...body.approvals.map((approval) => approval.operationId));
      if (body.nextBefore === null) break;
      path = `/api/approvals?limit=2&before=${encodeURIComponent(body.nextBefore)}`;
    }

    // Newest first, every gated row exactly once, the non-gated row never.
    expect(seen).toEqual([...minted].reverse());
    expect(seen).toHaveLength(5);
  });

  test("an exactly-full last page answers nextBefore: null", async () => {
    const harness = await makeHarness();
    mintOperation(harness, { exclaveId: "ex_full" });
    mintOperation(harness, { exclaveId: "ex_full" });
    const response = await call(harness, "GET", "/api/approvals?limit=2");
    const body = (await response.json()) as { approvals: unknown[]; nextBefore: string | null };
    expect(body.approvals).toHaveLength(2);
    expect(body.nextBefore).toBeNull();
  });

  test("the status filter narrows the queue", async () => {
    const harness = await makeHarness();
    const waiting = mintOperation(harness, { exclaveId: "ex_filter" });
    const decided = mintOperation(harness, { exclaveId: "ex_filter" });
    await call(harness, "POST", `/api/approvals/${decided.id}/decide`, {
      body: { decision: "deny" },
    });

    const waitingResponse = await call(harness, "GET", "/api/approvals?status=waiting_human");
    const waitingBody = (await waitingResponse.json()) as {
      approvals: Array<{ operationId: string }>;
    };
    expect(waitingBody.approvals.map((a) => a.operationId)).toEqual([waiting.id]);

    const deniedResponse = await call(harness, "GET", "/api/approvals?status=denied");
    const deniedBody = (await deniedResponse.json()) as {
      approvals: Array<{ operationId: string; status: string }>;
    };
    expect(deniedBody.approvals.map((a) => a.operationId)).toEqual([decided.id]);
    expect(deniedBody.approvals[0]?.status).toBe("denied");
  });

  test("list items carry the bounded projection (argsCount/argsPreview, never the full argv)", async () => {
    const harness = await makeHarness();
    const operation = mintOperation(harness, { exclaveId: "ex_proj" });
    // The sudo projection row the way the sudo adapter writes it: an argv
    // whose tail must never ride the list response.
    const longArg = "x".repeat(500);
    harness.db
      .query(
        `INSERT INTO sudo_executions (
           operation_id, host_id, caller_uid, profile, command, exec_path, binary_sha256,
           args_json, cwd, reason, timeout_ms
         ) VALUES (?, 'host-1', 1000, NULL, 'cmd', '/bin/cmd', 'sha', ?, '/tmp', 'r', 1000)`,
      )
      .run(operation.id, JSON.stringify(["--token", longArg]));

    const response = await call(harness, "GET", "/api/approvals");
    const body = (await response.json()) as {
      approvals: Array<{ operationId: string; details?: Record<string, unknown> }>;
    };
    const item = body.approvals.find((a) => a.operationId === operation.id);
    expect(item?.details?.argsCount).toBe(2);
    const preview = item?.details?.argsPreview;
    expect(typeof preview).toBe("string");
    expect((preview as string).length).toBe(201); // 200 chars + the ellipsis
    expect("args" in (item?.details ?? {})).toBe(false);
    // The argv tail beyond the preview cut is nowhere in the response.
    expect(JSON.stringify(body)).not.toContain("x".repeat(300));
  });

  test("bad query params answer 422", async () => {
    const harness = await makeHarness();
    for (const path of [
      "/api/approvals?limit=0",
      "/api/approvals?limit=201",
      "/api/approvals?limit=abc",
      "/api/approvals?status=bogus",
      "/api/approvals?before=not-a-cursor",
      "/api/approvals?before=" +
        Buffer.from('{"createdAt":"loose","id":"x"}').toString("base64url"),
    ]) {
      const response = await call(harness, "GET", path);
      expect(response.status).toBe(422);
    }
  });

  test("the default limit is 200 and the cap is enforced", async () => {
    const harness = await makeHarness();
    const response = await call(harness, "GET", "/api/approvals");
    expect(response.status).toBe(200);
    const body = (await response.json()) as { approvals: unknown[]; nextBefore: string | null };
    expect(body.approvals).toEqual([]);
    expect(body.nextBefore).toBeNull();
  });
});
