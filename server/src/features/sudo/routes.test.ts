import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import type { ExclavePosture } from "@muzzle/protocol";
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { errorResponse } from "../../core/http/response";
import { Router } from "../../core/http/router";
import type { ExclaveEventPort } from "../../core/ops";
import { Auth } from "../auth";
import { registerSudoRoutes } from "./routes";
import { ensureSudoSigningKeys } from "./signing";
import type { SudoServiceDeps } from "./types";

/**
 * The sudo REST handlers driven through a bare `Router` with real `Auth` and
 * an in-memory database — the layer below the end-to-end suite in
 * `server/test/sudo-routes.test.ts`. What it pins here is the route-level
 * contract: the admin guard, the `SudoError` → HTTP status mapping (404/409/
 * 422/400), the optional revoke body and the honest `pushed` flag — without
 * paying for a full server boot per assertion.
 */

const LINUX_POSTURE: ExclavePosture = {
  os: "linux",
  arch: "x86_64",
  executor: {
    available: true,
    version: "0.2.0",
    hostId: "host-1234",
    policyHash: "ph-abc123",
    pinnedGrantKids: ["0123456789abcdef"],
    callerUid: 1000,
  },
};

interface Harness {
  router: Router;
  db: Database;
  config: ServerConfig;
  token: string;
  /** Every `sudo.revoke` nudge the route pushed through the event port. */
  pushes: Array<{ exclaveId: string; kind: string; payload: unknown }>;
}

async function makeHarness(): Promise<Harness> {
  const db = openDatabase(":memory:");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const auth = new Auth(db, config);
  const { token } = await auth.createSession();

  const pushes: Harness["pushes"] = [];
  const eventPort: ExclaveEventPort = {
    sendEvent(exclaveId, kind, payload) {
      pushes.push({ exclaveId, kind, payload });
      return pushes.length;
    },
  };
  const sudo: SudoServiceDeps = {
    db,
    config,
    signer: ensureSudoSigningKeys({ dbPath: ":memory:", sudoSigningAlg: "ed25519" }),
    eventPort,
    adminEvents: { broadcast: () => {} },
  };

  const router = new Router();
  registerSudoRoutes(router, { db, auth, config, sudo });
  return { router, db, config, token, pushes };
}

/** One API call through the router; `token: null` skips the Authorization header. */
async function call(
  harness: Harness,
  method: string,
  path: string,
  options: { body?: unknown; token?: string | null } = {},
): Promise<Response> {
  const url = new URL(path, "http://muzzle.test");
  const token = options.token === null ? null : harness.token;
  const req = new Request(url.href, {
    method,
    headers: token === null ? {} : { authorization: `Bearer ${token}` },
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  try {
    return await harness.router.handle(req, { url, ip: "127.0.0.1" });
  } catch (error) {
    // The composition root's conversion: a thrown HttpError (the auth guard)
    // or a defect becomes its error response, exactly like MuzzleApp.handle.
    return errorResponse(error);
  }
}

/** Inserts one exclave row straight into SQLite (the gate columns included). */
function insertExclave(
  db: Database,
  id: string,
  seed: { posture?: ExclavePosture | null; enabled?: number } = {},
): void {
  const posture = seed.posture === undefined ? LINUX_POSTURE : seed.posture;
  db.query(
    `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
       sudo_enabled, sudo_allowed_bins, last_posture_json, last_posture_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    `exclave-${id}`,
    `hash-${id}`,
    "prefix1",
    "http://localhost:8081",
    "/app",
    "2026-01-01T00:00:00.000Z",
    seed.enabled ?? 1,
    JSON.stringify(["echo"]),
    posture === null ? null : JSON.stringify(posture),
    "2026-01-01T00:00:00.000Z",
  );
}

describe("sudo routes: admin guard", () => {
  test("every route answers 401 without the bearer token", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_guard", { enabled: 0 });

    const reads = [
      "/api/sudo/requests",
      "/api/sudo/signing-keys",
      "/api/sudo/rotation-status?kid=abc",
    ];
    for (const path of reads) {
      const response = await call(harness, "GET", path, { token: null });
      expect(response.status).toBe(401);
    }
    const patch = await call(harness, "PATCH", "/api/exclaves/ex_guard/sudo", {
      token: null,
      body: { enabled: true },
    });
    expect(patch.status).toBe(401);
    const revoke = await call(harness, "POST", "/api/exclaves/ex_guard/sudo/revoke", {
      token: null,
    });
    expect(revoke.status).toBe(401);
  });
});

describe("PATCH /api/exclaves/:id/sudo error mapping", () => {
  test("sudo_unavailable (no elevating posture) is 409", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_no_posture", { posture: null, enabled: 0 });

    const response = await call(harness, "PATCH", "/api/exclaves/ex_no_posture/sudo", {
      body: { enabled: true },
    });
    expect(response.status).toBe(409);
  });

  test("policy_not_supported (approve/lease in v1) is 422, other bad_request is 400", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_policy", { enabled: 0 });

    for (const policy of ["approve", "lease"]) {
      const response = await call(harness, "PATCH", "/api/exclaves/ex_policy/sudo", {
        body: { policy },
      });
      expect(response.status).toBe(422);
      expect(((await response.json()) as { error: string }).error).toMatch(/always/u);
    }

    const malformed = await call(harness, "PATCH", "/api/exclaves/ex_policy/sudo", {
      body: { enabled: "yes" },
    });
    expect(malformed.status).toBe(400);
  });

  test("an unknown exclave is 404", async () => {
    const harness = await makeHarness();
    const response = await call(harness, "PATCH", "/api/exclaves/ex_ghost/sudo", {
      body: { enabled: false },
    });
    expect(response.status).toBe(404);
  });
});

describe("POST /api/exclaves/:id/sudo/revoke", () => {
  test("an empty body is the operator's bare revoke: killInFlight defaults to true", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_revoke", { enabled: 1 });

    const response = await call(harness, "POST", "/api/exclaves/ex_revoke/sudo/revoke");
    expect(response.status).toBe(200);
    // The harness port always delivers: an honest pushed: true.
    expect(await response.json()).toEqual({ revoked: true, pushed: true });
    // The revoke nudge is followed by the final `sudo.state` of the closed
    // gate — the live session adopts it without a restart.
    expect(harness.pushes).toEqual([
      {
        exclaveId: "ex_revoke",
        kind: "sudo.revoke",
        payload: { reason: "operator_revoked", killInFlight: true },
      },
      { exclaveId: "ex_revoke", kind: "sudo.state", payload: { enabled: false } },
    ]);
  });

  test("killInFlight rides the body verbatim; a non-boolean is 400; unknown is 404", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_revoke2", { enabled: 1 });

    const response = await call(harness, "POST", "/api/exclaves/ex_revoke2/sudo/revoke", {
      body: { killInFlight: false },
    });
    expect(response.status).toBe(200);
    expect(harness.pushes[0]?.payload).toEqual({
      reason: "operator_revoked",
      killInFlight: false,
    });

    const malformed = await call(harness, "POST", "/api/exclaves/ex_revoke2/sudo/revoke", {
      body: { killInFlight: "yes" },
    });
    expect(malformed.status).toBe(400);

    const missing = await call(harness, "POST", "/api/exclaves/ex_ghost/sudo/revoke");
    expect(missing.status).toBe(404);
  });

  test("an oversized body is 413 before the route runs", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_revoke_big", { enabled: 1 });

    // One byte past the 1 MB cap: the streaming reader cancels and answers
    // 413 regardless of the content-length header.
    const response = await call(harness, "POST", "/api/exclaves/ex_revoke_big/sudo/revoke", {
      body: { padding: "x".repeat(1_000_001) },
    });
    expect(response.status).toBe(413);
    // The oversized body never reached the service: the gate is still open.
    expect(harness.pushes).toEqual([]);
  });
});

describe("GET /api/sudo/requests", () => {
  test("an empty audit history is { requests: [], nextBefore: null }; a bad query is 400", async () => {
    const harness = await makeHarness();

    const response = await call(harness, "GET", "/api/sudo/requests");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ requests: [], nextBefore: null });

    expect((await call(harness, "GET", "/api/sudo/requests?status=nope")).status).toBe(400);
    expect((await call(harness, "GET", "/api/sudo/requests?limit=0")).status).toBe(400);
    expect((await call(harness, "GET", "/api/sudo/requests?before=abc")).status).toBe(400);
  });
});

describe("GET /api/sudo/signing-keys", () => {
  test("serves the active key, the empty staged slot and the pinned keys JSON", async () => {
    const harness = await makeHarness();
    const response = await call(harness, "GET", "/api/sudo/signing-keys");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      active: { kid: string; alg: string };
      staged: unknown;
      grantKeysJson: string;
    };
    expect(body.active.kid).toMatch(/^[0-9a-f]{16}$/u);
    expect(body.active.alg).toBe("ed25519");
    expect(body.staged).toBeNull();

    const keys = JSON.parse(body.grantKeysJson) as { v: number; keys: Array<{ kid: string }> };
    expect(keys.v).toBe(1);
    expect(keys.keys[0]?.kid).toBe(body.active.kid);
  });
});

describe("GET /api/sudo/rotation-status", () => {
  test("kid is required; a given kid answers the rotation gate", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_rotation", { enabled: 1 });

    expect((await call(harness, "GET", "/api/sudo/rotation-status")).status).toBe(400);
    expect((await call(harness, "GET", "/api/sudo/rotation-status?kid=")).status).toBe(400);

    const response = await call(harness, "GET", "/api/sudo/rotation-status?kid=fedcba9876543210");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      expectKid: string;
      safeToRotate: boolean;
      exclaves: Array<{ id: string; lastSeenAt: string | null; stale: boolean; upgraded: boolean }>;
    };
    expect(body.expectKid).toBe("fedcba9876543210");
    expect(typeof body.safeToRotate).toBe("boolean");
    // Never seen since the gate opened: stale, so it cannot block rotation.
    expect(body.exclaves).toEqual([
      { id: "ex_rotation", lastSeenAt: null, stale: true, upgraded: false },
    ]);
    expect(body.safeToRotate).toBe(true);
  });
});
