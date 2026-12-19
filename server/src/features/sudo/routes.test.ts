import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExclavePosture } from "@muzzle/protocol";
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { errorResponse } from "../../core/http/response";
import { Router } from "../../core/http/router";
import type { ExclaveEventPort } from "../../core/ops";
import { Auth } from "../auth";
import { ExecdDistribution, type ExecdDistributionDeps, type ReleaseFetchFn } from "./execd-dist";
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
  agentUid: 1000,
  executor: {
    available: true,
    version: "2.0.0",
    hostId: "host-1234",
    pinnedGrantKids: ["0123456789abcdef"],
    callerUid: 1000,
  },
};

interface Harness {
  router: Router;
  db: Database;
  config: ServerConfig;
  token: string;
  /** The distribution object, so tests mint bound tokens without the removed admin route. */
  execdDist: ExecdDistribution;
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
  // A fake public GitHub: one `execd-v2.1.0` release (plus a newer app `v*`
  // release that must NOT be picked) serving a fixed binary + sha256sums.txt.
  const buildDir = mkdtempSync(join(tmpdir(), "muzzle-execd-routes-test-"));
  const binaryBytes = new TextEncoder().encode("fake-execd-binary");
  const binarySha = createHash("sha256").update(binaryBytes).digest("hex");
  const sums = new TextEncoder().encode(
    `${binarySha}  muzzle-execd-2.1.0-linux-x64\n${binarySha}  muzzle-execd-2.1.0-linux-arm64\n`,
  );
  const asset = (name: string, url: string) => ({ name, browser_download_url: url });
  const releaseFetch: ReleaseFetchFn = async (url) => {
    if (url.includes("/releases?")) {
      return {
        status: 200,
        json: async () => [
          { tag_name: "v0.3.0", assets: [] },
          {
            tag_name: "execd-v2.1.0",
            assets: [
              asset("muzzle-execd-2.1.0-linux-x64", "https://example.test/bin-x64"),
              asset("muzzle-execd-2.1.0-linux-arm64", "https://example.test/bin-arm64"),
              asset("sha256sums.txt", "https://example.test/sums"),
            ],
          },
        ],
        bytes: async () => new Uint8Array(),
      };
    }
    if (url.endsWith("/sums")) {
      return { status: 200, json: async () => ({}), bytes: async () => sums };
    }
    if (url.includes("/bin-")) {
      return { status: 200, json: async () => ({}), bytes: async () => binaryBytes };
    }
    return { status: 404, json: async () => ({}), bytes: async () => new Uint8Array() };
  };
  const execdConfig = {
    ...config,
    artifactDir: join(buildDir, "artifacts"),
  };
  const distDeps: ExecdDistributionDeps = {
    config: execdConfig,
    fetchFn: releaseFetch,
    // Bound-token defense in depth is pinned in execd-dist.test.ts and the
    // wire-level suite; here every minted exclave stays allowed.
    isExclaveAllowed: () => true,
  };
  const execdDist = new ExecdDistribution(distDeps);
  registerSudoRoutes(router, { db, auth, config: execdConfig, sudo, execdDist });
  return { router, db, config: execdConfig, token, execdDist, pushes };
}

/** One API call through the router; `token: null` skips the Authorization header. */
async function call(
  harness: Harness,
  method: string,
  path: string,
  options: { body?: unknown; token?: string | null; authorization?: string } = {},
): Promise<Response> {
  const url = new URL(path, "http://muzzle.test");
  const token = options.token === null ? null : harness.token;
  const headers: Record<string, string> = {};
  if (token !== null) headers.authorization = `Bearer ${token}`;
  if (options.authorization !== undefined) headers.authorization = options.authorization;
  const req = new Request(url.href, {
    method,
    headers,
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
  seed: { posture?: ExclavePosture | null; enabled?: number; target?: string } = {},
): void {
  const posture = seed.posture === undefined ? LINUX_POSTURE : seed.posture;
  db.query(
    `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
       sudo_enabled, last_posture_json, last_posture_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    `exclave-${id}`,
    `hash-${id}`,
    "prefix1",
    "http://localhost:8081",
    seed.target ?? "bun-linux-x64",
    "2026-01-01T00:00:00.000Z",
    seed.enabled ?? 1,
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
      "/api/execd/latest",
    ];
    for (const path of reads) {
      const response = await call(harness, "GET", path, { token: null });
      expect(response.status).toBe(401);
    }
    // The download itself is token-authenticated (no session), so it answers
    // 401 on a *token*, not a missing session. There is no admin mint route
    // anymore: the installer mints over mTLS (`sudo.execdDownloadToken`).
    const download = await call(harness, "GET", "/api/execd/download?token=bogus", {
      token: null,
    });
    expect(download.status).toBe(401);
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
  test("sudo_unavailable (revoked, non-Linux target/posture) is 409; the bootstrap open is 200", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_revoked", { posture: null, enabled: 0 });
    harness.db
      .query("UPDATE exclaves SET revoked_at = ? WHERE id = ?")
      .run("2026-01-01T00:00:00.000Z", "ex_revoked");
    insertExclave(harness.db, "ex_darwin", {
      posture: null,
      enabled: 0,
      target: "bun-darwin-arm64",
    });
    // The bootstrap case: no posture yet, Linux target — enabling is allowed.
    insertExclave(harness.db, "ex_no_posture", { posture: null, enabled: 0 });

    expect(
      (
        await call(harness, "PATCH", "/api/exclaves/ex_revoked/sudo", {
          body: { enabled: true },
        })
      ).status,
    ).toBe(409);
    expect(
      (await call(harness, "PATCH", "/api/exclaves/ex_darwin/sudo", { body: { enabled: true } }))
        .status,
    ).toBe(409);
    expect(
      (
        await call(harness, "PATCH", "/api/exclaves/ex_no_posture/sudo", {
          body: { enabled: true },
        })
      ).status,
    ).toBe(200);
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

describe("execd distribution routes", () => {
  test("GET /api/execd/latest answers the newest execd-v* release, not the app v* one", async () => {
    const harness = await makeHarness();
    const response = await call(harness, "GET", "/api/execd/latest");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ version: "2.1.0", tag: "execd-v2.1.0" });
  });

  test("GET /api/execd/download takes the token ONLY as a Bearer header and consumes it", async () => {
    const harness = await makeHarness();

    // No admin mint route exists: the installer mints over mTLS. Mint bound
    // to an exclave directly through the distribution object.
    const mint = await harness.execdDist.mintDownloadToken("bun-linux-arm64", {
      exclaveId: "ex_1",
    });
    const { token, sha256 } = mint;

    // A query-string token is ignored, not honored: no header means 401 even
    // when the query carries a valid token.
    const queryOnly = await call(harness, "GET", `/api/execd/download?token=${token}`, {
      token: null,
    });
    expect(queryOnly.status).toBe(401);

    // The download needs no admin session — only the Bearer token.
    const download = await call(harness, "GET", "/api/execd/download", {
      token: null,
      authorization: `Bearer ${token}`,
    });
    expect(download.status).toBe(200);
    expect(download.headers.get("content-type")).toBe("application/octet-stream");
    expect(download.headers.get("x-execd-sha256")).toBe(sha256);
    expect(await download.text()).toBe("fake-execd-binary");

    // Single-use: the same token is dead now.
    const replay = await call(harness, "GET", "/api/execd/download", {
      token: null,
      authorization: `Bearer ${token}`,
    });
    expect(replay.status).toBe(401);
  });

  test("an unknown Bearer token is 401; a missing header is 401", async () => {
    const harness = await makeHarness();
    expect(
      (
        await call(harness, "GET", "/api/execd/download", {
          token: null,
          authorization: "Bearer nope",
        })
      ).status,
    ).toBe(401);
    expect((await call(harness, "GET", "/api/execd/download", { token: null })).status).toBe(401);
  });

  test("the signing-keys endpoint accepts the Bearer download token without consuming it", async () => {
    const harness = await makeHarness();
    const { token } = await harness.execdDist.mintDownloadToken("bun-linux-x64", {
      exclaveId: "ex_1",
    });

    // No admin session: the Bearer download token authenticates the read...
    const keys = await call(harness, "GET", "/api/sudo/signing-keys", {
      token: null,
      authorization: `Bearer ${token}`,
    });
    expect(keys.status).toBe(200);

    // ...without consuming it: the binary download still works afterwards.
    const download = await call(harness, "GET", "/api/execd/download", {
      token: null,
      authorization: `Bearer ${token}`,
    });
    expect(download.status).toBe(200);
  });
});
