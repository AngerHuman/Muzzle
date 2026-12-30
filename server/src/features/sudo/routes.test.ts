import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExecdSignatureVerifyFn } from "@muzzle/node-kit/crypto";
import type { ExclavePosture } from "@muzzle/protocol";
import type { OperationStatus } from "@muzzle/protocol/operations";
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { errorResponse } from "../../core/http/response";
import { Router } from "../../core/http/router";
import type { ExclaveEventPort } from "../../core/ops";
import { Auth } from "../auth";
import {
  OperationMaterializerRegistry,
  type OperationRow,
  type OperationsServiceDeps,
  WaiterHub,
} from "../operations";
import { ExecdDistribution, type ExecdDistributionDeps, type ReleaseFetchFn } from "./execd-dist";
import { registerSudoRoutes } from "./routes";
import { ensureSudoSigningKeys } from "./signing";
import type { SudoServiceDeps } from "./types";

/**
 * The sudo REST handlers driven through a bare `Router` with real `Auth` and
 * an in-memory database — the layer below the end-to-end suite in
 * `server/test/sudo-routes.test.ts`. What it pins here is the route-level
 * contract: the admin guard, the `SudoError` → HTTP status mapping (404/409/
 * 422/400), the optional revoke body, the honest `pushed` flag, and — since
 * 0.10.0 PR 2 — the `operations` INNER JOIN `sudo_executions` audit
 * projection of `GET /api/sudo/requests` (shape, status mapping, keyset
 * pagination, detail read) plus the open `approve` policy patch.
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
  const hub = new WaiterHub();
  const materializers = new OperationMaterializerRegistry();
  const operationsDeps: OperationsServiceDeps = {
    db,
    config,
    hub,
    materializers,
    projectOperation: (row: OperationRow) => ({
      operationId: row.id,
      exclaveId: row.exclave_id,
      kind: row.kind,
      status: row.status,
      requiresApproval: row.requires_approval === 1,
      summary: row.summary,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
      expiresAt: row.expires_at,
    }),
  };
  const sudo: SudoServiceDeps = {
    db,
    config,
    signer: ensureSudoSigningKeys({ dbPath: ":memory:", sudoSigningAlg: "ed25519" }),
    eventPort,
    adminEvents: { broadcast: () => {} },
    operations: operationsDeps,
  };

  const router = new Router();
  // A fake public GitHub: one `execd-v2.1.0` release (plus a newer app `v*`
  // release that must NOT be picked) serving a fixed binary + sha256sums.txt
  // + their detached Ed25519 signatures (T24a), made with an in-test keypair.
  const buildDir = mkdtempSync(join(tmpdir(), "muzzle-execd-routes-test-"));
  const binaryBytes = new TextEncoder().encode("fake-execd-binary");
  const binarySha = createHash("sha256").update(binaryBytes).digest("hex");
  const sums = new TextEncoder().encode(
    `${binarySha}  muzzle-execd-2.1.0-linux-x64\n${binarySha}  muzzle-execd-2.1.0-linux-arm64\n`,
  );
  // Test-only release keypair, generated in-test, never a secret (T24a).
  const releaseKey = generateKeyPairSync("ed25519");
  const signB64 = (bytes: Uint8Array): string =>
    sign(null, bytes, releaseKey.privateKey).toString("base64");
  const binarySignature = signB64(binaryBytes);
  const sumsSignature = signB64(sums);
  const testVerify: ExecdSignatureVerifyFn = (bytes, signatureB64) => {
    try {
      return verify(null, bytes, releaseKey.publicKey, Buffer.from(signatureB64, "base64"));
    } catch {
      return false;
    }
  };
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
              asset("sha256sums.txt.sig", "https://example.test/sums.sig"),
              asset("muzzle-execd-2.1.0-linux-x64.sig", "https://example.test/bin-x64.sig"),
              asset("muzzle-execd-2.1.0-linux-arm64.sig", "https://example.test/bin-arm64.sig"),
            ],
          },
        ],
        bytes: async () => new Uint8Array(),
      };
    }
    if (url.endsWith("/sums.sig")) {
      return {
        status: 200,
        json: async () => ({}),
        bytes: async () => new TextEncoder().encode(`${sumsSignature}\n`),
      };
    }
    if (url.endsWith(".sig")) {
      return {
        status: 200,
        json: async () => ({}),
        bytes: async () => new TextEncoder().encode(`${binarySignature}\n`),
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
    execdAllowUnsignedReleases: false,
  };
  const distDeps: ExecdDistributionDeps = {
    config: execdConfig,
    fetchFn: releaseFetch,
    // T24a: verify with the in-test keypair's verifier.
    verifySignature: testVerify,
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

/** Seeds one audit row: an operations row plus its sudo_executions projection. */
function seedAuditRow(
  db: Database,
  id: string,
  seed: {
    exclaveId?: string;
    status?: OperationStatus;
    createdAt?: string;
    command?: string;
    args?: string[];
    jti?: string | null;
    reportedAt?: string | null;
  } = {},
): void {
  const createdAt = seed.createdAt ?? "2026-01-01T00:00:00.000Z";
  db.query(
    `INSERT INTO operations (id, exclave_id, session_id, kind, requires_approval, request_hash,
       status, summary, details_json, created_at, updated_at, expires_at)
     VALUES (?, ?, 'sess-1', 'sudo.exec', 0, 'hash', ?, 'summary', '{}', ?, ?, NULL)`,
  ).run(id, seed.exclaveId ?? "ex_audit", seed.status ?? "consumed", createdAt, createdAt);
  db.query(
    `INSERT INTO sudo_executions (operation_id, host_id, caller_uid, profile, command, exec_path,
       binary_sha256, args_json, cwd, reason, timeout_ms, jti, grant_expires_at, reported_at)
     VALUES (?, 'host-1234', 1000, NULL, ?, '/bin/echo', ?, ?, '/home/operator', 'reason', 60000,
       ?, NULL, ?)`,
  ).run(
    id,
    seed.command ?? "echo",
    "ab".repeat(32),
    JSON.stringify(seed.args ?? ["hello"]),
    seed.jti ?? null,
    seed.reportedAt ?? null,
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

    for (const c of [
      { id: "ex_revoked", status: 409 },
      { id: "ex_darwin", status: 409 },
      { id: "ex_no_posture", status: 200 },
    ]) {
      const response = await call(harness, "PATCH", `/api/exclaves/${c.id}/sudo`, {
        body: { enabled: true },
      });
      expect(response.status).toBe(c.status);
    }
  });

  test("approve is OPEN (200); lease is 422 policy_not_supported; other bad_request is 400", async () => {
    const harness = await makeHarness();
    insertExclave(harness.db, "ex_policy", { enabled: 0 });

    // 0.10.0 PR 2: the approval queue is open — `approve` patches cleanly.
    const approve = await call(harness, "PATCH", "/api/exclaves/ex_policy/sudo", {
      body: { policy: "approve" },
    });
    expect(approve.status).toBe(200);
    const record = (await approve.json()) as { sudo?: { policy?: string } };
    expect(record.sudo?.policy).toBe("approve");

    const lease = await call(harness, "PATCH", "/api/exclaves/ex_policy/sudo", {
      body: { policy: "lease" },
    });
    expect(lease.status).toBe(422);
    expect(((await lease.json()) as { error: string }).error).toMatch(/lease/u);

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

  test("the join projection preserves the wire shape and maps the operation statuses", async () => {
    const harness = await makeHarness();
    seedAuditRow(harness.db, "op_0001", {
      status: "consumed",
      createdAt: "2026-01-01T00:00:01.000Z",
      jti: "jti-1",
      reportedAt: "2026-01-01T00:05:00.000Z",
    });
    seedAuditRow(harness.db, "op_0002", {
      status: "waiting_human",
      createdAt: "2026-01-01T00:00:02.000Z",
      command: "cat",
      args: ["/etc/hostname"],
    });

    const response = await call(harness, "GET", "/api/sudo/requests");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      requests: Array<Record<string, unknown>>;
      nextBefore: string | null;
    };
    expect(body.nextBefore).toBeNull();
    expect(body.requests).toHaveLength(2);
    // Newest first.
    expect(body.requests[0]?.id).toBe("op_0002");
    expect(body.requests[1]?.id).toBe("op_0001");

    // The exact SudoRequestListItem keys, with the mapped legacy statuses.
    const waiting = body.requests[0] as Record<string, unknown>;
    expect(Object.keys(waiting).sort()).toEqual(
      [
        "id",
        "exclaveId",
        "sessionId",
        "hostId",
        "callerUid",
        "profile",
        "command",
        "execPath",
        "binarySha256",
        "argsCount",
        "argsPreview",
        "cwd",
        "reason",
        "status",
        "timeoutMs",
        "jti",
        "grantExpiresAt",
        "exitCode",
        "signal",
        "durationMs",
        "stdoutBytes",
        "stderrBytes",
        "truncated",
        "outputSha256",
        "createdAt",
        "reportedAt",
      ].sort(),
    );
    expect(waiting.status).toBe("pending");
    expect(waiting.command).toBe("cat");
    expect(waiting.argsCount).toBe(1);
    expect(waiting.argsPreview).toBe("/etc/hostname");
    expect(waiting.jti).toBeNull();

    const consumed = body.requests[1] as Record<string, unknown>;
    expect(consumed.status).toBe("approved");
    expect(consumed.jti).toBe("jti-1");
    expect(consumed.reportedAt).toBe("2026-01-01T00:05:00.000Z");
  });

  test("the status filter takes the legacy vocabulary and matches the mapped operation statuses", async () => {
    const harness = await makeHarness();
    seedAuditRow(harness.db, "op_w", { status: "waiting_human" });
    seedAuditRow(harness.db, "op_c", { status: "consumed" });
    seedAuditRow(harness.db, "op_f", { status: "failed" });
    seedAuditRow(harness.db, "op_r", { status: "revoked" });

    const ids = async (status: string) => {
      const response = await call(harness, "GET", `/api/sudo/requests?status=${status}`);
      expect(response.status).toBe(200);
      const body = (await response.json()) as { requests: Array<{ id: string }> };
      return body.requests.map((row) => row.id).sort();
    };
    expect(await ids("pending")).toEqual(["op_w"]);
    expect(await ids("approved")).toEqual(["op_c"]);
    expect(await ids("expired")).toEqual(["op_f"]);
    expect(await ids("revoked")).toEqual(["op_r"]);
  });

  test("keyset pagination: nextBefore walks the pages without drops or duplicates", async () => {
    const harness = await makeHarness();
    for (const [id, createdAt] of [
      ["op_p1", "2026-01-01T00:00:01.000Z"],
      ["op_p2", "2026-01-01T00:00:02.000Z"],
      ["op_p3", "2026-01-01T00:00:03.000Z"],
    ] as const) {
      seedAuditRow(harness.db, id, { createdAt });
    }

    const seen: string[] = [];
    let before: string | null = null;
    for (let page = 0; page < 5; page += 1) {
      const query = before === null ? "limit=2" : `limit=2&before=${encodeURIComponent(before)}`;
      const response = await call(harness, "GET", `/api/sudo/requests?${query}`);
      expect(response.status).toBe(200);
      const body = (await response.json()) as {
        requests: Array<{ id: string }>;
        nextBefore: string | null;
      };
      seen.push(...body.requests.map((row) => row.id));
      if (body.nextBefore === null) break;
      before = body.nextBefore;
    }
    expect(seen).toEqual(["op_p3", "op_p2", "op_p1"]);
  });

  test("the detail read answers one full record (with argv) by request id = operation id", async () => {
    const harness = await makeHarness();
    seedAuditRow(harness.db, "op_detail", { args: ["a", "b"], jti: "jti-d" });

    const response = await call(harness, "GET", "/api/sudo/requests?requestId=op_detail");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      requests: Array<Record<string, unknown>>;
      nextBefore: string | null;
    };
    expect(body.nextBefore).toBeNull();
    expect(body.requests).toHaveLength(1);
    expect(body.requests[0]?.id).toBe("op_detail");
    expect(body.requests[0]?.args).toEqual(["a", "b"]);
    expect(body.requests[0]?.jti).toBe("jti-d");

    // An unknown id is 404.
    expect((await call(harness, "GET", "/api/sudo/requests?requestId=op_ghost")).status).toBe(404);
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
    // T24a: the verified release signature rides the mint result.
    expect(mint.signatureB64).toBeDefined();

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
    // T24a: the signature header carries exactly what the mint promised, so
    // the installer can verify the bytes itself against the pinned key.
    expect(download.headers.get("x-execd-signature")).toBe(mint.signatureB64 ?? null);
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
