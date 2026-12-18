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
  /** Every `sudo.revoke` nudge the route pushed through the event port. */
  pushes: Array<{ exclaveId: string; kind: string; payload: unknown }>;
}

async function makeHarness(options: { legacyRelease?: boolean } = {}): Promise<Harness> {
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
  const shimBytes = new TextEncoder().encode("fake-shim-binary");
  const shimSha = createHash("sha256").update(shimBytes).digest("hex");
  const legacy = options.legacyRelease === true;
  const sums = new TextEncoder().encode(
    `${binarySha}  muzzle-execd-2.1.0-linux-x64\n${binarySha}  muzzle-execd-2.1.0-linux-arm64\n` +
      (legacy
        ? ""
        : `${shimSha}  muzzle-execd-shim-2.1.0-linux-x64\n${shimSha}  muzzle-execd-shim-2.1.0-linux-arm64\n`),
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
              ...(legacy
                ? []
                : [
                    asset("muzzle-execd-shim-2.1.0-linux-x64", "https://example.test/shim-x64"),
                    asset("muzzle-execd-shim-2.1.0-linux-arm64", "https://example.test/shim-arm64"),
                  ]),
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
    if (url.includes("/shim-")) {
      return { status: 200, json: async () => ({}), bytes: async () => shimBytes };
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
  const distDeps: ExecdDistributionDeps = { config: execdConfig, fetchFn: releaseFetch };
  const execdDist = new ExecdDistribution(distDeps);
  registerSudoRoutes(router, { db, auth, config: execdConfig, sudo, execdDist });
  return { router, db, config: execdConfig, token, pushes };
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
       sudo_enabled, last_posture_json, last_posture_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    `exclave-${id}`,
    `hash-${id}`,
    "prefix1",
    "http://localhost:8081",
    "/app",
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
    // The token mint is admin-only; the download itself is token-authenticated
    // (no session), so it answers 401 on a *token*, not a missing session.
    const mint = await call(harness, "POST", "/api/execd/download-token", {
      token: null,
      body: { target: "bun-linux-x64" },
    });
    expect(mint.status).toBe(401);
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

describe("execd distribution routes", () => {
  test("POST /api/execd/download-token mints a single-use 10-minute token", async () => {
    const harness = await makeHarness();

    const response = await call(harness, "POST", "/api/execd/download-token", {
      body: { target: "bun-linux-x64" },
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      token: string;
      target: string;
      version: string;
      sha256: string;
      url: string;
      shimSha256?: string;
      shimUrl?: string;
    };
    expect(body.target).toBe("bun-linux-x64");
    // The version is the execd's own SemVer from the execd-v* tag, not a
    // protocol constant.
    expect(body.version).toBe("2.1.0");
    expect(body.token).toMatch(/^exd_[0-9a-f]{64}$/u);
    // sha256 of the fake binary, pinned by the release's sha256sums.txt.
    expect(body.sha256).toBe(createHash("sha256").update("fake-execd-binary").digest("hex"));
    expect(body.url).toBe(`/api/execd/download?token=${body.token}`);
    // The shim half of the pair rides along (the daemon fails closed without it).
    expect(body.shimSha256).toBe(createHash("sha256").update("fake-shim-binary").digest("hex"));
    expect(body.shimUrl).toBe(`/api/execd/download-shim?token=${body.token}`);
  });

  test("GET /api/execd/latest answers the newest execd-v* release, not the app v* one", async () => {
    const harness = await makeHarness();
    const response = await call(harness, "GET", "/api/execd/latest");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ version: "2.1.0", tag: "execd-v2.1.0" });
  });

  test("a non-linux or unknown target is 400", async () => {
    const harness = await makeHarness();
    for (const target of ["bun-darwin-arm64", "bun-windows-x64", "sparc-solaris", ""]) {
      const response = await call(harness, "POST", "/api/execd/download-token", {
        body: { target },
      });
      expect(response.status).toBe(400);
    }
  });

  test("GET /api/execd/download streams the binary with x-execd-sha256; each half is single-use", async () => {
    const harness = await makeHarness();

    const mint = await call(harness, "POST", "/api/execd/download-token", {
      body: { target: "bun-linux-arm64" },
    });
    const { sha256, url, shimUrl } = (await mint.json()) as {
      sha256: string;
      url: string;
      shimUrl: string;
    };

    // The download needs no admin session — only the token.
    const download = await call(harness, "GET", url, { token: null });
    expect(download.status).toBe(200);
    expect(download.headers.get("content-type")).toBe("application/octet-stream");
    expect(download.headers.get("x-execd-sha256")).toBe(sha256);
    expect(await download.text()).toBe("fake-execd-binary");

    // The executor half is single-use...
    const replay = await call(harness, "GET", url, { token: null });
    expect(replay.status).toBe(401);
    // ...but the shim half of the same token still lives.
    const shim = await call(harness, "GET", shimUrl, { token: null });
    expect(shim.status).toBe(200);
    expect(shim.headers.get("x-execd-sha256")).toBe(
      createHash("sha256").update("fake-shim-binary").digest("hex"),
    );
    expect(await shim.text()).toBe("fake-shim-binary");
    // Both halves served: the token is dead entirely.
    expect((await call(harness, "GET", shimUrl, { token: null })).status).toBe(401);
  });

  test("GET /api/execd/download-shim streams the shim; unknown token 401, missing param 400", async () => {
    const harness = await makeHarness();
    expect((await call(harness, "GET", "/api/execd/download-shim?token=nope")).status).toBe(401);
    // Missing AND empty param answer the exact DTO message, on both routes.
    for (const path of ["/api/execd/download-shim", "/api/execd/download-shim?token="]) {
      const missing = await call(harness, "GET", path);
      expect(missing.status).toBe(400);
      expect(await missing.json()).toEqual({ error: "The token query parameter is required." });
    }

    const mint = await call(harness, "POST", "/api/execd/download-token", {
      body: { target: "bun-linux-x64" },
    });
    const { shimUrl } = (await mint.json()) as { shimUrl: string };
    // The shim half can be served first, in either order.
    const shim = await call(harness, "GET", shimUrl, { token: null });
    expect(shim.status).toBe(200);
    expect(await shim.text()).toBe("fake-shim-binary");
    expect((await call(harness, "GET", shimUrl, { token: null })).status).toBe(401);
    // The executor half still lives after the shim half was served.
    const mint2 = await call(harness, "POST", "/api/execd/download-token", {
      body: { target: "bun-linux-x64" },
    });
    const { url } = (await mint2.json()) as { url: string };
    expect((await call(harness, "GET", url, { token: null })).status).toBe(200);
  });

  test("a legacy release token gets the dedicated not-required status, not a bare 401", async () => {
    // A release predating the shim asset mints an executor-only token. The
    // shim endpoint must say so explicitly (x-execd-shim-status: not-required)
    // so installers never guess from a 401 — while a genuinely bad token
    // still answers a plain 401.
    const harness = await makeHarness({ legacyRelease: true });

    const mint = await call(harness, "POST", "/api/execd/download-token", {
      body: { target: "bun-linux-x64" },
    });
    expect(mint.status).toBe(200);
    const body = (await mint.json()) as {
      token: string;
      url: string;
      shimSha256?: string;
      shimUrl?: string;
    };
    expect(body.shimSha256).toBeUndefined();
    expect(body.shimUrl).toBeUndefined();

    // The executor half still downloads fine.
    const download = await call(harness, "GET", body.url, { token: null });
    expect(download.status).toBe(200);
    expect(await download.text()).toBe("fake-execd-binary");

    // The shim endpoint answers the dedicated legacy status for this token…
    const shimUrl = `/api/execd/download-shim?token=${body.token}`;
    const shim = await call(harness, "GET", shimUrl, { token: null });
    expect(shim.status).toBe(404);
    expect(shim.headers.get("x-execd-shim-status")).toBe("not-required");
    const shimBody = (await shim.json()) as { error?: string; message?: string };
    expect(shimBody.error).toBe("shim_not_required");
    expect(shimBody.message).toContain("predates the fd-exec shim");

    // …while an unknown token is still a plain 401, distinguishable from legacy.
    const bogus = await call(harness, "GET", "/api/execd/download-shim?token=nope", {
      token: null,
    });
    expect(bogus.status).toBe(401);
    expect(bogus.headers.get("x-execd-shim-status")).toBeNull();
  });

  test("an unknown token is 401; a missing token param is 400 with the exact DTO message", async () => {
    const harness = await makeHarness();
    expect((await call(harness, "GET", "/api/execd/download?token=nope")).status).toBe(401);
    for (const path of ["/api/execd/download", "/api/execd/download?token="]) {
      const missing = await call(harness, "GET", path);
      expect(missing.status).toBe(400);
      expect(await missing.json()).toEqual({ error: "The token query parameter is required." });
    }
    // A whitespace token is not a shape refusal: it reaches the lookup (401).
    expect((await call(harness, "GET", "/api/execd/download?token=%20")).status).toBe(401);
  });
});
