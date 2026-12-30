import type { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig, type ServerConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import { errorResponse } from "../../core/http/response";
import { Router } from "../../core/http/router";
import { generateSelfSignedCert } from "../../core/tls";
import { PRODUCT_VERSION } from "../../core/version";
import { Auth } from "../auth";
import { BuildQueue } from "./build";
import { getExclaveRow } from "./repository";
import { type ExclaveRuntime, registerExclaveRoutes } from "./routes";
import { manifestFor } from "./update";

/**
 * The initial exclave build must record its artifact metadata
 * (`fix(db): make migrations non-destructive and persist build metadata`):
 * `artifact_version`, `artifact_sha256` and the artifact's client-cert
 * fingerprint are persisted with the row, so `manifestFor` (the
 * `update.check` manifest) is non-null for a brand-new exclave instead of
 * staying null until the first manual rebuild. The build runs through the
 * real route with the mock builder (a JSON manifest artifact on disk), so the
 * persisted sha256 is verified against the actual file bytes.
 */

interface Harness {
  dir: string;
  db: Database;
  config: ServerConfig;
  router: Router;
  token: string;
}

const harnesses: Harness[] = [];

afterEach(() => {
  while (harnesses.length > 0) {
    const harness = harnesses.pop();
    if (!harness) continue;
    harness.db.close();
    rmSync(harness.dir, { recursive: true, force: true });
  }
});

async function makeHarness(overrides: Partial<ServerConfig> = {}): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-build-metadata-test-"));
  const dbPath = join(dir, "muzzle.db");
  const db = openDatabase(dbPath);
  const config = loadConfig(
    { dbPath, artifactDir: join(dir, "artifacts"), buildMock: true, ...overrides },
    {},
  );
  const auth = new Auth(db, config);
  const { token } = await auth.createSession();

  const runtime: ExclaveRuntime = {
    getPresence: () => ({ connected: false, activeSessions: 0, lastSeenAt: null }),
    revokeExclave: () => {},
    evictExclave: () => {},
    exclaveDeleted: () => {},
    exclaveCreated: () => {},
    exclaveUpdated: () => {},
  };
  const serverCertificate = {
    ...generateSelfSignedCert({ cn: "muzzle-build-metadata-test", days: 1 }),
    source: "generated" as const,
  };

  const router = new Router();
  registerExclaveRoutes(router, {
    config,
    db,
    auth,
    buildQueue: new BuildQueue(),
    runtime,
    serverCertificate,
    exclaveTcpPort: 4433,
  });

  const harness: Harness = { dir, db, config, router, token };
  harnesses.push(harness);
  return harness;
}

async function call(
  harness: Harness,
  method: string,
  path: string,
  body?: unknown,
): Promise<Response> {
  const url = new URL(path, "http://muzzle.test");
  const req = new Request(url.href, {
    method,
    headers: { authorization: `Bearer ${harness.token}` },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  try {
    return await harness.router.handle(req, { url, ip: "127.0.0.1" });
  } catch (error) {
    // The composition root's conversion, exactly like MuzzleApp.handle.
    return errorResponse(error);
  }
}

describe("initial exclave build artifact metadata", () => {
  test("POST /api/exclaves/build persists artifact_version and artifact_sha256 (enrollment-era: no fingerprint yet)", async () => {
    const harness = await makeHarness();
    const response = await call(harness, "POST", "/api/exclaves/build", {
      name: "build-box",
      baseUrl: "http://127.0.0.1",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(response.status).toBe(201);
    const body = (await response.json()) as {
      exclave: { id: string; availableVersion?: string };
      fileName: string;
    };

    const row = getExclaveRow(harness.db, body.exclave.id);
    expect(row).toBeDefined();
    if (!row) throw new Error("exclave row missing after build");

    // The release metadata is recorded on the initial row.
    expect(row.artifact_version).toBe(PRODUCT_VERSION);
    // 0.10.10 T24b: an enrollment-era artifact carries no identity — both
    // fingerprint columns stay NULL until the binary enrolls at first run
    // (recordEnrolledIdentity) — so no private key exists server-side at all.
    expect(row.artifact_cert_fingerprint).toBeNull();
    expect(row.cert_fingerprint).toBeNull();
    expect(row.artifact_path).not.toBeNull();
    if (row.artifact_path === null) throw new Error("artifact path missing after build");

    // The persisted sha256 is the real digest of the artifact on disk.
    const fileBytes = readFileSync(row.artifact_path);
    const expectedSha256 = createHash("sha256").update(fileBytes).digest("hex");
    expect(row.artifact_sha256).toBe(expectedSha256);
    expect(row.artifact_size).toBe(statSync(row.artifact_path).size);

    // The record the console renders already carries the available version.
    expect(body.exclave.availableVersion).toBe(PRODUCT_VERSION);

    // manifestFor (the update.check manifest) is non-null for the new exclave.
    const manifest = await manifestFor({ db: harness.db }, row.id);
    expect(manifest).not.toBeNull();
    expect(manifest?.version).toBe(PRODUCT_VERSION);
    expect(manifest?.sha256).toBe(expectedSha256);
    expect(manifest?.sizeBytes).toBe(fileBytes.length);
    expect(manifest?.allowDowngrade).toBe(false);
  }, 30_000);

  test("legacy-embed builds still persist the embedded client cert fingerprint (0.10.10 T24b opt-in)", async () => {
    const harness = await makeHarness({ exclaveLegacyEmbed: true });
    const response = await call(harness, "POST", "/api/exclaves/build", {
      name: "legacy-box",
      baseUrl: "http://127.0.0.1",
      port: 8081,
      target: "bun-linux-x64",
    });
    expect(response.status).toBe(201);
    const body = (await response.json()) as { exclave: { id: string } };

    const row = getExclaveRow(harness.db, body.exclave.id);
    expect(row).toBeDefined();
    if (!row) throw new Error("exclave row missing after build");
    // The opt-in legacy path mints the client cert server-side and persists
    // its fingerprint, exactly like pre-0.10.10 builds.
    expect(row.cert_fingerprint).not.toBeNull();
    expect(row.artifact_cert_fingerprint).toBe(row.cert_fingerprint);
  });

  test("manifestFor still returns null for a pre-metadata row (artifact_version NULL)", async () => {
    const harness = await makeHarness();
    const artifactPath = join(harness.dir, "legacy-artifact.bin");
    writeFileSync(artifactPath, "legacy-bytes");
    harness.db
      .query(
        `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, artifact_path, artifact_size, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        "ex_legacy",
        "legacy-box",
        "hash-legacy",
        "prefix1",
        "http://127.0.0.1:8081",
        "bun-linux-x64",
        artifactPath,
        12,
        "2026-01-01T00:00:00.000Z",
      );

    // A row whose artifact_version was never recorded stays out of
    // self-update: the Hub cannot label a binary it did not build.
    expect(await manifestFor({ db: harness.db }, "ex_legacy")).toBeNull();
  });
});
