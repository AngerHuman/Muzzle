import type { Database } from "bun:sqlite";
import { sha256Hex } from "./core/crypto";
import { isDatabaseEmpty } from "./core/db";
import { encryptSecretForStorage, projectSecretSummary } from "./core/secret-crypto";

interface DemoSecret {
  id: string;
  key: string;
  value: string;
  modes: [number, number, number];
  domains: string[];
  bins: string[];
  updatedAt: string;
}

interface DemoExclave {
  id: string;
  name: string;
  token: string;
  baseUrl: string;
  target: string;
  sizeBytes: number;
  downloads: number;
  createdAt: string;
  revokedAt: string | null;
}

import demoData from "../fixtures/demo.json";

const DEMO_SECRETS = demoData.secrets as DemoSecret[];
const DEMO_EXCLAVES = demoData.exclaves as DemoExclave[];

export interface SeedResult {
  secrets: number;
  exclaves: number;
  sessions: number;
}

function isoAt(now: number, offsetMs: number): string {
  return new Date(now + offsetMs).toISOString();
}

/**
 * Inserts the demo dataset used by the UI mock. Refuses to touch a non-empty
 * database unless `force` is set; with `force` the three demo tables are reset.
 */
export async function seedDemo(
  db: Database,
  options: { force?: boolean } = {},
): Promise<SeedResult> {
  if (!options.force && !isDatabaseEmpty(db)) {
    throw new Error("Database is not empty. Re-run with --force to replace the demo data.");
  }

  if (options.force) {
    db.transaction(() => {
      db.exec("DELETE FROM sessions;");
      db.exec("DELETE FROM exclaves;");
      db.exec("DELETE FROM secrets;");
      // The ops window has no foreign key on purpose, so demo op rows would
      // otherwise outlive the exclaves they refer to.
      db.exec("DELETE FROM ops_log;");
    })();
  }

  const exclaves = await Promise.all(
    DEMO_EXCLAVES.map(async (exclave) => ({
      ...exclave,
      tokenHash: await sha256Hex(exclave.token),
      // The demo fingerprint only has to be unique (cert_fingerprint is UNIQUE);
      // hashing the id avoids a full ML-DSA keygen + cert build per demo exclave.
      certFingerprint: await sha256Hex(exclave.id),
    })),
  );

  const insertSecret = db.prepare(
    `INSERT INTO secrets
      (id, key, type, plain, inject, browser, require_approval, allowed_domains, allowed_bins, exclave_scope, created_at, updated_at)
     VALUES (?, ?, 'text', ?, ?, ?, 1, ?, ?, 'all', ?, ?)`,
  );
  const insertSecretValue = db.prepare(
    `INSERT INTO secret_values (secret_id, data, presence_json, uris_json, updated_at)
     VALUES (?, ?, ?, ?, ?)`,
  );
  const insertExclave = db.prepare(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, cert_fingerprint, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)`,
  );
  const insertSession = db.prepare(
    `INSERT INTO sessions
      (id, exclave_id, connected_at, disconnected_at, last_heartbeat_at, remote_addr,
       user_agent, close_reason)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  const now = Date.now();
  const createdAt = isoAt(now, -45 * 24 * 60 * 60 * 1000);

  db.transaction(() => {
    for (const secret of DEMO_SECRETS) {
      // 0.10.8 T22: the demo dataset predates per-exclave ACLs and exists to
      // demonstrate access, so its rows are explicitly grandfathered to scope
      // 'all' (the same value the migration stamps on legacy rows) instead of
      // the deny-all default new secrets receive. The fixture's mode flags are
      // likewise explicit demo choices.
      // 0.10.12 (SSOT-01): require_approval is written EXPLICITLY (1, the
      // fail-closed policy default every fresh DDL/DTO default now shares) so
      // the SQLite column default can never silently change what a seeded
      // demo secret enforces.
      insertSecret.run(
        secret.id,
        secret.key,
        secret.modes[0],
        secret.modes[1],
        secret.modes[2],
        JSON.stringify(secret.domains),
        JSON.stringify(secret.bins),
        createdAt,
        secret.updatedAt,
      );
      // 0.10.9 T23: route the payload through the same storage helpers as the
      // repository — encrypted under the database's KEK when one is
      // configured, plus the non-secret summary columns.
      const payload = JSON.stringify({ type: "text", value: secret.value });
      const projection = projectSecretSummary(payload);
      insertSecretValue.run(
        secret.id,
        encryptSecretForStorage(db, payload),
        projection.presenceJson,
        projection.urisJson,
        secret.updatedAt,
      );
    }

    for (const exclave of exclaves) {
      insertExclave.run(
        exclave.id,
        exclave.name,
        exclave.tokenHash,
        exclave.token.slice(-8),
        exclave.certFingerprint,
        exclave.baseUrl,
        exclave.target,
        exclave.sizeBytes,
        exclave.downloads,
        exclave.createdAt,
        exclave.revokedAt,
      );
    }

    insertSession.run(
      crypto.randomUUID(),
      "ex_7f3a91c2",
      isoAt(now, -25 * 60 * 1000),
      null,
      isoAt(now, -30 * 1000),
      "192.0.2.42",
      "muzzle-demo/0.1",
      null,
    );
    insertSession.run(
      crypto.randomUUID(),
      "ex_b28e0d44",
      isoAt(now, -2 * 60 * 60 * 1000),
      isoAt(now, -110 * 60 * 1000),
      isoAt(now, -111 * 60 * 1000),
      "10.0.0.18",
      "muzzle-demo/0.1",
      "exclave_closed",
    );
    insertSession.run(
      crypto.randomUUID(),
      "ex_19aa63f0",
      isoAt(now, -26 * 60 * 60 * 1000),
      isoAt(now, -25 * 60 * 60 * 1000),
      isoAt(now, -25.5 * 60 * 60 * 1000),
      "10.0.0.24",
      "muzzle-demo/0.1",
      "exclave_closed",
    );
  })();

  return {
    secrets: DEMO_SECRETS.length,
    exclaves: DEMO_EXCLAVES.length,
    sessions: 3,
  };
}

if (import.meta.main) {
  const force = process.argv.includes("--force");
  const { loadConfig } = await import("./core/config");
  const { openDatabase } = await import("./core/db");
  const config = loadConfig();
  const db = openDatabase(config.dbPath, { secretKeyRing: config.secretKeyRing });

  try {
    const result = await seedDemo(db, { force });
    console.log(
      `Seeded ${result.secrets} secrets, ${result.exclaves} exclaves, ${result.sessions} sessions into ${config.dbPath}.`,
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  } finally {
    db.close();
  }
}
