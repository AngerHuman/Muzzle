import type { Database } from "bun:sqlite";
import { sha256Hex } from "./core/crypto";
import { isDatabaseEmpty } from "./core/db";
import { generateSelfSignedCert } from "./core/tls";

interface DemoSecret {
  id: string;
  key: string;
  value: string;
  modes: [number, number, number];
  domains: string[];
  bins: string[];
  updatedAt: string;
}

interface DemoEnclave {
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

const DEMO_SECRETS: DemoSecret[] = [
  {
    id: "sec_01",
    key: "emby_key",
    value: "demo_emby_token_4f2a",
    modes: [0, 0, 1],
    domains: ["192.168.1.50:8096"],
    bins: [],
    updatedAt: "2026-11-20T16:20:00.000Z",
  },
  {
    id: "sec_02",
    key: "rutracker_cookie",
    value: "bb_session=demo-rutracker-session",
    modes: [0, 0, 1],
    domains: ["rutracker.org"],
    bins: [],
    updatedAt: "2026-11-22T11:05:00.000Z",
  },
  {
    id: "sec_03",
    key: "qbit_pass",
    value: "demo-qbit-password",
    modes: [0, 1, 0],
    domains: [],
    bins: ["qbittorrent-nox"],
    updatedAt: "2026-11-19T08:47:00.000Z",
  },
  {
    id: "sec_04",
    key: "openai_api_key",
    value: "sk-proj-demo-openai-key-not-real",
    modes: [1, 0, 0],
    domains: [],
    bins: [],
    updatedAt: "2026-11-18T14:31:00.000Z",
  },
  {
    id: "sec_05",
    key: "tmdb_token",
    value: "eyJhbGciOiJIUzI1NiJ9.demo-tmdb-token",
    modes: [0, 0, 1],
    domains: ["api.themoviedb.org"],
    bins: [],
    updatedAt: "2026-11-14T19:02:00.000Z",
  },
  {
    id: "sec_06",
    key: "grafana_admin",
    value: "demo-grafana-password",
    modes: [0, 1, 1],
    domains: ["grafana.home.lab"],
    bins: ["grafana-cli"],
    updatedAt: "2026-11-11T10:26:00.000Z",
  },
];

const DEMO_ENCLAVES: DemoEnclave[] = [
  {
    id: "cl_7f3a91c2",
    name: "hermes-anime",
    token: "ag_live_9f8a7b6c41d2e5a0",
    baseUrl: "http://192.168.1.100:8081",
    target: "bun-linux-x64",
    sizeBytes: 109_576_192,
    downloads: 3,
    createdAt: "2026-11-21T18:42:00.000Z",
    revokedAt: null,
  },
  {
    id: "cl_b28e0d44",
    name: "claude-tg-bot",
    token: "ag_live_4c1e8d2a77f0b913",
    baseUrl: "https://muzzle.home.lab:8443",
    target: "bun-darwin-arm64",
    sizeBytes: 108_003_328,
    downloads: 1,
    createdAt: "2026-11-16T09:15:00.000Z",
    revokedAt: null,
  },
  {
    id: "cl_19aa63f0",
    name: "cursor-tracker",
    token: "ag_live_2f9b0e6c14a8d372",
    baseUrl: "http://10.0.0.24:8081",
    target: "bun-darwin-x64",
    sizeBytes: 111_149_056,
    downloads: 2,
    createdAt: "2026-11-08T21:03:00.000Z",
    revokedAt: null,
  },
  {
    id: "cl_a4c17b8e",
    name: "openclaw-lab",
    token: "ag_live_8d3c5a1f902be647",
    baseUrl: "http://10.0.0.42:8081",
    target: "bun-windows-x64",
    sizeBytes: 106_954_752,
    downloads: 0,
    createdAt: "2026-10-27T13:30:00.000Z",
    revokedAt: "2026-11-02T08:12:00.000Z",
  },
];

export interface SeedResult {
  secrets: number;
  enclaves: number;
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
      db.exec("DELETE FROM enclaves;");
      db.exec("DELETE FROM secrets;");
    })();
  }

  const enclaves = await Promise.all(
    DEMO_ENCLAVES.map(async (enclave) => ({
      ...enclave,
      tokenHash: await sha256Hex(enclave.token),
      certFingerprint: generateSelfSignedCert({ cn: enclave.id, days: 3650 }).fingerprint,
    })),
  );

  const insertSecret = db.prepare(
    `INSERT INTO secrets
      (id, key, type, data, plain, inject, rest, allowed_domains, allowed_bins, created_at, updated_at)
     VALUES (?, ?, 'text', ?, ?, ?, ?, ?, ?, ?, ?)`,
  );
  const insertEnclave = db.prepare(
    `INSERT INTO enclaves
      (id, name, token_hash, token_prefix, cert_fingerprint, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)`,
  );
  const insertSession = db.prepare(
    `INSERT INTO sessions
      (id, enclave_id, connected_at, disconnected_at, last_heartbeat_at, remote_addr,
       user_agent, close_reason)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  );

  const now = Date.now();
  const createdAt = isoAt(now, -45 * 24 * 60 * 60 * 1000);

  db.transaction(() => {
    for (const secret of DEMO_SECRETS) {
      insertSecret.run(
        secret.id,
        secret.key,
        JSON.stringify({ type: "text", value: secret.value }),
        secret.modes[0],
        secret.modes[1],
        secret.modes[2],
        JSON.stringify(secret.domains),
        JSON.stringify(secret.bins),
        createdAt,
        secret.updatedAt,
      );
    }

    for (const enclave of enclaves) {
      insertEnclave.run(
        enclave.id,
        enclave.name,
        enclave.tokenHash,
        enclave.token.slice(-8),
        enclave.certFingerprint,
        enclave.baseUrl,
        enclave.target,
        enclave.sizeBytes,
        enclave.downloads,
        enclave.createdAt,
        enclave.revokedAt,
      );
    }

    insertSession.run(
      crypto.randomUUID(),
      "cl_7f3a91c2",
      isoAt(now, -25 * 60 * 1000),
      null,
      isoAt(now, -30 * 1000),
      "192.168.1.42",
      "muzzle-demo/0.1",
      null,
    );
    insertSession.run(
      crypto.randomUUID(),
      "cl_b28e0d44",
      isoAt(now, -2 * 60 * 60 * 1000),
      isoAt(now, -110 * 60 * 1000),
      isoAt(now, -111 * 60 * 1000),
      "10.0.0.18",
      "muzzle-demo/0.1",
      "enclave_closed",
    );
    insertSession.run(
      crypto.randomUUID(),
      "cl_19aa63f0",
      isoAt(now, -26 * 60 * 60 * 1000),
      isoAt(now, -25 * 60 * 60 * 1000),
      isoAt(now, -25.5 * 60 * 60 * 1000),
      "10.0.0.24",
      "muzzle-demo/0.1",
      "enclave_closed",
    );
  })();

  return {
    secrets: DEMO_SECRETS.length,
    enclaves: DEMO_ENCLAVES.length,
    sessions: 3,
  };
}

if (import.meta.main) {
  const force = process.argv.includes("--force");
  const { loadConfig } = await import("./core/config");
  const { openDatabase } = await import("./core/db");
  const config = loadConfig();
  const db = openDatabase(config.dbPath);

  try {
    const result = await seedDemo(db, { force });
    console.log(
      `Seeded ${result.secrets} secrets, ${result.enclaves} enclaves, ${result.sessions} sessions into ${config.dbPath}.`,
    );
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  } finally {
    db.close();
  }
}
