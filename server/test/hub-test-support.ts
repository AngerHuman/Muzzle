/**
 * Shared test-support harness for the hub suites (CR20-02).
 *
 * The adopting suites keep their file-specific layers local — fake tunnels,
 * cert/transport wiring, ops handlers, AdminBus/Presence/SlotRegistry — and
 * this module owns only what existed as per-suite copies:
 *
 * - `FakeAdminChannel`: the configurable admin-channel fake (recorded frames,
 *   honest close recording, optional send failure).
 * - `insertExclaveRow` / `seedExclave`: the raw-SQL exclave identity row. Raw
 *   SQL on purpose: the row is the mTLS identity registry, and importing the
 *   exclaves feature's repository would break the feature-boundary rule the
 *   architecture suite enforces. Suite-specific column shapes are explicit
 *   options, never silently merged defaults.
 * - `makeWireHello` / `makeWireAttest`: the HELLO/ATTEST wire frames.
 * - `createHubCore`: the in-memory db + config + optional Auth/Hub rig with an
 *   idempotent cleanup. Suites opt out of the pieces they do not use — a
 *   constructed Hub starts its heartbeat intervals, so a suite that never
 *   shuts a hub down must not build one.
 */

import type { Database } from "bun:sqlite";
import type { AdminEvent } from "@muzzle/protocol";
import { type Attest, type Hello, MESSAGE_TYPE } from "@muzzle/tunnel";
import { loadConfig, type ServerConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import { PRODUCT_VERSION } from "../src/core/version";
import { Auth } from "../src/features/auth";
import type { AdminChannel } from "../src/features/hub/ports";
import { Hub } from "../src/features/hub/service";

/**
 * The configurable admin-channel fake shared by the hub suites.
 *
 * Semantics preserved from the per-suite copies: `send` records the frame and
 * answers true; with `sendOk = false` it answers false and records nothing
 * (the send-failure algebra the hub-admin-channel suite drives). `close`
 * records the code/reason instead of dropping them. `ofType` and `types` are
 * read helpers over the recorded frames.
 */
export class FakeAdminChannel implements AdminChannel {
  frames: Record<string, unknown>[] = [];
  closed: { code: number; reason: string } | null = null;
  sendOk = true;

  send(payload: unknown): boolean {
    if (!this.sendOk) return false;
    this.frames.push(payload as Record<string, unknown>);
    return true;
  }

  close(code: number, reason: string): void {
    this.closed = { code, reason };
  }

  ping(): void {}

  /** The recorded frames of one admin event type, typed for the ports suites. */
  ofType(type: AdminEvent["type"]): AdminEvent[] {
    return this.frames.filter((frame) => frame.type === type) as unknown as AdminEvent[];
  }

  /** The recorded frame type names, in arrival order. */
  types(): string[] {
    return this.frames.map((frame) => String(frame.type));
  }
}

// ---------------------------------------------------------------------------
// Exclave identity rows (raw SQL on purpose — see the module doc)
// ---------------------------------------------------------------------------

/**
 * The exclave identity row fields a test seed may set; unset fields take the
 * ports-v2 rig defaults.
 */
export interface ExclaveRowSeed {
  id: string;
  certFingerprint: string;
  name?: string;
  tokenHash?: string;
  tokenPrefix?: string;
  baseUrl?: string;
  target?: string;
  artifactPath?: string | null;
  artifactSize?: number;
  downloads?: number;
  createdAt?: string;
  revokedAt?: string | null;
}

/** Inserts one exclaves row; the column defaults match the ports-v2 rig. */
export function insertExclaveRow(db: Database, row: ExclaveRowSeed): void {
  db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, cert_fingerprint, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    row.id,
    row.name ?? `exclave-${row.id}`,
    row.tokenHash ?? `th_${row.id}`,
    row.tokenPrefix ?? row.id.slice(-4),
    row.certFingerprint,
    row.baseUrl ?? "http://127.0.0.1:8081",
    row.target ?? "bun-linux-x64",
    row.artifactPath === undefined ? `/tmp/${row.id}` : row.artifactPath,
    row.artifactSize ?? 0,
    row.downloads ?? 0,
    row.createdAt ?? new Date().toISOString(),
    row.revokedAt ?? null,
  );
}

/**
 * Seeds one exclave identity row with the ports-v2 rig defaults; `revoked`
 * stamps revoked_at. A suite with its own column shape calls
 * `insertExclaveRow` directly.
 */
export function seedExclave(
  db: Database,
  id: string,
  certFingerprint: string,
  revoked = false,
): void {
  insertExclaveRow(db, {
    id,
    certFingerprint,
    revokedAt: revoked ? new Date().toISOString() : null,
  });
}

// ---------------------------------------------------------------------------
// Wire frames
// ---------------------------------------------------------------------------

/** The HELLO fields a suite may override; unset fields take the ports-v2 rig defaults. */
export interface WireHelloOverrides {
  tenant?: string;
  agentId?: string;
  instanceId?: string;
  bootId?: string;
  nonce?: string;
  capabilities?: string[];
  clientTime?: string;
}

/** Builds a HELLO frame. */
export function makeWireHello(overrides: WireHelloOverrides = {}): Hello {
  return {
    type: MESSAGE_TYPE.HELLO,
    tenant: overrides.tenant ?? "t",
    agentId: overrides.agentId ?? "agent",
    instanceId: overrides.instanceId ?? "instance",
    bootId: overrides.bootId ?? "boot",
    nonce: overrides.nonce ?? "nonce",
    resume: null,
    capabilities: overrides.capabilities ?? [],
    clientTime: overrides.clientTime ?? new Date().toISOString(),
  };
}

/** The ATTEST fields a suite may override. */
export interface WireAttestOverrides {
  pins?: string[];
  posture?: Record<string, unknown>;
  binaryVersion?: string;
}

/**
 * Builds an ATTEST frame. The default binaryVersion is the Hub's own
 * PRODUCT_VERSION: a peer built by this Hub attests its own product version,
 * so a hardcoded default would age into a false mismatch. A suite that pins a
 * historical version overrides it explicitly.
 */
export function makeWireAttest(overrides: WireAttestOverrides = {}): Attest {
  return {
    type: MESSAGE_TYPE.ATTEST,
    pins: overrides.pins ?? [],
    posture: overrides.posture ?? {},
    binaryVersion: overrides.binaryVersion ?? PRODUCT_VERSION,
  };
}

// ---------------------------------------------------------------------------
// The shared hub core rig
// ---------------------------------------------------------------------------

export interface HubCoreOptions {
  /** loadConfig overrides; ignored when `config` is supplied. */
  overrides?: Partial<ServerConfig>;
  /**
   * The environment loadConfig reads. Defaults to `{}` (isolated from the
   * developer shell); a suite whose historical loadConfig call read
   * process.env passes it explicitly.
   */
  env?: Record<string, string | undefined>;
  /** A ready-made config (e.g. a partial cast) instead of loadConfig. */
  config?: ServerConfig;
  /** Build an Auth against the db/config (default: true). */
  auth?: boolean;
  /** Build a Hub against the db/config (default: true). */
  hub?: boolean;
}

export interface HubCore {
  config: ServerConfig;
  db: Database;
  auth: Auth | undefined;
  hub: Hub | undefined;
  /** hub.shutdown() (when built) then db.close(); idempotent. */
  cleanup(): void;
}

/**
 * The shared hub test core: in-memory db, config, and optionally Auth and Hub.
 *
 * Suites opt out of the pieces they do not use: a constructed Hub starts its
 * heartbeat intervals, so suites that never shut a hub down (the admin-bus and
 * WS-admin transport rigs) must not build one. The cleanup order — hub down
 * before the db closes — matches every adopting suite's local teardown.
 */
export function createHubCore(options: HubCoreOptions = {}): HubCore {
  const config = options.config ?? loadConfig(options.overrides ?? {}, options.env ?? {});
  const db = openDatabase(":memory:");
  const auth = options.auth === false ? undefined : new Auth(db, config);
  const hub = options.hub === false ? undefined : new Hub(db, config);
  let cleaned = false;
  return {
    config,
    db,
    auth,
    hub,
    cleanup: () => {
      if (cleaned) return;
      cleaned = true;
      hub?.shutdown();
      db.close();
    },
  };
}
