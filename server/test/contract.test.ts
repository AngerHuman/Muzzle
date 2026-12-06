import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { FIELD_MARKERS } from "@muzzle/protocol";
import { insertBindingRow } from "../src/features/external/repository";
import type { ExclaveOpsDescriptor } from "../src/features/hub";
import { insertPolicyRow } from "../src/features/secrets";
import { SECRET_FIELD_NAMES, type SecretType } from "../src/features/secrets/types";
import {
  createVaultOpsHandler as createSecretsOpsHandler,
  OPS_ERROR_CODES,
  OPS_METHOD_NAMES,
} from "../src/features/vault/ops";
import {
  closeTrackedConnections,
  connectExclave,
  type ErrFrame,
  isType,
  type OkFrame,
  opResponse,
  sendOp,
  type TcpConnection,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * Executable Ops v1 contract matrix. The vectors in `contract/ops-v1.json` are
 * independent fixtures: they are NOT generated from the dispatch table, the
 * README or the server types, so a divergence is a real failure on one side or
 * the other. This runner only interprets the documented case schema.
 */

interface ContractSecret {
  key: string;
  value?: string;
  type?: string;
  data?: Record<string, unknown>;
  modes: { plain: boolean; inject: boolean; rest: boolean };
  allowedBins?: string[];
  allowedDomains?: string[];
}

/** Every plaintext string a fixture carries, for `noValue` leak checks. */
function fixturePlaintexts(secret: ContractSecret): string[] {
  const values: string[] = [];
  if (typeof secret.value === "string") values.push(secret.value);
  for (const value of Object.values(secret.data ?? {})) {
    if (typeof value === "string") values.push(value);
  }
  return values;
}

interface ContractCorruption {
  key: string;
  /** Column names are whitelisted: they are interpolated into the UPDATE. */
  column: "allowed_bins" | "data";
  value: string;
}
interface ContractSend {
  opId?: number;
  method?: string;
  params?: Record<string, unknown>;
  raw?: string;
  missing?: "opId" | "method" | "params";
  pad?: number;
  /** Sends the same vector N times with incrementing opIds (rate-limit cases). */
  repeat?: number;
}

interface ContractExpect {
  type?: "ok" | "err";
  opId?: number | null;
  code?: string;
  result?: unknown;
  details?: unknown;
  noValue?: boolean;
  ignored?: boolean;
  socketAlive?: boolean;
}

interface ContractVector {
  id: string;
  secrets?: ContractSecret[];
  corrupt?: ContractCorruption[];
  send: ContractSend;
  expect: ContractExpect;
}

const vectors = JSON.parse(
  readFileSync(join(import.meta.dir, "contract", "ops-v1.json"), "utf8"),
) as ContractVector[];

const ctx = useTestServer({ opsLimit: 2 });

afterEach(async () => {
  await closeTrackedConnections();
});

/** Deep subset: object keys must exist and match; arrays match by position. */
function assertSubset(actual: unknown, expected: unknown, path: string): void {
  if (Array.isArray(expected)) {
    expect(Array.isArray(actual), `${path} must be an array`).toBe(true);
    const actualArray = actual as unknown[];
    expect(actualArray.length, `${path} length`).toBe(expected.length);
    expected.forEach((item, index) => {
      assertSubset(actualArray[index], item, `${path}[${index}]`);
    });
    return;
  }

  if (expected === null || typeof expected !== "object") {
    expect(actual, path).toEqual(expected);
    return;
  }

  expect(
    typeof actual === "object" && actual !== null && !Array.isArray(actual),
    `${path} must be an object`,
  ).toBe(true);
  const actualRecord = actual as Record<string, unknown>;
  for (const [key, value] of Object.entries(expected as Record<string, unknown>)) {
    expect(Object.hasOwn(actualRecord, key), `${path}.${key} must exist`).toBe(true);
    assertSubset(actualRecord[key], value, `${path}.${key}`);
  }
}

function buildFrame(vector: ContractVector, index: number): string {
  const { send } = vector;
  if (send.raw !== undefined) return send.raw;

  const frame: Record<string, unknown> = { type: "op" };
  const opId = send.opId === undefined ? undefined : send.opId + index;

  if (send.missing !== "opId" && opId !== undefined) frame.opId = opId;
  if (send.missing !== "method" && send.method !== undefined) frame.method = send.method;
  if (send.missing !== "params") {
    const params: Record<string, unknown> = { ...(send.params ?? {}) };
    if (send.pad !== undefined) params.pad = "x".repeat(send.pad);
    frame.params = params;
  }

  return JSON.stringify(frame);
}

function expectedOpId(vector: ContractVector, index: number, repeat: number): number | null {
  // Intermediate repeated frames are drained by the sender-allocated opId; the
  // final response follows the vector's `expect.opId` (e.g. null for a
  // protocol-level too_large answer).
  if (index < repeat - 1 && vector.send.opId !== undefined) return vector.send.opId + index;
  if (vector.expect.opId !== undefined) return vector.expect.opId;
  return vector.send.opId ?? null;
}

async function pingPong(connection: TcpConnection, ts: number): Promise<void> {
  connection.send({ type: "ping", ts });
  await connection.waitFor(
    (message) => isType(message, "pong") && (message as { ts?: unknown }).ts === ts,
  );
}

function checkResponse(vector: ContractVector, response: unknown, path: string): void {
  const expected = vector.expect;

  if (expected.type === "ok") {
    expect((response as OkFrame).type, `${path}.type`).toBe("ok");
    if (expected.result !== undefined) {
      assertSubset((response as OkFrame).result, expected.result, `${path}.result`);
    }
  } else {
    expect((response as ErrFrame).type, `${path}.type`).toBe("err");
    if (expected.code !== undefined) {
      expect((response as ErrFrame).code, `${path}.code`).toBe(expected.code);
    }
    if (expected.details !== undefined) {
      assertSubset((response as ErrFrame).details, expected.details, `${path}.details`);
    }
  }

  if (expected.opId !== undefined) {
    expect((response as OkFrame | ErrFrame).opId, `${path}.opId`).toBe(expected.opId);
  }
  if (expected.noValue) {
    const payload = JSON.stringify(response);
    for (const secret of vector.secrets ?? []) {
      for (const plaintext of fixturePlaintexts(secret)) {
        expect(payload, `${path} must not carry a value`).not.toContain(plaintext);
      }
    }
    if ((response as OkFrame).type === "ok") {
      const result = (response as OkFrame).result;
      expect(
        typeof result === "object" && result !== null && Object.hasOwn(result, "value"),
        `${path}.result must not carry a value key`,
      ).toBe(false);

      // The list shape: fields carry presence markers only (and only known
      // field names of the type), uris entries carry exactly {uri, match} -
      // a hand-edited blob can not smuggle keys into the response.
      const markers = new Set(FIELD_MARKERS);
      const listing = result as {
        secrets?: Array<{
          type?: string;
          fields?: Record<string, unknown>;
          uris?: unknown[];
        }>;
      };
      for (const [index, entry] of (listing.secrets ?? []).entries()) {
        const known = SECRET_FIELD_NAMES[entry.type as SecretType] ?? [];
        for (const [name, marker] of Object.entries(entry.fields ?? {})) {
          expect(known, `${path}[${index}].fields.${name} must be a known field`).toContain(name);
          expect(
            markers.has(marker as string),
            `${path}[${index}].fields.${name} must be a marker`,
          ).toBe(true);
        }
        for (const [uriIndex, uri] of (entry.uris ?? []).entries()) {
          expect(Object.keys(uri as object).sort(), `${path}[${index}].uris[${uriIndex}]`).toEqual([
            "match",
            "uri",
          ]);
        }
      }
    }
  }
}

async function runVector(vector: ContractVector): Promise<void> {
  for (const secret of vector.secrets ?? []) {
    const response = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify(secret),
    });
    expect(response.status, `${vector.id} fixture ${secret.key}`).toBe(201);
  }

  for (const corruption of vector.corrupt ?? []) {
    expect(["allowed_bins", "data"], `${vector.id} corrupt column`).toContain(corruption.column);
    if (corruption.column === "data") {
      ctx.instance.db
        .query(
          "UPDATE secret_values SET data = ? WHERE secret_id = (SELECT id FROM secrets WHERE key = ?)",
        )
        .run(corruption.value, corruption.key);
    } else {
      ctx.instance.db
        .query(`UPDATE secrets SET ${corruption.column} = ? WHERE key = ?`)
        .run(corruption.value, corruption.key);
    }
  }
  const { connection } = await connectExclave(ctx);
  trackConnection(connection);

  const repeat = vector.send.repeat ?? 1;
  let response: unknown;

  for (let index = 0; index < repeat; index += 1) {
    connection.sendRaw(buildFrame(vector, index));
    if (vector.expect.ignored) continue;
    response = await opResponse(connection, expectedOpId(vector, index, repeat));
  }

  if (vector.expect.ignored) {
    // The ping is sent after the ignored frame: if the frame had answered, the
    // answer would necessarily arrive before the pong.
    await pingPong(connection, 7);
    const answered = connection.messages.filter(
      (message) => isType(message, "ok") || isType(message, "err"),
    );
    expect(answered, `${vector.id} produced a response`).toHaveLength(0);
    return;
  }

  checkResponse(vector, response, vector.id);

  if (vector.expect.socketAlive !== false) {
    await pingPong(connection, 11);
  }
}

describe("Ops v1 contract matrix", () => {
  for (const vector of vectors) {
    test(vector.id, async () => {
      await runVector(vector);
    });
  }
});

/**
 * Wire mappings for the imported-failure paths. The vectors above only carry
 * local-secret fixtures; these failures are all decided before any provider
 * call, so each case seeds a source plus one hand-written binding and asserts
 * the exact `{code, details}` frame the exclave receives.
 */
describe("Ops v1 imported-failure wire mappings", () => {
  interface SeedOptions {
    name: string;
    key: string;
    itemType: SecretType;
    providerItemType?: string | null;
    /** Defaults to 1: readable item, readable source. */
    bindingDecryptable?: number;
    presence: Record<string, boolean>;
    /** Marks the binding as no longer reported by the source. */
    missing?: boolean;
  }

  /** Creates a source and one imported secret+binding, as a sync would leave it. */
  async function seedImportedBinding(options: SeedOptions): Promise<string> {
    const created = await ctx.api("/api/sources", {
      method: "POST",
      body: JSON.stringify({
        kind: "vaultwarden",
        baseUrl: "https://vault.example.com",
        config: { email: "ops@example.com", masterPassword: "test-master-password" },
        name: options.name,
      }),
    });
    expect(created.status, `seed source ${options.name}`).toBe(201);
    const source = (await created.json()) as { id: string };

    const policy = insertPolicyRow(ctx.instance.db, {
      key: options.key,
      type: options.itemType,
      modes: { plain: true, inject: true, rest: false },
      allowedDomains: [],
      allowedBins: ["curl"],
      note: "",
    });
    const checkedAt = new Date().toISOString();
    insertBindingRow(ctx.instance.db, {
      secretId: policy.id,
      sourceId: source.id,
      externalRef: "wire-1",
      itemType: options.itemType,
      providerItemType: options.providerItemType ?? null,
      decryptable: options.bindingDecryptable ?? 1,
      presenceJson: JSON.stringify(options.presence),
      urisJson: "[]",
      revision: null,
      updatedAt: null,
      checkedAt,
    });
    if (options.missing) {
      ctx.instance.db
        .query("UPDATE secret_bindings SET missing_since = ? WHERE secret_id = ?")
        .run(checkedAt, policy.id);
    }
    return source.id;
  }

  /** Sends `secrets.get` and `secrets.inject` for one key on a fresh exclave. */
  async function revealBoth(key: string, field: string): Promise<ErrFrame[]> {
    const { connection } = await connectExclave(ctx);
    trackConnection(connection);
    sendOp(connection, 1, "secrets.get", { key, field });
    sendOp(connection, 2, "secrets.inject", { key, envVar: "SECRET", command: "curl", field });
    const first = await opResponse<ErrFrame>(connection, 1);
    const second = await opResponse<ErrFrame>(connection, 2);
    return [first, second];
  }

  test("unknown_type maps to secret_pending with providerType", async () => {
    const sourceId = await seedImportedBinding({
      name: "wire-unknown-type",
      key: "wire_unknown_type",
      itemType: "custom",
      providerItemType: "ssh-key",
      presence: { privateKey: true, publicKey: true },
    });

    for (const frame of await revealBoth("wire_unknown_type", "privateKey")) {
      expect(frame.code).toBe("secret_pending");
      expect(frame.details).toEqual({
        reason: "unknown_type",
        sourceId,
        providerType: "ssh-key",
      });
    }
  });

  test("empty_fields maps to secret_pending without providerType", async () => {
    const sourceId = await seedImportedBinding({
      name: "wire-empty-fields",
      key: "wire_empty_fields",
      itemType: "login",
      presence: { username: false, password: false },
    });

    for (const frame of await revealBoth("wire_empty_fields", "password")) {
      expect(frame.code).toBe("secret_pending");
      expect(frame.details).toEqual({ reason: "empty_fields", sourceId });
    }
  });

  test("not_decryptable maps to upstream_auth", async () => {
    const sourceId = await seedImportedBinding({
      name: "wire-undecryptable",
      key: "wire_undecryptable",
      itemType: "login",
      bindingDecryptable: 0,
      presence: { username: true, password: true },
    });

    for (const frame of await revealBoth("wire_undecryptable", "password")) {
      expect(frame.code).toBe("upstream_auth");
      expect(frame.details).toEqual({
        reason: "not_decryptable",
        sourceId,
        provider: "source cannot decrypt items",
      });
    }
  });

  test("missing maps to not_found with upstream_missing", async () => {
    const sourceId = await seedImportedBinding({
      name: "wire-missing",
      key: "wire_missing",
      itemType: "login",
      presence: { username: true, password: true },
      missing: true,
    });

    for (const frame of await revealBoth("wire_missing", "password")) {
      expect(frame.code).toBe("not_found");
      expect(frame.details).toEqual({ reason: "upstream_missing", sourceId });
    }
  });
});

describe("Ops v1 contract completeness", () => {
  const DEDICATED = new Set<string>([
    // Reserved for M3 async `secrets.rest`; M2 never answers it.
    "busy",
    // Covered by dedicated fault tests (scope corruption / admission path).
    "server_error",
    // Covered by dedicated external source adapter tests.
    "upstream_unavailable",
    "upstream_timeout",
    "upstream_rate_limited",
    // Covered by dedicated external source adapter tests and by the
    // imported-failure wire tests above.
    "upstream_auth",
    // Covered by dedicated imported-pending adapter tests (adapters-v4) and
    // by the imported-failure wire tests above.
    "secret_pending",
  ]);

  function descriptor(): ExclaveOpsDescriptor {
    return createSecretsOpsHandler(ctx.instance.db, ctx.instance.config).describe();
  }

  test("the exported catalog matches the advertised capabilities", () => {
    expect(descriptor().capabilities).toEqual([...OPS_METHOD_NAMES]);
  });

  test("every advertised capability has at least one vector", () => {
    for (const method of descriptor().capabilities) {
      expect(
        vectors.some((vector) => vector.send.method === method),
        `no vector exercises ${method}`,
      ).toBe(true);
    }
  });

  test("every frozen error code is exercised or explicitly dedicated", () => {
    const covered = new Set(
      vectors.map((vector) => vector.expect.code).filter((code) => code !== undefined),
    );
    for (const code of OPS_ERROR_CODES) {
      if (DEDICATED.has(code)) continue;
      expect(covered.has(code), `no vector covers exception code "${code}"`).toBe(true);
    }
  });

  test("no vector references a method outside the advertised capabilities", () => {
    const capabilities = descriptor().capabilities;
    for (const vector of vectors) {
      // An unknown-op vector deliberately names a method outside the catalog.
      if (vector.expect.code === "unknown_op") continue;
      if (vector.send.method === undefined) continue;
      expect(capabilities, `${vector.id} uses an unadvertised method`).toContain(
        vector.send.method,
      );
    }
  });

  test("vector ids are unique", () => {
    const ids = vectors.map((vector) => vector.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});
