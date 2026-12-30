import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { FIELD_MARKERS } from "@muzzle/protocol";
import { getMessageEntry, MESSAGE_TYPE, type Op } from "@muzzle/wire";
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
  isMessage,
  type OkFrame,
  opResponse,
  sendOp,
  type TcpConnection,
  TEST_OP_DEADLINE_MS,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * Executable ops contract matrix. The vectors in `contract/ops.json` are
 * independent fixtures: they are NOT generated from the dispatch table, the
 * README or the server types, so a divergence is a real failure on one side or
 * the other. This runner only interprets the documented case schema.
 */

interface ContractSecret {
  key: string;
  value?: string;
  type?: string;
  data?: Record<string, unknown>;
  modes: { plain: boolean; inject: boolean; browser: boolean };
  allowedBins?: string[];
  allowedDomains?: string[];
  /**
   * 0.10.8 T22: the per-exclave ACL scope applied after creation (never posted
   * — the create wire deliberately does not accept it). Absent means 'all':
   * the contract vectors exercise ops semantics (modes, bins, fields), not the
   * ACL, so they opt into legacy-style access explicitly.
   */
  exclaveScope?: "all" | "granted" | "none";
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
  /** A frame the wire rejects: the tunnel closes and the client observes its local 1006 (a hard close carries no bye). */
  closeCode?: number;
}

interface ContractVector {
  id: string;
  secrets?: ContractSecret[];
  corrupt?: ContractCorruption[];
  send: ContractSend;
  expect: ContractExpect;
}

const vectors = JSON.parse(
  readFileSync(join(import.meta.dir, "contract", "ops.json"), "utf8"),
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

/**
 * An unassigned optional-range type: the frame reader skips such a frame by
 * length without decoding it.
 */
const SKIPPED_EXTENSION_TYPE = 0xee;

/** The OP entry's body cap; an over-cap body is sent raw (the client codec refuses to encode it). */
const OP_BODY_MAX_BYTES = getMessageEntry(MESSAGE_TYPE.OP)?.maxBody ?? 0;

/** The OP body a vector carries: the `missing` field is simply absent. */
function opBody(vector: ContractVector, index: number): Record<string, unknown> {
  const { send } = vector;
  const body: Record<string, unknown> = { deadlineMs: TEST_OP_DEADLINE_MS };
  if (send.missing !== "opId" && send.opId !== undefined) body.opId = send.opId + index;
  if (send.missing !== "method" && send.method !== undefined) body.method = send.method;
  if (send.missing !== "params") {
    const params: Record<string, unknown> = { ...(send.params ?? {}) };
    if (send.pad !== undefined) params.pad = "x".repeat(send.pad);
    body.params = params;
  }
  return body;
}

/** Sends one vector frame: a raw frame, an incomplete/over-cap OP, or a typed OP. */
function sendVectorFrame(connection: TcpConnection, vector: ContractVector, index: number): void {
  const { send } = vector;
  if (send.raw !== undefined) {
    connection.sendRaw(send.raw, SKIPPED_EXTENSION_TYPE);
    return;
  }
  const body = opBody(vector, index);
  const text = JSON.stringify(body);
  if (send.missing !== undefined || Buffer.byteLength(text, "utf8") > OP_BODY_MAX_BYTES) {
    // The wire rejects an incomplete frame (bad_schema) or an over-cap body
    // (too_large) with a close, never with an op response.
    connection.sendRaw(text, MESSAGE_TYPE.OP);
    return;
  }
  const message: Op = {
    type: MESSAGE_TYPE.OP,
    opId: (send.opId ?? 1) + index,
    method: send.method ?? "",
    params: body.params,
    deadlineMs: TEST_OP_DEADLINE_MS,
  };
  connection.send(message);
}

async function pingPong(connection: TcpConnection, ts: number): Promise<void> {
  connection.send({ type: MESSAGE_TYPE.PING, ts });
  await connection.waitFor(
    (message) =>
      isMessage(message, MESSAGE_TYPE.PONG) && (message as { echo?: unknown }).echo === ts,
  );
}

function expectedOpId(vector: ContractVector, index: number, repeat: number): number | null {
  // Intermediate repeated frames are drained by the sender-allocated opId; the
  // final response follows the vector's `expect.opId` (e.g. null for a
  // protocol-level too_large answer).
  if (index < repeat - 1 && vector.send.opId !== undefined) return vector.send.opId + index;
  if (vector.expect.opId !== undefined) return vector.expect.opId;
  return vector.send.opId ?? null;
}

function checkResponse(vector: ContractVector, response: unknown, path: string): void {
  const expected = vector.expect;

  if (expected.type === "ok") {
    expect((response as OkFrame).type, `${path}.type`).toBe(MESSAGE_TYPE.RESULT);
    if (expected.result !== undefined) {
      assertSubset((response as OkFrame).result, expected.result, `${path}.result`);
    }
  } else {
    expect((response as ErrFrame).type, `${path}.type`).toBe(MESSAGE_TYPE.ERROR);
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
    if ((response as OkFrame).type === MESSAGE_TYPE.RESULT) {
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
    // 0.10.8 T22: new secrets default to approval-ON and a deny-all exclave
    // scope. The contract vectors exercise ops semantics, so they opt out
    // explicitly: approval off in the posted body, and the ACL scope applied
    // directly ('all' unless the fixture names one — the create wire
    // deliberately does not accept a scope).
    const { exclaveScope, ...body } = secret;
    const response = await ctx.api("/api/secrets", {
      method: "POST",
      body: JSON.stringify({ ...body, requireApproval: false }),
    });
    expect(response.status, `${vector.id} fixture ${secret.key}`).toBe(201);
    ctx.instance.db
      .query("UPDATE secrets SET exclave_scope = ? WHERE key = ?")
      .run(exclaveScope ?? "all", secret.key);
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
  const closesInsteadOfAnswering = vector.expect.socketAlive === false;

  for (let index = 0; index < repeat; index += 1) {
    sendVectorFrame(connection, vector, index);
    if (vector.expect.ignored || closesInsteadOfAnswering) continue;
    response = await opResponse(connection, expectedOpId(vector, index, repeat));
  }

  if (vector.expect.ignored) {
    // The ping is sent after the ignored frame: if the frame had answered, the
    // answer would necessarily arrive before the pong.
    await pingPong(connection, 7);
    const answered = connection.messages.filter(
      (message) =>
        isMessage(message, MESSAGE_TYPE.RESULT) || isMessage(message, MESSAGE_TYPE.ERROR),
    );
    expect(answered, `${vector.id} produced a response`).toHaveLength(0);
    return;
  }

  if (closesInsteadOfAnswering) {
    // The wire rejects the frame before the handler answers, so the tunnel
    // closes instead; a hard close carries no bye (the client observes 1006).
    const closed = await connection.closed;
    if (vector.expect.closeCode !== undefined) {
      expect(closed.code, `${vector.id} close code`).toBe(vector.expect.closeCode);
    }
    return;
  }

  checkResponse(vector, response, vector.id);

  if (vector.expect.socketAlive !== false) {
    await pingPong(connection, 11);
  }
}

describe("Ops contract matrix", () => {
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
describe("Ops imported-failure wire mappings", () => {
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
      modes: { plain: true, inject: true, browser: false },
      allowedDomains: [],
      allowedBins: ["curl"],
      note: "",
      // 0.10.8 T22: new policy rows default to approval-ON and a deny-all
      // scope; these wire-mapping tests exercise the failure mappings, so
      // they opt out explicitly.
      requireApproval: false,
      exclaveScope: "all",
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
    sendOp(connection, 2, "secrets.inject", { key, env: { SECRET: field }, command: "curl" });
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

describe("Ops contract completeness", () => {
  const DEDICATED = new Set<string>([
    // Answered by the shared admission path; covered by dedicated fault
    // tests rather than a contract vector.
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
    // 0.10.0 PR 2 approval-plane codes: covered by the dedicated handler-level
    // tests in src/features/vault/ops-approvals.test.ts (old-client fail-closed,
    // terminal replays, policy deny). Contract vectors for the waiting_human
    // branch land with the app.ts approval wiring.
    "approval_required_upgrade_client",
    "policy_not_supported",
    "operation_already_consumed",
    "operation_already_terminal",
  ]);

  function descriptor(): ExclaveOpsDescriptor {
    return createSecretsOpsHandler(ctx.instance.db, ctx.instance.config).describe();
  }

  // The vault handler advertises only what it dispatches. The sudo methods
  // ride the shared catalog but join the wire capabilities with
  // composeExclaveOps (phase 1, step 1.5) and their vectors with
  // contract/sudo-v2.json (step 1.6).
  const SECRETS_METHODS = OPS_METHOD_NAMES.filter((name) => name.startsWith("secrets."));

  test("the exported catalog matches the advertised capabilities", () => {
    expect(descriptor().capabilities).toEqual([...SECRETS_METHODS]);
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
