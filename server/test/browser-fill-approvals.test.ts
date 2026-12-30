import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import type {
  ExternalRef,
  ProviderRegistry,
  ProviderReveal,
  SecretProvider,
} from "../src/core/providers/port";
import { RegistryError } from "../src/core/providers/port";
import { StaticCapabilityPolicyEvaluator } from "../src/features/approvals";
import { createBrowserFillMaterializer } from "../src/features/browser/fill-approvals";
import { NavigatorError } from "../src/features/browser/navigator-client";
import { createBrowserOpsHandler } from "../src/features/browser/ops";
import type { BrowserService, BrowserSession } from "../src/features/browser/service";
import { insertBindingRow } from "../src/features/external/repository";
import {
  createOperation,
  decideOperation,
  getOperationForExclave,
  handleOperationsClaim,
  OperationMaterializerRegistry,
  OperationsError,
  type OperationsServiceDeps,
  WaiterHub,
} from "../src/features/operations";
import { insertSecretRow } from "../src/features/secrets/repository";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { insertSourceRow } from "../src/features/sources/repository";
import { validateSourceCreate } from "../src/features/sources/validation";

/**
 * The secret.browser claim materializer (0.10.0 PR 3) against a real
 * operations service and a fake BrowserService/provider: the two-phase claim
 * contract (pre-consume TOCTOU → ready→failed; atomic consume; post-consume
 * failure never reverts consumed), the strict live-host match, the session
 * grant re-checks, provider I/O only at claim time, the ctx.signal abort,
 * and the value-free claim result with zero secret material anywhere.
 */

const EXCLAVE = "ex_browser_claim";
const HUB_SESSION = "hub_session_1";
const SESSION_ID = "sess_claim1";
const HOST = "login.test";
const SECRET_PASSWORD = "sk-proj-claim-password";
const EXTERNAL_PASSWORD = "ext-claim-password";

// --- helpers ----------------------------------------------------------------------------

function createTestDb(): Database {
  return openDatabase(":memory:");
}

/** Inserts a local login secret (browser mode on by default); returns its row id. */
function insertLocalLogin(db: Database, key: string, gated: boolean): string {
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: SECRET_PASSWORD },
      // 0.10.8 T22: new secrets default to all modes off, approval ON,
      // deny-all ACL and empty-domain deny. These tests exercise the claim
      // flow, so they opt in explicitly: browser mode on, the test host
      // allowed, approval only when gated, legacy-style exclave access.
      modes: { plain: false, inject: false, browser: true },
      allowedDomains: [HOST],
      requireApproval: gated,
    }),
    exclaveScope: "all",
  });
  return row.id;
}

/** Inserts a source + external login secret + binding; returns ids. */
function insertExternalLogin(db: Database, key: string, gated: boolean): { secretId: string } {
  const source = insertSourceRow(
    db,
    validateSourceCreate({
      name: "vw",
      kind: "vaultwarden",
      baseUrl: "https://vault.example.com",
      config: { email: "ops@example.com", masterPassword: "test-master-password" },
    }),
  );
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: "local-placeholder" },
      // 0.10.8 T22: see insertLocalLogin — explicit opt-in.
      modes: { plain: false, inject: false, browser: true },
      allowedDomains: [HOST],
      requireApproval: gated,
    }),
    exclaveScope: "all",
  });
  // A pure external secret carries no local value payload.
  db.query("DELETE FROM secret_values WHERE secret_id = ?").run(row.id);
  insertBindingRow(db, {
    secretId: row.id,
    sourceId: source.id,
    externalRef: "item-1",
    itemType: "login" as never,
    providerItemType: "login",
    presenceJson: JSON.stringify({ username: true, password: true }),
    urisJson: "[]",
    revision: "rev-1",
    updatedAt: null,
    decryptable: 1,
  });
  return { secretId: row.id };
}

interface FakeServiceState {
  liveUrl: string;
  grantExpiresAt: number;
  status: string;
  fillError?: Error;
  fillCalls: Array<{ sessionId: string; fill: Record<string, unknown> }>;
  urlCalls: number;
  recordCalls: number;
  closeCalls: Array<{ sessionId: string; reason: string }>;
  terminated: Array<{ sessionId: string; reason: string }>;
  /** Test hook: runs inside getCurrentUrl before it answers (e.g. aborts a signal). */
  onGetCurrentUrl?: () => void;
  /** Test hook: runs inside fillSecret before it answers (e.g. aborts a signal). */
  onFillSecret?: () => void;
}

/** A minimal BrowserService fake with mutable claim-time state. */
function makeFakeService(state: FakeServiceState): BrowserService {
  const session = {
    sessionId: SESSION_ID,
    get grantExpiresAt() {
      return state.grantExpiresAt;
    },
    get status() {
      return state.status;
    },
  } as unknown as BrowserSession;
  const fake = {
    ready: () => ({ ok: true }),
    getForCaller: (sessionId: string, exclaveId: string, hubSessionId: string) =>
      sessionId === SESSION_ID && exclaveId === EXCLAVE && hubSessionId === HUB_SESSION
        ? session
        : undefined,
    touch: () => {},
    close: async (sessionId: string, reason: string) => {
      state.closeCalls.push({ sessionId, reason });
      return false;
    },
    markTerminated: (sessionId: string, reason: string) => {
      state.terminated.push({ sessionId, reason });
      return true;
    },
    navigator: {
      // Honors the Hub deadline signal like the real NavigatorClient: an
      // aborted downstream signal fails the call with the structured
      // "aborted" NavigatorError.
      getCurrentUrl: async (_sessionId: string, opts: { signal?: AbortSignal } = {}) => {
        state.urlCalls += 1;
        state.onGetCurrentUrl?.();
        if (opts.signal?.aborted === true) {
          throw new NavigatorError(
            "the Hub op deadline aborted the navigator request",
            0,
            "aborted",
          );
        }
        return { url: state.liveUrl };
      },
      fillSecret: async (
        sessionId: string,
        fill: Record<string, unknown>,
        opts: { signal?: AbortSignal } = {},
      ) => {
        state.fillCalls.push({ sessionId, fill });
        state.onFillSecret?.();
        if (opts.signal?.aborted === true) {
          throw new NavigatorError(
            "the Hub op deadline aborted the navigator request",
            0,
            "aborted",
          );
        }
        if (state.fillError) throw state.fillError;
        return { filled: ["password"], status: "filled" };
      },
    },
    recordFillSecret: () => {
      state.recordCalls += 1;
      return { ok: true };
    },
  };
  return fake as unknown as BrowserService;
}

function makeState(overrides: Partial<FakeServiceState> = {}): FakeServiceState {
  return {
    liveUrl: `https://${HOST}/`,
    grantExpiresAt: Date.now() + 60_000,
    status: "active",
    fillCalls: [],
    urlCalls: 0,
    recordCalls: 0,
    closeCalls: [],
    terminated: [],
    ...overrides,
  };
}

interface MockProvider {
  provider: SecretProvider;
  calls: ExternalRef[];
}

function mockProvider(answer: () => ProviderReveal | Promise<ProviderReveal>): MockProvider {
  const calls: ExternalRef[] = [];
  const provider: SecretProvider = {
    async probe() {
      return { ok: true };
    },
    async list() {
      return { items: [] };
    },
    async reveal(ref: ExternalRef): Promise<ProviderReveal> {
      calls.push(ref);
      return answer();
    },
  };
  return { provider, calls };
}

const okReveal = (fields: Record<string, string>): ProviderReveal => ({
  fields,
  freshness: "op",
});

/** A spy registry around the mock provider, with injectable failures. */
function spyRegistry(
  mock: MockProvider,
  counter: { calls: number },
  opts: { registryError?: RegistryError } = {},
): ProviderRegistry {
  return {
    async withProvider<T>(
      _sourceId: string,
      fn: (provider: SecretProvider) => Promise<T>,
    ): Promise<T> {
      counter.calls += 1;
      if (opts.registryError) throw opts.registryError;
      return fn(mock.provider);
    },
    invalidate: () => {},
    dispose: () => {},
  };
}

interface TestRig {
  db: Database;
  deps: OperationsServiceDeps;
  state: FakeServiceState;
  now: { current: number };
}

/** Builds the operations deps with the secret.browser materializer registered. */
function makeRig(db: Database, state: FakeServiceState, registry?: ProviderRegistry): TestRig {
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const materializers = new OperationMaterializerRegistry();
  const now = { current: Date.now() };
  const deps: OperationsServiceDeps = {
    db,
    config,
    hub: new WaiterHub(),
    materializers,
    now: () => now.current,
  };
  materializers.register(
    createBrowserFillMaterializer({
      db,
      service: makeFakeService(state),
      ...(registry !== undefined ? { registry } : {}),
    }),
  );
  return { db, deps, state, now };
}

/** Creates a waiting_human secret.browser operation like the handler does. */
function createFillOperation(
  deps: OperationsServiceDeps,
  db: Database,
  secretId: string,
  secretKey: string,
  overrides: { expectedHost?: string; field?: "username" | "password"; ref?: string } = {},
) {
  const outcome = createOperation(deps, {
    exclaveId: EXCLAVE,
    sessionId: HUB_SESSION,
    kind: "secret.browser",
    requiresApproval: true,
    requestPayload: { sessionId: SESSION_ID, secretKey },
    summary: `Fill login secret "${secretKey}" on ${overrides.expectedHost ?? HOST}`,
    details: {
      secretId,
      secretKey,
      sessionId: SESSION_ID,
      expectedHost: overrides.expectedHost ?? HOST,
      ...(overrides.ref !== undefined ? { ref: overrides.ref } : {}),
      ...(overrides.field !== undefined ? { field: overrides.field } : {}),
    },
    initialStatus: "waiting_human",
  });
  return outcome.operation;
}

function approve(deps: OperationsServiceDeps, operationId: string) {
  decideOperation(deps, { operationId, decision: "approve", actor: "admin" });
}

function rowOf(db: Database, operationId: string) {
  return db.query("SELECT * FROM operations WHERE id = ?").get(operationId) as {
    status: string;
    error_code: string | null;
    error_message: string | null;
    details_json: string;
  };
}

async function claimExpectError(
  deps: OperationsServiceDeps,
  operationId: string,
  signal?: AbortSignal,
): Promise<OperationsError> {
  try {
    await handleOperationsClaim(deps, EXCLAVE, operationId, signal);
  } catch (error) {
    expect(error).toBeInstanceOf(OperationsError);
    return error as OperationsError;
  }
  throw new Error("expected the claim to fail");
}

// --- tests --------------------------------------------------------------------------------

describe("secret.browser claim materializer (0.10.0 PR 3)", () => {
  test("approve → claim executes the fill on the Hub and returns the value-free result", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);

    const result = await handleOperationsClaim(deps, EXCLAVE, operation.id);
    expect(result).toEqual({
      operationId: operation.id,
      kind: "secret.browser",
      filled: ["password"],
      status: "filled",
    });
    // The fill rode Hub → navigator only, with the approved host pinned.
    expect(state.fillCalls).toHaveLength(1);
    expect(state.fillCalls[0]?.sessionId).toBe(SESSION_ID);
    expect(state.fillCalls[0]?.fill.expectedHost).toBe(HOST);
    expect(state.fillCalls[0]?.fill.password).toBe(SECRET_PASSWORD);
    expect(state.recordCalls).toBe(1);
    // The row is consumed; the result and the row carry zero secret material.
    expect(rowOf(db, operation.id).status).toBe("consumed");
    expect(JSON.stringify(result)).not.toContain(SECRET_PASSWORD);
    expect(rowOf(db, operation.id).details_json).not.toContain(SECRET_PASSWORD);
    db.close();
  });

  test("provider I/O happens ONLY at claim time, never at request or approve time", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "vault_login", true);
    const state = makeState();
    const counter = { calls: 0 };
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const registry = spyRegistry(mock, counter);
    const { deps } = makeRig(db, state, registry);

    const operation = createFillOperation(deps, db, secretId, "vault_login");
    expect(counter.calls).toBe(0);
    approve(deps, operation.id);
    expect(counter.calls).toBe(0);

    const result = await handleOperationsClaim(deps, EXCLAVE, operation.id);
    expect(counter.calls).toBe(1);
    expect(mock.calls).toHaveLength(1);
    expect(result.kind).toBe("secret.browser");
    expect(state.fillCalls).toHaveLength(1);
    expect(state.fillCalls[0]?.fill.password).toBe(EXTERNAL_PASSWORD);
    expect(JSON.stringify(result)).not.toContain(EXTERNAL_PASSWORD);
    db.close();
  });

  test("host_changed: a page that navigated after the approval fails pre-consume (ready → failed)", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);
    // The agent navigated elsewhere while the human decided.
    state.liveUrl = "https://other.test/";

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    expect((error.details as Record<string, unknown>).reason).toBe("host_changed");
    const row = rowOf(db, operation.id);
    expect(row.status).toBe("failed");
    expect(row.error_code).toBe("operation_failed");
    // No fill, no secret material anywhere.
    expect(state.fillCalls).toHaveLength(0);
    expect(JSON.stringify(error.details)).not.toContain(SECRET_PASSWORD);
    db.close();
  });

  test("a non-HTTPS live URL at claim time fails pre-consume", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState({ liveUrl: "http://login.test/" });
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    expect((error.details as Record<string, unknown>).reason).toBe("live_url_not_https");
    expect(rowOf(db, operation.id).status).toBe("failed");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("session_expired: the grant expiring during the approval wait fails pre-consume", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);
    // The approval wait does NOT extend the session grant.
    state.grantExpiresAt = Date.now() - 1_000;

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    expect((error.details as Record<string, unknown>).reason).toBe("session_expired");
    expect(rowOf(db, operation.id).status).toBe("failed");
    expect(state.fillCalls).toHaveLength(0);
    // Parity with the ops layer's requireSession: the expired grant triggers
    // a best-effort async session close on first touch.
    expect(state.closeCalls).toEqual([{ sessionId: SESSION_ID, reason: "grant_expired" }]);
    db.close();
  });

  test("a terminated session fails pre-consume with session_terminated", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState({ status: "terminated" });
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id);
    expect((error.details as Record<string, unknown>).reason).toBe("session_terminated");
    expect(rowOf(db, operation.id).status).toBe("failed");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("deny → claim answers operation_terminal and never fills", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    decideOperation(deps, { operationId: operation.id, decision: "deny", actor: "admin" });

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_terminal");
    expect((error.details as Record<string, unknown>).status).toBe("denied");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("expiry → claim answers operation_terminal and never fills", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps, now } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    // Advance the injectable clock past the wait TTL; the claim's lazy expiry
    // transitions the row before the materializer ever runs.
    now.current += 10 * 60_000;

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_terminal");
    expect((error.details as Record<string, unknown>).status).toBe("expired");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("browser mode turned off after the approval fails pre-consume", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);
    db.query("UPDATE secrets SET browser = 0 WHERE id = ?").run(secretId);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    expect((error.details as Record<string, unknown>).reason).toBe("not_allowed");
    expect(rowOf(db, operation.id).status).toBe("failed");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("a secret deleted after the approval fails pre-consume with secret_missing", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);
    db.query("DELETE FROM secrets WHERE id = ?").run(secretId);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    expect((error.details as Record<string, unknown>).reason).toBe("secret_missing");
    expect(rowOf(db, operation.id).status).toBe("failed");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("corrupt details_json fails closed pre-consume with details_corrupt", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    db.query("UPDATE operations SET details_json = 'not json' WHERE id = ?").run(operation.id);
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    expect((error.details as Record<string, unknown>).reason).toBe("details_corrupt");
    expect(rowOf(db, operation.id).status).toBe("failed");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("post-consume provider failure NEVER reverts consumed (error stamped, operation_failed)", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "vault_login", true);
    const state = makeState();
    const counter = { calls: 0 };
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const registry = spyRegistry(mock, counter, {
      registryError: new RegistryError("disabled", "src_1", "source disabled"),
    });
    const { deps } = makeRig(db, state, registry);

    const operation = createFillOperation(deps, db, secretId, "vault_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    // The atomic consume already happened: the row stays consumed, with the
    // failure stamped onto it for the audit.
    const row = rowOf(db, operation.id);
    expect(row.status).toBe("consumed");
    expect(row.error_code).toBe("materialization_failed");
    expect(state.fillCalls).toHaveLength(0);
    expect(JSON.stringify(error.details)).not.toContain(EXTERNAL_PASSWORD);
    db.close();
  });

  test("post-consume navigator failure (stale ref) NEVER reverts consumed", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState({
      fillError: new NavigatorError("stale ref", 0, "stale_ref"),
    });
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login", {
      ref: "e42",
      field: "password",
    });
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    const row = rowOf(db, operation.id);
    expect(row.status).toBe("consumed");
    expect(row.error_code).toBe("materialization_failed");
    // The agent re-snapshots and re-requests; the consumed op is not re-usable.
    expect(state.recordCalls).toBe(0);
    db.close();
  });

  test("a pre-aborted ctx.signal fails the claim at the pre-consume live-URL fetch", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "vault_login", true);
    const state = makeState();
    const counter = { calls: 0 };
    const mock = mockProvider(() => okReveal({ username: "alice", password: EXTERNAL_PASSWORD }));
    const registry = spyRegistry(mock, counter);
    const { deps } = makeRig(db, state, registry);

    const operation = createFillOperation(deps, db, secretId, "vault_login");
    approve(deps, operation.id);

    const controller = new AbortController();
    controller.abort();
    const error = await claimExpectError(deps, operation.id, controller.signal);
    expect(error.code).toBe("operation_failed");
    // The signal-honoring navigator call fails first (pre-consume), so the
    // row transitions ready → failed and no provider I/O ever happens.
    expect((error.details as Record<string, unknown>).reason).toBe("session_unverified");
    expect(counter.calls).toBe(0);
    expect(state.fillCalls).toHaveLength(0);
    expect(rowOf(db, operation.id).status).toBe("failed");
    db.close();
  });

  test("a field-targeted fill sends ONLY that field to the navigator", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login", {
      field: "username",
    });
    approve(deps, operation.id);

    const result = await handleOperationsClaim(deps, EXCLAVE, operation.id);
    expect(result.kind).toBe("secret.browser");
    expect(state.fillCalls).toHaveLength(1);
    const fill = state.fillCalls[0]?.fill as Record<string, unknown>;
    expect(fill.username).toBe("alice");
    expect(fill.password).toBeUndefined();
    expect(fill.field).toBe("username");
    db.close();
  });

  test("end-to-end: handler waiting_human → approve → claim fills (details shape contract)", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState();
    const { deps } = makeRig(db, state);
    const config = loadConfig({ dbPath: ":memory:" }, {});

    // The request side, through the real handler with the approval plane.
    const sent: Array<Record<string, unknown>> = [];
    const conn = {
      identity: { exclaveId: EXCLAVE },
      sessionId: HUB_SESSION,
      helloCapabilities: ["operations.v1"],
      send: (payload: unknown) => {
        sent.push(payload as Record<string, unknown>);
        return true;
      },
    };
    const handler = createBrowserOpsHandler(
      db,
      config,
      makeFakeService(state),
      undefined,
      undefined,
      { operations: deps, evaluator: new StaticCapabilityPolicyEvaluator() },
    );
    await handler.handle(conn as never, {
      type: "op",
      opId: 1,
      method: "browser.fill_secret",
      params: { sessionId: SESSION_ID, secretKey: "site_login" },
    });
    const frame = sent[sent.length - 1] as Record<string, unknown>;
    expect(frame.type).toBe("ok");
    const waiting = frame.result as Record<string, unknown>;
    expect(waiting.status).toBe("waiting_human");
    const operationId = waiting.operationId as string;

    // The human approves; the claim executes the fill through the materializer.
    approve(deps, operationId);
    const result = await handleOperationsClaim(deps, EXCLAVE, operationId);
    expect(result).toEqual({
      operationId,
      kind: "secret.browser",
      filled: ["password"],
      status: "filled",
    });
    expect(state.fillCalls).toHaveLength(1);
    expect(state.fillCalls[0]?.fill.expectedHost).toBe(HOST);
    expect(getOperationForExclave(db, EXCLAVE, operationId)?.status).toBe("consumed");
    expect(JSON.stringify(result)).not.toContain(SECRET_PASSWORD);
    db.close();
  });
});

describe("secret.browser claim — abort and navigator-failure boundaries (review follow-up)", () => {
  test("an unreachable navigator at fill time marks the session terminated and stamps only a catalog message", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const state = makeState({
      // A raw transport string that must NEVER reach operations.error_message
      // or the agent.
      fillError: new NavigatorError(
        "navigator unreachable: connect ECONNREFUSED 10.0.0.9:9444",
        0,
        "unreachable",
      ),
    });
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    // The session is terminated fail-closed, mirroring the ops layer's failOp.
    expect(state.terminated).toEqual([{ sessionId: SESSION_ID, reason: "navigator unreachable" }]);
    // Post-consume: consumed is never reverted, and only the catalog-aligned
    // message is stamped — the raw transport string appears nowhere.
    const row = rowOf(db, operation.id);
    expect(row.status).toBe("consumed");
    expect(row.error_code).toBe("materialization_failed");
    expect(row.error_message).toBe("Navigator is unavailable; retry shortly.");
    expect(row.error_message).not.toContain("ECONNREFUSED");
    expect(JSON.stringify(error.details)).not.toContain("ECONNREFUSED");
    expect(state.recordCalls).toBe(0);
    db.close();
  });

  test("an abort during the pre-consume live-URL fetch fails the claim pre-consume", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const controller = new AbortController();
    // The Hub deadline fires while the live-URL fetch is in flight.
    const state = makeState({ onGetCurrentUrl: () => controller.abort() });
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id, controller.signal);
    expect(error.code).toBe("operation_failed");
    expect((error.details as Record<string, unknown>).reason).toBe("session_unverified");
    expect(rowOf(db, operation.id).status).toBe("failed");
    expect(state.fillCalls).toHaveLength(0);
    db.close();
  });

  test("an abort during the post-consume fillSecret never reverts consumed and stamps a catalog message", async () => {
    const db = createTestDb();
    const secretId = insertLocalLogin(db, "site_login", true);
    const controller = new AbortController();
    // The Hub deadline fires while the navigator fill is in flight.
    const state = makeState({ onFillSecret: () => controller.abort() });
    const { deps } = makeRig(db, state);

    const operation = createFillOperation(deps, db, secretId, "site_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id, controller.signal);
    expect(error.code).toBe("operation_failed");
    const row = rowOf(db, operation.id);
    expect(row.status).toBe("consumed");
    // The aborted NavigatorError maps through the catalog, not its raw text.
    expect(row.error_message).toBe("Navigator request failed.");
    expect(row.error_message).not.toContain("aborted the navigator request");
    expect(state.recordCalls).toBe(0);
    db.close();
  });

  test("an abort during the provider resolve discards the reveal and keeps consumed", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "vault_login", true);
    const controller = new AbortController();
    const state = makeState();
    const counter = { calls: 0 };
    // The Hub deadline fires while the provider reveal is in flight.
    const mock = mockProvider(() => {
      controller.abort();
      return okReveal({ username: "alice", password: EXTERNAL_PASSWORD });
    });
    const registry = spyRegistry(mock, counter);
    const { deps } = makeRig(db, state, registry);

    const operation = createFillOperation(deps, db, secretId, "vault_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id, controller.signal);
    expect(error.code).toBe("operation_failed");
    // The reveal ran (one provider call) but its answer was discarded at the
    // abort boundary; the fill never reached the navigator; consumed stays.
    expect(counter.calls).toBe(1);
    expect(state.fillCalls).toHaveLength(0);
    const row = rowOf(db, operation.id);
    expect(row.status).toBe("consumed");
    expect(row.error_message).toBe("Browser fill was aborted before the secret was resolved.");
    expect(JSON.stringify(error.details)).not.toContain(EXTERNAL_PASSWORD);
    db.close();
  });

  test("a session that expires while the provider resolve is pending fails the post-consume re-check", async () => {
    const db = createTestDb();
    const { secretId } = insertExternalLogin(db, "vault_login", true);
    const state = makeState();
    const counter = { calls: 0 };
    // The grant expires while the (slow) provider reveal is in flight: the
    // post-consume session re-check must catch it before any value is sent.
    const mock = mockProvider(() => {
      state.grantExpiresAt = Date.now() - 1_000;
      return okReveal({ username: "alice", password: EXTERNAL_PASSWORD });
    });
    const registry = spyRegistry(mock, counter);
    const { deps } = makeRig(db, state, registry);

    const operation = createFillOperation(deps, db, secretId, "vault_login");
    approve(deps, operation.id);

    const error = await claimExpectError(deps, operation.id);
    expect(error.code).toBe("operation_failed");
    // Post-consume TOCTOU: consumed is never reverted, and the fill never
    // reached the navigator.
    const row = rowOf(db, operation.id);
    expect(row.status).toBe("consumed");
    expect(row.error_message).toBe("Browser session was terminated during the fill.");
    expect(state.fillCalls).toHaveLength(0);
    expect(state.recordCalls).toBe(0);
    db.close();
  });
});
