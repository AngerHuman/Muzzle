import type { Database } from "bun:sqlite";
import { describe, expect, test } from "bun:test";
import { loadConfig } from "../src/core/config";
import { openDatabase } from "../src/core/db";
import { policyEpoch } from "../src/core/policy-epoch";
import type { ProviderRegistry, ProviderReveal, SecretProvider } from "../src/core/providers/port";
import { resolveBrowserFill } from "../src/features/browser";
import { createBrowserFillMaterializer } from "../src/features/browser/fill-approvals";
import type { BrowserService, BrowserSession } from "../src/features/browser/service";
import { insertBindingRow } from "../src/features/external/repository";
import {
  createOperation,
  decideOperation,
  getOperationForExclave,
  handleOperationsClaim,
  OperationMaterializerRegistry,
  type OperationsServiceDeps,
  WaiterHub,
} from "../src/features/operations";
import { insertSecretRow } from "../src/features/secrets/repository";
import { validateSecretCreate } from "../src/features/secrets/validation";
import { insertSourceRow } from "../src/features/sources/repository";
import { validateSourceCreate } from "../src/features/sources/validation";
import { revealFieldsFromVault } from "../src/features/vault";
import {
  buildSecretOperationDetails,
  buildSecretOperationSummary,
  createSecretMaterializers,
  type SecretOperationRequest,
} from "../src/features/vault/secret-approvals";

/**
 * T16: the post-await RevalidateGate across the four operation surfaces —
 * the vault read-model reveal, the browser fill resolution, the secret
 * approval materializers and the browser fill approval materializer. A policy
 * mutation (simulated here with a direct policyEpoch bump, the same counter
 * the route handlers and syncSourcePresence bump) that lands inside an
 * await window must refuse the operation fail-closed, never answer values
 * resolved under stale policy.
 *
 * These tests live in server/test (not colocated) because they insert source
 * rows through the sources feature, which no other feature may import.
 */

const EXCLAVE = "ex_epoch_gate";
const HUB_SESSION = "hub_epoch_gate";
const SESSION_ID = "sess_epoch_gate";
const HOST = "login.test";

let counter = 0;
function uniqueKey(prefix: string): string {
  counter += 1;
  return `${prefix}_${counter}`;
}

/** Polls cond() every 10ms until it holds or the deadline passes. */
async function waitFor(cond: () => boolean, timeoutMs = 5_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error("waitFor timed out");
    await Bun.sleep(10);
  }
}

// --- fixtures -----------------------------------------------------------------------------------

/** Inserts a source + external login secret + binding; returns the rows. */
function insertExternalLogin(
  db: Database,
  key: string,
  requireApproval: boolean,
): { row: { id: string; key: string }; sourceId: string } {
  const source = insertSourceRow(
    db,
    validateSourceCreate({
      // Source names allow lowercase letters, digits and dashes only.
      name: `vw-${key.replace(/_/g, "-")}`,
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
      modes: { plain: true, inject: true, browser: true },
      // 0.10.8 T22: requireApproval now defaults to TRUE, so pass it
      // explicitly; opt into legacy-style exclave access (these tests
      // exercise the revalidate gate, not the ACL).
      requireApproval,
    }),
    exclaveScope: "all",
  });
  // A pure external secret carries no local value payload.
  db.query("DELETE FROM secret_values WHERE secret_id = ?").run(row.id);
  // 0.10.8 T22: an empty allowed_domains is deny-all; the fill tests opt in
  // to the test host explicitly.
  db.query("UPDATE secrets SET allowed_domains = ? WHERE id = ?").run(
    JSON.stringify([HOST]),
    row.id,
  );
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
  return { row, sourceId: source.id };
}

function insertLocalLogin(db: Database, key: string, requireApproval: boolean) {
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: "sk-proj-local-gate-value" },
      modes: { plain: true, inject: true, browser: true },
      // 0.10.8 T22: explicit requireApproval (default is now true) + access.
      requireApproval,
      allowedDomains: [HOST],
    }),
    exclaveScope: "all",
  });
  return row;
}

interface GatedCall {
  resolve: (value: ProviderReveal) => void;
}

/** A registry whose provider reveal never answers unless the test releases it. */
function makeGatedRegistry(calls: GatedCall[]): ProviderRegistry {
  const provider: SecretProvider = {
    probe: async () => ({ ok: true }),
    list: async () => ({ items: [] }),
    reveal: () =>
      new Promise<ProviderReveal>((resolve) => {
        calls.push({ resolve });
      }),
  };
  return {
    withProvider: (_sourceId, fn, signal) => fn(provider, signal),
    invalidate: () => {},
    dispose: () => {},
  };
}

const okReveal = (fields: Record<string, string>): ProviderReveal => ({
  fields,
  freshness: "op",
});

// --- vault read-model ----------------------------------------------------------------------------

describe("vault read-model revalidation gate (T16)", () => {
  test("a policy change during the in-flight reveal refuses fail-closed (revision_mismatch)", async () => {
    const db = openDatabase(":memory:");
    try {
      const key = uniqueKey("bind_gate_read");
      const { sourceId } = insertExternalLogin(db, key, false);
      const calls: GatedCall[] = [];
      const pending = revealFieldsFromVault(
        db,
        makeGatedRegistry(calls),
        key,
        EXCLAVE,
        "plain",
        undefined,
        ["password"],
      );
      await waitFor(() => calls.length === 1);
      // A policy mutation lands while the provider round-trip is in flight.
      policyEpoch.bump("secret");
      calls[0]?.resolve(okReveal({ password: "sk-proj-gate-read-value" }));
      const result = await pending;
      // Fail-closed: no values, mapped onto the revision_mismatch vocabulary
      // (the agent re-requests under the current policy).
      expect(result).toEqual({
        error: "external_error",
        code: "revision_mismatch",
        sourceId,
      });
    } finally {
      db.close();
    }
  });

  test("without a policy change the same reveal answers the values", async () => {
    const db = openDatabase(":memory:");
    try {
      const key = uniqueKey("bind_gate_read_ok");
      const { sourceId } = insertExternalLogin(db, key, false);
      const calls: GatedCall[] = [];
      const pending = revealFieldsFromVault(
        db,
        makeGatedRegistry(calls),
        key,
        EXCLAVE,
        "plain",
        undefined,
        ["password"],
      );
      await waitFor(() => calls.length === 1);
      calls[0]?.resolve(okReveal({ password: "sk-proj-gate-read-ok-value" }));
      const result = await pending;
      expect(result).toMatchObject({
        values: { password: "sk-proj-gate-read-ok-value" },
        sourceId,
      });
    } finally {
      db.close();
    }
  });
});

// --- browser fill policy -------------------------------------------------------------------------

describe("browser fill-policy revalidation gate (T16)", () => {
  test("a policy change during the in-flight fill resolution refuses (fill_aborted)", async () => {
    const db = openDatabase(":memory:");
    try {
      const key = uniqueKey("bind_gate_fill");
      insertExternalLogin(db, key, false);
      const calls: GatedCall[] = [];
      const pending = resolveBrowserFill(db, key, HOST, EXCLAVE, {
        registry: makeGatedRegistry(calls),
      });
      await waitFor(() => calls.length === 1);
      policyEpoch.bump("source");
      calls[0]?.resolve(okReveal({ username: "alice", password: "sk-proj-gate-fill-value" }));
      const result = await pending;
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.error.code).toBe("fill_aborted");
        // Generic message: no value material crosses.
        expect(result.error.message).not.toContain("sk-proj");
      }
    } finally {
      db.close();
    }
  });

  test("without a policy change the fill resolves the values", async () => {
    const db = openDatabase(":memory:");
    try {
      const key = uniqueKey("bind_gate_fill_ok");
      insertExternalLogin(db, key, false);
      const calls: GatedCall[] = [];
      const pending = resolveBrowserFill(db, key, HOST, EXCLAVE, {
        registry: makeGatedRegistry(calls),
      });
      await waitFor(() => calls.length === 1);
      calls[0]?.resolve(okReveal({ username: "alice", password: "sk-proj-gate-fill-ok-value" }));
      const result = await pending;
      expect(result).toMatchObject({
        ok: true,
        values: { username: "alice", password: "sk-proj-gate-fill-ok-value" },
      });
    } finally {
      db.close();
    }
  });
});

// --- secret approval materializers ---------------------------------------------------------------

describe("secret approval materializer revalidation gate (T16)", () => {
  test("a policy change during the in-flight claim reveal fails the operation post-consume", async () => {
    const db = openDatabase(":memory:");
    try {
      const config = loadConfig({ dbPath: ":memory:" }, {});
      const calls: GatedCall[] = [];
      const materializers = new OperationMaterializerRegistry();
      for (const materializer of createSecretMaterializers({
        db,
        registry: makeGatedRegistry(calls),
      })) {
        materializers.register(materializer);
      }
      const deps: OperationsServiceDeps = {
        db,
        config,
        hub: new WaiterHub(),
        materializers,
      };

      const key = uniqueKey("bind_gate_claim");
      const { row } = insertExternalLogin(db, key, true);
      const req: SecretOperationRequest = { kind: "secret.plain", key, field: "password" };
      const outcome = createOperation(deps, {
        exclaveId: EXCLAVE,
        sessionId: null,
        kind: "secret.plain",
        requiresApproval: true,
        idempotencyKey: `idem_${key}`,
        requestPayload: { key, field: "password" },
        summary: buildSecretOperationSummary(req),
        details: buildSecretOperationDetails(row as never, req),
        initialStatus: "waiting_human",
      });
      decideOperation(deps, {
        operationId: outcome.operation.id,
        decision: "approve",
        actor: "admin",
      });

      const claim = handleOperationsClaim(deps, EXCLAVE, outcome.operation.id);
      await waitFor(() => calls.length === 1);
      // The policy changes while the post-consume reveal is in flight.
      policyEpoch.bump("secret");
      calls[0]?.resolve(okReveal({ password: "sk-proj-gate-claim-value" }));

      await expect(claim).rejects.toMatchObject({ code: "operation_failed" });
      const after = getOperationForExclave(db, EXCLAVE, outcome.operation.id);
      // Post-consume: the failure never reverts `consumed`; the error is
      // stamped onto the row and no value is materialized.
      expect(after?.status).toBe("consumed");
      expect(after?.error_code).toBe("materialization_failed");
      expect(after?.error_message ?? "").not.toContain("sk-proj");
    } finally {
      db.close();
    }
  });
});

// --- browser fill approval materializer ----------------------------------------------------------

interface FakeServiceState {
  urlCalls: number;
  fillCalls: number;
  urlGate: Promise<void> | null;
}

/** A minimal BrowserService fake with a gateable getCurrentUrl. */
function makeFakeBrowserService(state: FakeServiceState): BrowserService {
  const session = {
    sessionId: SESSION_ID,
    grantExpiresAt: Date.now() + 60_000,
    status: "active",
  } as unknown as BrowserSession;
  const fake = {
    getForCaller: (sessionId: string, exclaveId: string, hubSessionId: string) =>
      sessionId === SESSION_ID && exclaveId === EXCLAVE && hubSessionId === HUB_SESSION
        ? session
        : undefined,
    close: async () => false,
    markTerminated: () => true,
    navigator: {
      getCurrentUrl: async () => {
        state.urlCalls += 1;
        if (state.urlGate !== null) await state.urlGate;
        return { url: `https://${HOST}/` };
      },
      fillSecret: async () => {
        state.fillCalls += 1;
        return { filled: ["password"], status: "filled" };
      },
    },
    recordFillSecret: () => ({ ok: true }),
  };
  return fake as unknown as BrowserService;
}

function makeOpsDeps(
  db: Database,
  materializers: OperationMaterializerRegistry,
): OperationsServiceDeps {
  return {
    db,
    config: loadConfig({ dbPath: ":memory:" }, {}),
    hub: new WaiterHub(),
    materializers,
  };
}

function createFillOperation(deps: OperationsServiceDeps, secretId: string, secretKey: string) {
  const outcome = createOperation(deps, {
    exclaveId: EXCLAVE,
    sessionId: HUB_SESSION,
    kind: "secret.browser",
    requiresApproval: true,
    idempotencyKey: `idem_fill_${secretKey}`,
    requestPayload: { sessionId: SESSION_ID, secretKey },
    summary: `Fill login secret "${secretKey}" on ${HOST}`,
    details: {
      secretId,
      secretKey,
      sessionId: SESSION_ID,
      expectedHost: HOST,
    },
    initialStatus: "waiting_human",
  });
  return outcome.operation;
}

function approve(deps: OperationsServiceDeps, operationId: string): void {
  decideOperation(deps, { operationId, decision: "approve", actor: "admin" });
}

describe("browser fill approval revalidation gate (T16)", () => {
  test("a policy change during the pre-consume navigator round-trip fails the claim (ready → failed)", async () => {
    const db = openDatabase(":memory:");
    try {
      let releaseUrl: () => void = () => {};
      const state: FakeServiceState = {
        urlCalls: 0,
        fillCalls: 0,
        urlGate: new Promise<void>((resolve) => {
          releaseUrl = resolve;
        }),
      };
      const materializers = new OperationMaterializerRegistry();
      materializers.register(
        createBrowserFillMaterializer({ db, service: makeFakeBrowserService(state) }),
      );
      const deps = makeOpsDeps(db, materializers);

      const key = uniqueKey("local_gate_pre");
      const row = insertLocalLogin(db, key, true);
      const operation = createFillOperation(deps, row.id, key);
      approve(deps, operation.id);

      const claim = handleOperationsClaim(deps, EXCLAVE, operation.id);
      await waitFor(() => state.urlCalls === 1);
      // The policy changes while the live-URL round-trip is in flight.
      policyEpoch.bump("exclave");
      releaseUrl();

      await expect(claim).rejects.toMatchObject({
        code: "operation_failed",
        details: { reason: "policy_changed" },
      });
      // Pre-consume: the row transitions ready → failed, the approval is not
      // burned into a fill, and no secret material reached the navigator.
      expect(getOperationForExclave(db, EXCLAVE, operation.id)?.status).toBe("failed");
      expect(state.fillCalls).toBe(0);
    } finally {
      db.close();
    }
  });

  test("a policy change during the post-consume resolve refuses before any material reaches the navigator", async () => {
    const db = openDatabase(":memory:");
    try {
      const state: FakeServiceState = { urlCalls: 0, fillCalls: 0, urlGate: null };
      const calls: GatedCall[] = [];
      const materializers = new OperationMaterializerRegistry();
      materializers.register(
        createBrowserFillMaterializer({
          db,
          service: makeFakeBrowserService(state),
          registry: makeGatedRegistry(calls),
        }),
      );
      const deps = makeOpsDeps(db, materializers);

      const key = uniqueKey("bind_gate_post");
      const { row } = insertExternalLogin(db, key, true);
      const operation = createFillOperation(deps, row.id, key);
      approve(deps, operation.id);

      const claim = handleOperationsClaim(deps, EXCLAVE, operation.id);
      await waitFor(() => calls.length === 1);
      policyEpoch.bump("secret");
      calls[0]?.resolve(okReveal({ username: "alice", password: "sk-proj-gate-post-value" }));

      await expect(claim).rejects.toMatchObject({ code: "operation_failed" });
      // Post-consume: `consumed` is never reverted…
      const after = getOperationForExclave(db, EXCLAVE, operation.id);
      expect(after?.status).toBe("consumed");
      expect(after?.error_code).toBe("materialization_failed");
      // …and fail-closed means no secret material reached the navigator.
      expect(state.fillCalls).toBe(0);
    } finally {
      db.close();
    }
  });

  test("the secretId mismatch case after the resolve refuses the fill post-consume", async () => {
    const db = openDatabase(":memory:");
    try {
      const state: FakeServiceState = { urlCalls: 0, fillCalls: 0, urlGate: null };
      const calls: GatedCall[] = [];
      const materializers = new OperationMaterializerRegistry();
      materializers.register(
        createBrowserFillMaterializer({
          db,
          service: makeFakeBrowserService(state),
          registry: makeGatedRegistry(calls),
        }),
      );
      const deps = makeOpsDeps(db, materializers);

      const key = uniqueKey("bind_gate_mismatch");
      const { row } = insertExternalLogin(db, key, true);
      const operation = createFillOperation(deps, row.id, key);
      approve(deps, operation.id);

      const claim = handleOperationsClaim(deps, EXCLAVE, operation.id);
      await waitFor(() => calls.length === 1);
      // The secret is deleted and recreated under the same key while the
      // provider round-trip is in flight — direct row surgery with NO epoch
      // bump, so only the post-await identity re-read can catch it.
      db.query("DELETE FROM secrets WHERE id = ?").run(row.id);
      insertLocalLogin(db, key, false);
      calls[0]?.resolve(okReveal({ username: "alice", password: "sk-proj-gate-mismatch-value" }));

      await expect(claim).rejects.toMatchObject({ code: "operation_failed" });
      const after = getOperationForExclave(db, EXCLAVE, operation.id);
      expect(after?.status).toBe("consumed");
      expect(after?.error_code).toBe("materialization_failed");
      expect(after?.error_message ?? "").toContain("Secret changed");
      expect(state.fillCalls).toBe(0);
    } finally {
      db.close();
    }
  });
});
