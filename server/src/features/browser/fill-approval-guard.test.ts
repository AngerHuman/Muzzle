import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { OpsPeer } from "../../core/ops";
import { StaticCapabilityPolicyEvaluator } from "../approvals";
import {
  OperationMaterializerRegistry,
  type OperationsServiceDeps,
  WaiterHub,
} from "../operations";
import { insertSecretRow, validateSecretCreate } from "../secrets";
import { createBrowserOpsHandler } from "./ops";
import { type BrowserService, type BrowserSession, freshBrowserTakeoverState } from "./service";

/**
 * The browser.fill_secret secret.browser approval flow at the ops-handler
 * level (0.10.0 PR 3): an approval-gated secret creates a waiting_human
 * operation (metadata-only details, zero provider I/O, zero navigator fill)
 * for a peer with operations.v1, fails closed with
 * approval_required_upgrade_client for an old client, and keeps the sync
 * fast-path unchanged for non-gated secrets. The claim side is covered in
 * fill-approvals.test.ts.
 */

const EXCLAVE = "ex_browser_guard";
const HUB_SESSION = "hub_session_1";
const SESSION_ID = "sess_guard1";
const SECRET_PASSWORD = "sk-proj-browser-guard-password";
const OPS_CAPABILITY = "operations.v1";
const LIVE_URL = "https://login.test/";

let opIdCounter = 1;

interface FakePeer {
  conn: OpsPeer;
  sent: Array<Record<string, unknown>>;
}

function makePeer(capabilities: readonly string[] | undefined): FakePeer {
  const sent: Array<Record<string, unknown>> = [];
  const conn: OpsPeer = {
    identity: { exclaveId: EXCLAVE },
    sessionId: HUB_SESSION,
    ...(capabilities !== undefined ? { helloCapabilities: capabilities } : {}),
    send: (payload: unknown) => {
      sent.push(payload as Record<string, unknown>);
      return true;
    },
  };
  return { conn, sent };
}

interface FakeServiceOptions {
  liveUrl?: string;
  grantExpiresAt?: number;
}

/** A minimal BrowserService fake: one active session, a live HTTPS URL, a fill spy. */
function makeFakeService(
  fillCalls: Array<unknown>,
  options: FakeServiceOptions = {},
): BrowserService {
  const session = {
    sessionId: SESSION_ID,
    grantExpiresAt: options.grantExpiresAt ?? Date.now() + 60_000,
    status: "active",
    // HITP PR 3: the session gate reads the takeover status.
    takeover: freshBrowserTakeoverState(),
  } as unknown as BrowserSession;
  const fake = {
    ready: () => ({ ok: true }),
    getForCaller: (sessionId: string, exclaveId: string, hubSessionId: string) =>
      sessionId === SESSION_ID && exclaveId === EXCLAVE && hubSessionId === HUB_SESSION
        ? session
        : undefined,
    touch: () => {},
    navigator: {
      getCurrentUrl: async () => ({ url: options.liveUrl ?? LIVE_URL }),
      fillSecret: async (...args: unknown[]) => {
        fillCalls.push(args);
        return { filled: ["password"], status: "filled" };
      },
    },
    recordFillSecret: () => ({ ok: true }),
  };
  return fake as unknown as BrowserService;
}

function makeDb(withGatedSecret: boolean) {
  const db = openDatabase(":memory:");
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key: "gated_login",
      type: "login",
      data: { type: "login", username: "alice", password: SECRET_PASSWORD },
      // 0.10.8 T22: new secrets default to all modes off, approval ON,
      // deny-all ACL and empty-domain deny. These tests exercise the
      // approval flow, so they opt in explicitly: browser mode on, the live
      // host allowed, approval only when the test asks for it, and
      // legacy-style exclave access.
      modes: { plain: false, inject: false, browser: true },
      allowedDomains: ["login.test"],
      requireApproval: withGatedSecret,
    }),
    exclaveScope: "all",
  });
  return { db, secretId: row.id };
}

function makeOperationsDeps(db: ReturnType<typeof openDatabase>): OperationsServiceDeps {
  const config = loadConfig({ dbPath: ":memory:" }, {});
  return {
    db,
    config,
    hub: new WaiterHub(),
    materializers: new OperationMaterializerRegistry(),
  };
}

interface CallOptions {
  approvals?: boolean;
  idempotencyKey?: string;
  serviceOptions?: FakeServiceOptions;
}

async function callFillSecret(
  db: ReturnType<typeof openDatabase>,
  peer: FakePeer,
  fillCalls: Array<unknown>,
  options: CallOptions = {},
) {
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const approvals =
    options.approvals === false
      ? undefined
      : {
          operations: makeOperationsDeps(db),
          evaluator: new StaticCapabilityPolicyEvaluator(),
        };
  const handler = createBrowserOpsHandler(
    db,
    config,
    makeFakeService(fillCalls, options.serviceOptions),
    undefined,
    undefined,
    approvals,
  );
  const opId = opIdCounter++;
  const outcome = await handler.handle(peer.conn, {
    type: "op",
    opId,
    method: "browser.fill_secret",
    params: { sessionId: SESSION_ID, secretKey: "gated_login" },
    ...(options.idempotencyKey !== undefined ? { idempotencyKey: options.idempotencyKey } : {}),
  });
  const frame = peer.sent[peer.sent.length - 1] as Record<string, unknown>;
  return { outcome, frame };
}

function lastOperationRow(db: ReturnType<typeof openDatabase>) {
  return db.query("SELECT * FROM operations ORDER BY created_at DESC LIMIT 1").get() as {
    id: string;
    kind: string;
    requires_approval: number;
    status: string;
    summary: string;
    details_json: string;
    session_id: string | null;
  } | null;
}

describe("browser.fill_secret approval flow (handler level)", () => {
  test("a gated secret answers waiting_human with a metadata-only operation, zero provider/navigator I/O", async () => {
    const { db, secretId } = makeDb(true);
    const peer = makePeer([OPS_CAPABILITY]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls);
    expect(frame.type).toBe("ok");
    const result = frame.result as Record<string, unknown>;
    expect(result.status).toBe("waiting_human");
    expect(typeof result.operationId).toBe("string");
    expect(typeof result.expiresAt).toBe("string");
    expect(result.summary).toBe('Fill login secret "gated_login" on login.test');

    // The operation row: kind secret.browser, waiting_human, metadata-only
    // details — zero plaintext/ciphertext anywhere.
    const row = lastOperationRow(db);
    expect(row).not.toBeNull();
    expect(row?.kind).toBe("secret.browser");
    expect(row?.requires_approval).toBe(1);
    expect(row?.status).toBe("waiting_human");
    expect(row?.session_id).toBe(HUB_SESSION);
    const details = JSON.parse(row?.details_json ?? "{}") as Record<string, unknown>;
    expect(details).toEqual({
      secretId,
      secretKey: "gated_login",
      sessionId: SESSION_ID,
      expectedHost: "login.test",
    });
    expect(row?.details_json).not.toContain(SECRET_PASSWORD);
    expect(JSON.stringify(frame)).not.toContain(SECRET_PASSWORD);

    // No fill reached the navigator and no operation was burned into a fill.
    expect(fillCalls).toHaveLength(0);
    db.close();
  });

  test("an old client (no operations.v1) fails closed with approval_required_upgrade_client", async () => {
    const { db } = makeDb(true);
    const peer = makePeer([]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("approval_required_upgrade_client");
    expect((frame.details as Record<string, unknown>).reason).toBe("operations_capability_missing");
    expect(JSON.stringify(frame)).not.toContain(SECRET_PASSWORD);
    expect(fillCalls).toHaveLength(0);
    // No operation was created for a client that could never claim it.
    expect(lastOperationRow(db)).toBeNull();

    // Absent HELLO capabilities fail the same way.
    const peerNoHello = makePeer(undefined);
    const second = await callFillSecret(db, peerNoHello, fillCalls);
    expect(second.frame.type).toBe("err");
    expect(second.frame.code).toBe("approval_required_upgrade_client");
    expect(fillCalls).toHaveLength(0);
    db.close();
  });

  test("a gated secret without the approval plane wired fails closed, never fills synchronously", async () => {
    const { db } = makeDb(true);
    const peer = makePeer([OPS_CAPABILITY]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls, { approvals: false });
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("server_error");
    expect((frame.details as Record<string, unknown>).reason).toBe("approvals_not_wired");
    expect(fillCalls).toHaveLength(0);
    expect(lastOperationRow(db)).toBeNull();
    db.close();
  });

  test("an idempotent replay returns the SAME operation without creating a second row", async () => {
    const { db } = makeDb(true);
    const peer = makePeer([OPS_CAPABILITY]);
    const fillCalls: Array<unknown> = [];

    const first = await callFillSecret(db, peer, fillCalls, { idempotencyKey: "fill-key-1" });
    const second = await callFillSecret(db, peer, fillCalls, { idempotencyKey: "fill-key-1" });
    const firstResult = first.frame.result as Record<string, unknown>;
    const secondResult = second.frame.result as Record<string, unknown>;
    expect(firstResult.status).toBe("waiting_human");
    expect(secondResult.status).toBe("waiting_human");
    expect(secondResult.operationId).toBe(firstResult.operationId);
    const count = db.query("SELECT COUNT(*) AS n FROM operations").get() as { n: number };
    expect(count.n).toBe(1);
    db.close();
  });

  test("a non-gated secret keeps the sync fast-path unchanged", async () => {
    const { db } = makeDb(false);
    const peer = makePeer([OPS_CAPABILITY]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls);
    expect(frame.type).toBe("ok");
    const result = frame.result as Record<string, unknown>;
    expect(result.filled).toEqual(["password"]);
    expect(result.status).toBe("filled");
    expect(fillCalls).toHaveLength(1);
    // No operation was created for the sync path.
    expect(lastOperationRow(db)).toBeNull();
    db.close();
  });

  test("a secret with browser mode off is refused before any fill, gated or not", async () => {
    const { db, secretId } = makeDb(true);
    db.query("UPDATE secrets SET browser = 0 WHERE id = ?").run(secretId);
    const peer = makePeer([OPS_CAPABILITY]);
    const fillCalls: Array<unknown> = [];

    const { frame } = await callFillSecret(db, peer, fillCalls);
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_allowed");
    expect(fillCalls).toHaveLength(0);
    // The cheap gate answered before any operation was created.
    expect(lastOperationRow(db)).toBeNull();
    db.close();
  });
});
