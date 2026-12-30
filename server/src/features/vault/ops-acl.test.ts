import { describe, expect, test } from "bun:test";
import { loadConfig } from "../../core/config";
import { openDatabase } from "../../core/db";
import type { OpsPeer } from "../../core/ops";
import { insertSecretRow, validateSecretCreate } from "../secrets";
import { createVaultOpsHandler } from "./ops";

/**
 * The per-exclave ACL at the ops handler level (0.10.8 T22): `secrets.get` and
 * `secrets.inject` verify the CALLER exclave (ctx.conn.identity.exclaveId)
 * before revealing or injecting — no grant (or scope 'none') denies with a
 * clear `not_allowed` error, fail closed; a grant (or scope 'all') allows.
 */

const EXCLAVE = "ex_acl_caller";
const OTHER_EXCLAVE = "ex_acl_stranger";
const SESSION = "hub_session_acl";

let opIdCounter = 1;

interface FakePeer {
  conn: OpsPeer;
  sent: Array<Record<string, unknown>>;
}

function makePeer(exclaveId: string): FakePeer {
  const sent: Array<Record<string, unknown>> = [];
  const conn: OpsPeer = {
    identity: { exclaveId },
    sessionId: SESSION,
    send: (payload: unknown) => {
      sent.push(payload as Record<string, unknown>);
      return true;
    },
  };
  return { conn, sent };
}

interface Harness {
  db: ReturnType<typeof openDatabase>;
  handler: ReturnType<typeof createVaultOpsHandler>;
  cleanup: () => void;
}

function makeHarness(): Harness {
  const db = openDatabase(":memory:");
  // Grant rows FK-reference exclaves(id): the caller identities must exist.
  const insertExclave = db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, 'http://127.0.0.1:8081', 'bun-linux-x64', NULL, 0, 0,
             '2026-01-01T00:00:00.000Z', NULL)`,
  );
  insertExclave.run(EXCLAVE, "acl-caller", "hash-caller", "caller01");
  insertExclave.run(OTHER_EXCLAVE, "acl-stranger", "hash-stranger", "stranger");
  const config = loadConfig({ dbPath: ":memory:" }, {});
  const handler = createVaultOpsHandler(db, config);
  return { db, handler, cleanup: () => db.close() };
}

async function callOp(
  h: Harness,
  peer: FakePeer,
  method: string,
  params: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const opId = opIdCounter++;
  await h.handler.handle(peer.conn, { type: "op", opId, method, params });
  const frame = peer.sent[peer.sent.length - 1] as Record<string, unknown>;
  if (!frame) throw new Error("no frame sent");
  return frame;
}

/**
 * A plain+inject text secret with curl allowed. `scope` selects the ACL
 * state; `grantFor` adds one grant row when the scope is 'granted'.
 */
function insertText(
  h: Harness,
  key: string,
  opts: { scope?: "all" | "granted" | "none"; grantFor?: string; requireApproval?: boolean } = {},
) {
  const row = insertSecretRow(h.db, {
    ...validateSecretCreate({
      key,
      value: "sk-proj-acl-test-value",
      modes: { plain: true, inject: true, browser: false },
      allowedBins: ["curl"],
      requireApproval: opts.requireApproval ?? false,
    }),
    exclaveScope: opts.scope ?? "none",
  });
  if (opts.scope === "granted" && opts.grantFor !== undefined) {
    h.db
      .query(
        "INSERT INTO secret_exclave_grants (secret_id, exclave_id, created_at) VALUES (?, ?, ?)",
      )
      .run(row.id, opts.grantFor, new Date().toISOString());
  }
  return row;
}

describe("secrets.get / secrets.inject per-exclave ACL (0.10.8 T22)", () => {
  test("secrets.get denies an exclave without a grant (scope none, fail closed)", async () => {
    const h = makeHarness();
    insertText(h, "acl_key", { scope: "none" });
    const peer = makePeer(EXCLAVE);

    const frame = await callOp(h, peer, "secrets.get", { key: "acl_key" });
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_allowed");
    // No value material anywhere in the answer.
    expect(JSON.stringify(frame)).not.toContain("sk-proj-acl-test-value");
    h.cleanup();
  });

  test("secrets.get denies scope granted without a matching grant row", async () => {
    const h = makeHarness();
    insertText(h, "acl_key", { scope: "granted", grantFor: OTHER_EXCLAVE });
    const peer = makePeer(EXCLAVE);

    const frame = await callOp(h, peer, "secrets.get", { key: "acl_key" });
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_allowed");
    h.cleanup();
  });

  test("secrets.get allows the granted exclave and any exclave under scope all", async () => {
    const h = makeHarness();
    insertText(h, "granted_key", { scope: "granted", grantFor: EXCLAVE });
    insertText(h, "all_key", { scope: "all" });

    const granted = await callOp(h, makePeer(EXCLAVE), "secrets.get", {
      key: "granted_key",
    });
    expect(granted.type).toBe("ok");
    expect(granted.result).toEqual({ value: "sk-proj-acl-test-value" });

    // Scope all: every exclave, including a stranger.
    const strangerPeer = makePeer(OTHER_EXCLAVE);
    const all = await callOp(h, strangerPeer, "secrets.get", { key: "all_key" });
    expect(all.type).toBe("ok");
    expect(all.result).toEqual({ value: "sk-proj-acl-test-value" });
    h.cleanup();
  });

  test("secrets.inject denies without a grant and allows with one", async () => {
    const h = makeHarness();
    insertText(h, "inject_key", { scope: "none" });
    insertText(h, "inject_granted_key", { scope: "granted", grantFor: EXCLAVE });
    const peer = makePeer(EXCLAVE);

    const denied = await callOp(h, peer, "secrets.inject", {
      key: "inject_key",
      env: { API_KEY: "value" },
      command: "curl",
    });
    expect(denied.type).toBe("err");
    expect(denied.code).toBe("not_allowed");
    expect(JSON.stringify(denied)).not.toContain("sk-proj-acl-test-value");

    const allowed = await callOp(h, peer, "secrets.inject", {
      key: "inject_granted_key",
      env: { API_KEY: "value" },
      command: "curl",
    });
    expect(allowed.type).toBe("ok");
    expect(allowed.result).toMatchObject({ values: { value: "sk-proj-acl-test-value" } });
    h.cleanup();
  });

  test("an approval-gated row denies an ungranted exclave BEFORE creating an operation", async () => {
    const h = makeHarness();
    insertText(h, "gated_key", { scope: "none", requireApproval: true });
    const peer = makePeer(EXCLAVE);

    const frame = await callOp(h, peer, "secrets.get", { key: "gated_key" });
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_allowed");
    // No operation was burned for a denied request.
    const ops = h.db.query("SELECT COUNT(*) AS count FROM operations").get() as { count: number };
    expect(ops.count).toBe(0);
    h.cleanup();
  });

  test("a missing secret still answers not_found (no ACL oracle on missing keys)", async () => {
    const h = makeHarness();
    const peer = makePeer(EXCLAVE);
    const frame = await callOp(h, peer, "secrets.get", { key: "no_such_key" });
    expect(frame.type).toBe("err");
    expect(frame.code).toBe("not_found");
    h.cleanup();
  });
});
