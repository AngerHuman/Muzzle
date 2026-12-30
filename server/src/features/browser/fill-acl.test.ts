import { describe, expect, test } from "bun:test";
import { openDatabase } from "../../core/db";
import { insertSecretRow, validateSecretCreate } from "../secrets";
import { preflightBrowserFill, resolveBrowserFill } from "./fill-policy";

/**
 * The per-exclave ACL at the browser fill policy layer (0.10.8 T22):
 * `browser.fill_secret` verifies the CALLER exclave before resolving any
 * value — no grant (or scope 'none') denies with `not_allowed`, fail closed;
 * a grant (or scope 'all') allows. The same shared preflight runs on the
 * request path and pre-consume at claim time, so one gate covers both.
 */

const EXCLAVE = "ex_fill_acl_caller";
const OTHER_EXCLAVE = "ex_fill_acl_stranger";
const HOST = "login.test";

function makeDb() {
  const db = openDatabase(":memory:");
  // Grant rows FK-reference exclaves(id): the caller identities must exist.
  const insertExclave = db.query(
    `INSERT INTO exclaves
      (id, name, token_hash, token_prefix, base_url, target, artifact_path,
       artifact_size, downloads, created_at, revoked_at)
     VALUES (?, ?, ?, ?, 'http://127.0.0.1:8081', 'bun-linux-x64', NULL, 0, 0,
             '2026-01-01T00:00:00.000Z', NULL)`,
  );
  insertExclave.run(EXCLAVE, "fill-acl-caller", "hash-fill-caller", "filler01");
  insertExclave.run(OTHER_EXCLAVE, "fill-acl-stranger", "hash-fill-stranger", "fstranger");
  return db;
}

/** A browser-fillable local login secret with the given ACL state. */
function insertLogin(
  db: ReturnType<typeof openDatabase>,
  key: string,
  opts: { scope?: "all" | "granted" | "none"; grantFor?: string } = {},
) {
  const row = insertSecretRow(db, {
    ...validateSecretCreate({
      key,
      type: "login",
      data: { type: "login", username: "alice", password: "s3cret-fill-password" },
      modes: { plain: false, inject: false, browser: true },
      allowedDomains: [HOST],
      requireApproval: false,
    }),
    exclaveScope: opts.scope ?? "none",
  });
  if (opts.scope === "granted" && opts.grantFor !== undefined) {
    db.query(
      "INSERT INTO secret_exclave_grants (secret_id, exclave_id, created_at) VALUES (?, ?, ?)",
    ).run(row.id, opts.grantFor, new Date().toISOString());
  }
  return row;
}

describe("browser fill per-exclave ACL (0.10.8 T22)", () => {
  test("preflight denies an exclave without a grant before any value work", () => {
    const db = makeDb();
    insertLogin(db, "fill_key", { scope: "none" });

    const denied = preflightBrowserFill(db, "fill_key", HOST, EXCLAVE);
    expect(denied.ok).toBe(false);
    if (!denied.ok) {
      expect(denied.error.code).toBe("not_allowed");
      expect(denied.error.message).not.toContain("s3cret");
    }

    // Scope granted without a matching grant row still denies.
    insertLogin(db, "fill_granted_key", { scope: "granted", grantFor: OTHER_EXCLAVE });
    const stillDenied = preflightBrowserFill(db, "fill_granted_key", HOST, EXCLAVE);
    expect(stillDenied.ok).toBe(false);
    if (!stillDenied.ok) expect(stillDenied.error.code).toBe("not_allowed");
    db.close();
  });

  test("preflight allows the granted exclave and any exclave under scope all", () => {
    const db = makeDb();
    insertLogin(db, "fill_granted_key", { scope: "granted", grantFor: EXCLAVE });
    insertLogin(db, "fill_all_key", { scope: "all" });

    const granted = preflightBrowserFill(db, "fill_granted_key", HOST, EXCLAVE);
    expect(granted.ok).toBe(true);

    const all = preflightBrowserFill(db, "fill_all_key", HOST, OTHER_EXCLAVE);
    expect(all.ok).toBe(true);
    db.close();
  });

  test("resolveBrowserFill denies without a grant and resolves with one", async () => {
    const db = makeDb();
    insertLogin(db, "fill_key", { scope: "none" });
    insertLogin(db, "fill_granted_key", { scope: "granted", grantFor: EXCLAVE });

    const denied = await resolveBrowserFill(db, "fill_key", HOST, EXCLAVE);
    expect(denied.ok).toBe(false);
    if (!denied.ok) {
      expect(denied.error.code).toBe("not_allowed");
      expect(JSON.stringify(denied)).not.toContain("s3cret-fill-password");
    }

    const allowed = await resolveBrowserFill(db, "fill_granted_key", HOST, EXCLAVE);
    expect(allowed).toEqual({
      ok: true,
      values: { username: "alice", password: "s3cret-fill-password" },
    });
    db.close();
  });
});
