import { describe, expect, test } from "bun:test";
import { useTestServer } from "./helpers";

/**
 * Characterization test (Move A, Commit 0): pins the public REST shape of
 * `GET /api/sudo/signing-keys` and `GET /api/sudo/requests` byte-for-byte
 * BEFORE the contract-consolidation commits touch the producers. The
 * `grantKeysJson` field is the sharp edge: the REST answer carries the keys
 * JSON WITHOUT a trailing newline (the daemon-unit file format adds one),
 * and any refactor that lets the `\n` leak into the REST payload must fail
 * here, not in production.
 */

const ctx = useTestServer();

/** Inserts one exclave row straight into SQLite (the gate columns included). */
function insertExclave(id: string): void {
  ctx.instance.db
    .query(
      `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
         sudo_enabled, sudo_allowed_bins, last_posture_json, last_posture_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      id,
      `exclave-${id}`,
      `hash-${id}`,
      "prefix1",
      "http://localhost:8081",
      "/app",
      "2026-01-01T00:00:00.000Z",
      1,
      JSON.stringify(["echo"]),
      null,
      null,
    );
}

/** Inserts one audit row straight into SQLite (the NOT NULL columns only). */
function insertRequest(id: string, exclaveId: string, createdAt: string): void {
  ctx.instance.db
    .query(
      `INSERT INTO sudo_requests (id, exclave_id, host_id, caller_uid, command, exec_path,
         binary_sha256, cwd, reason, status, timeout_ms, created_at)
       VALUES (?, ?, 'host-1234', 1000, 'echo', '/usr/bin/echo', ?, '/home/operator',
         'restart the service', 'approved', 60000, ?)`,
    )
    .run(id, exclaveId, "ab".repeat(32), createdAt);
}

describe("characterization: GET /api/sudo/signing-keys", () => {
  test("the response shape and grantKeysJson are byte-exact", async () => {
    const response = await ctx.api("/api/sudo/signing-keys");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("application/json");

    const raw = await response.text();
    const body = JSON.parse(raw) as Record<string, unknown>;

    // Exactly these three fields, in this order — a renamed or added JSON
    // field is a public-contract change.
    expect(Object.keys(body)).toEqual(["active", "staged", "grantKeysJson"]);

    const active = body.active as Record<string, unknown>;
    expect(Object.keys(active)).toEqual(["kid", "alg", "pubPem", "spkiSha256"]);
    expect(typeof active.kid).toBe("string");
    expect(typeof active.alg).toBe("string");
    expect(typeof active.pubPem).toBe("string");
    expect(typeof active.spkiSha256).toBe("string");

    // No staged rotation key in the default test config.
    expect(body.staged).toBeNull();

    // grantKeysJson byte-for-byte: the compact pretty-printed { v, keys } of
    // the served public keys, with NO trailing newline on the wire (the
    // trailing \n belongs to the /etc/muzzle/grant-keys.json file format,
    // not to the REST field).
    const grantKeysJson = body.grantKeysJson as string;
    expect(typeof grantKeysJson).toBe("string");
    expect(grantKeysJson.endsWith("\n")).toBe(false);
    expect(grantKeysJson).toBe(
      JSON.stringify(
        {
          v: 1,
          keys: [{ kid: active.kid, alg: active.alg, pubPem: active.pubPem }],
        },
        null,
        2,
      ),
    );
    expect(JSON.parse(grantKeysJson)).toEqual({
      v: 1,
      keys: [{ kid: active.kid, alg: active.alg, pubPem: active.pubPem }],
    });
  });
});

describe("characterization: GET /api/sudo/requests", () => {
  test("the empty page is exactly { requests: [], nextBefore: null }", async () => {
    const response = await ctx.api("/api/sudo/requests");
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, unknown>;
    expect(Object.keys(body)).toEqual(["requests", "nextBefore"]);
    expect(body).toEqual({ requests: [], nextBefore: null });
  });

  test("one row pins the full record field set, in order", async () => {
    insertExclave("ex_char");
    insertRequest("sr_char", "ex_char", "2026-01-02T00:00:00.000Z");

    const response = await ctx.api("/api/sudo/requests?exclaveId=ex_char");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      requests: Array<Record<string, unknown>>;
      nextBefore: string | null;
    };
    expect(Object.keys(body)).toEqual(["requests", "nextBefore"]);
    expect(body.requests).toHaveLength(1);
    // A short page ends the history.
    expect(body.nextBefore).toBeNull();

    const row = body.requests[0];
    if (row === undefined) throw new Error("expected one request row");
    // The exact SudoRequestListItem field set, in wire order (F63): the list
    // carries argsCount/argsPreview, never the full argv.
    expect(Object.keys(row)).toEqual([
      "id",
      "exclaveId",
      "sessionId",
      "hostId",
      "callerUid",
      "profile",
      "command",
      "execPath",
      "binarySha256",
      "argsCount",
      "argsPreview",
      "cwd",
      "reason",
      "status",
      "timeoutMs",
      "jti",
      "grantExpiresAt",
      "exitCode",
      "signal",
      "durationMs",
      "stdoutBytes",
      "stderrBytes",
      "truncated",
      "outputSha256",
      "createdAt",
      "reportedAt",
    ]);
    expect(row).toEqual({
      id: "sr_char",
      exclaveId: "ex_char",
      sessionId: null,
      hostId: "host-1234",
      callerUid: 1000,
      profile: null,
      command: "echo",
      execPath: "/usr/bin/echo",
      binarySha256: "ab".repeat(32),
      argsCount: 0,
      argsPreview: "",
      cwd: "/home/operator",
      reason: "restart the service",
      status: "approved",
      timeoutMs: 60000,
      jti: null,
      grantExpiresAt: null,
      exitCode: null,
      signal: null,
      durationMs: null,
      stdoutBytes: null,
      stderrBytes: null,
      truncated: false,
      outputSha256: null,
      createdAt: "2026-01-02T00:00:00.000Z",
      reportedAt: null,
    });
  });

  test("the detail read (?requestId=) returns the one full record with the argv (F63)", async () => {
    insertExclave("ex_char_detail");
    insertRequest("sr_char_detail", "ex_char_detail", "2026-01-02T00:00:00.000Z");
    // Give the row a real argv to prove the detail carries it.
    ctx.instance.db
      .query("UPDATE sudo_requests SET args_json = ? WHERE id = 'sr_char_detail'")
      .run(JSON.stringify(["--no-pager", "status"]));

    const response = await ctx.api("/api/sudo/requests?requestId=sr_char_detail");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      requests: Array<Record<string, unknown>>;
      nextBefore: string | null;
    };
    expect(body.nextBefore).toBeNull();
    expect(body.requests).toHaveLength(1);
    const row = body.requests[0];
    expect(row?.args).toEqual(["--no-pager", "status"]);
    expect(row?.argsCount).toBe(2);
    expect(row?.argsPreview).toBe("--no-pager status");

    // An unknown id is a 404, an oversized id a 400 — no silent empty page.
    expect((await ctx.api("/api/sudo/requests?requestId=sr_missing")).status).toBe(404);
    expect((await ctx.api(`/api/sudo/requests?requestId=${"x".repeat(129)}`)).status).toBe(400);
    // The list still hides the argv.
    const list = (await (await ctx.api("/api/sudo/requests?exclaveId=ex_char_detail")).json()) as {
      requests: Array<Record<string, unknown>>;
    };
    expect(list.requests[0]).not.toHaveProperty("args");
    expect(list.requests[0]?.argsCount).toBe(2);
  });
});
