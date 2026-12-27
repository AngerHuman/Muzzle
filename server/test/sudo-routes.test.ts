import { describe, expect, test } from "bun:test";
import type { ExclavePosture } from "@muzzle/protocol";
import { useTestServer } from "./helpers";

/**
 * The sudo REST surface end-to-end through the real server (`startMuzzleServer`
 * via `useTestServer` + `fetch`): the admin guard, the policy gate (422 on
 * `approve`/`lease`), the posture gate (409), the policy/revoke mutations
 * (including the optional revoke body and the honest `pushed` flag), the
 * audit-history list, the signing-keys read and the rotation-status gate.
 * Exclave rows are inserted directly — these tests need rows, not builds.
 */

const ctx = useTestServer();

const LINUX_POSTURE: ExclavePosture = {
  os: "linux",
  arch: "x86_64",
  agentUid: 1000,
  executor: {
    available: true,
    version: "2.0.0",
    hostId: "host-1234",
    // canPostureElevate demands at least one pinned grant kid.
    pinnedGrantKids: ["0123456789abcdef"],
    callerUid: 1000,
  },
};

interface ExclaveSeed {
  posture?: ExclavePosture | null;
  enabled?: number;
}

/** Inserts one exclave row straight into SQLite (the gate columns included). */
function insertExclave(id: string, seed: ExclaveSeed = {}): void {
  const posture = seed.posture === undefined ? LINUX_POSTURE : seed.posture;
  ctx.instance.db
    .query(
      `INSERT INTO exclaves (id, name, token_hash, token_prefix, base_url, target, created_at,
         sudo_enabled, last_posture_json, last_posture_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      id,
      `exclave-${id}`,
      `hash-${id}`,
      "prefix1",
      "http://localhost:8081",
      "bun-linux-x64",
      "2026-01-01T00:00:00.000Z",
      seed.enabled ?? 1,
      posture === null ? null : JSON.stringify(posture),
      "2026-01-01T00:00:00.000Z",
    );
}

/** The sudo_enabled column of one exclave. */
function sudoEnabled(id: string): number {
  const row = ctx.instance.db.query("SELECT sudo_enabled FROM exclaves WHERE id = ?").get(id) as {
    sudo_enabled: number;
  } | null;
  if (row === null) throw new Error(`missing exclave row ${id}`);
  return row.sudo_enabled;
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

describe("sudo routes: admin guard", () => {
  test("every sudo route answers 401 without admin auth", async () => {
    const reads = [
      "/api/sudo/requests",
      "/api/sudo/signing-keys",
      "/api/sudo/rotation-status?kid=x",
    ];
    for (const path of reads) {
      const response = await fetch(`${ctx.baseUrl}${path}`);
      expect(response.status).toBe(401);
    }

    insertExclave("ex_guard", { enabled: 0 });
    const patch = await fetch(`${ctx.baseUrl}/api/exclaves/ex_guard/sudo`, {
      method: "PATCH",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ enabled: true }),
    });
    expect(patch.status).toBe(401);
    const revoke = await fetch(`${ctx.baseUrl}/api/exclaves/ex_guard/sudo/revoke`, {
      method: "POST",
    });
    expect(revoke.status).toBe(401);
    // The refusals changed nothing.
    expect(sudoEnabled("ex_guard")).toBe(0);
  });
});

describe("PATCH /api/exclaves/:id/sudo", () => {
  test("bootstrap: enabling without an elevating posture opens the gate (200)", async () => {
    // The operator may flip the switch before muzzle-execd is installed; the
    // installer then mints its download token over mTLS against this flag.
    insertExclave("ex_route_no_posture", { posture: null, enabled: 0 });
    const response = await ctx.api("/api/exclaves/ex_route_no_posture/sudo", {
      method: "PATCH",
      body: JSON.stringify({ enabled: true }),
    });
    expect(response.status).toBe(200);
    expect(sudoEnabled("ex_route_no_posture")).toBe(1);
  });

  test("enabling a revoked exclave is still 409", async () => {
    insertExclave("ex_route_revoked_open", { posture: null, enabled: 0 });
    ctx.instance.db
      .query("UPDATE exclaves SET revoked_at = ? WHERE id = ?")
      .run("2026-01-01T00:00:00.000Z", "ex_route_revoked_open");
    const response = await ctx.api("/api/exclaves/ex_route_revoked_open/sudo", {
      method: "PATCH",
      body: JSON.stringify({ enabled: true }),
    });
    expect(response.status).toBe(409);
    expect(sudoEnabled("ex_route_revoked_open")).toBe(0);
  });

  test("policy approve/lease is 422 until the flow opens them", async () => {
    insertExclave("ex_route_policy", { enabled: 0 });
    for (const policy of ["approve", "lease"]) {
      const response = await ctx.api("/api/exclaves/ex_route_policy/sudo", {
        method: "PATCH",
        body: JSON.stringify({ policy }),
      });
      expect(response.status).toBe(422);
      const body = (await response.json()) as { error: string };
      expect(body.error).toMatch(/always/u);
    }
  });

  test("policy always is accepted; an unknown exclave is 404", async () => {
    insertExclave("ex_route_policy_ok", { enabled: 0 });
    const response = await ctx.api("/api/exclaves/ex_route_policy_ok/sudo", {
      method: "PATCH",
      body: JSON.stringify({ policy: "always" }),
    });
    expect(response.status).toBe(200);

    const missing = await ctx.api("/api/exclaves/ex_route_ghost/sudo", {
      method: "PATCH",
      body: JSON.stringify({ enabled: false }),
    });
    expect(missing.status).toBe(404);
  });

  test("opens the gate for an exclave with an elevating posture", async () => {
    insertExclave("ex_route_open", { enabled: 0 });
    const response = await ctx.api("/api/exclaves/ex_route_open/sudo", {
      method: "PATCH",
      body: JSON.stringify({ enabled: true }),
    });
    expect(response.status).toBe(200);
    const record = (await response.json()) as { id: string; sudo?: { enabled?: boolean } };
    expect(record.id).toBe("ex_route_open");
    expect(record.sudo?.enabled).toBe(true);
    expect(sudoEnabled("ex_route_open")).toBe(1);
  });

  test("a malformed body is 400", async () => {
    insertExclave("ex_route_bad_body", { enabled: 0 });
    const response = await ctx.api("/api/exclaves/ex_route_bad_body/sudo", {
      method: "PATCH",
      body: JSON.stringify({ enabled: "yes" }),
    });
    expect(response.status).toBe(400);
  });
});

describe("POST /api/exclaves/:id/sudo/revoke", () => {
  test("an empty body revokes with the default killInFlight and reports pushed honestly", async () => {
    insertExclave("ex_route_revoke", { enabled: 1 });
    const response = await ctx.api("/api/exclaves/ex_route_revoke/sudo/revoke", {
      method: "POST",
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { revoked: boolean; pushed: boolean };
    expect(body.revoked).toBe(true);
    // No live socket for this exclave: the nudge was not delivered.
    expect(body.pushed).toBe(false);
    expect(sudoEnabled("ex_route_revoke")).toBe(0);
  });

  test("killInFlight rides the body; an unknown exclave is 404", async () => {
    insertExclave("ex_route_revoke2", { enabled: 1 });
    const response = await ctx.api("/api/exclaves/ex_route_revoke2/sudo/revoke", {
      method: "POST",
      body: JSON.stringify({ killInFlight: false }),
    });
    expect(response.status).toBe(200);
    expect(((await response.json()) as { revoked: boolean }).revoked).toBe(true);

    const missing = await ctx.api("/api/exclaves/ex_route_revoke_ghost/sudo/revoke", {
      method: "POST",
    });
    expect(missing.status).toBe(404);
  });

  test("a non-boolean killInFlight is 400", async () => {
    insertExclave("ex_route_revoke3", { enabled: 1 });
    const response = await ctx.api("/api/exclaves/ex_route_revoke3/sudo/revoke", {
      method: "POST",
      body: JSON.stringify({ killInFlight: "yes" }),
    });
    expect(response.status).toBe(400);
  });

  test("an oversized body is 413", async () => {
    insertExclave("ex_route_revoke_big", { enabled: 1 });
    const response = await ctx.api("/api/exclaves/ex_route_revoke_big/sudo/revoke", {
      method: "POST",
      // One byte past the 1 MB cap: the request never reaches the service.
      body: JSON.stringify({ padding: "x".repeat(1_000_001) }),
    });
    expect(response.status).toBe(413);
    expect(sudoEnabled("ex_route_revoke_big")).toBe(1);
  });
});

describe("GET /api/sudo/requests", () => {
  test("an empty audit history is exactly { requests: [], nextBefore: null }", async () => {
    const response = await ctx.api("/api/sudo/requests");
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, unknown>;
    expect(Object.keys(body)).toEqual(["requests", "nextBefore"]);
    expect(body).toEqual({ requests: [], nextBefore: null });
  });

  test("an unknown status filter or an out-of-range limit is 400", async () => {
    const status = await ctx.api("/api/sudo/requests?status=nope");
    expect(status.status).toBe(400);
    const limit = await ctx.api("/api/sudo/requests?limit=0");
    expect(limit.status).toBe(400);
  });

  test("a malformed before cursor is 400", async () => {
    const response = await ctx.api("/api/sudo/requests?before=abc");
    expect(response.status).toBe(400);
  });

  test("a full page answers nextBefore; paging with it loses no tied row", async () => {
    insertExclave("ex_paging");
    // Two rows sharing one millisecond: the id tiebreaker decides the order.
    insertRequest("sr_a", "ex_paging", "2026-01-02T00:00:00.000Z");
    insertRequest("sr_b", "ex_paging", "2026-01-02T00:00:00.000Z");

    const first = await ctx.api("/api/sudo/requests?exclaveId=ex_paging&limit=1");
    expect(first.status).toBe(200);
    const firstBody = (await first.json()) as {
      requests: Array<{ id: string }>;
      nextBefore: string | null;
    };
    // Newest first, id DESC within one timestamp: sr_b leads, and the full
    // page answers a cursor for the next walk.
    expect(firstBody.requests.map((request) => request.id)).toEqual(["sr_b"]);
    expect(typeof firstBody.nextBefore).toBe("string");

    // Re-requesting with that cursor does not fail and keeps the tie-boundary
    // row sr_a alive instead of dropping it.
    const second = await ctx.api(
      `/api/sudo/requests?exclaveId=ex_paging&limit=1&before=${firstBody.nextBefore ?? ""}`,
    );
    expect(second.status).toBe(200);
    const secondBody = (await second.json()) as {
      requests: Array<{ id: string }>;
      nextBefore: string | null;
    };
    expect(secondBody.requests.map((request) => request.id)).toEqual(["sr_a"]);
    // sr_a is the last row: the walk ends here, so no cursor is sent (F64) —
    // an exactly-full page must not advertise a phantom next page.
    expect(secondBody.nextBefore).toBeNull();
  });

  test("an exactly-full page (rows == limit) answers nextBefore: null (F64)", async () => {
    insertExclave("ex_exact");
    insertRequest("sr_1", "ex_exact", "2026-01-02T00:00:00.000Z");
    insertRequest("sr_2", "ex_exact", "2026-01-03T00:00:00.000Z");
    insertRequest("sr_3", "ex_exact", "2026-01-04T00:00:00.000Z");

    // 3 rows, limit=3: the page is full but the history ends with it.
    const full = await ctx.api("/api/sudo/requests?exclaveId=ex_exact&limit=3");
    const fullBody = (await full.json()) as {
      requests: Array<{ id: string }>;
      nextBefore: string | null;
    };
    expect(fullBody.requests).toHaveLength(3);
    expect(fullBody.nextBefore).toBeNull();

    // limit=2 with 3 rows: a real next page exists, so a cursor is sent.
    const partial = await ctx.api("/api/sudo/requests?exclaveId=ex_exact&limit=2");
    const partialBody = (await partial.json()) as {
      requests: Array<{ id: string }>;
      nextBefore: string | null;
    };
    expect(partialBody.requests).toHaveLength(2);
    expect(typeof partialBody.nextBefore).toBe("string");
  });

  test("one row pins the full 26-field list record, in wire order (F63)", async () => {
    insertExclave("ex_list_contract");
    insertRequest("sr_list_contract", "ex_list_contract", "2026-01-02T00:00:00.000Z");

    const response = await ctx.api("/api/sudo/requests?exclaveId=ex_list_contract");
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
      id: "sr_list_contract",
      exclaveId: "ex_list_contract",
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
    insertExclave("ex_detail_contract");
    insertRequest("sr_detail_contract", "ex_detail_contract", "2026-01-02T00:00:00.000Z");
    // Give the row a real argv to prove the detail carries it.
    ctx.instance.db
      .query("UPDATE sudo_requests SET args_json = ? WHERE id = 'sr_detail_contract'")
      .run(JSON.stringify(["--no-pager", "status"]));

    const response = await ctx.api("/api/sudo/requests?requestId=sr_detail_contract");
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
    const list = (await (
      await ctx.api("/api/sudo/requests?exclaveId=ex_detail_contract")
    ).json()) as {
      requests: Array<Record<string, unknown>>;
    };
    expect(list.requests[0]).not.toHaveProperty("args");
    expect(list.requests[0]?.argsCount).toBe(2);
  });
});

describe("GET /api/sudo/signing-keys", () => {
  test("serves the active key, the empty staged slot and the byte-exact keys JSON", async () => {
    const response = await ctx.api("/api/sudo/signing-keys");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("application/json");

    const body = (await response.json()) as {
      active: { kid: string; alg: string; pubPem: string; spkiSha256: string };
      staged: unknown;
      grantKeysJson: string;
    };
    // Exactly these fields, in this order — a renamed or added JSON field is
    // a public-contract change.
    expect(Object.keys(body)).toEqual(["active", "staged", "grantKeysJson"]);
    expect(Object.keys(body.active)).toEqual(["kid", "alg", "pubPem", "spkiSha256"]);

    // kid = first 16 hex chars of sha256(spkiDer); the default algorithm is ed25519.
    expect(typeof body.active.kid).toBe("string");
    expect(body.active.kid).toMatch(/^[0-9a-f]{16}$/u);
    expect(typeof body.active.alg).toBe("string");
    expect(body.active.alg).toBe("ed25519");
    expect(typeof body.active.pubPem).toBe("string");
    expect(body.active.pubPem).toContain("BEGIN PUBLIC KEY");
    expect(typeof body.active.spkiSha256).toBe("string");
    // No MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH configured: nothing staged.
    expect(body.staged).toBeNull();

    // grantKeysJson byte-for-byte: the pretty-printed { v, keys } of the
    // served public keys, with NO trailing newline on the wire (the trailing
    // \n belongs to the /etc/muzzle/grant-keys.json file format, not to the
    // REST field).
    const grantKeysJson = body.grantKeysJson;
    expect(typeof grantKeysJson).toBe("string");
    expect(grantKeysJson.endsWith("\n")).toBe(false);
    expect(grantKeysJson).toBe(
      JSON.stringify(
        {
          v: 1,
          keys: [{ kid: body.active.kid, alg: body.active.alg, pubPem: body.active.pubPem }],
        },
        null,
        2,
      ),
    );
    const keys = JSON.parse(grantKeysJson) as { v: number; keys: Array<{ kid: string }> };
    expect(keys.v).toBe(1);
    expect(keys.keys[0]?.kid).toBe(body.active.kid);
    expect(JSON.parse(grantKeysJson)).toEqual({
      v: 1,
      keys: [{ kid: body.active.kid, alg: body.active.alg, pubPem: body.active.pubPem }],
    });
  });
});

describe("GET /api/sudo/rotation-status", () => {
  test("kid is required", async () => {
    const missing = await ctx.api("/api/sudo/rotation-status");
    expect(missing.status).toBe(400);
    const empty = await ctx.api("/api/sudo/rotation-status?kid=");
    expect(empty.status).toBe(400);
  });

  test("answers the rotation gate for a kid", async () => {
    insertExclave("ex_route_rotation", { enabled: 1 });
    const response = await ctx.api("/api/sudo/rotation-status?kid=0123456789abcdef");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      expectKid: string;
      safeToRotate: boolean;
      exclaves: Array<{ id: string }>;
    };
    expect(body.expectKid).toBe("0123456789abcdef");
    expect(typeof body.safeToRotate).toBe("boolean");
    expect(body.exclaves.map((entry) => entry.id)).toContain("ex_route_rotation");
  });
});
