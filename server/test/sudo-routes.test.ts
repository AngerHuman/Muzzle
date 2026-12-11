import { describe, expect, test } from "bun:test";
import type { ExclavePosture } from "@muzzle/protocol";
import { useTestServer } from "./helpers";

/**
 * The sudo REST surface end-to-end through the real server (`startMuzzleServer`
 * via `useTestServer` + `fetch`): the admin guard, the v1 policy gate (422 on
 * `approve`/`lease`), the posture gate (409), the policy/revoke mutations
 * (including the optional revoke body and the honest `pushed` flag), the
 * audit-history list, the signing-keys read and the rotation-status gate.
 * Exclave rows are inserted directly — these tests need rows, not builds.
 */

const ctx = useTestServer();

const LINUX_POSTURE: ExclavePosture = {
  os: "linux",
  arch: "x86_64",
  executor: {
    available: true,
    version: "0.2.0",
    hostId: "host-1234",
    policyHash: "ph-abc123",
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
      seed.enabled ?? 1,
      JSON.stringify(["echo"]),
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
  test("enabling without an elevating posture is 409", async () => {
    insertExclave("ex_route_no_posture", { posture: null, enabled: 0 });
    const response = await ctx.api("/api/exclaves/ex_route_no_posture/sudo", {
      method: "PATCH",
      body: JSON.stringify({ enabled: true }),
    });
    expect(response.status).toBe(409);
    // The refusal changed nothing: the gate is still closed.
    expect(sudoEnabled("ex_route_no_posture")).toBe(0);
  });

  test("policy approve/lease is 422 until v1 opens them", async () => {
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
});

describe("GET /api/sudo/requests", () => {
  test("an empty audit history is { requests: [] }", async () => {
    const response = await ctx.api("/api/sudo/requests");
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ requests: [] });
  });

  test("an unknown status filter or an out-of-range limit is 400", async () => {
    const status = await ctx.api("/api/sudo/requests?status=nope");
    expect(status.status).toBe(400);
    const limit = await ctx.api("/api/sudo/requests?limit=0");
    expect(limit.status).toBe(400);
  });
});

describe("GET /api/sudo/signing-keys", () => {
  test("serves the active key, the empty staged slot and the pinned keys JSON", async () => {
    const response = await ctx.api("/api/sudo/signing-keys");
    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      active: { kid: string; alg: string; pubPem: string };
      staged: unknown;
      grantKeysJson: string;
    };
    // kid = first 16 hex chars of sha256(spkiDer); the default algorithm is ed25519.
    expect(body.active.kid).toMatch(/^[0-9a-f]{16}$/u);
    expect(body.active.alg).toBe("ed25519");
    expect(body.active.pubPem).toContain("BEGIN PUBLIC KEY");
    // No MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH configured: nothing staged.
    expect(body.staged).toBeNull();

    const keys = JSON.parse(body.grantKeysJson) as { v: number; keys: Array<{ kid: string }> };
    expect(keys.v).toBe(1);
    expect(keys.keys[0]?.kid).toBe(body.active.kid);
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
