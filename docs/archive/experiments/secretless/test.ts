/**
 * End-to-end evidence for the secretless-client demo.
 *
 * Run via ./test.sh (it builds the client binary first). The test:
 *   1. scans the compiled client for every secret the broker holds;
 *   2. exercises the happy path, replay, tampering, expiry, revocation,
 *      budget exhaustion, action scope, pairing-code reuse and key pinning.
 */

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const here = import.meta.dir;
const clientBinary = join(here, "dist", "secretless-client");

const UPSTREAM_SECRET = "UPSTREAM_CANARY_worker_9f3a7c1e5b2d";
const ADMIN_SECRET = "ADMIN_CANARY_4e8b1d6a0c3f";

const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");

const work = await mkdtemp(join(tmpdir(), "muzzle-secretless-"));
const portFile = join(work, "port.json");

// Deterministic server signing key: the test knows the public half and passes
// it to the client as a pinned value. In production this is compiled in (it is
// public, not a secret) or distributed out of band.
const signingKeys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const serverPublicKey = b64u(
  new Uint8Array(await crypto.subtle.exportKey("raw", signingKeys.publicKey)),
);
const serverPrivateKey = b64u(
  new Uint8Array(await crypto.subtle.exportKey("pkcs8", signingKeys.privateKey)),
);

assert.equal(await Bun.file(clientBinary).exists(), true, `missing ${clientBinary}; run ./test.sh`);

const server = Bun.spawn(["bun", "run", join(here, "server.ts")], {
  env: {
    ...process.env,
    PORT: "0",
    PORT_FILE: portFile,
    SESSION_TTL_MS: "3000",
    PAIRING_TTL_MS: "60000",
    SESSION_BUDGET: "2",
    UPSTREAM_SECRET,
    ADMIN_SECRET,
    SERVER_PUB: serverPublicKey,
    SERVER_KEY_PKCS8: serverPrivateKey,
  },
  stdout: "ignore",
  stderr: "pipe",
});

let port: number;
for (let i = 0; ; i++) {
  if (await Bun.file(portFile).exists()) {
    const info = JSON.parse(await Bun.file(portFile).text()) as { port: number; serverPub: string };
    assert.equal(info.serverPub, serverPublicKey, "server public key mismatch");
    port = info.port;
    break;
  }
  if (server.exitCode !== null) {
    throw new Error(`server exited early: ${await new Response(server.stderr).text()}`);
  }
  if (i > 200) throw new Error("server did not start in 5s");
  await Bun.sleep(25);
}

const baseUrl = `http://127.0.0.1:${port}`;

interface ClientResult {
  code: number;
  json: Record<string, unknown>;
  stdout: string;
  stderr: string;
}

async function runClient(extraEnv: Record<string, string>): Promise<ClientResult> {
  const proc = Bun.spawn([clientBinary], {
    env: {
      ...process.env,
      MUZZLE_URL: baseUrl,
      MUZZLE_SERVER_PUB: serverPublicKey,
      ...extraEnv,
    },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  const line = stdout.trim().split("\n").filter(Boolean).at(-1) ?? "{}";
  let json: Record<string, unknown>;
  try {
    json = JSON.parse(line) as Record<string, unknown>;
  } catch {
    json = { raw: line };
  }
  return { code, json, stdout, stderr };
}

async function admin(path: string, body: unknown = {}): Promise<Response> {
  return fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-admin-secret": ADMIN_SECRET,
    },
    body: JSON.stringify(body),
  });
}

async function newPairingCode(): Promise<string> {
  const response = await admin("/admin/pairing-code");
  assert.equal(response.status, 200);
  const data = (await response.json()) as { code?: string };
  assert.equal(typeof data.code, "string");
  return data.code as string;
}

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => Promise<void>): Promise<void> {
  try {
    await fn();
    passed += 1;
    console.log(`PASS  ${name}`);
  } catch (error) {
    failed += 1;
    console.error(`FAIL  ${name}`);
    console.error(error);
  }
}

try {
  await test("compiled client contains no upstream/admin secret and no server private key", async () => {
    const binary = Buffer.from(await Bun.file(clientBinary).arrayBuffer());
    for (const [label, value] of [
      ["upstream secret", UPSTREAM_SECRET],
      ["admin secret", ADMIN_SECRET],
      ["server private key", serverPrivateKey],
    ] as const) {
      assert.equal(binary.includes(Buffer.from(value)), false, `${label} found in client binary`);
    }
    assert.ok(binary.length > 1_000_000, "client binary is suspiciously small");
  });

  await test("happy path: broker uses the upstream credential server-side and never returns it", async () => {
    const result = await runClient({ MUZZLE_PAIR_CODE: await newPairingCode() });
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.json.status, 200);
    const body = result.json.body as Record<string, unknown>;
    assert.equal(body.ok, true);
    assert.equal(JSON.stringify(result.json).includes(UPSTREAM_SECRET), false);
    assert.equal((body.result as Record<string, unknown>).upstream_status, 200);
  });

  await test("replay: the exact same request is rejected the second time", async () => {
    const result = await runClient({
      MUZZLE_PAIR_CODE: await newPairingCode(),
      MUZZLE_MODE: "replay",
    });
    const first = result.json.first as { status: number; body: Record<string, unknown> };
    const second = result.json.second as { status: number; body: Record<string, unknown> };
    assert.equal(first.status, 200);
    assert.equal(second.status, 409);
    assert.equal(second.body.error, "replay");
  });

  await test("tamper: a modified request MAC is rejected", async () => {
    const result = await runClient({
      MUZZLE_PAIR_CODE: await newPairingCode(),
      MUZZLE_MODE: "tamper",
    });
    assert.equal(result.json.status, 401);
    assert.equal((result.json.body as Record<string, unknown>).error, "bad_mac");
  });

  await test("expiry: a request after the session TTL is rejected", async () => {
    const result = await runClient({
      MUZZLE_PAIR_CODE: await newPairingCode(),
      MUZZLE_MODE: "delay",
      MUZZLE_DELAY_MS: "3500",
    });
    assert.equal(result.json.status, 401);
    assert.equal((result.json.body as Record<string, unknown>).error, "expired");
  });

  await test("revocation: the kill-switch rejects a live session", async () => {
    const code = await newPairingCode();
    const sessionFile = join(work, "session.txt");
    const proc = Bun.spawn([clientBinary], {
      env: {
        ...process.env,
        MUZZLE_URL: baseUrl,
        MUZZLE_SERVER_PUB: serverPublicKey,
        MUZZLE_PAIR_CODE: code,
        MUZZLE_MODE: "delay",
        MUZZLE_DELAY_MS: "1500",
        MUZZLE_SESSION_FILE: sessionFile,
      },
      stdout: "pipe",
      stderr: "pipe",
    });

    let sessionId = "";
    for (let i = 0; i < 100; i++) {
      if (await Bun.file(sessionFile).exists()) {
        sessionId = (await Bun.file(sessionFile).text()).trim();
        break;
      }
      if (proc.exitCode !== null) break;
      await Bun.sleep(25);
    }
    assert.ok(sessionId, "client did not write its session id");

    const revoked = await admin("/admin/revoke", { sessionId });
    assert.equal(revoked.status, 200);

    const [stdout, stderr, code_] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    const result = JSON.parse(stdout.trim().split("\n").filter(Boolean).at(-1) ?? "{}") as {
      status?: number;
      body?: Record<string, unknown>;
    };
    // A rejected request deliberately makes the demo client exit non-zero.
    assert.ok(code_ === 1, stderr);
    assert.equal(result.status, 403);
    assert.equal(result.body?.error, "revoked");
  });

  await test("budget: a session is exhausted after its per-session request budget", async () => {
    const result = await runClient({
      MUZZLE_PAIR_CODE: await newPairingCode(),
      MUZZLE_MODE: "repeat",
      MUZZLE_REPEAT: "3",
    });
    const results = result.json.results as Array<{ status: number; body: Record<string, unknown> }>;
    assert.deepEqual(
      results.map((entry) => entry.status),
      [200, 200, 429],
    );
    assert.equal(results[2]?.body.error, "budget_exhausted");
  });

  await test("scope: an action outside the allowlist is rejected", async () => {
    const result = await runClient({
      MUZZLE_PAIR_CODE: await newPairingCode(),
      MUZZLE_ACTION: "filesystem.read",
    });
    assert.equal(result.json.status, 403);
    assert.equal((result.json.body as Record<string, unknown>).error, "action_not_allowed");
  });

  await test("pairing code is single-use", async () => {
    const code = await newPairingCode();
    const client = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
      "deriveBits",
    ]);
    const clientPub = b64u(new Uint8Array(await crypto.subtle.exportKey("raw", client.publicKey)));
    const first = await fetch(`${baseUrl}/pair`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code, clientPub }),
    });
    const second = await fetch(`${baseUrl}/pair`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code, clientPub }),
    });
    assert.equal(first.status, 200);
    assert.equal(second.status, 401);
    assert.equal(((await second.json()) as { error?: string }).error, "invalid_pairing_code");
  });

  await test("pinning: a client with the wrong server public key refuses to continue", async () => {
    const wrong = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const wrongPublicKey = b64u(
      new Uint8Array(await crypto.subtle.exportKey("raw", wrong.publicKey)),
    );
    const result = await runClient({
      MUZZLE_PAIR_CODE: await newPairingCode(),
      MUZZLE_SERVER_PUB: wrongPublicKey,
    });
    assert.notEqual(result.code, 0);
    assert.equal(result.json.error, "bad_server_signature");
  });
} finally {
  server.kill();
  await server.exited;
  await rm(work, { recursive: true, force: true });
}

console.log(`\n${passed}/${passed + failed} checks passed`);
if (failed > 0) process.exit(1);
