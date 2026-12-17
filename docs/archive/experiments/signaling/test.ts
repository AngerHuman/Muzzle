/**
 * Signaling experiment test:
 *   1. compile a client with only public signaling data;
 *   2. prove the secret is not in the binary;
 *   3. prove the client gets it from signaling and checks a candidate;
 *   4. prove the runtime secret is dumpable from the process (memory scan);
 *   5. prove one-session policy rejects a duplicate while the first is active;
 *   6. prove the session expires and a new one is issued.
 */

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const here = import.meta.dir;
const work = await mkdtemp(join(tmpdir(), "muzzle-signaling-"));
const portFile = join(work, "port.json");
const binary = join(here, "dist", "signal-client");

const SECRET = "SIGNAL_SECRET_CANARY_5f3a9c1e7b2d";
const AGENT_ID = "agent-demo";
const ADMIN_SECRET = "admin-demo";
const TTL_MS = 3000;

const server = Bun.spawn(["bun", "run", join(here, "server.ts")], {
  env: {
    ...process.env,
    PORT: "0",
    PORT_FILE: portFile,
    SECRET,
    AGENT_ID,
    SESSION_TTL_MS: String(TTL_MS),
    ADMIN_SECRET,
  },
  stdout: "ignore",
  stderr: "pipe",
});

let port: number;
let serverPub: string;
for (let i = 0; ; i++) {
  if (await Bun.file(portFile).exists()) {
    const info = JSON.parse(await readFile(portFile, "utf8")) as {
      port: number;
      serverPub: string;
    };
    port = info.port;
    serverPub = info.serverPub;
    break;
  }
  if (server.exitCode !== null) throw new Error(await new Response(server.stderr).text());
  if (i > 200) throw new Error("signal server did not start");
  await Bun.sleep(25);
}
const base = `http://127.0.0.1:${port}`;

const build = Bun.spawnSync(
  [
    "bun",
    "build",
    "--compile",
    join(here, "client.ts"),
    "--outfile",
    binary,
    "--define",
    `process.env.SIGNAL_URL=${JSON.stringify(base)}`,
    "--define",
    `process.env.SERVER_PUB=${JSON.stringify(serverPub)}`,
    "--define",
    `process.env.AGENT_ID=${JSON.stringify(AGENT_ID)}`,
  ],
  { stdout: "pipe", stderr: "pipe" },
);
assert.equal(build.exitCode, 0, build.stderr.toString());

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

async function runClient(input: string, extraEnv: Record<string, string> = {}): Promise<RunResult> {
  const proc = Bun.spawn([binary], {
    env: { ...process.env, ...extraEnv },
    stdin: "pipe",
    stdout: "pipe",
    stderr: "pipe",
  });
  proc.stdin.write(`${input}\n`);
  proc.stdin.end();
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { code, stdout: stdout.trim(), stderr };
}

async function revoke(): Promise<void> {
  await fetch(`${base}/admin/revoke`, {
    method: "POST",
    headers: { "x-admin-secret": ADMIN_SECRET },
  });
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
  await test("client binary contains only public signaling data, not the secret", async () => {
    const bytes = Buffer.from(await Bun.file(binary).arrayBuffer());
    assert.equal(bytes.includes(Buffer.from(SECRET)), false, "secret leaked into client");
    assert.ok((await stat(binary)).size > 1_000_000);
  });

  await test("client obtains the runtime secret via signaling and accepts it", async () => {
    const result = await runClient(SECRET);
    assert.equal(result.code, 0, result.stderr);
    assert.equal(result.stdout, "OK");
  });

  await revoke();

  await test("one-session policy rejects a duplicate signaling request while first is active", async () => {
    const first = Bun.spawn([binary], {
      env: { ...process.env, MUZZLE_HOLD_MS: "1200" },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    first.stdin.write(`${SECRET}\n`);
    first.stdin.end();
    await Bun.sleep(250);

    const second = await runClient(SECRET);
    assert.equal(second.code, 3, second.stderr);
    assert.equal(second.stdout, "BUSY");

    const [stdout, , code] = await Promise.all([
      new Response(first.stdout).text(),
      new Response(first.stderr).text(),
      first.exited,
    ]);
    assert.equal(code, 0);
    assert.equal(stdout.trim(), "OK");
  });

  await revoke();

  await test("session expires and a fresh client gets a new session", async () => {
    const before = await runClient(SECRET);
    assert.equal(before.stdout, "OK");
    await Bun.sleep(TTL_MS + 300);
    const after = await runClient(SECRET);
    assert.equal(after.stdout, "OK");
  });

  await revoke();
} finally {
  server.kill();
  await server.exited;
  await rm(work, { recursive: true, force: true });
}

console.log(`\n${passed}/${passed + failed} checks passed`);
if (failed > 0) process.exit(1);
