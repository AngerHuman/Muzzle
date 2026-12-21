/**
 * Browser-worker e2e suite (POC ticket
 * bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm).
 *
 * Brings the compose stack up (root docker-compose.yml + the test-only
 * e2e/browser/compose.override.yml overlay: Hub + browser-worker + egress
 * connector + HTTPS login target), drives the real agent->Hub ops contour
 * (exclave mTLS TCP wire protocol — the same path the exclave client uses)
 * through a full browser login flow, and asserts the security invariants.
 *
 * Run from the repo root: bun run test:e2e:browser
 *
 * Env overrides:
 *   MUZZLE_WEB_PASSWORD            Hub web password (default browser-e2e-web-password)
 *   MUZZLE_BROWSER_WORKER_TOKEN    Hub<->worker shared secret
 *   MUZZLE_HTTP_PORT/MUZZLE_TCP_PORT  published host ports (default 18081/18443)
 *   CAMOUCAT_ENTRY                 camoucat ESM entry for the host-side fpgen
 *                                  fetch (default server/browser-worker/node_modules/...)
 *   CAMOUCAT_CACHE_DIR             host browser cache mounted into the worker
 *   KEEP_STATE=1                   keep e2e/.browser-state after the run
 *
 * The suite never touches the host Camoucat cache (mounted read-only into the
 * worker) and removes e2e/.browser-state unless KEEP_STATE=1. The test Hub's
 * persistent state lives in e2e/.browser-state/data (the overlay replaces the
 * root compose's ./data mount), so runs are repeatable and never touch the
 * repo ./data. Teardown (compose down -v) runs in afterAll; no background
 * processes are left behind.
 */
import { afterAll, beforeAll, expect, test } from "bun:test";
import fs from "node:fs";
import path from "node:path";
import {
  certsDir,
  compose,
  composeExec,
  DISALLOWED_URL,
  fpgenDir,
  genConnectorCert,
  HUB,
  HUB_PORT,
  hubToWorkerHealthStatus,
  leaseDir,
  prepFpgenModel,
  prepState,
  removeState,
  sleep,
  stackDown,
  stackUp,
  TARGET_PASSWORD,
  TARGET_URL,
  WEB_PASSWORD,
  waitFor,
  workerHealthStatus,
} from "./browser/stack";
import {
  callOp,
  connectExclave,
  createLoginSecret,
  mintExclave,
  setHubToken,
  type WireConn,
} from "./browser/wire";

interface Ctx {
  conn: WireConn;
  exclaveId: string;
  capabilities: string[];
  hubToWorker: string;
  opResponses: string[];
  sessionId: string;
  snapshot1: string;
  leaseFile: string;
  session3: string;
}

const ctx = {} as Ctx;
let stackStarted = false;

beforeAll(async () => {
  console.log("== prep ==");
  prepState();
  prepFpgenModel();

  console.log("== compose up ==");
  stackUp();
  stackStarted = true;
  await waitFor(async () => (await fetch(`${HUB}/api/health`)).ok, 180_000, "hub health");
  // The worker boots slower than the Hub (bun + camoucat import): wait for
  // its control API before the first browser.open.
  await waitFor(async () => workerHealthStatus() === "200", 120_000, "worker control API");
  ctx.hubToWorker = hubToWorkerHealthStatus();

  const login = await fetch(`${HUB}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ password: WEB_PASSWORD }),
  });
  if (login.status !== 200) throw new Error(`hub login failed: ${login.status}`);
  setHubToken(((await login.json()) as { token: string }).token);

  const creds = await mintExclave();
  ctx.exclaveId = creds.exclaveId;
  genConnectorCert(creds.exclaveId);
  await createLoginSecret();

  const { conn, capabilities } = await connectExclave(creds);
  ctx.conn = conn;
  ctx.capabilities = capabilities;
  ctx.opResponses = [];
}, 900_000);

afterAll(async () => {
  console.log("== teardown ==");
  try {
    ctx.conn?.close();
  } catch {}
  if (stackStarted) {
    try {
      stackDown();
    } catch (e) {
      console.log(`compose down failed: ${(e as Error).message}`);
    }
  }
  if (process.env.KEEP_STATE !== "1") removeState();
}, 180_000);

// ---------------------------------------------------------------------------
// Bring-up evidence
// ---------------------------------------------------------------------------

test("state: certs generated (CA, gateway, target)", () => {
  for (const f of ["ca.crt", "gateway.crt", "gateway.key", "target.crt", "target.key"]) {
    expect(fs.existsSync(path.join(certsDir, f))).toBe(true);
  }
});

test("state: fpgen model pre-provisioned into e2e/.browser-state/fpgen", () => {
  expect(fs.readdirSync(fpgenDir).length).toBeGreaterThan(0);
});

test(`compose: hub healthy on :${HUB_PORT}`, async () => {
  expect((await fetch(`${HUB}/api/health`)).ok).toBe(true);
});

test("compose: worker control API healthy", () => {
  expect(workerHealthStatus()).toBe("200");
});

test("control: Hub reaches the worker over browser_net", () => {
  expect(ctx.hubToWorker).toBe("200");
});

test("hub: mock exclave minted, connector cert generated, login secret created", () => {
  expect(ctx.exclaveId.length).toBeGreaterThan(0);
  expect(fs.existsSync(path.join(certsDir, `connector-${ctx.exclaveId}.crt`))).toBe(true);
});

test("wire: exclave mTLS handshake (HELLO/WELCOME/ATTEST/READY)", () => {
  // connectExclave completed the full handshake in beforeAll; a failure there
  // would have aborted the suite.
  expect(ctx.conn).toBeDefined();
});

test("wire: browser.* capabilities advertised", () => {
  expect(ctx.capabilities).toContain("browser.open");
  expect(ctx.capabilities).toContain("browser.fill_secret");
});

// ---------------------------------------------------------------------------
// Browser flow
// ---------------------------------------------------------------------------

test("op: browser.open", async () => {
  const open = await callOp(ctx.conn, "browser.open", {});
  ctx.opResponses.push(open.raw);
  if (!open.ok) {
    console.log("---- hub logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "30", "muzzle"));
    console.log("---- worker logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "30", "browser-worker"));
  }
  expect(open.ok).toBe(true);
  ctx.sessionId = open.result?.sessionId as string;
  expect(typeof ctx.sessionId).toBe("string");
});

test("egress: connector lease file written (session token, ports [443])", async () => {
  ctx.leaseFile = path.join(leaseDir, `${ctx.exclaveId}.json`);
  await waitFor(() => Promise.resolve(fs.existsSync(ctx.leaseFile)), 10_000, "lease file");
  const lease = JSON.parse(fs.readFileSync(ctx.leaseFile, "utf8")) as {
    sessions: Array<{ sessionId: string; token: string; allowedPorts: number[] }>;
  };
  expect(lease.sessions.some((s) => s.sessionId === ctx.sessionId)).toBe(true);
  expect(lease.sessions.every((s) => JSON.stringify(s.allowedPorts) === "[443]")).toBe(true);
});

test("egress: connector mTLS channel up", async () => {
  await waitFor(
    async () => compose("logs", "--no-color", "connector").includes("channel UP"),
    30_000,
    "connector channel",
  );
  expect(compose("logs", "--no-color", "connector")).toContain("channel UP");
});

test("op: browser.navigate to https://login.poc.test/", async () => {
  const nav = await callOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: TARGET_URL,
  });
  ctx.opResponses.push(nav.raw);
  expect(nav.ok).toBe(true);
});

test("op: browser.snapshot returns aria snapshot with refs", async () => {
  const snap = await callOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  ctx.opResponses.push(snap.raw);
  ctx.snapshot1 = String(snap.result?.snapshot ?? "");
  expect(snap.ok).toBe(true);
  expect(/\[ref=e\d+\]/.test(ctx.snapshot1)).toBe(true);
});

test("op: browser.fill_secret fills username+password generically", async () => {
  const fill = await callOp(ctx.conn, "browser.fill_secret", {
    sessionId: ctx.sessionId,
    secretKey: "poc-login",
  });
  ctx.opResponses.push(fill.raw);
  expect(fill.ok).toBe(true);
  expect(JSON.stringify(fill.result?.filled)).toContain("password");
});

test("flow: submit button ref found in snapshot", () => {
  const submitRef = /button[^\n]*\[ref=(e\d+)\]/.exec(ctx.snapshot1)?.[1];
  expect(submitRef).toBeDefined();
});

test("op: browser.act click submit", async () => {
  const submitRef = /button[^\n]*\[ref=(e\d+)\]/.exec(ctx.snapshot1)?.[1];
  if (!submitRef) throw new Error("no submit ref — previous test failed");
  const click = await callOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "click",
    ref: submitRef,
  });
  ctx.opResponses.push(click.raw);
  expect(click.ok).toBe(true);
  await sleep(1500);
});

test("flow: protected page visible in the same context after login", async () => {
  const snap = await callOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  ctx.opResponses.push(snap.raw);
  const snapshot2 = String(snap.result?.snapshot ?? "");
  expect(snapshot2).toContain("Logged in as alice");
});

// ---------------------------------------------------------------------------
// Allowlist enforcement
// ---------------------------------------------------------------------------

test("policy: direct navigation to a disallowed host refused (Hub-side)", async () => {
  const nav = await callOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: DISALLOWED_URL,
  });
  ctx.opResponses.push(nav.raw);
  expect(nav.ok).toBe(false);
  expect(nav.code).toBe("not_allowed");
});

test("policy: redirect to a disallowed host blocked at the proxy", async () => {
  const nav = await callOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/redirect",
  });
  ctx.opResponses.push(nav.raw);
  expect(nav.ok).toBe(false);
});

// ---------------------------------------------------------------------------
// No secret/cookie material in any op response
// ---------------------------------------------------------------------------

test("leak: no password in any op response", () => {
  expect(ctx.opResponses.join("\n")).not.toContain(TARGET_PASSWORD);
});

test("leak: no session cookie value in any op response or snapshot", () => {
  expect(/session=[0-9a-f]{16,}/.test(ctx.opResponses.join("\n"))).toBe(false);
});

// ---------------------------------------------------------------------------
// Egress path proof
// ---------------------------------------------------------------------------

test("egress: target sees only the connector IP (172.30.0.11), never worker/Hub", () => {
  const targetLogs = compose("logs", "--no-color", "target");
  const peers = [...new Set([...targetLogs.matchAll(/"peer":"([\d.]+):/g)].map((m) => m[1]))];
  expect(peers).toEqual(["172.30.0.11"]);
});

test("egress: connector-side streams are TLS ciphertext (first bytes 1603…)", () => {
  const connectorLogs = compose("logs", "--no-color", "connector");
  expect(/first-bytes-hex=1603/.test(connectorLogs)).toBe(true);
});

// ---------------------------------------------------------------------------
// Worker network isolation
// ---------------------------------------------------------------------------

test("isolation: worker has no default route (internal browser_net only)", () => {
  const routes = composeExec("browser-worker", "cat", "/proc/net/route");
  const hasDefault = routes.split("\n").some((line) => line.trim().split(/\s+/)[1] === "00000000");
  expect(hasDefault).toBe(false);
});

test("isolation: worker cannot reach the target directly", () => {
  const out = composeExec(
    "browser-worker",
    "bun",
    "-e",
    'fetch("https://172.30.0.12/", { tls: { rejectUnauthorized: false } }).then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED " + e.message))',
  );
  expect(out).toContain("BLOCKED");
});

test("isolation: worker cannot reach the internet directly", () => {
  const out = composeExec(
    "browser-worker",
    "bun",
    "-e",
    'fetch("https://example.com/").then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED " + e.message))',
  );
  expect(out).toContain("BLOCKED");
});

test("isolation: UDP egress REJECTed (iptables + ip6tables)", () => {
  const out = composeExec(
    "browser-worker",
    "sh",
    "-c",
    "iptables -L OUTPUT -n; ip6tables -L OUTPUT -n",
  );
  expect((out.match(/REJECT.*udp/g) ?? []).length).toBeGreaterThanOrEqual(2);
});

// ---------------------------------------------------------------------------
// Control channel auth
// ---------------------------------------------------------------------------

test("control: worker API rejects unauthenticated requests (401)", () => {
  const out = composeExec(
    "browser-worker",
    "bun",
    "-e",
    'fetch("http://127.0.0.1:9300/health").then(r => console.log(r.status))',
  );
  expect(out.trim()).toBe("401");
});

test("control: worker API accepts the shared secret (200)", () => {
  expect(workerHealthStatus()).toBe("200");
});

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

test("lifecycle: temp browser profile exists during the session", () => {
  const out = composeExec("browser-worker", "sh", "-c", "ls /tmp | grep -c playwright || true");
  expect(Number(out.trim())).toBeGreaterThan(0);
});

test("op: browser.close", async () => {
  const close = await callOp(ctx.conn, "browser.close", { sessionId: ctx.sessionId });
  ctx.opResponses.push(close.raw);
  expect(close.ok).toBe(true);
  await sleep(500);
});

test("lifecycle: lease file removed after close", () => {
  expect(fs.existsSync(ctx.leaseFile)).toBe(false);
});

test("lifecycle: temp browser profile removed after close", () => {
  const out = composeExec("browser-worker", "sh", "-c", "ls /tmp | grep -c playwright || true");
  expect(Number(out.trim())).toBe(0);
});

test("lifecycle: a new context has no session cookie (private page not logged in)", async () => {
  const open2 = await callOp(ctx.conn, "browser.open", {});
  ctx.opResponses.push(open2.raw);
  expect(open2.ok).toBe(true);
  const session2 = open2.result?.sessionId as string;

  // Wait for THIS session's channel specifically. A count-based wait ("more
  // channel UP lines than before") races with the connector's 300ms lease
  // poll: the UP line can land before the baseline count is taken, and the
  // wait then blocks forever on a channel that already exists.
  try {
    await waitFor(
      async () =>
        compose("logs", "--no-color", "connector").includes(`session=${session2}] channel UP`),
      30_000,
      "connector channel 2",
    );
  } catch (e) {
    console.log("---- connector logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "50", "connector"));
    console.log("---- hub logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "30", "muzzle"));
    throw e;
  }

  const nav2 = await callOp(ctx.conn, "browser.navigate", {
    sessionId: session2,
    url: "https://login.poc.test/private",
  });
  ctx.opResponses.push(nav2.raw);
  const snap3 = await callOp(ctx.conn, "browser.snapshot", { sessionId: session2 });
  ctx.opResponses.push(snap3.raw);
  expect(nav2.ok).toBe(true);
  expect(String(snap3.result?.snapshot ?? "")).not.toContain("Logged in as alice");

  await callOp(ctx.conn, "browser.close", { sessionId: session2 });
});

test("op: browser.open (crash-test session)", async () => {
  const open3 = await callOp(ctx.conn, "browser.open", {});
  ctx.opResponses.push(open3.raw);
  if (!open3.ok) {
    console.log("---- worker logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "40", "browser-worker"));
  }
  expect(open3.ok).toBe(true);
  ctx.session3 = open3.result?.sessionId as string;
  expect(typeof ctx.session3).toBe("string");
});

test("lifecycle: worker crash marks sessions terminated", async () => {
  compose("stop", "browser-worker");
  await sleep(15_000); // health interval 5s + health probe cap 5s; allow two missed beats
  const snap4 = await callOp(ctx.conn, "browser.snapshot", { sessionId: ctx.session3 });
  ctx.opResponses.push(snap4.raw);
  expect(snap4.ok).toBe(false);
  expect(snap4.code).toBe("session_terminated");

  compose("start", "browser-worker");
  await sleep(2000);
  await callOp(ctx.conn, "browser.close", { sessionId: ctx.session3 });
});

// ---------------------------------------------------------------------------
// Log forensics
// ---------------------------------------------------------------------------

test("leak: no password in hub/worker/connector/target logs", () => {
  const allLogs = ["muzzle", "browser-worker", "connector", "target"]
    .map((s) => compose("logs", "--no-color", s))
    .join("\n");
  expect(allLogs).not.toContain(TARGET_PASSWORD);
});

test("leak: no cookie value in logs", () => {
  const allLogs = ["muzzle", "browser-worker", "connector", "target"]
    .map((s) => compose("logs", "--no-color", s))
    .join("\n");
  expect(/session=[0-9a-f]{16,}/.test(allLogs)).toBe(false);
});
