#!/usr/bin/env bun
/**
 * POC verify driver: Camoucat browser-worker in the Hub compose (ticket
 * bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm).
 *
 * Brings the compose stack up (Hub + browser-worker + connector + target),
 * drives the real agent->Hub ops contour (exclave mTLS TCP wire protocol,
 * same path the exclave client uses) through a full browser login flow, runs
 * the security checks, and tears everything down. Run from the repo root:
 *
 *   bun poc/verify.ts
 *
 * Env overrides:
 *   MUZZLE_WEB_PASSWORD   Hub web password (default poc-web-password)
 *   POC_WORKER_TOKEN      Hub<->worker shared secret (default poc-worker-token)
 *   CAMOUCAT_ENTRY         camoucat ESM entry for the host-side fpgen fetch
 *                         (default browser-worker/node_modules/camoucat/index.js)
 *   CAMOUCAT_CACHE_DIR     host browser cache mounted into the worker
 *                         (default ~/.cache/camoucat)
 *   KEEP_STATE=1           keep ./poc/state after the run (default: removed)
 *
 * The script never touches the host Camoucat cache (mounted read-only into
 * the worker) and removes ./poc/state unless KEEP_STATE=1.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
// Relative source imports: poc/ is not a workspace member, so @muzzle/*
// package specifiers do not resolve from here (same pattern as poc/connector).
import { TLS_SIGALGS_WITH_MLDSA } from "../packages/protocol/src/x509";
import {
  decodeFrame,
  encodeWireMessage,
  isWireError,
  MESSAGE_TYPE,
  WireFrameReader,
  type WireMessage,
} from "../packages/wire/src/index";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "..");
const stateDir = path.join(here, "state");
const certsDir = path.join(stateDir, "certs");
const leaseDir = path.join(stateDir, "leases");
const composeFile = path.join(here, "docker-compose.yml");

const WEB_PASSWORD = process.env.MUZZLE_WEB_PASSWORD ?? "poc-web-password";
const WORKER_TOKEN = process.env.POC_WORKER_TOKEN ?? "poc-worker-token";
const TARGET_PASSWORD = "s3cret-poc-password";
const TARGET_URL = "https://login.poc.test/";
const DISALLOWED_URL = "https://disallowed.example/";
const CAMOUCAT_ENTRY =
  process.env.CAMOUCAT_ENTRY ??
  path.join(repoRoot, "browser-worker/node_modules/camoucat/index.js");

const results: Array<{ name: string; ok: boolean; detail: string }> = [];
function check(name: string, ok: boolean, detail: string): void {
  results.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` :: ${detail.slice(0, 200)}` : ""}`);
}

function compose(...args: string[]): string {
  return execFileSync("docker", ["compose", "-f", composeFile, "--profile", "browser", ...args], {
    cwd: repoRoot,
    encoding: "utf8",
    stdio: ["pipe", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
}

function composeExec(service: string, ...cmd: string[]): string {
  return compose("exec", "-T", service, ...cmd);
}

function sh(cmd: string, cwd = repoRoot): string {
  return execFileSync("sh", ["-c", cmd], { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function waitFor(
  fn: () => Promise<boolean>,
  timeoutMs: number,
  label: string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await fn().catch(() => false)) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await sleep(300);
  }
}

// ---------------------------------------------------------------------------
// State prep
// ---------------------------------------------------------------------------

function prepState(): void {
  fs.rmSync(stateDir, { recursive: true, force: true });
  fs.mkdirSync(certsDir, { recursive: true });
  fs.mkdirSync(leaseDir, { recursive: true });
  sh(`bash poc/certs/gen-certs.sh ${JSON.stringify(certsDir)}`);
  check(
    "state: certs generated (CA, gateway, target)",
    fs.existsSync(path.join(certsDir, "ca.crt")),
    certsDir,
  );
}

/**
 * The worker has no internet route, so the fpgen model must be pre-provisioned.
 * Fetch it on the host (which has network + the browser cache) straight into
 * ./poc/state/fpgen via a throwaway headless launch.
 */
async function prepFpgenModel(): Promise<void> {
  const fpgenDir = path.join(stateDir, "fpgen");
  if (fs.existsSync(fpgenDir) && fs.readdirSync(fpgenDir).length > 0) return;
  fs.mkdirSync(fpgenDir, { recursive: true });
  if (!fs.existsSync(CAMOUCAT_ENTRY)) {
    throw new Error(
      `camoucat entry not found at ${CAMOUCAT_ENTRY}; run "bun install --cwd browser-worker" first ` +
        `or set CAMOUCAT_ENTRY`,
    );
  }
  const script = `
    const { Camoucat } = await import(${JSON.stringify(CAMOUCAT_ENTRY)});
    const browser = await Camoucat({ headless: true, geoip: false, i_know_what_im_doing: true });
    await browser.close();
    console.log("fpgen model ready");
  `;
  execFileSync(process.execPath, ["-e", script], {
    cwd: repoRoot,
    encoding: "utf8",
    env: { ...process.env, CAMOUCAT_FPGEN_DATA: fpgenDir },
    stdio: ["pipe", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
  });
  check(
    "state: fpgen model pre-provisioned into ./poc/state/fpgen",
    fs.readdirSync(fpgenDir).length > 0,
    fs.readdirSync(fpgenDir).join(","),
  );
}

// ---------------------------------------------------------------------------
// Hub API + exclave wire client
// ---------------------------------------------------------------------------

const HUB_PORT = Number(process.env.POC_HUB_PORT ?? 18081);
const HUB_TCP_PORT = Number(process.env.POC_HUB_TCP_PORT ?? 18443);
const HUB = `http://127.0.0.1:${HUB_PORT}`;
let token = "";

async function hubApi(p: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (token) headers.set("authorization", `Bearer ${token}`);
  if (init.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  return fetch(`${HUB}${p}`, { ...init, headers });
}

interface ExclaveCredentials {
  exclaveId: string;
  clientCert: string;
  clientKey: string;
  serverCert: string;
  tcpPort: number;
}

async function mintExclave(): Promise<ExclaveCredentials> {
  const build = await hubApi("/api/exclaves/build", {
    method: "POST",
    body: JSON.stringify({
      name: "poc-verify-driver",
      baseUrl: HUB,
      port: HUB_PORT,
      target: "bun-linux-x64",
    }),
  });
  if (build.status !== 201)
    throw new Error(`exclave build failed: ${build.status} ${await build.text()}`);
  const body = (await build.json()) as { exclave: { id: string } };
  const download = await hubApi(`/api/exclaves/${body.exclave.id}/download`);
  if (download.status !== 200) throw new Error(`exclave download failed: ${download.status}`);
  const artifact = (await download.json()) as {
    runtime: { clientCert: string; clientKey: string; serverCert: string; exclaveTcpPort: number };
  };
  return {
    exclaveId: body.exclave.id,
    clientCert: artifact.runtime.clientCert,
    clientKey: artifact.runtime.clientKey,
    serverCert: artifact.runtime.serverCert,
    tcpPort: HUB_TCP_PORT,
  };
}

/** Connector client cert (CN = exclave id) into the shared state dir. */
function genConnectorCert(exclaveId: string): void {
  sh(
    `cd ${JSON.stringify(certsDir)} && ` +
      `openssl req -newkey rsa:2048 -keyout connector-${exclaveId}.key -out connector-${exclaveId}.csr -nodes -subj "/CN=${exclaveId}" 2>/dev/null && ` +
      `openssl x509 -req -in connector-${exclaveId}.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out connector-${exclaveId}.crt -days 2 2>/dev/null`,
  );
}

async function createLoginSecret(): Promise<void> {
  const res = await hubApi("/api/secrets", {
    method: "POST",
    body: JSON.stringify({
      key: "poc-login",
      type: "login",
      data: { type: "login", username: "alice", password: TARGET_PASSWORD },
    }),
  });
  if (res.status !== 201)
    throw new Error(`secret create failed: ${res.status} ${await res.text()}`);
}

interface WireConn {
  send(message: WireMessage): void;
  waitFor<T>(predicate: (m: unknown) => boolean, timeoutMs?: number): Promise<T>;
  close(): void;
  closed: Promise<unknown>;
}

/** The exclave mTLS TCP wire client (same handshake the test harness uses). */
async function connectExclave(creds: ExclaveCredentials): Promise<WireConn> {
  const messages: WireMessage[] = [];
  const reader = new WireFrameReader();
  let closedResolve!: (v: unknown) => void;
  const closed = new Promise((r) => (closedResolve = r));
  let handshakeSettled = false;
  let settleHandshake!: () => void;
  const handshakeDone = new Promise<void>((r) => (settleHandshake = r));
  const settleOnce = () => {
    if (handshakeSettled) return;
    handshakeSettled = true;
    settleHandshake();
  };

  const version = fs.readFileSync(path.join(repoRoot, "version.txt"), "utf8").trim();

  const socket = await Bun.connect({
    hostname: "127.0.0.1",
    port: creds.tcpPort,
    tls: {
      cert: creds.clientCert,
      key: creds.clientKey,
      ca: creds.serverCert,
      serverName: "127.0.0.1",
      rejectUnauthorized: true,
      sigalgs: TLS_SIGALGS_WITH_MLDSA,
    },
    socket: {
      open() {},
      handshake() {
        settleOnce();
      },
      data(s, chunk) {
        let frames: ReturnType<WireFrameReader["push"]>;
        try {
          frames = reader.push(chunk);
        } catch (error) {
          if (isWireError(error)) {
            closedResolve({ code: 1009, reason: "frame_too_large" });
            return;
          }
          throw error;
        }
        for (const frame of frames) {
          const message = decodeFrame(frame);
          if (message.type === MESSAGE_TYPE.BYE) {
            closedResolve(message);
            continue;
          }
          messages.push(message);
          if (message.type === MESSAGE_TYPE.DRAIN) {
            s.write(encodeWireMessage({ type: MESSAGE_TYPE.DRAIN_ACK, inFlight: 0 }));
          }
          if (message.type === MESSAGE_TYPE.EVENT) {
            s.write(encodeWireMessage({ type: MESSAGE_TYPE.EVENT_ACK, eventId: message.eventId }));
          }
        }
      },
      close() {
        settleOnce();
        closedResolve({ code: 1006, reason: "closed" });
      },
      error(_s, error) {
        settleOnce();
        closedResolve({ error: error.message });
      },
    },
  });
  if (!handshakeSettled) await handshakeDone;

  const conn: WireConn = {
    send: (message) => socket.write(encodeWireMessage(message)),
    async waitFor<T>(predicate: (m: unknown) => boolean, timeoutMs = 10_000): Promise<T> {
      const deadline = Date.now() + timeoutMs;
      for (;;) {
        const found = messages.find(predicate);
        if (found !== undefined) return found as T;
        if (Date.now() > deadline) {
          throw new Error(
            `timed out waiting for wire message; got ${JSON.stringify(messages).slice(0, 400)}`,
          );
        }
        await sleep(10);
      }
    },
    close: () => socket.end(),
    closed,
  };

  conn.send({
    type: MESSAGE_TYPE.HELLO,
    tenant: "poc",
    agentId: "poc-verify-driver",
    instanceId: crypto.randomUUID(),
    bootId: crypto.randomUUID(),
    nonce: crypto.randomUUID(),
    resume: null,
    capabilities: [],
    clientTime: new Date().toISOString(),
  } as WireMessage);
  const welcome = await conn.waitFor<{ capabilities: string[]; sessionId: string }>(
    (m) => (m as { type?: number }).type === MESSAGE_TYPE.WELCOME,
  );
  conn.send({
    type: MESSAGE_TYPE.ATTEST,
    pins: [],
    posture: {},
    binaryVersion: version,
  } as WireMessage);
  await conn.waitFor((m) => (m as { type?: number }).type === MESSAGE_TYPE.READY);
  check(
    "wire: exclave mTLS handshake (HELLO/WELCOME/ATTEST/READY)",
    true,
    `capabilities: ${welcome.capabilities.filter((c) => c.startsWith("browser.")).join(",")}`,
  );
  check(
    "wire: browser.* capabilities advertised",
    welcome.capabilities.includes("browser.open") &&
      welcome.capabilities.includes("browser.fill_secret"),
    welcome.capabilities.join(","),
  );
  return conn;
}

let opIdCounter = 1;
interface OpReply {
  ok: boolean;
  result?: Record<string, unknown>;
  code?: string;
  message?: string;
  raw: string;
}

async function callOp(
  conn: WireConn,
  method: string,
  params: Record<string, unknown> = {},
): Promise<OpReply> {
  const opId = opIdCounter++;
  conn.send({
    type: MESSAGE_TYPE.OP,
    opId,
    method,
    params,
    deadlineMs: 60_000,
  } as WireMessage);
  const frame = await conn.waitFor<Record<string, unknown>>(
    (m) =>
      ((m as { type?: number }).type === MESSAGE_TYPE.RESULT ||
        (m as { type?: number }).type === MESSAGE_TYPE.ERROR) &&
      (m as { opId?: number }).opId === opId,
    60_000,
  );
  const raw = JSON.stringify(frame);
  if (frame.type === MESSAGE_TYPE.RESULT) {
    return { ok: true, result: frame.result as Record<string, unknown>, raw };
  }
  return {
    ok: false,
    code: frame.code as string,
    message: frame.message as string,
    raw,
  };
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

const allOpResponses: string[] = [];

async function main(): Promise<void> {
  let conn: WireConn | null = null;
  let stackUp = false;
  try {
    console.log("== prep ==");
    prepState();
    await prepFpgenModel();

    console.log("== compose up ==");
    compose("up", "-d", "--build");
    stackUp = true;
    await waitFor(async () => (await fetch(`${HUB}/api/health`)).ok, 180_000, "hub health");
    check(`compose: hub healthy on :${HUB_PORT}`, true, "");

    // The worker boots slower than the Hub (bun + camoucat import): wait for
    // its control API before the first browser.open, and prove the Hub can
    // reach it over hub_net (the exact path the Hub uses).
    await waitFor(
      async () => {
        const out = composeExec(
          "browser-worker",
          "bun",
          "-e",
          `fetch("http://127.0.0.1:9300/health", { headers: { authorization: "Bearer ${WORKER_TOKEN}" } }).then(r => console.log(r.status)).catch(() => console.log("down"))`,
        );
        return out.trim() === "200";
      },
      120_000,
      "worker control API",
    );
    check("compose: worker control API healthy", true, "");
    const hubToWorker = composeExec(
      "muzzle",
      "bun",
      "-e",
      `fetch("http://browser-worker:9300/health", { headers: { authorization: "Bearer ${WORKER_TOKEN}" } }).then(r => console.log(r.status)).catch(e => console.log("ERR " + e.message))`,
    );
    check(
      "control: Hub reaches the worker over hub_net",
      hubToWorker.trim() === "200",
      hubToWorker.trim(),
    );

    const login = await fetch(`${HUB}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ password: WEB_PASSWORD }),
    });
    if (login.status !== 200) throw new Error(`hub login failed: ${login.status}`);
    token = ((await login.json()) as { token: string }).token;

    const creds = await mintExclave();
    genConnectorCert(creds.exclaveId);
    await createLoginSecret();
    check(
      "hub: mock exclave minted, connector cert generated, login secret created",
      true,
      creds.exclaveId,
    );

    conn = await connectExclave(creds);

    console.log("== browser flow ==");
    const open = await callOp(conn, "browser.open", {});
    allOpResponses.push(open.raw);
    check("op: browser.open", open.ok, open.raw);
    if (!open.ok) {
      console.log("---- hub logs (tail) ----");
      console.log(compose("logs", "--no-color", "--tail", "30", "muzzle"));
      console.log("---- worker logs (tail) ----");
      console.log(compose("logs", "--no-color", "--tail", "30", "browser-worker"));
      throw new Error("browser.open failed");
    }
    const sessionId = open.result?.sessionId as string;

    const leaseFile = path.join(leaseDir, `${creds.exclaveId}.json`);
    await waitFor(() => Promise.resolve(fs.existsSync(leaseFile)), 10_000, "lease file");
    const lease = JSON.parse(fs.readFileSync(leaseFile, "utf8")) as {
      sessions: Array<{ sessionId: string; token: string; allowedPorts: number[] }>;
    };
    check(
      "egress: connector lease file written (session token, ports [443])",
      lease.sessions.some((s) => s.sessionId === sessionId) &&
        lease.sessions.every((s) => JSON.stringify(s.allowedPorts) === "[443]"),
      leaseFile,
    );

    await waitFor(
      async () => compose("logs", "--no-color", "connector").includes("channel UP"),
      30_000,
      "connector channel",
    );
    check("egress: connector mTLS channel up", true, "");

    const channelUpCount = () =>
      (compose("logs", "--no-color", "connector").match(/channel UP/g) ?? []).length;

    const nav = await callOp(conn, "browser.navigate", { sessionId, url: TARGET_URL });
    allOpResponses.push(nav.raw);
    check("op: browser.navigate to https://login.poc.test/", nav.ok, nav.raw);

    const snap1 = await callOp(conn, "browser.snapshot", { sessionId });
    allOpResponses.push(snap1.raw);
    const snapshot1 = String(snap1.result?.snapshot ?? "");
    check(
      "op: browser.snapshot returns aria snapshot with refs",
      snap1.ok && /\[ref=e\d+\]/.test(snapshot1),
      snapshot1.slice(0, 120),
    );

    const fill = await callOp(conn, "browser.fill_secret", { sessionId, secretKey: "poc-login" });
    allOpResponses.push(fill.raw);
    check(
      "op: browser.fill_secret fills username+password generically",
      fill.ok && JSON.stringify(fill.result?.filled).includes("password"),
      fill.raw,
    );

    const submitRef = /button[^\n]*\[ref=(e\d+)\]/.exec(snapshot1)?.[1];
    check("flow: submit button ref found in snapshot", submitRef !== undefined, String(submitRef));
    if (submitRef) {
      const click = await callOp(conn, "browser.act", {
        sessionId,
        action: "click",
        ref: submitRef,
      });
      allOpResponses.push(click.raw);
      check("op: browser.act click submit", click.ok, click.raw);
      await sleep(1500);
    }

    const snap2 = await callOp(conn, "browser.snapshot", { sessionId });
    allOpResponses.push(snap2.raw);
    const snapshot2 = String(snap2.result?.snapshot ?? "");
    check(
      "flow: protected page visible in the same context after login",
      snapshot2.includes("Logged in as alice"),
      snapshot2.slice(0, 160),
    );

    // --- allowlist enforcement ---
    const navEvil = await callOp(conn, "browser.navigate", { sessionId, url: DISALLOWED_URL });
    allOpResponses.push(navEvil.raw);
    check(
      "policy: direct navigation to a disallowed host refused (Hub-side)",
      !navEvil.ok && navEvil.code === "not_allowed",
      navEvil.raw,
    );

    const navRedirect = await callOp(conn, "browser.navigate", {
      sessionId,
      url: "https://login.poc.test/redirect",
    });
    allOpResponses.push(navRedirect.raw);
    check(
      "policy: redirect to a disallowed host blocked at the proxy",
      !navRedirect.ok,
      navRedirect.raw,
    );

    // --- no secret/cookie material in any op response ---
    const joined = allOpResponses.join("\n");
    check("leak: no password in any op response", !joined.includes(TARGET_PASSWORD), "");
    check(
      "leak: no session cookie value in any op response or snapshot",
      !/session=[0-9a-f]{16,}/.test(joined),
      "",
    );

    // --- target sees the connector IP ---
    const targetLogs = compose("logs", "--no-color", "target");
    check(
      "egress: target sees the connector IP (172.30.0.11), never worker/Hub",
      targetLogs.includes('"peer":"172.30.0.11:') &&
        !targetLogs.includes('"peer":"172.28.') &&
        !targetLogs.includes('"peer":"172.27.'),
      [...new Set([...targetLogs.matchAll(/"peer":"([\d.]+):/g)].map((m) => m[1]))].join(","),
    );

    const connectorLogs = compose("logs", "--no-color", "connector");
    check(
      "egress: connector-side streams are TLS ciphertext (first bytes 1603…)",
      /first-bytes-hex=1603/.test(connectorLogs),
      [...connectorLogs.matchAll(/first-bytes-hex=([0-9a-f]{8})/g)].map((m) => m[1]).join(","),
    );

    // --- worker network isolation ---
    const routes = composeExec("browser-worker", "cat", "/proc/net/route");
    check(
      "isolation: worker has no default route (internal hub_net only)",
      !routes.split("\n").some((line) => line.trim().split(/\s+/)[1] === "00000000"),
      routes.split("\n").slice(1, 3).join(" | "),
    );

    const directTarget = composeExec(
      "browser-worker",
      "bun",
      "-e",
      'fetch("https://172.30.0.12/", { tls: { rejectUnauthorized: false } }).then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED " + e.message))',
    );
    check(
      "isolation: worker cannot reach the target directly",
      directTarget.includes("BLOCKED"),
      directTarget.trim(),
    );

    const directInternet = composeExec(
      "browser-worker",
      "bun",
      "-e",
      'fetch("https://example.com/").then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED " + e.message))',
    );
    check(
      "isolation: worker cannot reach the internet directly",
      directInternet.includes("BLOCKED"),
      directInternet.trim(),
    );

    const iptablesOut = composeExec(
      "browser-worker",
      "sh",
      "-c",
      "iptables -L OUTPUT -n; ip6tables -L OUTPUT -n",
    );
    check(
      "isolation: UDP egress REJECTed (iptables + ip6tables)",
      (iptablesOut.match(/REJECT.*udp/g) ?? []).length >= 2,
      iptablesOut
        .split("\n")
        .filter((l) => l.includes("udp"))
        .join(" | "),
    );

    // --- control channel auth ---
    const noAuth = composeExec(
      "browser-worker",
      "bun",
      "-e",
      'fetch("http://127.0.0.1:9300/health").then(r => console.log(r.status))',
    );
    check(
      "control: worker API rejects unauthenticated requests (401)",
      noAuth.trim() === "401",
      noAuth.trim(),
    );
    const withAuth = composeExec(
      "browser-worker",
      "bun",
      "-e",
      `fetch("http://127.0.0.1:9300/health", { headers: { authorization: "Bearer ${WORKER_TOKEN}" } }).then(r => console.log(r.status))`,
    );
    check(
      "control: worker API accepts the shared secret (200)",
      withAuth.trim() === "200",
      withAuth.trim(),
    );

    // --- temp profile present during the session ---
    const profilesDuring = composeExec(
      "browser-worker",
      "sh",
      "-c",
      "ls /tmp | grep -c playwright || true",
    );
    check(
      "lifecycle: temp browser profile exists during the session",
      Number(profilesDuring.trim()) > 0,
      profilesDuring.trim(),
    );

    // --- close destroys everything ---
    const close = await callOp(conn, "browser.close", { sessionId });
    allOpResponses.push(close.raw);
    check("op: browser.close", close.ok, close.raw);
    await sleep(500);
    check("lifecycle: lease file removed after close", !fs.existsSync(leaseFile), leaseFile);
    const profilesAfter = composeExec(
      "browser-worker",
      "sh",
      "-c",
      "ls /tmp | grep -c playwright || true",
    );
    check(
      "lifecycle: temp browser profile removed after close",
      Number(profilesAfter.trim()) === 0,
      profilesAfter.trim(),
    );

    // --- a new session has no cookie ---
    const open2 = await callOp(conn, "browser.open", {});
    allOpResponses.push(open2.raw);
    const session2 = open2.result?.sessionId as string;
    const channelsBefore = channelUpCount();
    try {
      await waitFor(async () => channelUpCount() > channelsBefore, 30_000, "connector channel 2");
    } catch (e) {
      console.log("---- connector logs (tail) ----");
      console.log(compose("logs", "--no-color", "--tail", "50", "connector"));
      console.log("---- hub logs (tail) ----");
      console.log(compose("logs", "--no-color", "--tail", "30", "muzzle"));
      console.log("---- lease dir ----");
      console.log(
        sh(
          `ls -la ${JSON.stringify(leaseDir)}; cat ${JSON.stringify(leaseDir)}/*.json 2>/dev/null`,
        ),
      );
      throw e;
    }
    const nav2 = await callOp(conn, "browser.navigate", {
      sessionId: session2,
      url: "https://login.poc.test/private",
    });
    allOpResponses.push(nav2.raw);
    const snap3 = await callOp(conn, "browser.snapshot", { sessionId: session2 });
    allOpResponses.push(snap3.raw);
    check(
      "lifecycle: a new context has no session cookie (private page not logged in)",
      nav2.ok && !String(snap3.result?.snapshot ?? "").includes("Logged in as alice"),
      String(snap3.result?.snapshot ?? "").slice(0, 120),
    );
    await callOp(conn, "browser.close", { sessionId: session2 });

    // --- worker crash marks sessions terminated ---
    const open3 = await callOp(conn, "browser.open", {});
    allOpResponses.push(open3.raw);
    check("op: browser.open (crash-test session)", open3.ok, open3.raw);
    if (!open3.ok) {
      console.log("---- worker logs (tail) ----");
      console.log(compose("logs", "--no-color", "--tail", "40", "browser-worker"));
      throw new Error("crash-test browser.open failed");
    }
    const session3 = open3.result?.sessionId as string;
    compose("stop", "browser-worker");
    await sleep(15_000); // health interval 5s + health probe cap 5s; allow two missed beats
    const snap4 = await callOp(conn, "browser.snapshot", { sessionId: session3 });
    allOpResponses.push(snap4.raw);
    check(
      "lifecycle: worker crash marks sessions terminated",
      !snap4.ok && snap4.code === "session_terminated",
      snap4.raw,
    );
    compose("start", "browser-worker");
    await sleep(2000);
    await callOp(conn, "browser.close", { sessionId: session3 });

    // --- log forensics ---
    const hubLogs = compose("logs", "--no-color", "muzzle");
    const workerLogs = compose("logs", "--no-color", "browser-worker");
    const allLogs = `${hubLogs}\n${workerLogs}\n${connectorLogs}\n${targetLogs}`;
    check(
      "leak: no password in hub/worker/connector/target logs",
      !allLogs.includes(TARGET_PASSWORD),
      "",
    );
    check("leak: no cookie value in logs", !/session=[0-9a-f]{16,}/.test(allLogs), "");
  } finally {
    console.log("== teardown ==");
    try {
      conn?.close();
    } catch {}
    if (stackUp) {
      try {
        compose("down", "-v", "--remove-orphans");
      } catch (e) {
        console.log(`compose down failed: ${(e as Error).message}`);
      }
    }
    if (process.env.KEEP_STATE !== "1") {
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  }

  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} checks passed`);
  if (failed.length > 0) {
    console.log(`failed: ${failed.map((f) => f.name).join("; ")}`);
    process.exit(1);
  }
}

await main();
