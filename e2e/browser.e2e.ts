/**
 * Browser e2e suite (POC ticket
 * bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpcdqfbcyy6mikb6hm5usqbpm).
 *
 * Brings the compose stack up (root docker-compose.yml + the test-only
 * e2e/browser/compose.override.yml overlay: Hub + navigator + exclave egress
 * agent + HTTPS login target), drives the real agent->Hub ops contour
 * (exclave mTLS TCP wire protocol — the same path the exclave client uses)
 * through a full browser login flow over the PER-STREAM TLS egress path:
 *
 *   Camoucat (navigator) --CONNECT--> navigator loopback proxy
 *     --OPEN over the READY pool--> navigator egress ingress :9444
 *     <--outbound TLS (SPKI-pinned)--> exclave agent (real EgressManager)
 *     --policy dialer--> target :443   (target sees ONLY the exclave IP)
 *
 * The host-side driver receives the grant inside the internal browser.open
 * op result and hands it to the exclave agent container via the shared state
 * dir (production: the grant travels the ops wire straight into the client's
 * TcpApi, which waits for the first READY before answering — unit-tested in
 * clients/basic/src/api).
 *
 * Run from the repo root: bun run test:e2e:browser
 *
 * Env overrides:
 *   MUZZLE_WEB_PASSWORD            Hub web password (default browser-e2e-web-password)
 *   MUZZLE_NAVIGATOR_TOKEN         Hub<->navigator shared secret
 *   MUZZLE_HTTP_PORT/MUZZLE_TCP_PORT  published host ports (default 18081/18443)
 *   CAMOUCAT_ENTRY                 camoucat ESM entry for the host-side fpgen
 *                                  fetch (default navigator/node_modules/...)
 *   CAMOUCAT_CACHE_DIR             host browser cache mounted into the navigator
 *   KEEP_STATE=1                   keep e2e/.browser-state after the run
 *
 * The suite never touches the host Camoucat cache (mounted read-only into the
 * navigator) and removes e2e/.browser-state unless KEEP_STATE=1. The test Hub's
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
  EXCLAVE_TARGET_IP,
  fpgenDir,
  HUB,
  HUB_PORT,
  hubToNavigatorHealthStatus,
  ingressSpkiPins,
  navigatorHealthStatus,
  navigatorProxyPort,
  prepFpgenModel,
  prepState,
  readyMarkerExists,
  removeGrant,
  removeState,
  sleep,
  stackDown,
  stackUp,
  TARGET_PASSWORD,
  TARGET_URL,
  WEB_PASSWORD,
  waitFor,
  waitForTunnelDown,
  waitForTunnelReady,
  writeGrant,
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
  hubToNavigator: string;
  opResponses: string[];
  sessionId: string;
  grantToken: string;
  snapshot1: string;
  session3: string;
}

const ctx = {} as Ctx;
let stackStarted = false;

/** browser.open + grant handoff + wait for the exclave agent's READY marker. */
async function openSession(): Promise<{ sessionId: string; grantToken: string }> {
  const open = await callOp(ctx.conn, "browser.open", {});
  ctx.opResponses.push(open.raw);
  if (!open.ok) {
    console.log("---- hub logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "30", "muzzle"));
    console.log("---- navigator logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "30", "navigator"));
    console.log("---- exclave agent logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "30", "exclave"));
  }
  expect(open.ok).toBe(true);
  const sessionId = open.result?.sessionId as string;
  expect(typeof sessionId).toBe("string");
  // The grant rides only inside this internal op result.
  const grant = open.result?.grant as Record<string, unknown> | undefined;
  expect(grant).toBeDefined();
  expect(grant?.sessionId).toBe(sessionId);
  expect(grant?.exclaveId).toBe(ctx.exclaveId);
  expect(String(grant?.token)).toMatch(/^[0-9a-f]{64}$/);
  expect(grant?.ingressPort).toBe(9444);
  // R4: the grant carries the accepted-pin LIST (one entry in this stack).
  expect(JSON.stringify(grant?.ingressSpkiPins)).toBe(JSON.stringify(ingressSpkiPins()));
  expect(JSON.stringify(grant?.allowedPorts)).toBe("[443]");
  expect(JSON.stringify(grant?.allowlist)).toBe('["login.poc.test"]');
  const grantToken = String(grant?.token);
  // Hand the grant to the exclave agent container and wait for its READY
  // pool (the e2e equivalent of the client's fail-closed waitReady).
  writeGrant(sessionId, grant);
  await waitForTunnelReady(sessionId, 90_000);
  return { sessionId, grantToken };
}

beforeAll(async () => {
  console.log("== prep ==");
  prepState();
  prepFpgenModel();

  console.log("== compose up ==");
  stackUp();
  stackStarted = true;
  await waitFor(async () => (await fetch(`${HUB}/api/health`)).ok, 180_000, "hub health");
  // The navigator boots slower than the Hub (bun + camoucat import): wait for
  // its control API before the first browser.open.
  await waitFor(async () => navigatorHealthStatus() === "200", 120_000, "navigator control API");
  ctx.hubToNavigator = hubToNavigatorHealthStatus();

  const login = await fetch(`${HUB}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ password: WEB_PASSWORD }),
  });
  if (login.status !== 200) throw new Error(`hub login failed: ${login.status}`);
  setHubToken(((await login.json()) as { token: string }).token);

  const creds = await mintExclave();
  ctx.exclaveId = creds.exclaveId;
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

test("state: certs generated (CA, navigator, target, ingress SPKI pin)", () => {
  for (const f of [
    "ca.crt",
    "navigator.crt",
    "navigator.key",
    "target.crt",
    "target.key",
    "ingress.spki.pin",
  ]) {
    expect(fs.existsSync(path.join(certsDir, f))).toBe(true);
  }
  for (const pin of ingressSpkiPins()) {
    expect(pin).toMatch(/^sha256\//);
  }
});

test("state: fpgen model pre-provisioned into e2e/.browser-state/fpgen", () => {
  expect(fs.readdirSync(fpgenDir).length).toBeGreaterThan(0);
});

test(`compose: hub healthy on :${HUB_PORT}`, async () => {
  expect((await fetch(`${HUB}/api/health`)).ok).toBe(true);
});

test("compose: navigator control API healthy", () => {
  expect(navigatorHealthStatus()).toBe("200");
});

test("control: Hub reaches the navigator over navigator_net", () => {
  expect(ctx.hubToNavigator).toBe("200");
});

test("hub: mock exclave minted, login secret created", () => {
  expect(ctx.exclaveId.length).toBeGreaterThan(0);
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
// Browser flow (real Camoucat through the per-stream TLS tunnel)
// ---------------------------------------------------------------------------

test("op: browser.open issues the grant and the exclave tunnel comes up", async () => {
  const { sessionId, grantToken } = await openSession();
  ctx.sessionId = sessionId;
  ctx.grantToken = grantToken;
  expect(readyMarkerExists(sessionId)).toBe(true);
});

test("egress: exclave agent holds a READY pool to the navigator ingress", () => {
  const logs = compose("logs", "--no-color", "exclave");
  expect(logs).toContain('"event":"egress.manager.ready"');
  expect(logs).toContain(`"sessionId":"${ctx.sessionId}"`);
});

test("P1-20 e2e: unauthenticated CONNECT to the session loopback proxy is rejected (407)", async () => {
  // The per-session proxy port comes from the navigator's structured logs.
  const proxyPort = navigatorProxyPort(ctx.sessionId);
  expect(proxyPort).toBeGreaterThan(0);

  // From inside the navigator container, send a raw CONNECT with NO
  // Proxy-Authorization header. The proxy must reject with 407.
  // NOTE: bash, not sh — the image's /bin/sh is dash, which has no /dev/tcp.
  const out = composeExec(
    "navigator",
    "bash",
    "-c",
    `exec 3<>/dev/tcp/127.0.0.1/${proxyPort} && \\
     printf 'CONNECT login.poc.test:443 HTTP/1.1\\r\\nHost: login.poc.test:443\\r\\n\\r\\n' >&3 && \\
     timeout 5 cat <&3; exec 3>&-`,
  );
  expect(out).toContain("HTTP/1.1 407");
  expect(out.toLowerCase()).toContain("proxy-authenticate: basic");
});

test("op: browser.navigate to https://login.poc.test/ (through the tunnel)", async () => {
  const nav = await callOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: TARGET_URL,
  });
  ctx.opResponses.push(nav.raw);
  if (!nav.ok) {
    console.log("---- navigator logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "40", "navigator"));
    console.log("---- exclave agent logs (tail) ----");
    console.log(compose("logs", "--no-color", "--tail", "40", "exclave"));
  }
  expect(nav.ok).toBe(true);
});

test("egress: the exclave agent dialed the target through the policy dialer", () => {
  const logs = compose("logs", "--no-color", "exclave");
  expect(logs).toContain('"event":"egress.manager.open"');
  expect(logs).toContain('"host":"login.poc.test"');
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

test("P0-1 regression: snapshot after fill redacts the password (contains ] and [..])", async () => {
  // TARGET_PASSWORD is "s3cret]poc[pass" — contains both ] and a [..] pair.
  // A snapshot taken AFTER fill_secret but BEFORE submit must NOT contain the
  // password anywhere, and must show [REDACTED] for the password field.
  const snap = await callOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  ctx.opResponses.push(snap.raw);
  expect(snap.ok).toBe(true);
  const snapshotAfterFill = String(snap.result?.snapshot ?? "");
  expect(snapshotAfterFill).not.toContain(TARGET_PASSWORD);
  expect(snapshotAfterFill).not.toContain("s3cret]poc[pass");
  expect(snapshotAfterFill).not.toContain("]poc[");
  expect(snapshotAfterFill).toContain("[REDACTED]");
  ctx.snapshot1 = snapshotAfterFill;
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
// Ingress auth negative (bad token HELLO)
// ---------------------------------------------------------------------------

test("auth: a HELLO with a wrong token is rejected at the ingress (ERR auth)", async () => {
  // Run inside the exclave agent container (it has network reach to the
  // ingress on egress_net): dial navigator:9444, present a HELLO for the
  // live session with a WRONG token, and print the answer line.
  const script = `
    const tls = await import("node:tls");
    const sock = tls.connect({ host: "navigator", port: 9444, rejectUnauthorized: false });
    await new Promise((r) => sock.once("secureConnect", r));
    const answer = new Promise((r) => {
      let buf = Buffer.alloc(0);
      sock.on("data", (c) => {
        buf = Buffer.concat([buf, c]);
        const i = buf.indexOf(0x0a);
        if (i !== -1) r(buf.subarray(0, i).toString());
      });
    });
    sock.write(JSON.stringify({
      v: 1,
      sessionId: ${JSON.stringify(ctx.sessionId)},
      exclaveId: ${JSON.stringify(ctx.exclaveId)},
      token: "0".repeat(64),
      grantExpiresAt: Date.now() + 60000,
      hubBootId: "123e4567-e89b-42d3-a456-426614174000",
    }) + "\\n");
    console.log(await answer);
    sock.destroy();
  `;
  const out = composeExec("exclave", "bun", "-e", script);
  expect(out.trim()).toBe("ERR auth");
});

// ---------------------------------------------------------------------------
// No secret/cookie/grant material in logs or MCP-facing responses
// ---------------------------------------------------------------------------

test("leak: no password in any op response", () => {
  expect(ctx.opResponses.join("\n")).not.toContain(TARGET_PASSWORD);
});

test("leak: no session cookie value in any op response or snapshot", () => {
  expect(/session=[0-9a-f]{16,}/.test(ctx.opResponses.join("\n"))).toBe(false);
});

test("leak: the grant token appears in no service log", () => {
  const allLogs = ["muzzle", "navigator", "exclave", "target"]
    .map((s) => compose("logs", "--no-color", s))
    .join("\n");
  expect(allLogs).not.toContain(ctx.grantToken);
});

// ---------------------------------------------------------------------------
// Egress path proof
// ---------------------------------------------------------------------------

test("egress: target sees only the exclave agent IP, never navigator/Hub", () => {
  const targetLogs = compose("logs", "--no-color", "target");
  const peers = [...new Set([...targetLogs.matchAll(/"peer":"([\d.]+):/g)].map((m) => m[1]))];
  expect(peers).toEqual([EXCLAVE_TARGET_IP]);
});

// ---------------------------------------------------------------------------
// Navigator network isolation (egress lockdown)
// ---------------------------------------------------------------------------

test("isolation: navigator OUTPUT policy is default-drop with only the allowed rules", () => {
  const out = composeExec("navigator", "sh", "-c", "iptables -S OUTPUT; ip6tables -S OUTPUT");
  expect(out).toContain("-P OUTPUT DROP");
  expect(out).toContain("-A OUTPUT -o lo -j ACCEPT");
  // R3: the reply rules are SYN-guarded so a fresh outbound SYN can never
  // match them (the old unguarded --sport rules allowed any outbound TCP
  // bound to the service ports). iptables-nft normalizes "! --syn" in
  // listings to "! --tcp-flags FIN,SYN,RST,ACK SYN" — match both forms.
  const synGuard = String.raw`! (?:--syn|--tcp-flags FIN,SYN,RST,ACK SYN)`;
  expect(out).toMatch(
    new RegExp(`-A OUTPUT -p tcp (?:-m tcp )?--sport 9300 ${synGuard} -j ACCEPT`),
  );
  expect(out).toMatch(
    new RegExp(`-A OUTPUT -p tcp (?:-m tcp )?--sport 9444 ${synGuard} -j ACCEPT`),
  );
  expect((out.match(/-A OUTPUT -p udp -j REJECT/g) ?? []).length).toBeGreaterThanOrEqual(2);
});

test("isolation: ip6tables carries NO source-port rules (IPv6 egress bypass closed)", () => {
  // R3: the listeners bind IPv4 (0.0.0.0) only, so ip6tables must have no
  // --sport rules at all — the old rules let a compromised browser bind
  // [::]:9300/[::]:9444 and initiate direct IPv6 TCP egress.
  const out = composeExec("navigator", "sh", "-c", "ip6tables -S OUTPUT");
  expect(out).toContain("-P OUTPUT DROP");
  expect(out).not.toContain("--sport");
});

test("isolation: the sport reply rules are SYN-guarded at the kernel rule level", () => {
  // R3: ask the kernel directly. The exact rule a fresh outbound SYN would
  // match (--sport + --syn) must NOT exist, while the reply rule (! --syn)
  // must. Together with the verified default-drop policy this proves an
  // outbound SYN bound to the service ports is dropped. (An in-container
  // end-to-end bind to 9300/9444 is impossible — the listeners hold those
  // ports — so the kernel rule check is the precise verification.)
  for (const port of [9300, 9444]) {
    const synRule = composeExec(
      "navigator",
      "sh",
      "-c",
      `iptables -C OUTPUT -p tcp --sport ${port} --syn -j ACCEPT 2>/dev/null && echo SYN_RULE_PRESENT || echo SYN_RULE_ABSENT`,
    );
    expect(synRule.trim()).toBe("SYN_RULE_ABSENT");
    const replyRule = composeExec(
      "navigator",
      "sh",
      "-c",
      `iptables -C OUTPUT -p tcp --sport ${port} ! --syn -j ACCEPT 2>/dev/null && echo REPLY_RULE_PRESENT || echo REPLY_RULE_MISSING`,
    );
    expect(replyRule.trim()).toBe("REPLY_RULE_PRESENT");
  }
});

test("isolation: navigator cannot reach the target directly", () => {
  // Bounded abort: the OUTPUT DROP makes connect() hang until the kernel
  // timeout (~135 s). A synchronous composeExec blocks the driver's event
  // loop that long, which starves the exclave wire heartbeat (30 s interval,
  // 90 s silence timeout) and kills the session mid-suite. 5 s is well
  // inside the heartbeat budget and proves the same thing: no connection.
  const out = composeExec(
    "navigator",
    "bun",
    "-e",
    'fetch("https://172.30.0.12/", { tls: { rejectUnauthorized: false }, signal: AbortSignal.timeout(5000) }).then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED " + e.message))',
  );
  expect(out).toContain("BLOCKED");
});

test("isolation: navigator cannot reach the internet directly", () => {
  // Same bounded-abort reasoning as the target-direct test above.
  const out = composeExec(
    "navigator",
    "bun",
    "-e",
    'fetch("https://example.com/", { signal: AbortSignal.timeout(5000) }).then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED " + e.message))',
  );
  expect(out).toContain("BLOCKED");
});

// ---------------------------------------------------------------------------
// P0-11 residual: target state isolation
// ---------------------------------------------------------------------------

test("isolation: target container cannot read the CA key", () => {
  const out = composeExec(
    "target",
    "sh",
    "-c",
    "test -f /state/certs/ca.key && echo LEAK || echo ok",
  );
  expect(out.trim()).toBe("ok");
});

test("isolation: target container cannot read grant tokens", () => {
  const out = composeExec(
    "target",
    "sh",
    "-c",
    "ls /state/grants/ 2>/dev/null && echo LEAK || echo ok",
  );
  expect(out.trim()).toBe("ok");
});

test("isolation: target container cannot read the navigator identity", () => {
  const out = composeExec(
    "target",
    "sh",
    "-c",
    "ls /state/certs/ 2>/dev/null && echo LEAK || echo ok; test -f /state/certs/navigator.key && echo LEAK || true",
  );
  expect(out.trim()).toBe("ok");
});

test("isolation: target container can read its own cert and key", () => {
  const out = composeExec(
    "target",
    "sh",
    "-c",
    "test -f /target-certs/target.crt && test -f /target-certs/target.key && echo ok || echo MISSING",
  );
  expect(out.trim()).toBe("ok");
});

// ---------------------------------------------------------------------------
// P0-13: container hardening verification
// ---------------------------------------------------------------------------

test("hardening: navigator runs as uid 1000 (bun), not root", () => {
  const out = composeExec("navigator", "sh", "-c", "awk '/^Uid:/{print $2}' /proc/1/status");
  expect(out.trim()).toBe("1000");
});

test("hardening: navigator process has zero capabilities (CapEff/CapPrm/CapInh/CapAmb)", () => {
  const out = composeExec("navigator", "sh", "-c", "grep -E 'Cap(Eff|Prm|Inh|Amb)' /proc/1/status");
  const caps = out.match(/Cap(Eff|Prm|Inh|Amb):\s+([0-9a-f]+)/g) ?? [];
  expect(caps.length).toBe(4);
  for (const cap of caps) {
    const value = cap.split(/:\s+/)[1];
    expect(value).toBe("0000000000000000");
  }
});

test("hardening: navigator process has NoNewPrivs set", () => {
  const out = composeExec("navigator", "sh", "-c", "grep NoNewPrivs /proc/1/status");
  expect(out).toContain("NoNewPrivs:");
  expect(out).toContain("1");
});

test("hardening: /dev/shm is at least 1gb (Firefox needs more than 64m)", () => {
  const out = composeExec("navigator", "sh", "-c", "df -h /dev/shm | tail -1 | awk '{print $2}'");
  const size = out.trim();
  expect(size).toMatch(/^[1-9]\d*(\.\d+)?[GT]/);
});

test("hardening: navigator fails closed without NET_ADMIN (lockdown verified)", () => {
  // The entrypoint exits non-zero if the lockdown cannot be applied. The fact
  // that the navigator is running at all proves NET_ADMIN worked; this test
  // verifies the rules are actually present.
  const out = composeExec(
    "navigator",
    "sh",
    "-c",
    "iptables -S OUTPUT | grep -q -- '-P OUTPUT DROP' && echo ok || echo MISSING",
  );
  expect(out.trim()).toBe("ok");
});

// ---------------------------------------------------------------------------
// Control channel auth
// ---------------------------------------------------------------------------

test("control: navigator API rejects unauthenticated requests (401)", () => {
  const out = composeExec(
    "navigator",
    "bun",
    "-e",
    'fetch("https://127.0.0.1:9300/health", { tls: { rejectUnauthorized: false } }).then(r => console.log(r.status))',
  );
  expect(out.trim()).toBe("401");
});

test("control: navigator API accepts the shared secret (200)", () => {
  expect(navigatorHealthStatus()).toBe("200");
});

test("control: plaintext HTTP to the TLS control port is rejected", () => {
  const out = composeExec(
    "navigator",
    "bun",
    "-e",
    'fetch("http://127.0.0.1:9300/health").then(r => console.log("PLAINTEXT_OK " + r.status)).catch(e => console.log("REJECTED"))',
  );
  expect(out.trim()).toBe("REJECTED");
});

// ---------------------------------------------------------------------------
// Lifecycle: close revokes the tunnel
// ---------------------------------------------------------------------------

test("lifecycle: temp browser profile exists during the session", () => {
  const out = composeExec("navigator", "sh", "-c", "ls /tmp | grep -c playwright || true");
  expect(Number(out.trim())).toBeGreaterThan(0);
});

test("op: browser.close revokes the egress tunnel", async () => {
  const close = await callOp(ctx.conn, "browser.close", { sessionId: ctx.sessionId });
  ctx.opResponses.push(close.raw);
  expect(close.ok).toBe(true);
  // Host side drops the grant file; the agent stops the manager.
  removeGrant(ctx.sessionId);
  // The navigator revokes the ingress session (pool + active streams die).
  await waitFor(
    async () =>
      compose("logs", "--no-color", "navigator").includes(
        `"event":"egress.session.revoked","sessionId":"${ctx.sessionId}"`,
      ),
    30_000,
    "ingress revoke",
  );
  await waitForTunnelDown(ctx.sessionId, 60_000);
  await sleep(500);
});

test("lifecycle: temp browser profile removed after close", () => {
  const out = composeExec("navigator", "sh", "-c", "ls /tmp | grep -c playwright || true");
  expect(Number(out.trim())).toBe(0);
});

test("lifecycle: a new context has no session cookie (private page not logged in)", async () => {
  const { sessionId: session2 } = await openSession();

  const nav2 = await callOp(ctx.conn, "browser.navigate", {
    sessionId: session2,
    url: "https://login.poc.test/private",
  });
  ctx.opResponses.push(nav2.raw);
  const snap3 = await callOp(ctx.conn, "browser.snapshot", { sessionId: session2 });
  ctx.opResponses.push(snap3.raw);
  expect(nav2.ok).toBe(true);
  expect(String(snap3.result?.snapshot ?? "")).not.toContain("Logged in as alice");

  const close2 = await callOp(ctx.conn, "browser.close", { sessionId: session2 });
  ctx.opResponses.push(close2.raw);
  expect(close2.ok).toBe(true);
  removeGrant(session2);
  await waitForTunnelDown(session2, 60_000);
});

// ---------------------------------------------------------------------------
// Navigator restart: sessions terminate, the tunnel dies with wrong_session
// ---------------------------------------------------------------------------

test("op: browser.open (crash-test session)", async () => {
  const { sessionId } = await openSession();
  ctx.session3 = sessionId;
});

test("lifecycle: navigator restart marks sessions terminated and kills the tunnel", async () => {
  compose("stop", "navigator");
  await sleep(15_000); // health interval 5s + health probe cap 5s; allow two missed beats
  const snap4 = await callOp(ctx.conn, "browser.snapshot", { sessionId: ctx.session3 });
  ctx.opResponses.push(snap4.raw);
  expect(snap4.ok).toBe(false);
  expect(snap4.code).toBe("session_terminated");

  // While the navigator is down the agent's pool connections are dead and
  // every redial is refused: dial_failed + bounded backoff (NOT fatal — the
  // manager keeps trying). hello_rejected can only happen once the navigator
  // is back up and answers the re-HELLO, so that wait must come after start.
  await waitFor(
    async () =>
      compose("logs", "--no-color", "exclave").includes('"event":"egress.manager.dial_failed"'),
    30_000,
    "agent dial_failed while navigator is down",
  );

  // Restart: the in-memory registry is empty, so the re-HELLOs are answered
  // ERR wrong_session and the manager stops without retry storms.
  compose("start", "navigator");
  await waitFor(
    async () =>
      compose("logs", "--no-color", "exclave").includes('"event":"egress.manager.hello_rejected"'),
    90_000,
    "agent hello_rejected after navigator restart",
  );
  await waitForTunnelDown(ctx.session3, 60_000);

  await callOp(ctx.conn, "browser.close", { sessionId: ctx.session3 });
  removeGrant(ctx.session3);
});

// ---------------------------------------------------------------------------
// Log forensics
// ---------------------------------------------------------------------------

test("leak: no password in hub/navigator/exclave/target logs", () => {
  const allLogs = ["muzzle", "navigator", "exclave", "target"]
    .map((s) => compose("logs", "--no-color", s))
    .join("\n");
  expect(allLogs).not.toContain(TARGET_PASSWORD);
});

test("leak: no cookie value in logs", () => {
  const allLogs = ["muzzle", "navigator", "exclave", "target"]
    .map((s) => compose("logs", "--no-color", s))
    .join("\n");
  expect(/session=[0-9a-f]{16,}/.test(allLogs)).toBe(false);
});
