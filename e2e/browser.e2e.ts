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
 *     --HTTP CONNECT over the READY pool--> navigator egress ingress :9444
 *     <--outbound TLS (SPKI-pinned, HTTP upgrade + CONNECT)--> exclave agent
 *     (real EgressManager) --policy dialer--> target :443
 *     (target sees ONLY the exclave IP)
 *
 * The host-side driver receives the grant inside the internal browser.open
 * op result and hands it to the exclave agent container via the shared state
 * dir (production: the grant travels the ops wire straight into the client's
 * TcpApi, which waits for the first READY before answering — unit-tested in
 * clients/basic/src/api).
 *
 * The suite also covers the HITP Phase 1 operator-takeover scenario (agent
 * browser.request_takeover -> operator live view/control -> release ->
 * operation consumed -> recording suppression -> zero-leak; see the HITP
 * test block at the end of this file).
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
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { decodeLiveFrame } from "@muzzle/protocol/browser-dto";
import {
  BROWSER_DIRECT_MEDIA_CAPABILITY,
  type DownloadArtifactDescriptor,
  type EgressGrant,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { OPERATIONS_CAPABILITY } from "@muzzle/protocol/operations";
import { fetchArtifactBytes, fetchArtifactRangeBytes } from "../clients/basic/src/egress/manager";
import { errCodeOp, errOp, okOp, op, setAuditSink, snapshotText } from "./browser/ops";
import {
  certsDir,
  compose,
  composeExec,
  EXCLAVE_TARGET_IP,
  fpgenDir,
  HUB,
  HUB_PORT,
  hubToNavigatorHealthStatus,
  INGRESS_PUBLISHED_PORT,
  ingressSpkiPins,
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
  DOWNLOAD_PAYLOAD,
  DRAG_DROP_ZONE,
  DRAG_SHADOW_KNOB,
  DRAG_SHADOW_PAD,
} from "./browser/target/target";
import {
  callOp,
  connectExclave,
  createLoginSecret,
  createWrongLoginSecret,
  type ExclaveCredentials,
  getHubToken,
  hubApi,
  mintExclave,
  type OpReply,
  setHubToken,
  type WireConn,
} from "./browser/wire";

interface Ctx {
  conn: WireConn;
  exclaveId: string;
  creds: ExclaveCredentials;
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

/** Service name -> diagnostics label, for the dumpLogs failure tails. */
const LOG_LABEL: Record<string, string> = {
  muzzle: "hub",
  navigator: "navigator",
  exclave: "exclave agent",
};

/** Best-effort compose log tails for failure diagnostics (output unchanged). */
function dumpLogs(tail: number, ...services: string[]): void {
  for (const service of services) {
    console.log(`---- ${LOG_LABEL[service] ?? service} logs (tail) ----`);
    console.log(compose("logs", "--no-color", "--tail", String(tail), service));
  }
}

/** browser.open + grant handoff + wait for the exclave agent's READY marker. */
async function openSession(): Promise<{
  sessionId: string;
  grantToken: string;
  grant: EgressGrant;
}> {
  const open = await op(ctx.conn, "browser.open", {});
  if (!open.ok) {
    dumpLogs(30, "muzzle", "navigator", "exclave");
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
  // The grant carries the accepted-pin LIST (current + a non-matching
  // next pin in this stack — proves the plural model end-to-end).
  expect(JSON.stringify(grant?.ingressSpkiPins)).toBe(JSON.stringify(ingressSpkiPins()));
  expect(JSON.stringify(grant?.allowedPorts)).toBe("[443]");
  // No domain allowlist rides in the grant anymore — which sites the agent
  // visits is not the egress transport's concern.
  expect(grant?.allowlist).toBeUndefined();
  const grantToken = String(grant?.token);
  // Hand the grant to the exclave agent container and wait for its READY
  // pool (the e2e equivalent of the client's fail-closed waitReady).
  writeGrant(sessionId, grant);
  await waitForTunnelReady(sessionId, 90_000);
  return { sessionId, grantToken, grant: grant as unknown as EgressGrant };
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
  await waitFor(
    async () => hubToNavigatorHealthStatus() === "200",
    120_000,
    "navigator control API",
  );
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
  ctx.creds = creds;
  await createLoginSecret();
  // Created in beforeAll (not mid-suite): POST /api/secrets triggers
  // onBrowserPolicyChanged which force-terminates ALL live browser sessions.
  await createWrongLoginSecret();

  const { conn, capabilities } = await connectExclave(creds);
  ctx.conn = conn;
  ctx.capabilities = capabilities;
  ctx.opResponses = [];
  // Checked op helpers record every raw answer frame into the audit trail.
  setAuditSink((raw) => ctx.opResponses.push(raw));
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
  expect(hubToNavigatorHealthStatus()).toBe("200");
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

test("unauthenticated CONNECT to the session loopback proxy is rejected (407)", async () => {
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
  const nav = await op(ctx.conn, "browser.navigate", { sessionId: ctx.sessionId, url: TARGET_URL });
  if (!nav.ok) {
    dumpLogs(40, "navigator", "exclave");
  }
  expect(nav.ok).toBe(true);
});

test("egress: the exclave agent dialed the target through the policy dialer", () => {
  const logs = compose("logs", "--no-color", "exclave");
  expect(logs).toContain('"event":"egress.manager.connect"');
  expect(logs).toContain('"host":"login.poc.test"');
});

test("op: browser.snapshot returns aria snapshot with refs", async () => {
  const snap = await op(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  ctx.snapshot1 = snapshotText(snap);
  expect(snap.ok).toBe(true);
  expect(/\[ref=e\d+\]/.test(ctx.snapshot1)).toBe(true);
});

test("op: browser.fill_secret fills username+password generically", async () => {
  const fill = await okOp(ctx.conn, "browser.fill_secret", {
    sessionId: ctx.sessionId,
    secretKey: "poc-login",
  });
  expect(JSON.stringify(fill.result?.filled)).toContain("password");
});

test("snapshot after fill redacts the password (contains ] and [..])", async () => {
  // TARGET_PASSWORD is "s3cret]poc[pass" — contains both ] and a [..] pair.
  // A snapshot taken AFTER fill_secret but BEFORE submit must NOT contain the
  // password anywhere, and must show [REDACTED] for the password field.
  const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const snapshotAfterFill = snapshotText(snap);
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
  await okOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "click",
    ref: submitRef,
  });
  await sleep(1500);
});

test("flow: protected page visible in the same context after login", async () => {
  const snap = await op(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const snapshot2 = snapshotText(snap);
  expect(snapshot2).toContain("Logged in as alice");
});

test("snapshot of a contenteditable page succeeds without leaking editable text", async () => {
  // The /editable target page carries a non-empty contenteditable div whose
  // text renders byte-identically to static text in the aria snapshot. The
  // navigator clears the editable regions around the capture and restores
  // them afterwards (ticket
  // bafyreiabokvih5pvb2vt5frtejnmedvmfmbzfhmvly2gdcqkt77uvi6wt4), so the
  // snapshot SUCCEEDS — but the editable text must never appear in it, and
  // the element itself stays visible with its ref.
  const nav = await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/editable",
  });
  // navigate carries the challenge state of the final page (clean here).
  expect(nav.result?.challenge).toEqual({ detected: false, kind: null });
  const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const text = snapshotText(snap);
  // The raw editable text must never appear in any response.
  expect(snap.raw).not.toContain("EDITABLE-SECRET-TEXT");
  expect(text).not.toContain("EDITABLE-SECRET-TEXT");
  // The page structure (heading) and the emptied editable element survive.
  // Refs may be frame-qualified (fNeN): Playwright prefixes them with the
  // frame's seq, which grows across same-page navigations.
  expect(text).toContain("Editable");
  expect(/\[ref=(?:f\d+)?e\d+\]/.test(text)).toBe(true);
  expect(snap.result?.challenge).toEqual({ detected: false, kind: null });
  // Restore the login page for the following policy tests.
  await okOp(ctx.conn, "browser.navigate", { sessionId: ctx.sessionId, url: TARGET_URL });
});

test("snapshot of a page with a loading iframe succeeds without leaking editable text", async () => {
  // /frame-loading is shaped like the Cloudflare Turnstile interstitial
  // (ticket bafyreiftxtlm7en3psbbpumibienw2qmerytrhcya4izaid7pm4s3pid64):
  // a main-frame editable secret, a loaded child iframe with its own
  // editable secret, and a LOADING iframe (added after the load event,
  // pointing at /hang) whose navigation never commits a document — the
  // frame state that made the old fail-fast per-frame loop refuse the
  // whole snapshot with snapshot_unredactable. The snapshot must SUCCEED,
  // no editable text may appear, and the loaded child frame must still be
  // captured (its static marker present) — a skipped capturable frame
  // would leak its editable secret.
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/frame-loading",
  });
  // Let the post-load script append the /hang iframe and start its
  // (never-committing) navigation.
  await new Promise((r) => setTimeout(r, 3000));
  const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const text = snapshotText(snap);
  // No editable text in any response, from any frame.
  expect(snap.raw).not.toContain("MAIN-EDITABLE-SECRET-TEXT");
  expect(snap.raw).not.toContain("CHILD-EDITABLE-SECRET-TEXT");
  expect(text).not.toContain("MAIN-EDITABLE-SECRET-TEXT");
  expect(text).not.toContain("CHILD-EDITABLE-SECRET-TEXT");
  // The page structure and the loaded child frame are captured.
  expect(text).toContain("Frame loading");
  expect(text).toContain("child static marker");
  expect(/\[ref=(?:f\d+)?e\d+\]/.test(text)).toBe(true);
  // Interactive controls inside the iframe carry frame-qualified fNeN refs
  // (verified against the pinned build: the checkbox renders as
  // `- checkbox "Verify you are human" [ref=fNeN]`) — this is the ref shape
  // browser_act resolves to click challenge-widget controls. The real-site
  // interactive Turnstile acceptance remains an explicit limitation: this
  // egress environment is served Cloudflare's non-interactive JS challenge,
  // and committed-but-unevaluable frames intentionally fail closed.
  expect(/- checkbox[^\n]*\[ref=f\d+e\d+\]/.test(text)).toBe(true);
  // Restore the login page for the following tests.
  await okOp(ctx.conn, "browser.navigate", { sessionId: ctx.sessionId, url: TARGET_URL });
});

test("op: browser.act click_at clicks a closed-shadow-DOM widget by viewport coordinates (challenge fallback)", async () => {
  // /coords is shaped like the real rutracker Turnstile page (ticket
  // bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74): the
  // "Verify you are human" checkbox lives in a CLOSED shadow root, which the
  // aria snapshot does not pierce — so the snapshot has no ref for it and a
  // ref click is impossible. click_at at viewport pixel coordinates is the
  // fallback. The widget host sits at left:200px top:150px sized 300x50, so
  // its center is the deterministic viewport point (350, 175) on the default
  // 1280x720 viewport.
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/coords",
  });
  const before = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const beforeText = snapshotText(before);
  expect(beforeText).toContain("not-clicked");
  // The closed shadow root is absent from the aria snapshot — no ref exists
  // for the widget (the exact gap click_at fills).
  expect(beforeText).not.toContain("Verify you are human");
  expect(before.raw).not.toContain("Verify you are human");
  const click = await okOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "click_at",
    x: 350,
    y: 175,
  });
  expect(click.result?.urlChanged).toBe(false);
  const after = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  // The coordinate click landed on the shadow widget and flipped the state.
  expect(snapshotText(after)).toContain("shadow-widget-clicked");
  // Out-of-viewport coordinates are refused by the navigator (fail closed —
  // the DTO cap of 100000 passes, the live viewport check rejects).
  await errOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "click_at",
    x: 99_999,
    y: 99_999,
  });
  // Negative coordinates are refused by the Hub DTO with bad_request.
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "click_at",
    x: -5,
    y: 10,
  });
  // ref + click_at is a companion conflict — bad_request.
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "click_at",
    x: 350,
    y: 175,
    ref: "e1",
  });
  // The page state is unchanged by the refused calls.
  const finalSnap = await op(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  expect(snapshotText(finalSnap)).toContain("shadow-widget-clicked");
  // Restore the login page for the following tests.
  await okOp(ctx.conn, "browser.navigate", { sessionId: ctx.sessionId, url: TARGET_URL });
});

// ---------------------------------------------------------------------------
// 0.9.19: browser.act drag (from/to endpoints) + browser.reload
// ---------------------------------------------------------------------------

test("op: browser.act drag ref->ref moves the slider thumb to the maximum", async () => {
  // /drag-slider is a custom div-based slider at a deterministic position
  // (track left:100 top:200 400x24, 24px thumb centered at (112,212) at
  // value 0, MAX marker centered at (550,212)). Dragging the thumb ref onto
  // the MAX marker ref clamps the thumb at the track's right end, so the
  // light-DOM state line reads "slider-value: 100".
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/drag-slider",
  });
  const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const text = snapshotText(snap);
  expect(text).toContain("slider-value: 0");
  const thumbRef = /slider "Slider thumb"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(text)?.[1];
  const maxRef = /button "Slider maximum"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(text)?.[1];
  expect(thumbRef).toBeDefined();
  expect(maxRef).toBeDefined();
  await okOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { ref: thumbRef },
    to: { ref: maxRef },
  });
  const after = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  expect(snapshotText(after)).toContain("slider-value: 100");
});

test("op: browser.act drag coords->coords drags a closed-shadow-DOM widget", async () => {
  // /drag-shadow is the drag analogue of /coords: the knob and its drop pad
  // live in a CLOSED shadow root (absent from the aria snapshot — no refs
  // exist), at deterministic centers (230,330) -> (470,330) on the default
  // 1280x720 viewport. Only a coordinate-mode drag can reach them.
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/drag-shadow",
  });
  const before = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  expect(snapshotText(before)).toContain("shadow-drag-pending");
  await okOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { x: DRAG_SHADOW_KNOB.x, y: DRAG_SHADOW_KNOB.y },
    to: { x: DRAG_SHADOW_PAD.x, y: DRAG_SHADOW_PAD.y },
  });
  const after = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  expect(snapshotText(after)).toContain("shadow-widget-dragged");
});

test("op: browser.act drag with steps and a mixed ref->coords endpoint drops the chip", async () => {
  // /drag-drop is mouse-event based (HTML5 dnd never fires under raw CDP
  // mouse events): the chip ref is the source, the drop-zone center
  // (500,460) is the coordinate destination, and steps is the optional
  // 1..64 hint.
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/drag-drop",
  });
  const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const text = snapshotText(snap);
  expect(text).toContain("drop-state: idle");
  const chipRef = /button "Draggable chip"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(text)?.[1];
  expect(chipRef).toBeDefined();
  await okOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { ref: chipRef },
    to: { x: DRAG_DROP_ZONE.x, y: DRAG_DROP_ZONE.y },
    steps: 12,
  });
  const after = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  expect(snapshotText(after)).toContain("drop-state: dropped");
});

test("op: browser.act drag inside an iframe with frame-qualified refs", async () => {
  // /frame-drag carries a same-origin child iframe (/frame-drag-child) with
  // a draggable source and a drop target; their refs are frame-qualified
  // (fNeN). A drop inside the child updates the PARENT page's state line
  // directly (same-origin) to "frame-drag-dropped".
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/frame-drag",
  });
  const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const text = snapshotText(snap);
  expect(text).toContain("frame-drag-pending");
  const srcRef = /button "Child drag source"[^\n]*\[ref=(f\d+e\d+)\]/.exec(text)?.[1];
  const dstRef = /button "Child drop target"[^\n]*\[ref=(f\d+e\d+)\]/.exec(text)?.[1];
  expect(srcRef).toBeDefined();
  expect(dstRef).toBeDefined();
  await okOp(ctx.conn, "browser.act", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { ref: srcRef },
    to: { ref: dstRef },
  });
  const after = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  expect(snapshotText(after)).toContain("frame-drag-dropped");
});

test("op: browser.act drag rejects malformed endpoint and companion combinations", async () => {
  // The session currently sits on /frame-drag; every refusal below is a
  // Hub-DTO bad_request (never reaches the navigator) except the
  // out-of-viewport case, which the navigator fail-closes against the live
  // viewport with drag_out_of_viewport.
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { x: 10, y: 10 },
  });

  // One endpoint mixing ref + x/y.
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { ref: "e1", x: 10, y: 10 },
    to: { x: 20, y: 20 },
  });

  // Negative endpoint coordinates are refused by the DTO (0..100000 wire cap).
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { x: -5, y: 10 },
    to: { x: 20, y: 20 },
  });

  // Out-of-viewport coordinates pass the DTO cap but fail the navigator's
  // live viewport check.
  await errCodeOp(ctx.conn, "browser.act", "drag_out_of_viewport", {
    sessionId: ctx.sessionId,
    action: "drag",
    from: { x: 99_999, y: 99_999 },
    to: { x: 10, y: 10 },
  });

  // from/to on a non-drag action.
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "click",
    ref: "e1",
    from: { x: 10, y: 10 },
    to: { x: 20, y: 20 },
  });

  // steps on a non-drag action.
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "click",
    ref: "e1",
    steps: 5,
  });

  // drag with a top-level ref (drag forbids ref/text/key/x/y).
  await errCodeOp(ctx.conn, "browser.act", "bad_request", {
    sessionId: ctx.sessionId,
    action: "drag",
    ref: "e1",
    from: { x: 10, y: 10 },
    to: { x: 20, y: 20 },
  });
});

test("op: browser.reload re-requests the document, increments the counter and preserves cookies", async () => {
  // /reload-counter increments a server-side counter per request and renders
  // it, plus whether the REQUEST carried the persistent marker cookie set on
  // the first visit — so the test proves both the re-request and cookie
  // survival across browser.reload.
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/reload-counter",
  });
  const before = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const beforeText = snapshotText(before);
  const countBefore = Number(/reload-count: (\d+)/.exec(beforeText)?.[1]);
  expect(Number.isInteger(countBefore)).toBe(true);
  expect(beforeText).toMatch(/reload-cookie: (absent|present)/);

  await okOp(ctx.conn, "browser.reload", { sessionId: ctx.sessionId });

  const after = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const afterText = snapshotText(after);
  // The reload re-requested the document (counter incremented) ...
  expect(afterText).toContain(`reload-count: ${countBefore + 1}`);
  // ... and the persistent marker cookie survived (sent on the new request).
  expect(afterText).toContain("reload-cookie: present");

  // includeSnapshot rides the post-reload capture in the result.
  const reloadSnap = await okOp(ctx.conn, "browser.reload", {
    sessionId: ctx.sessionId,
    includeSnapshot: true,
  });
  expect(snapshotText(reloadSnap)).toContain(`reload-count: ${countBefore + 2}`);
});

test("op: browser.reload on a fresh about:blank session is refused with not_allowed", async () => {
  // A session that never navigated sits on about:blank — a non-HTTPS
  // document. Reload must be refused with not_allowed BEFORE any
  // page.reload happens (no goto(currentUrl) fallback either).
  const { sessionId: sid } = await openSession();
  try {
    await errCodeOp(ctx.conn, "browser.reload", "not_allowed", { sessionId: sid });
  } finally {
    await op(ctx.conn, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
  }
});

test("op: browser.reload of the /reload-404 fixture reflects the post-reload status", async () => {
  // /reload-404 answers 200 on odd visits and 404 on even visits, so the
  // reload lands on the OPPOSITE status of the initial navigation. A 4xx
  // error page is a SUCCESSFUL navigation/reload carrying httpStatus (the
  // round-5 contract), not a generic navigator error.
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/reload-404",
  });
  const before = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  const beforeText = snapshotText(before);
  const first = /reload-404-visit: (\d+) status (ok|missing)/.exec(beforeText);
  expect(first).not.toBeNull();
  const visit = Number(first?.[1]);
  const expectedStatus = first?.[2] === "ok" ? 404 : 200;
  const expectedMarker = expectedStatus === 404 ? "missing" : "ok";

  const reload = await okOp(ctx.conn, "browser.reload", { sessionId: ctx.sessionId });
  // The result reflects the POST-reload response, not the pre-reload one.
  expect(reload.result?.httpStatus).toBe(expectedStatus);

  const after = await okOp(ctx.conn, "browser.snapshot", { sessionId: ctx.sessionId });
  expect(snapshotText(after)).toContain(`reload-404-visit: ${visit + 1} status ${expectedMarker}`);
  // Restore the login page for the following tests.
  await okOp(ctx.conn, "browser.navigate", { sessionId: ctx.sessionId, url: TARGET_URL });
});

test("screenshot on /frame-loading succeeds despite the never-committing /hang iframe (disclosure masking intact)", async () => {
  // Turnstile-interstitial shape, screenshot leg (ticket
  // bafyreia45kletk72gpwbyjxoycalfkh5p7tcdjq47rntjkta5otf3cfxkm): the
  // /hang iframe sits in page.frames() with no committed document while its
  // execution context is destroyed. Pre-fix, the disclosure mask locators
  // were built across EVERY frame, so page.screenshot's mask resolution
  // threw a raw Playwright error inside the wedged frame and the control API
  // answered 500 with a generic "internal error". The screenshot must now
  // SUCCEED (the wedged frame cannot contribute rendered content), while
  // masking and the reveal scans stay intact for every capturable frame.
  const { sessionId: sid } = await openSession();
  try {
    await okOp(ctx.conn, "browser.navigate", {
      sessionId: sid,
      url: "https://login.poc.test/frame-loading",
    });
    // Let the post-load script append the /hang iframe and start its
    // (never-committing) navigation.
    await sleep(3000);

    const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: sid });
    const snapText = snapshotText(snap);
    const mainPassRef = /textbox "Main password"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(snapText)?.[1];
    expect(mainPassRef).toBeDefined();

    // Fill the wrong-password secret into the MAIN frame password input.
    const fill = await okOp(ctx.conn, "browser.fill_secret", {
      sessionId: sid,
      secretKey: "poc-login-wrong",
      ref: mainPassRef as string,
      field: "password",
    });
    expect(JSON.stringify(fill.result?.filled)).toContain("password");

    // Core regression: this answered 500 navigator_error pre-fix.
    const shot = await okOp(ctx.conn, "browser.screenshot", { sessionId: sid });
    expect(shot.result?.mimeType).toBe("image/jpeg");
    // The main driver advertises NO browser_direct_media_v1 capability, so
    // the Hub answers the legacy inline base64.
    expect(typeof shot.result?.imageBase64).toBe("string");
    // No secret material anywhere in the response.
    expect(shot.raw).not.toContain("wrong-password-for-e2e");

    // The capturable CHILD frame is still protected: fill its password
    // input via the frame-qualified ref, reveal it with the in-frame
    // toggle, and the reveal scan must block the screenshot.
    const snap2 = await op(ctx.conn, "browser.snapshot", { sessionId: sid });
    const snapText2 = snapshotText(snap2);
    const childPassRef = /textbox "Child password"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(
      snapText2,
    )?.[1];
    const childToggleRef = /button "Show child password"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(
      snapText2,
    )?.[1];
    expect(childPassRef).toBeDefined();
    expect(childToggleRef).toBeDefined();
    await okOp(ctx.conn, "browser.fill_secret", {
      sessionId: sid,
      secretKey: "poc-login-wrong",
      ref: childPassRef as string,
      field: "password",
    });
    await okOp(ctx.conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: childToggleRef as string,
    });
    await sleep(500);

    const shotBlocked = await errCodeOp(
      ctx.conn,
      "browser.screenshot",
      "screenshot_blocked_sensitive",
      { sessionId: sid },
    );
    expect(shotBlocked.raw).not.toContain("wrong-password-for-e2e");

    // While the password is revealed, snapshots are blocked by the
    // round-3 reveal gate too (no plaintext snapshot leak); use the existing
    // toggle ref to hide it again, then the screenshot succeeds once more.
    const snap3 = await errCodeOp(ctx.conn, "browser.snapshot", "snapshot_blocked_sensitive", {
      sessionId: sid,
    });
    expect(snap3.raw).not.toContain("wrong-password-for-e2e");
    await okOp(ctx.conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: childToggleRef as string,
    });
    await sleep(500);
    const shot2 = await okOp(ctx.conn, "browser.screenshot", { sessionId: sid });
    expect(shot2.raw).not.toContain("wrong-password-for-e2e");
  } finally {
    await op(ctx.conn, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
  }
});

// ---------------------------------------------------------------------------
// Screenshot disclosure protection (ticket
// bafyreiatux7irhvxoqaww643lbqd33pxqcjspxkwtej6cuxea5j6bo6gba)
//
// Drives the /inline target page (JS-driven login: inline error without
// navigation, Show-password toggle) through a dedicated session:
//   1. failed login -> inline error, NO navigation -> screenshot SUCCEEDS
//      (password field still type=password, masked; error text visible);
//   2. Show password -> input flips to type=text -> screenshot BLOCKED with
//      screenshot_blocked_sensitive;
//   3. Hide password again -> screenshot SUCCEEDS;
//   4. reveal + navigate away -> injectedPasswords cleared -> SUCCEEDS.
// ---------------------------------------------------------------------------

test("screenshot disclosure: failed-login inline error, reveal block, hide/navigate recovery", async () => {
  // Dedicated session (the wrong-password secret was created in beforeAll —
  // creating a secret mid-suite would force-terminate all live sessions).
  const { sessionId } = await openSession();
  const sid = sessionId;

  try {
    // Navigate to the JS-driven inline login page.
    await okOp(ctx.conn, "browser.navigate", {
      sessionId: sid,
      url: "https://login.poc.test/inline",
    });

    // Snapshot to get the form refs.
    const snap = await okOp(ctx.conn, "browser.snapshot", { sessionId: sid });
    const snapText = snapshotText(snap);
    const submitRef = /button "Log in"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(snapText)?.[1];
    const toggleRef = /button "Show password"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(snapText)?.[1];
    expect(submitRef).toBeDefined();
    expect(toggleRef).toBeDefined();

    // Fill the WRONG-password secret.
    const fill = await okOp(ctx.conn, "browser.fill_secret", {
      sessionId: sid,
      secretKey: "poc-login-wrong",
    });
    expect(JSON.stringify(fill.result?.filled)).toContain("password");

    // (1) Submit -> failed login -> inline error WITHOUT navigation.
    const click = await okOp(ctx.conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: submitRef as string,
    });
    // The login fetch is async — wait for the inline error to render.
    await sleep(1500);
    // The URL must NOT have changed (same document, no navigation).
    expect(click.result?.urlChanged).toBe(false);

    // Verify the inline error is visible in a fresh snapshot.
    const snapErr = await okOp(ctx.conn, "browser.snapshot", { sessionId: sid });
    expect(snapshotText(snapErr)).toContain("Invalid username or password");

    // Screenshot SUCCEEDS: the password field is still type=password
    // (masked by the navigator), the inline error text is visible but does
    // not contain the password.
    const shot1 = await okOp(ctx.conn, "browser.screenshot", { sessionId: sid });
    expect(shot1.result?.mimeType).toBe("image/jpeg");
    // The main driver advertises NO browser_direct_media_v1 capability, so
    // the Hub answers the legacy inline base64 (fallback path pinned).
    expect(typeof shot1.result?.imageBase64).toBe("string");
    expect(shot1.result?.artifact).toBeUndefined();

    // (2) Show password -> input flips to type=text -> screenshot BLOCKED.
    // Re-snapshot for a fresh toggle ref (the submit changed the page).
    const snap2 = await op(ctx.conn, "browser.snapshot", { sessionId: sid });
    const toggleRef2 = /button "Show password"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(
      snapshotText(snap2),
    )?.[1];
    expect(toggleRef2).toBeDefined();
    await okOp(ctx.conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: toggleRef2 as string,
    });

    const shotBlocked = await errCodeOp(
      ctx.conn,
      "browser.screenshot",
      "screenshot_blocked_sensitive",
      { sessionId: sid },
    );
    // No password material in the error response.
    expect(shotBlocked.raw).not.toContain("wrong-password-for-e2e");

    // (3) While revealed, snapshots are refused by the reveal gate too;
    // click the existing toggle ref again to hide, then screenshot SUCCEEDS.
    const snap3 = await errCodeOp(ctx.conn, "browser.snapshot", "snapshot_blocked_sensitive", {
      sessionId: sid,
    });
    expect(snap3.raw).not.toContain("wrong-password-for-e2e");
    await okOp(ctx.conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: toggleRef2 as string,
    });

    await okOp(ctx.conn, "browser.screenshot", { sessionId: sid });

    // (4) Reveal again, then navigate away -> injectedPasswords cleared on
    // document change -> screenshot SUCCEEDS on the new page.
    const snap4 = await op(ctx.conn, "browser.snapshot", { sessionId: sid });
    const showRef2 = /button "Show password"[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(
      snapshotText(snap4),
    )?.[1];
    expect(showRef2).toBeDefined();
    await okOp(ctx.conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: showRef2 as string,
    });

    // Confirm it is blocked again while revealed.
    await errCodeOp(ctx.conn, "browser.screenshot", "screenshot_blocked_sensitive", {
      sessionId: sid,
    });

    // Navigate away (real document change) -> protection clears.
    await okOp(ctx.conn, "browser.navigate", { sessionId: sid, url: TARGET_URL });

    await okOp(ctx.conn, "browser.screenshot", { sessionId: sid });
  } finally {
    await op(ctx.conn, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
  }
});

// ---------------------------------------------------------------------------
// Round-3 finding E38: browser_snapshot must not leak an injected password
// that page JS mirrored into visible text. Fixture: /mirror copies the
// filled password into a <span> on every input event.
//   1. fill_secret -> the span now renders the password;
//   2. browser_snapshot is REFUSED with snapshot_blocked_sensitive and the
//      response never contains the password (pre-fix it returned plaintext);
//   3. browser_screenshot is blocked too (same reveal, screenshot channel);
//   4. navigate away -> real document change clears the set -> snapshot ok.
// ---------------------------------------------------------------------------

test("snapshot disclosure: a page mirroring the filled password into visible text refuses the snapshot (round-3 E38)", async () => {
  const { sessionId } = await openSession();
  const sid = sessionId;

  try {
    await okOp(ctx.conn, "browser.navigate", {
      sessionId: sid,
      url: "https://login.poc.test/mirror",
    });

    // Generic fill of the wrong-password secret (created in beforeAll).
    const fill = await okOp(ctx.conn, "browser.fill_secret", {
      sessionId: sid,
      secretKey: "poc-login-wrong",
    });
    expect(JSON.stringify(fill.result?.filled)).toContain("password");

    // (2) The page JS mirrored the password into the visible span on input.
    // The snapshot must be refused closed — and never contain the password.
    const snap = await errCodeOp(ctx.conn, "browser.snapshot", "snapshot_blocked_sensitive", {
      sessionId: sid,
    });
    expect(snap.raw).not.toContain("wrong-password-for-e2e");

    // (3) The screenshot channel is blocked by the same reveal.
    const shot = await errCodeOp(ctx.conn, "browser.screenshot", "screenshot_blocked_sensitive", {
      sessionId: sid,
    });
    expect(shot.raw).not.toContain("wrong-password-for-e2e");

    // (4) Navigate away (real document change) -> protection clears.
    await okOp(ctx.conn, "browser.navigate", { sessionId: sid, url: TARGET_URL });

    await okOp(ctx.conn, "browser.snapshot", { sessionId: sid });
  } finally {
    await op(ctx.conn, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
  }
});

// ---------------------------------------------------------------------------
// Binary streaming Phase 0: browser_screenshot via the direct :9444 artifact
// path (ticket bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq).
// A second exclave connection advertises browser_direct_media_v1 in HELLO;
// the Hub answers browser.screenshot with a metadata-only artifact
// descriptor (no base64 in the op result) and the driver fetches the raw
// bytes directly from the navigator ingress (published on the host as
// 127.0.0.1:19444) with the session grant — the same TLS + SPKI pin + grant
// semantics as the READY pool.
// ---------------------------------------------------------------------------

test("media: browser_screenshot via the direct :9444 artifact path (browser_direct_media_v1)", async () => {
  const creds2 = await mintExclave("browser-e2e-driver-media");
  const { conn: conn2 } = await connectExclave(creds2, {
    capabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
  });
  try {
    const open = await okOp(conn2, "browser.open", {});
    const sid = open.result?.sessionId as string;
    const grant = open.result?.grant as unknown as EgressGrant;
    expect(grant?.sessionId).toBe(sid);
    writeGrant(sid, grant);
    await waitForTunnelReady(sid, 90_000);

    await okOp(conn2, "browser.navigate", { sessionId: sid, url: TARGET_URL });

    const shot = await okOp(conn2, "browser.screenshot", { sessionId: sid });
    // Descriptor only — no base64 ever rode the ops frame.
    expect(shot.result?.imageBase64).toBeUndefined();
    const artifact = shot.result?.artifact as MediaArtifactDescriptor;
    expect(artifact.artifactId).toMatch(/^[0-9a-f]{32}$/);
    expect(artifact.mimeType).toBe("image/jpeg");
    expect(artifact.byteLength).toBeGreaterThan(0);
    expect(artifact.byteLength).toBeLessThanOrEqual(2 * 1024 * 1024);
    expect(artifact.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(artifact.expiresAt).toBeGreaterThan(Date.now());

    // Fetch the raw bytes over the direct :9444 path (host-published ingress port).
    const hostGrant: EgressGrant = {
      ...grant,
      ingressHost: "127.0.0.1",
      ingressPort: INGRESS_PUBLISHED_PORT,
    };
    const bytes = await fetchArtifactBytes(hostGrant, artifact);
    expect(bytes.length).toBe(artifact.byteLength);
    expect(bytes[0]).toBe(0xff);
    expect(bytes[1]).toBe(0xd8); // JPEG magic
    // fetchArtifactBytes already verified the sha256 against the descriptor.

    // After browser.close the navigator session is revoked: the same fetch
    // now answers 410 revoked (tombstone) — the artifact is gone with it.
    await okOp(conn2, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
    await expect(fetchArtifactBytes(hostGrant, artifact)).rejects.toMatchObject({
      code: "revoked",
    });
  } finally {
    conn2.close();
  }
});

// ---------------------------------------------------------------------------
// Navigator file download support: an attachment navigation and a
// click-triggered download answer metadata-only download descriptors; the
// bytes are fetched over the direct :9444 media path (sha256-verified) and
// die with the session. A 4xx attachment response (empty body) answers a
// successful navigation with httpStatus and NO download descriptor (0.9.6).
// ---------------------------------------------------------------------------

test("downloads: attachment navigation + click download descriptors, :9444 byte fetch, close invalidation", async () => {
  const creds = await mintExclave("browser-e2e-driver-download");
  const { conn } = await connectExclave(creds, {
    capabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
  });
  try {
    const open = await okOp(conn, "browser.open", {});
    const sid = open.result?.sessionId as string;
    const grant = open.result?.grant as unknown as EgressGrant;
    expect(grant?.sessionId).toBe(sid);
    writeGrant(sid, grant);
    await waitForTunnelReady(sid, 90_000);

    // (1) Navigate straight to the attachment route: page.goto rejects with
    // "Download is starting" navigator-side, treated as a SUCCESSFUL
    // navigation carrying the metadata-only download descriptor.
    const nav = await okOp(conn, "browser.navigate", {
      sessionId: sid,
      url: "https://login.poc.test/download",
    });
    const download = nav.result?.download as DownloadArtifactDescriptor | undefined;
    expect(download).toBeDefined();
    expect(download?.filename).toBe("e2e-download.bin");
    expect(download?.mimeType).toBe("application/octet-stream");
    expect(download?.byteLength).toBe(DOWNLOAD_PAYLOAD.length);
    expect(download?.sha256).toBe(createHash("sha256").update(DOWNLOAD_PAYLOAD).digest("hex"));
    expect(download?.expiresAt).toBeGreaterThan(Date.now());
    // The result URL is the attachment response URL (HTTPS), not the
    // previous about:blank page.
    expect(nav.result?.url).toBe("https://login.poc.test/download");

    // The strict media descriptor DTO does not carry the download-only
    // `filename` key, so the media descriptor is rebuilt field-by-field
    // (the same pattern as the exclave client's browser_download_save).
    const mediaDescriptor: MediaArtifactDescriptor = {
      artifactId: download?.artifactId as string,
      mimeType: download?.mimeType as string,
      byteLength: download?.byteLength as number,
      sha256: download?.sha256 as string,
      expiresAt: download?.expiresAt as number,
    };
    const hostGrant: EgressGrant = {
      ...grant,
      ingressHost: "127.0.0.1",
      ingressPort: INGRESS_PUBLISHED_PORT,
    };
    // (2) The bytes fetch over the direct :9444 path (fetchArtifactBytes
    // verifies the sha256 against the descriptor) and match the fixture.
    const bytes = await fetchArtifactBytes(hostGrant, mediaDescriptor);
    expect(bytes.equals(DOWNLOAD_PAYLOAD)).toBe(true);

    // (3) browser.downloads lists the session's recent download descriptors.
    const list = await okOp(conn, "browser.downloads", { sessionId: sid });
    const downloads = list.result?.downloads as DownloadArtifactDescriptor[];
    expect(Array.isArray(downloads)).toBe(true);
    expect(downloads.some((d) => d.artifactId === download?.artifactId)).toBe(true);

    // (4) 0.9.6 regression (ticket
    // bafyreidoxynl4k3yriyi35bm7e5uomkiky3x27tewjeicd3uume2hr64gu): a 404
    // attachment response with an EMPTY body must answer a SUCCESSFUL
    // navigation carrying httpStatus 404 and NO download descriptor - not
    // the generic navigator_error - and nothing may be ingested.
    const navMissing = await okOp(conn, "browser.navigate", {
      sessionId: sid,
      url: "https://login.poc.test/missing-download",
    });
    expect(navMissing.result?.httpStatus).toBe(404);
    expect(navMissing.result?.url).toBe("https://login.poc.test/missing-download");
    expect(navMissing.result?.download).toBeUndefined();
    const listAfterMissing = await okOp(conn, "browser.downloads", { sessionId: sid });
    const downloadsAfterMissing = listAfterMissing.result
      ?.downloads as DownloadArtifactDescriptor[];
    // The ring buffer is unchanged: still exactly the earlier descriptor.
    expect(downloadsAfterMissing).toHaveLength(downloads.length);
    expect(downloadsAfterMissing.some((d) => d.artifactId === download?.artifactId)).toBe(true);
    // The session stays usable - the next navigation (step 5) succeeds.

    // (5) Click-triggered download: the /download-page link attaches the
    // descriptor DIRECTLY to the browser.act result (the attachment response
    // is observed during the action, so act waits event-driven for the
    // download event — no ring-buffer fallback needed for a direct click).
    await okOp(conn, "browser.navigate", {
      sessionId: sid,
      url: "https://login.poc.test/download-page",
    });
    const snap = await okOp(conn, "browser.snapshot", { sessionId: sid });
    // Refs may carry a frame prefix (fNeN) — the suite's established shape.
    const linkRef = /link[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(snapshotText(snap))?.[1];
    expect(linkRef).toBeDefined();
    const click = await okOp(conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: linkRef,
    });
    const clickDownload = click.result?.download as DownloadArtifactDescriptor | undefined;
    expect(clickDownload?.filename).toBe("e2e-download.bin");
    expect(clickDownload?.byteLength).toBe(DOWNLOAD_PAYLOAD.length);
    expect(clickDownload?.artifactId).not.toBe(download?.artifactId);

    // (6) Async JS-triggered download: the /async-download button starts the
    // /download navigation 1.5 s AFTER the click, so the act result cannot
    // carry the descriptor — the session ring buffer records it and
    // browser.downloads lists it (the async download contract).
    await okOp(conn, "browser.navigate", {
      sessionId: sid,
      url: "https://login.poc.test/async-download",
    });
    const snapAsync = await okOp(conn, "browser.snapshot", { sessionId: sid });
    const buttonRef = /button[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(snapshotText(snapAsync))?.[1];
    expect(buttonRef).toBeDefined();
    const asyncClick = await okOp(conn, "browser.act", {
      sessionId: sid,
      action: "click",
      ref: buttonRef,
    });
    // The download fires 1.5 s after the click — after act returned.
    expect(asyncClick.result?.download).toBeUndefined();
    let asyncDownload: DownloadArtifactDescriptor | undefined;
    for (let i = 0; i < 20 && asyncDownload === undefined; i++) {
      await sleep(500);
      const later = await op(conn, "browser.downloads", { sessionId: sid });
      const downloads = (later.result?.downloads ?? []) as DownloadArtifactDescriptor[];
      asyncDownload = downloads.find(
        (d) =>
          d.filename === "e2e-download.bin" &&
          d.artifactId !== download?.artifactId &&
          d.artifactId !== clickDownload?.artifactId,
      );
    }
    expect(asyncDownload?.filename).toBe("e2e-download.bin");
    expect(asyncDownload?.byteLength).toBe(DOWNLOAD_PAYLOAD.length);

    // (7) After browser.close the session is revoked: the artifact fetch
    // dies with it (410 revoked tombstone).
    await okOp(conn, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
    await expect(fetchArtifactBytes(hostGrant, mediaDescriptor)).rejects.toMatchObject({
      code: "revoked",
    });
  } finally {
    conn.close();
  }
});

// ---------------------------------------------------------------------------
// Binary streaming Phase 1 (ticket
// bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq): HTTP Range
// (RFC 9110) on the direct :9444 artifact path, opt-in recordVideo .webm
// finalized at close, and the Hub's operator-authenticated Web-UI relay
// GET /api/browser/sessions/:id/artifacts/:artifactId.
// ---------------------------------------------------------------------------

/** Raw grant-authenticated media request over the host-published ingress. */
async function rawMediaGet(
  hostGrant: EgressGrant,
  artifactId: string,
  range?: string,
): Promise<Response> {
  return fetch(`https://127.0.0.1:${INGRESS_PUBLISHED_PORT}/media/artifacts/${artifactId}`, {
    headers: {
      authorization: `Bearer ${hostGrant.token}`,
      "x-muzzle-session-id": hostGrant.sessionId,
      "x-muzzle-exclave-id": hostGrant.exclaveId,
      "x-muzzle-hub-boot-id": hostGrant.hubBootId,
      "x-muzzle-grant-expires-at": String(hostGrant.grantExpiresAt),
      ...(range !== undefined ? { range } : {}),
      connection: "close",
    },
    // Test-only: the ingress presents the e2e-CA cert, which this host does
    // not trust — the SPKI pin check in the real client covers identity.
    tls: { rejectUnauthorized: false },
  } as RequestInit);
}

test("media phase 1: Range 206/416/400 on the direct :9444 artifact path", async () => {
  const creds = await mintExclave("browser-e2e-driver-range");
  const { conn } = await connectExclave(creds, {
    capabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
  });
  try {
    const open = await okOp(conn, "browser.open", {});
    const sid = open.result?.sessionId as string;
    const grant = open.result?.grant as unknown as EgressGrant;
    writeGrant(sid, grant);
    await waitForTunnelReady(sid, 90_000);

    await okOp(conn, "browser.navigate", { sessionId: sid, url: TARGET_URL });

    const shot = await okOp(conn, "browser.screenshot", { sessionId: sid });
    const artifact = shot.result?.artifact as MediaArtifactDescriptor;
    const hostGrant: EgressGrant = {
      ...grant,
      ingressHost: "127.0.0.1",
      ingressPort: INGRESS_PUBLISHED_PORT,
    };

    // Whole-artifact 200 still works and advertises Accept-Ranges.
    const full = await fetchArtifactBytes(hostGrant, artifact);
    expect(full.length).toBe(artifact.byteLength);
    const head200 = await rawMediaGet(hostGrant, artifact.artifactId);
    expect(head200.status).toBe(200);
    expect(head200.headers.get("accept-ranges")).toBe("bytes");
    expect(head200.headers.get("content-length")).toBe(String(artifact.byteLength));

    // 206 single ranges via the exclave client range fetcher.
    const mid = await fetchArtifactRangeBytes(hostGrant, artifact, { start: 10, end: 99 });
    expect(mid).toMatchObject({ start: 10, end: 99, total: artifact.byteLength });
    expect(mid.data.equals(full.subarray(10, 100))).toBe(true);
    const tail = await fetchArtifactRangeBytes(hostGrant, artifact, {
      start: artifact.byteLength - 8,
    });
    expect(tail.data.equals(full.subarray(full.length - 8))).toBe(true);
    const suffix = await fetchArtifactRangeBytes(hostGrant, artifact, { suffix: 16 });
    expect(suffix.data.equals(full.subarray(full.length - 16))).toBe(true);
    // A whole-artifact range verifies the sha256 (it covers the whole body).
    const whole = await fetchArtifactRangeBytes(hostGrant, artifact, { start: 0 });
    expect(whole.data.equals(full)).toBe(true);

    // Raw wire checks: 206 framing, 416 multi/unsatisfiable, 400 syntax.
    const r206 = await rawMediaGet(hostGrant, artifact.artifactId, "bytes=4-9");
    expect(r206.status).toBe(206);
    expect(r206.headers.get("content-range")).toBe(`bytes 4-9/${artifact.byteLength}`);
    expect(r206.headers.get("content-length")).toBe("6");
    expect(r206.headers.get("accept-ranges")).toBe("bytes");
    expect(Buffer.from(await r206.arrayBuffer()).equals(full.subarray(4, 10))).toBe(true);

    const r416multi = await rawMediaGet(hostGrant, artifact.artifactId, "bytes=0-1,3-4");
    expect(r416multi.status).toBe(416);
    expect(r416multi.headers.get("content-range")).toBe(`bytes */${artifact.byteLength}`);

    const r416unsat = await rawMediaGet(
      hostGrant,
      artifact.artifactId,
      `bytes=${artifact.byteLength}-`,
    );
    expect(r416unsat.status).toBe(416);
    expect(r416unsat.headers.get("content-range")).toBe(`bytes */${artifact.byteLength}`);

    const r400 = await rawMediaGet(hostGrant, artifact.artifactId, "bytes=zz");
    expect(r400.status).toBe(400);

    // The client-side fetcher maps an unsatisfiable spec to 416 without dialing.
    await expect(
      fetchArtifactRangeBytes(hostGrant, artifact, { start: artifact.byteLength }),
    ).rejects.toMatchObject({ code: "range_not_satisfiable", httpStatus: 416 });

    // After close the session is revoked: ranges answer 410 like whole fetches.
    await okOp(conn, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
    await expect(
      fetchArtifactRangeBytes(hostGrant, artifact, { start: 0, end: 1 }),
    ).rejects.toMatchObject({ code: "revoked" });
    const rAfter = await rawMediaGet(hostGrant, artifact.artifactId, "bytes=0-1");
    expect(rAfter.status).toBe(410);
  } finally {
    conn.close();
  }
});

test("media phase 1: recordVideo .webm finalized at close, fetched via :9444 and the Hub relay", async () => {
  const creds = await mintExclave("browser-e2e-driver-video");
  const { conn } = await connectExclave(creds, {
    capabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY],
  });
  try {
    const open = await okOp(conn, "browser.open", { recordVideo: true });
    const sid = open.result?.sessionId as string;
    const grant = open.result?.grant as unknown as EgressGrant;
    writeGrant(sid, grant);
    await waitForTunnelReady(sid, 90_000);

    await okOp(conn, "browser.navigate", { sessionId: sid, url: TARGET_URL });
    // Let the page record a little, and prove screenshots still work alongside.
    await sleep(3_000);
    const shot = await okOp(conn, "browser.screenshot", { sessionId: sid });
    expect(shot.result?.artifact).toBeDefined();

    // Close finalizes the video: the close answer carries the descriptor.
    const close = await okOp(conn, "browser.close", { sessionId: sid });
    const recording = close.result?.recording as MediaArtifactDescriptor | undefined;
    expect(recording).toBeDefined();
    expect(recording?.mimeType).toBe("video/webm");
    expect(recording?.byteLength).toBeGreaterThan(4);
    expect(recording?.byteLength).toBeLessThanOrEqual(20 * 1024 * 1024);
    expect(recording?.sha256).toMatch(/^[0-9a-f]{64}$/);
    // Metadata only — the op frame carries no bytes.
    expect(JSON.stringify(close.result).length).toBeLessThan(4096);
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
    const rec = recording as MediaArtifactDescriptor;

    const hostGrant: EgressGrant = {
      ...grant,
      ingressHost: "127.0.0.1",
      ingressPort: INGRESS_PUBLISHED_PORT,
    };

    // Whole recording over the direct :9444 path inside the retention window
    // (sha256 verified by the fetcher since the range covers everything).
    const video = await fetchArtifactRangeBytes(hostGrant, rec, { start: 0 });
    expect(video.data.length).toBe(rec.byteLength);
    expect(video.data[0]).toBe(0x1a);
    expect(video.data[1]).toBe(0x45);
    expect(video.data[2]).toBe(0xdf);
    expect(video.data[3]).toBe(0xa3); // EBML/webm magic
    const head = await fetchArtifactRangeBytes(hostGrant, rec, { start: 0, end: 3 });
    expect(head.data.equals(video.data.subarray(0, 4))).toBe(true);
    expect(head).toMatchObject({ start: 0, end: 3, total: rec.byteLength });

    // Hub Web-UI relay (admin auth): full 200, 206 range, 416 unsatisfiable,
    // and the same answers for the screenshot artifact of a live session.
    const relayBase = `/api/browser/sessions/${sid}/artifacts`;
    const relayFull = await hubApi(`${relayBase}/${rec.artifactId}`);
    expect(relayFull.status).toBe(200);
    expect(relayFull.headers.get("accept-ranges")).toBe("bytes");
    expect(Buffer.from(await relayFull.arrayBuffer()).equals(video.data)).toBe(true);

    const relayRange = await hubApi(`${relayBase}/${rec.artifactId}`, {
      headers: { range: "bytes=0-3" },
    });
    expect(relayRange.status).toBe(206);
    expect(relayRange.headers.get("content-range")).toBe(`bytes 0-3/${rec.byteLength}`);
    expect(Buffer.from(await relayRange.arrayBuffer()).equals(video.data.subarray(0, 4))).toBe(
      true,
    );

    const relay416 = await hubApi(`${relayBase}/${rec.artifactId}`, {
      headers: { range: `bytes=${rec.byteLength}-` },
    });
    expect(relay416.status).toBe(416);
    expect(relay416.headers.get("content-range")).toBe(`bytes */${rec.byteLength}`);

    // No open route: unauthenticated → 401; foreign artifactId → 404.
    const noAuth = await fetch(`${HUB}${relayBase}/${rec.artifactId}`);
    expect(noAuth.status).toBe(401);
    const foreign = await hubApi(`${relayBase}/${"0".repeat(32)}`);
    expect(foreign.status).toBe(404);

    // The bounded post-close retention ends in a full revoke: the direct path
    // answers 410 (the overlay sets NAVIGATOR_MEDIA_RETENTION_MS=20000).
    await waitFor(
      async () => {
        const res = await rawMediaGet(hostGrant, rec.artifactId);
        return res.status === 410;
      },
      45_000,
      "direct media path answers 410 after the retention window",
    );
  } finally {
    conn.close();
  }
});

// ---------------------------------------------------------------------------
// Egress policy enforcement (no domain allowlist — port + SSRF only)
// ---------------------------------------------------------------------------

test("policy: navigation to a non-443 port is refused by the exclave dialer (single owner)", async () => {
  // The Hub no longer pre-checks ports: the navigate call reaches the
  // navigator, the browser CONNECTs login.poc.test:8443 through the tunnel,
  // and the exclave policy dialer — the single owner of port enforcement —
  // denies it (bad_port → policy_denied 403), which surfaces back through
  // the navigator as not_allowed. Proven via the exclave agent's
  // connect_denied log, not via a Hub-side upfront refusal.
  await errCodeOp(ctx.conn, "browser.navigate", "not_allowed", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test:8443/",
  });
  await waitFor(
    async () => compose("logs", "--no-color", "exclave").includes('"port":8443'),
    30_000,
    "exclave agent connect_denied log for port 8443",
  );
  const logs = compose("logs", "--no-color", "exclave");
  expect(logs).toContain('"event":"egress.manager.connect_denied"');
  expect(logs).toContain('"code":"bad_port"');
});

test("policy: redirect to another host is followed and fails at the exclave dialer", async () => {
  // No host allowlist is enforced anywhere: the browser FOLLOWS the 302 to
  // disallowed.example, and the exclave policy dialer is what stops the
  // egress — disallowed.example does not resolve, so the dial is denied
  // (resolve_failed) and the navigation fails. The decision and its reason
  // are visible in the exclave agent's connect_denied log.
  await errOp(ctx.conn, "browser.navigate", {
    sessionId: ctx.sessionId,
    url: "https://login.poc.test/redirect",
  });
  await waitFor(
    async () => compose("logs", "--no-color", "exclave").includes('"host":"disallowed.example"'),
    30_000,
    "exclave agent connect_denied log for disallowed.example",
  );
  const logs = compose("logs", "--no-color", "exclave");
  expect(logs).toContain('"event":"egress.manager.connect_denied"');
  // Restore the login page for the following tests.
  await okOp(ctx.conn, "browser.navigate", { sessionId: ctx.sessionId, url: TARGET_URL });
});

// ---------------------------------------------------------------------------
// Ingress auth negative (bad token phase-1 request)
// ---------------------------------------------------------------------------

test("auth: a phase-1 ready request with a wrong token is rejected (401 auth)", async () => {
  // Run inside the exclave agent container (it has network reach to the
  // ingress on egress_net): dial navigator:9444 over TLS, send the standard
  // HTTP POST /egress/ready upgrade request for the live session with a
  // WRONG token, and print the status line + X-Muzzle-Error header.
  const script = `
    const tls = await import("node:tls");
    const sock = tls.connect({ host: "navigator", port: 9444, rejectUnauthorized: false });
    await new Promise((r) => sock.once("secureConnect", r));
    const answer = new Promise((r) => {
      let buf = Buffer.alloc(0);
      sock.on("data", (c) => {
        buf = Buffer.concat([buf, c]);
        const i = buf.indexOf("\\r\\n\\r\\n");
        if (i !== -1) r(buf.subarray(0, i).toString());
      });
      sock.on("close", () => r(buf.toString()));
      sock.on("error", () => r(buf.toString()));
    });
    sock.write(
      "POST /egress/ready HTTP/1.1\\r\\n" +
      "Host: navigator:9444\\r\\n" +
      "Connection: Upgrade\\r\\n" +
      "Upgrade: muzzle-egress-connect\\r\\n" +
      "Authorization: Bearer " + "0".repeat(64) + "\\r\\n" +
      "X-Muzzle-Session-Id: ${ctx.sessionId}\\r\\n" +
      "X-Muzzle-Exclave-Id: ${ctx.exclaveId}\\r\\n" +
      "X-Muzzle-Hub-Boot-Id: 123e4567-e89b-42d3-a456-426614174000\\r\\n" +
      "X-Muzzle-Grant-Expires-At: " + (Date.now() + 60000) + "\\r\\n" +
      "\\r\\n",
    );
    console.log(await answer);
    sock.destroy();
  `;
  const out = composeExec("exclave", "bun", "-e", script);
  expect(out).toContain("401");
  expect(out).toContain("x-muzzle-error: auth");
});

// ---------------------------------------------------------------------------
// 0.9.3 inline visual feedback: autoScreenshot "on_change" end-to-end
// (own session — the stack allows 2 concurrent sessions per exclave; the
// main flow session stays open alongside). Scenario: navigate attaches an
// image -> no-op act dedups (screenshotUnchanged) -> fill_secret never
// captures -> act on the password page is suppressed (sensitive_page) ->
// navigate away resumes the image. The first navigate is retried with
// fresh sessions when the randomized Camoufox viewport makes the inline
// JPEG exceed the base64 cap (structured screenshotOmitted "too_large").
// ---------------------------------------------------------------------------

test("0.9.3: autoScreenshot on_change attaches, dedups, suppresses on sensitive pages and resumes", async () => {
  const inlineUrl = `${new URL(TARGET_URL).origin}/inline`;
  // 0.9.3 benchmark instrumentation: wall-clock ms of each op (printed for
  // docs/benchmarks/inline-visual-0.9.3.md; single-sample, compose stack).
  const timings: Record<string, number> = {};
  const timed = async <T>(label: string, fn: () => Promise<T>): Promise<T> => {
    const start = performance.now();
    const value = await fn();
    timings[label] = Math.round(performance.now() - start);
    return value;
  };

  // Camoufox draws a random fingerprint/screen size per ephemeral launch.
  // On large randomized viewports the inline JPEG (even at quality 20)
  // exceeds the 48 KiB base64 cap, and Navigator correctly answers the
  // structured screenshotOmitted: "too_large". That is documented product
  // behavior, not a test failure: retry with a fresh session (new random
  // fingerprint) until one fits. Retry navigates are setup overhead and
  // are NOT measured — timings.navigate_with_capture_ms records only the
  // adopted (successful) attempt's navigate.
  const MAX_NAV_ATTEMPTS = 8;
  let adoptedSessionId: string | undefined;
  let adoptedNav: OpReply | undefined;
  let lastTooLargeRaw = "";
  for (let attempt = 1; attempt <= MAX_NAV_ATTEMPTS; attempt++) {
    const open = await okOp(ctx.conn, "browser.open", { autoScreenshot: "on_change" });
    const attemptSessionId = open.result?.sessionId as string;
    writeGrant(attemptSessionId, open.result?.grant as Record<string, unknown>);
    let adopted = false;
    try {
      await waitForTunnelReady(attemptSessionId, 90_000);
      const navStart = performance.now();
      const attemptNav = await callOp(ctx.conn, "browser.navigate", {
        sessionId: attemptSessionId,
        url: inlineUrl,
      });
      const navElapsedMs = Math.round(performance.now() - navStart);
      ctx.opResponses.push(attemptNav.raw);
      if (attemptNav.ok && attemptNav.result?.screenshotOmitted === "too_large") {
        // Randomized viewport too large for the inline cap: drop this
        // session (cleanup in finally below) and retry with a fresh one.
        lastTooLargeRaw = attemptNav.raw;
        console.log(
          `0.9.3 autoScreenshot: attempt ${attempt}/${MAX_NAV_ATTEMPTS} returned ` +
            `screenshotOmitted "too_large" (randomized viewport over the 48 KiB inline ` +
            `cap); retrying with a fresh session/fingerprint`,
        );
        continue;
      }
      expect(attemptNav.ok, attemptNav.raw).toBe(true);
      adoptedSessionId = attemptSessionId;
      adoptedNav = attemptNav;
      timings.navigate_with_capture_ms = navElapsedMs;
      adopted = true;
      break;
    } finally {
      if (!adopted) {
        // Retried or failed attempt: always release session, grant, tunnel.
        const close = await callOp(ctx.conn, "browser.close", {
          sessionId: attemptSessionId,
        }).catch(() => undefined);
        if (close) ctx.opResponses.push(close.raw);
        removeGrant(attemptSessionId);
        await waitForTunnelDown(attemptSessionId, 60_000).catch(() => {});
      }
    }
  }
  const sessionId = adoptedSessionId;
  const nav = adoptedNav;
  if (sessionId === undefined || nav === undefined) {
    throw new Error(
      `0.9.3 autoScreenshot: all ${MAX_NAV_ATTEMPTS} fresh-session navigate attempts ` +
        `returned screenshotOmitted "too_large" (randomized Camoufox viewport too large ` +
        `for the 48 KiB inline JPEG cap). Last raw response: ${lastTooLargeRaw}`,
    );
  }
  try {
    // 1. navigate: the inline JPEG rides in the op result (captured on the
    // adopted attempt above; retry attempts are excluded from the timing).
    expect(nav.ok, nav.raw).toBe(true);
    const shot1 = nav.result?.screenshot as Record<string, unknown> | undefined;
    expect(shot1?.mimeType, nav.raw).toBe("image/jpeg");
    expect(typeof shot1?.imageBase64).toBe("string");
    const shot1Base64 = shot1?.imageBase64 as string;
    expect(shot1Base64.length).toBeGreaterThan(0);
    expect(typeof shot1?.bytes).toBe("number");
    expect(nav.result?.screenshotOmitted, nav.raw).toBeUndefined();
    expect(nav.result?.screenshotUnchanged, nav.raw).toBeUndefined();

    // 2. no-op act (click on empty page space): the frame hash is unchanged
    // — 0 image bytes re-sent, screenshotUnchanged instead.
    const noop = await timed("noop_act_with_dedup_ms", () =>
      callOp(ctx.conn, "browser.act", {
        sessionId,
        action: "click_at",
        x: 1000,
        y: 600,
      }),
    );
    ctx.opResponses.push(noop.raw);
    expect(noop.ok).toBe(true);
    expect(noop.result?.screenshot).toBeUndefined();
    expect(noop.result?.screenshotOmitted).toBeUndefined();
    expect(noop.result?.screenshotUnchanged).toBe(true);

    // 3. fill_secret: NEVER captures, even with autoScreenshot on_change.
    const fill = await okOp(ctx.conn, "browser.fill_secret", { sessionId, secretKey: "poc-login" });
    expect(JSON.stringify(fill.result?.filled)).toContain("password");
    expect(fill.result?.screenshot).toBeUndefined();
    expect(fill.result?.screenshotOmitted).toBeUndefined();
    expect(fill.result?.screenshotUnchanged).toBeUndefined();

    // 4. act on the password page (password now armed): the automatic
    // capture is suppressed WITHOUT touching pixels.
    const onPasswordPage = await okOp(ctx.conn, "browser.act", {
      sessionId,
      action: "click_at",
      x: 1000,
      y: 600,
    });
    expect(onPasswordPage.result?.screenshot).toBeUndefined();
    expect(onPasswordPage.result?.screenshotOmitted).toBe("sensitive_page");
    expect(onPasswordPage.result?.screenshotUnchanged).toBeUndefined();

    // 5. navigate away (real navigation clears the armed set): the image
    // resumes. /echo-peer is a static text page on the same target.
    const away = await timed("navigate_away_with_capture_ms", () =>
      callOp(ctx.conn, "browser.navigate", {
        sessionId,
        url: `${new URL(TARGET_URL).origin}/echo-peer`,
      }),
    );
    ctx.opResponses.push(away.raw);
    expect(away.ok).toBe(true);
    const shot2 = away.result?.screenshot as Record<string, unknown> | undefined;
    expect(shot2?.mimeType).toBe("image/jpeg");
    expect(typeof shot2?.imageBase64).toBe("string");
    expect(away.result?.screenshotOmitted).toBeUndefined();
    // Benchmark evidence for docs/benchmarks/inline-visual-0.9.3.md.
    console.log(`0.9.3 inline timings: ${JSON.stringify(timings)}`);
    console.log(
      `0.9.3 inline wire bytes: navigate screenshot base64 length=${shot1Base64.length}, bytes=${shot1?.bytes}`,
    );
  } finally {
    await op(ctx.conn, "browser.close", { sessionId });
    removeGrant(sessionId);
    await waitForTunnelDown(sessionId, 60_000).catch(() => {});
  }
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
  // The reply rules are SYN-guarded so a fresh outbound SYN can never
  // match them (the old unguarded --sport rules allowed any outbound TCP
  // bound to the service ports). iptables-nft normalizes "! --syn" in
  // listings to "! --tcp-flags FIN,SYN,RST,ACK SYN" — match both forms.
  const synGuard = `! (?:--syn|--tcp-flags FIN,SYN,RST,ACK SYN)`;
  // The control reply rule is destination-scoped to the control CIDR.
  // iptables-nft listings print -d/-s BEFORE -p tcp, so the scope match
  // must lead the protocol match.
  const controlCidr = process.env.MUZZLE_NAVIGATOR_NET_SUBNET ?? "172.28.0.0/24";
  const cidrRe = controlCidr.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  expect(out).toMatch(
    new RegExp(`-A OUTPUT -d ${cidrRe} -p tcp (?:-m tcp )?--sport 9300 ${synGuard} -j ACCEPT`),
  );
  expect(out).toMatch(
    new RegExp(`-A OUTPUT -p tcp (?:-m tcp )?--sport 9444 ${synGuard} -j ACCEPT`),
  );
  expect((out.match(/-A OUTPUT -p udp -j REJECT/g) ?? []).length).toBeGreaterThanOrEqual(2);
});

test("isolation: control port is firewalled on INPUT to the control network only", () => {
  // Only the navigator_net subnet may open connections to :9300; every
  // other source (e.g. egress_net peers) is dropped before the listener.
  // Local delivery (lo) is dropped FIRST — a process inside the container
  // (including the browser uid) cannot hairpin via the container's own
  // address. iptables-nft listings print -s BEFORE -p tcp.
  const controlCidr = process.env.MUZZLE_NAVIGATOR_NET_SUBNET ?? "172.28.0.0/24";
  const cidrRe = controlCidr.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const out = composeExec("navigator", "sh", "-c", "iptables -S INPUT");
  expect(out).toMatch(/-A INPUT -i lo -p tcp (?:-m tcp )?--dport 9300 -j DROP/);
  expect(out).toMatch(
    new RegExp(`-A INPUT -s ${cidrRe} -p tcp (?:-m tcp )?--dport 9300 -j ACCEPT`),
  );
  expect(out).toMatch(/-A INPUT -p tcp (?:-m tcp )?--dport 9300 -j DROP/);
  // The ingress port must NOT be INPUT-filtered: exclave hosts live outside
  // compose and dial in from arbitrary addresses.
  expect(out).not.toMatch(/-A INPUT -p tcp (?:-m tcp )?--dport 9444 -j DROP/);
});

test("isolation: egress_net peers cannot reach the navigator control API", async () => {
  // From the exclave agent container (on egress_net), the control port
  // must be unreachable — no listener on that interface AND an INPUT drop.
  // The Hub-side reachability is proven by "control: Hub reaches the
  // navigator over navigator_net" above.
  const out = composeExec(
    "exclave",
    "bun",
    "-e",
    'fetch("https://navigator:9300/health", { signal: AbortSignal.timeout(5000), tls: { rejectUnauthorized: false } }).then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED " + e.message))',
  );
  expect(out).toContain("BLOCKED");
  expect(out).not.toContain("REACHED");
});

test("isolation: ip6tables carries NO source-port rules (IPv6 egress bypass closed)", () => {
  // The listeners bind IPv4 (0.0.0.0) only, so ip6tables must have no
  // --sport rules at all — the old rules let a compromised browser bind
  // [::]:9300/[::]:9444 and initiate direct IPv6 TCP egress.
  const out = composeExec("navigator", "sh", "-c", "ip6tables -S OUTPUT");
  expect(out).toContain("-P OUTPUT DROP");
  expect(out).not.toContain("--sport");
});

test("isolation: the sport reply rules are SYN-guarded at the kernel rule level", () => {
  // Ask the kernel directly. The exact rule a fresh outbound SYN would
  // match (--sport + --syn) must NOT exist, while the reply rule (! --syn)
  // must. Together with the verified default-drop policy this proves an
  // outbound SYN bound to the service ports is dropped. (An in-container
  // end-to-end bind to 9300/9444 is impossible — the listeners hold those
  // ports — so the kernel rule check is the precise verification.)
  // The control reply rule is destination-scoped to the control CIDR.
  const controlCidr = process.env.MUZZLE_NAVIGATOR_NET_SUBNET ?? "172.28.0.0/24";
  for (const port of [9300, 9444]) {
    const scope = port === 9300 ? ` -d ${controlCidr}` : "";
    const synRule = composeExec(
      "navigator",
      "sh",
      "-c",
      `iptables -C OUTPUT -p tcp --sport ${port} --syn${scope} -j ACCEPT 2>/dev/null && echo SYN_RULE_PRESENT || echo SYN_RULE_ABSENT`,
    );
    expect(synRule.trim()).toBe("SYN_RULE_ABSENT");
    const replyRule = composeExec(
      "navigator",
      "sh",
      "-c",
      `iptables -C OUTPUT -p tcp --sport ${port} ! --syn${scope} -j ACCEPT 2>/dev/null && echo REPLY_RULE_PRESENT || echo REPLY_RULE_MISSING`,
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
// Target state isolation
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
// Container hardening verification
// ---------------------------------------------------------------------------

test("hardening: navigator supervisor runs as uid 1000 (bun), not root", () => {
  const out = composeExec("navigator", "sh", "-c", "awk '/^Uid:/{print $2}' /proc/1/status");
  expect(out.trim()).toBe("1000");
});

test("hardening: supervisor keeps ONLY ambient SETUID/SETGID/DAC_OVERRIDE (0xc2)", () => {
  // The supervisor needs setuid/setgid solely so the browser wrapper can
  // drop the child to uid 1001, and dac_override so its Playwright driver can
  // delete the browser-uid-owned profile tree at close (Firefox umask 077
  // makes those subdirs 0700). Everything else is dropped and NoNewPrivs is
  // set, so neither process can gain privileges via setuid/file capabilities.
  const out = composeExec("navigator", "sh", "-c", "grep -E 'Cap(Eff|Prm|Inh|Amb)' /proc/1/status");
  const caps = out.match(/Cap(Eff|Prm|Inh|Amb):\s+([0-9a-f]+)/g) ?? [];
  expect(caps.length).toBe(4);
  for (const cap of caps) {
    const value = cap.split(/:\s+/)[1];
    // 0xc2 = bit 1 (CAP_DAC_OVERRIDE) + bit 6 (CAP_SETGID) + bit 7 (CAP_SETUID).
    expect(value).toBe("00000000000000c2");
  }
});

test("hardening: browser child runs as uid 1001 with ZERO capabilities", () => {
  // Find the real browser processes (cmdline carries the REAL binary path
  // under the camoucat cache — this excludes the /opt/browser-runtime wrapper
  // and, with the $$ skip, the inspecting shell itself, whose own cmdline
  // contains the pattern text) and verify uid + capability sets. pgrep is not
  // in the image, so walk /proc cmdlines.
  const out = composeExec(
    "navigator",
    "sh",
    "-c",
    'found=0; for p in /proc/[0-9]*; do [ "$p" = "/proc/$$" ] && continue; if tr "\\0" " " < "$p/cmdline" 2>/dev/null | grep -q "cache/camoucat/browsers/.*/camoucat-bin"; then found=1; echo "MATCH $(basename "$p")"; grep -E "^Uid:|Cap(Eff|Prm|Inh|Amb)|NoNewPrivs" "$p/status"; fi; done; [ "$found" = 1 ] || echo NO_BROWSER',
  );
  expect(out).toContain("MATCH");
  expect(out).not.toContain("NO_BROWSER");
  const uids = out.match(/Uid:\s+(\d+)/g) ?? [];
  expect(uids.length).toBeGreaterThanOrEqual(1);
  for (const uid of uids) {
    expect(uid.replace(/Uid:\s+/, "")).toBe("1001");
  }
  const caps = out.match(/Cap(Eff|Prm|Inh|Amb):\s+([0-9a-f]+)/g) ?? [];
  expect(caps.length).toBeGreaterThanOrEqual(4);
  for (const cap of caps) {
    expect(cap.split(/:\s+/)[1]).toBe("0000000000000000");
  }
  expect(out).toContain("NoNewPrivs:\t1");
});

test("isolation: browser uid cannot read the TLS key or the supervisor env", () => {
  // Exec as the browser uid (1001) inside the navigator container — the
  // secure TLS copies are root:bun 0640 and /proc/1/environ is uid-0400, so
  // both reads must fail for the browser uid.
  const keyRead = compose(
    "exec",
    "--user",
    "1001",
    "navigator",
    "sh",
    "-c",
    "cat /run/navigator-tls-secure/control.key 2>/dev/null && echo LEAK || echo DENIED",
  );
  expect(keyRead.trim()).toBe("DENIED");
  const envRead = compose(
    "exec",
    "--user",
    "1001",
    "navigator",
    "sh",
    "-c",
    "cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | grep -q NAVIGATOR_CONTROL_TOKEN && echo LEAK || echo DENIED",
  );
  expect(envRead.trim()).toBe("DENIED");
});

test("isolation: browser child environment is scrubbed (no control token)", () => {
  // Two enforceable properties (reading the browser's /proc/<pid>/environ
  // directly is impossible by design — see (1) — so the scrub is proven
  // through the enforcement points instead):
  // (1) The browser process is non-dumpable after the setpriv uid drop, so
  //     the kernel denies /proc/<pid>/environ to EVERY container process
  //     (nobody holds CAP_SYS_PTRACE) — env disclosure is prevented by the
  //     kernel itself, verified against the live browser processes.
  // (2) The uid-split wrapper refuses to launch when a supervisor secret is
  //     present in the child env — the fail-closed backstop behind the
  //     buildBrowserEnv() allowlist (unit-tested in sessions.test.ts). If the
  //     scrub ever regressed, every browser launch in this suite would fail
  //     at this guard instead of leaking.
  const probe = composeExec(
    "navigator",
    "sh",
    "-c",
    'found=0; for p in /proc/[0-9]*; do [ "$p" = "/proc/$$" ] && continue; if tr "\\0" " " < "$p/cmdline" 2>/dev/null | grep -q "cache/camoucat/browsers/.*/camoucat-bin"; then found=1; if cat "$p/environ" 2>/dev/null | head -c 1 | grep -q .; then echo ENV_READABLE; fi; fi; done; [ "$found" = 1 ] && echo CHECKED || echo NO_BROWSER',
  );
  expect(probe).toContain("CHECKED");
  expect(probe).not.toContain("NO_BROWSER");
  expect(probe).not.toContain("ENV_READABLE");

  // (2) the wrapper guard: a canary control token in the child env must make
  // the wrapper refuse BEFORE the setpriv drop (no caps needed for that).
  let guardOut = "";
  let guardStatus: number | null = null;
  try {
    guardOut = compose(
      "exec",
      "-T",
      "--user",
      "1000",
      "-e",
      "NAVIGATOR_CONTROL_TOKEN=e2e-canary-token",
      "navigator",
      "/opt/browser-runtime/camoucat-bin",
      "-headless",
    );
    guardStatus = 0;
  } catch (e) {
    const err = e as { status?: number; stdout?: string; stderr?: string };
    guardStatus = err.status ?? null;
    guardOut = `${err.stdout ?? ""}${err.stderr ?? ""}`;
  }
  expect(guardStatus).toBe(1);
  expect(guardOut).toContain("REFUSING");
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
  // Probe from the Hub container (navigator_net): in-container hairpin
  // probes are firewalled by design (the entrypoint drops local delivery to
  // the control port), so they would prove nothing about auth.
  const out = composeExec(
    "muzzle",
    "bun",
    "-e",
    `fetch("https://navigator:9300/health", { tls: { ca: Bun.file("/state/certs/ca.crt") } }).then(r => console.log(r.status)).catch(e => console.log("ERR " + e.message))`,
  );
  expect(out.trim()).toBe("401");
});

test("control: navigator API accepts the shared secret (200)", () => {
  expect(hubToNavigatorHealthStatus()).toBe("200");
});

test("control: plaintext HTTP to the TLS control port is rejected", () => {
  // Probe from the Hub container over navigator_net (see the 401 test).
  const out = composeExec(
    "muzzle",
    "bun",
    "-e",
    `fetch("http://navigator:9300/health", { signal: AbortSignal.timeout(5000) }).then(r => console.log("PLAINTEXT_OK " + r.status)).catch(e => console.log("REJECTED"))`,
  );
  expect(out.trim()).toBe("REJECTED");
  expect(out).not.toContain("PLAINTEXT_OK");
});

test("control: the browser uid cannot hairpin to the control API via the container address", () => {
  // Local delivery to the control port is dropped on lo before the CIDR
  // accept, so even the container's own navigator_net address is unreachable
  // from inside — including for the browser uid (1001).
  const navigatorIp = process.env.MUZZLE_NAVIGATOR_IP ?? "172.28.0.11";
  const out = compose(
    "exec",
    "--user",
    "1001",
    "--env",
    "HOME=/tmp",
    "navigator",
    "bun",
    "-e",
    `fetch("https://${navigatorIp}:9300/health", { signal: AbortSignal.timeout(5000), tls: { rejectUnauthorized: false } }).then(r => console.log("REACHED " + r.status)).catch(e => console.log("BLOCKED"))`,
  );
  expect(out).toContain("BLOCKED");
  expect(out).not.toContain("REACHED");
});

// ---------------------------------------------------------------------------
// Lifecycle: close revokes the tunnel
// ---------------------------------------------------------------------------

test("lifecycle: temp browser profile exists during the session", () => {
  const out = composeExec("navigator", "sh", "-c", "ls /tmp | grep -c playwright || true");
  expect(Number(out.trim())).toBeGreaterThan(0);
});

test("op: browser.close revokes the egress tunnel", async () => {
  await okOp(ctx.conn, "browser.close", { sessionId: ctx.sessionId });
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

test("lifecycle: temp browser profile removed after close", async () => {
  // Playwright's cleanup runs in the supervisor process, which keeps
  // ambient CAP_DAC_OVERRIDE precisely so it can remove the browser-uid-owned
  // (Firefox umask 077) profile tree. Bounded wait: rm -rf of a full profile
  // can take a moment after the tunnel-down signal.
  await waitFor(
    async () => {
      const out = composeExec("navigator", "sh", "-c", "ls /tmp | grep -c playwright || true");
      return Number(out.trim()) === 0;
    },
    15_000,
    "profile dir removal",
  );
});

test("lifecycle: a new context has no session cookie (private page not logged in)", async () => {
  const { sessionId: session2 } = await openSession();

  const nav2 = await op(ctx.conn, "browser.navigate", {
    sessionId: session2,
    url: "https://login.poc.test/private",
  });
  const snap3 = await op(ctx.conn, "browser.snapshot", { sessionId: session2 });
  expect(nav2.ok).toBe(true);
  expect(snapshotText(snap3)).not.toContain("Logged in as alice");

  await okOp(ctx.conn, "browser.close", { sessionId: session2 });
  removeGrant(session2);
  await waitForTunnelDown(session2, 60_000);
});

// ---------------------------------------------------------------------------
// Navigator restart: sessions terminate, the tunnel dies with 401 auth
// ---------------------------------------------------------------------------

test("op: browser.open (crash-test session)", async () => {
  const { sessionId } = await openSession();
  ctx.session3 = sessionId;
});

test("lifecycle: navigator restart marks sessions terminated and kills the tunnel", async () => {
  compose("stop", "navigator");
  await sleep(15_000); // health interval 5s + health probe cap 5s; allow two missed beats
  await errCodeOp(ctx.conn, "browser.snapshot", "session_terminated", { sessionId: ctx.session3 });

  // While the navigator is down the agent's pool connections are dead and
  // every redial is refused: dial_failed + bounded backoff (NOT fatal — the
  // manager keeps trying). ready_rejected can only happen once the navigator
  // is back up and answers the phase-1 request, so that wait must come after
  // start.
  await waitFor(
    async () =>
      compose("logs", "--no-color", "exclave").includes('"event":"egress.manager.dial_failed"'),
    30_000,
    "agent dial_failed while navigator is down",
  );

  // Restart: the in-memory registry is empty, so the phase-1 requests are
  // answered 401 auth and the manager stops without retry storms.
  compose("start", "navigator");
  await waitFor(
    async () =>
      compose("logs", "--no-color", "exclave").includes('"event":"egress.manager.ready_rejected"'),
    90_000,
    "agent ready_rejected after navigator restart",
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

// ---------------------------------------------------------------------------
// Forced termination on browser-relevant policy/credential change
// ---------------------------------------------------------------------------

test("a secret policy update via Hub REST force-terminates live browser sessions", async () => {
  // Open a fresh session (the navigator was restarted above and is healthy).
  const { sessionId } = await openSession();
  await okOp(ctx.conn, "browser.snapshot", { sessionId });

  // Find the login secret id through the Hub REST API.
  const list = await hubApi("/api/secrets");
  expect(list.status).toBe(200);
  const secrets = (await list.json()) as Array<{ id: string; key: string }>;
  const login = secrets.find((s) => s.key === "poc-login");
  expect(login).toBeDefined();

  // PATCH the secret policy — a browser-relevant credential/policy change.
  // Secret edits are GLOBAL scope: every live browser session is terminated.
  const patch = await hubApi(`/api/secrets/${login?.id ?? ""}`, {
    method: "PATCH",
    body: JSON.stringify({ allowedDomains: ["login.poc.test"] }),
  });
  expect(patch.status).toBe(200);

  // The route awaited the termination inside the request path: the session
  // is gone Hub-side and the navigator context was closed (ingress revoked).
  await errCodeOp(ctx.conn, "browser.snapshot", "session_not_found", { sessionId });
  await waitFor(
    async () =>
      compose("logs", "--no-color", "navigator").includes(
        `"event":"session.close","sessionId":"${sessionId}"`,
      ),
    30_000,
    "navigator session.close log",
  );
  removeGrant(sessionId);
  await waitForTunnelDown(sessionId, 60_000);
});

// ---------------------------------------------------------------------------
// Round-2 ticket 1: zombie Firefox child processes exhaust pids_limit
// ---------------------------------------------------------------------------

/**
 * Probe script run INSIDE the navigator container (bun is the supervisor
 * runtime, so it is always present): count defunct (Z) processes by parsing
 * /proc/<pid>/stat — the state is the field after the last ')' because comm
 * may contain spaces — and read the cgroup pids controller.
 */
const ZOMBIE_PROBE = `(async () => {
  const fs = await import("node:fs");
  let zombies = 0;
  let total = 0;
  for (const entry of fs.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(entry)) continue;
    total += 1;
    try {
      const stat = fs.readFileSync("/proc/" + entry + "/stat", "utf8");
      const state = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[0];
      if (state === "Z") zombies += 1;
    } catch {}
  }
  let current = -1;
  let max = -1;
  try {
    current = Number(fs.readFileSync("/sys/fs/cgroup/pids.current", "utf8").trim());
  } catch {}
  try {
    max = Number(fs.readFileSync("/sys/fs/cgroup/pids.max", "utf8").trim());
  } catch {}
  console.log(JSON.stringify({ zombies, total, current, max }));
})()`;

test("stress: repeated open/close leaves no zombie processes and bounded pids (round-2 ticket 1)", async () => {
  // Cycle count is env-tunable so the orchestrator can run a deeper stress
  // (the production finding needed ~80 sessions to exhaust pids_limit 512).
  const cycles = Number(process.env.MUZZLE_ZOMBIE_CYCLES ?? 5);
  for (let i = 0; i < cycles; i++) {
    const { sessionId } = await openSession();
    await okOp(ctx.conn, "browser.close", { sessionId });
    removeGrant(sessionId);
  }
  // Let stragglers exit, then inspect the navigator container. PID 1
  // (docker-init via compose init: true, plus the entrypoint's tini wrap)
  // reaps adopted orphans, so no defunct processes may accumulate across
  // sessions — the production finding was 408 zombies at pids.current 431/512.
  await sleep(2_000);
  const out = composeExec("navigator", "bun", "-e", ZOMBIE_PROBE);
  const probe = JSON.parse(out.trim().split("\n").pop() ?? "{}") as {
    zombies: number;
    total: number;
    current: number;
    max: number;
  };
  expect(probe.zombies).toBe(0);
  if (probe.max > 0) {
    expect(probe.current).toBeGreaterThan(0);
    expect(probe.current).toBeLessThan(probe.max * 0.5);
  }
});

// ---------------------------------------------------------------------------
// Phase 1 persistent profiles: cookie continuity across sessions
// ---------------------------------------------------------------------------

test("profile: a saved profile restores the session cookie on reopen (Phase 1)", async () => {
  const profileName = "e2e-persistent";
  // Best-effort cleanup of a profile left behind by an interrupted previous
  // run (not_found is fine) so the first open below is always a fresh create.
  await callOp(ctx.conn, "browser.profile.delete", { profile: profileName });

  // --- Session one: open with the profile, log in, close (auto-save) ---
  const open1 = await op(ctx.conn, "browser.open", { profile: profileName });
  if (!open1.ok) {
    dumpLogs(30, "muzzle", "navigator");
  }
  expect(open1.ok).toBe(true);
  expect(open1.result?.profile).toBe(profileName);
  expect(open1.result?.profileStatus).toBe("created");
  const session1 = open1.result?.sessionId as string;
  writeGrant(session1, open1.result?.grant);
  await waitForTunnelReady(session1, 90_000);

  await okOp(ctx.conn, "browser.navigate", { sessionId: session1, url: TARGET_URL });
  const snap1 = await op(ctx.conn, "browser.snapshot", { sessionId: session1 });
  const submitRef = /button[^\n]*\[ref=(e\d+)\]/.exec(snapshotText(snap1))?.[1];
  expect(submitRef).toBeDefined();
  await okOp(ctx.conn, "browser.fill_secret", { sessionId: session1, secretKey: "poc-login" });
  await okOp(ctx.conn, "browser.act", { sessionId: session1, action: "click", ref: submitRef });
  await sleep(1500);
  const snapLoggedIn = await op(ctx.conn, "browser.snapshot", { sessionId: session1 });
  expect(snapshotText(snapLoggedIn)).toContain("Logged in as alice");

  // The agent's explicit close is the auto-save path.
  const close1 = await okOp(ctx.conn, "browser.close", { sessionId: session1 });
  if (close1.result?.profileSaved !== true) {
    // Diagnostics for the suite log (the stack is torn down right after a
    // failure, so capture everything HERE): the raw close frame, the profile
    // registry state, and the service logs around the close. Best-effort —
    // a dead wire must not mask the original assertion below.
    try {
      console.log("---- close1 raw frame ----");
      console.log(close1.raw);
      const listAfterClose = await callOp(ctx.conn, "browser.profiles.list", {});
      console.log("---- profiles.list after close ----");
      console.log(listAfterClose.raw);
      dumpLogs(80, "muzzle", "navigator");
    } catch (diagErr) {
      console.log(`diagnostics capture failed: ${(diagErr as Error).message}`);
    }
  }
  expect(close1.result?.profileSaved).toBe(true);
  removeGrant(session1);
  await waitForTunnelDown(session1, 60_000);

  // --- Session two: reopen the same profile — the cookie must restore ---
  const open2 = await okOp(ctx.conn, "browser.open", { profile: profileName });
  expect(open2.result?.profileStatus).toBe("restored");
  const session2 = open2.result?.sessionId as string;
  writeGrant(session2, open2.result?.grant);
  await waitForTunnelReady(session2, 90_000);

  // Straight to the protected page — no login flow this time. The session
  // cookie came back from the saved profile, not from a fresh login.
  await okOp(ctx.conn, "browser.navigate", {
    sessionId: session2,
    url: "https://login.poc.test/private",
  });
  const snap2 = await op(ctx.conn, "browser.snapshot", { sessionId: session2 });
  expect(snapshotText(snap2)).toContain("Logged in as alice");

  await okOp(ctx.conn, "browser.close", { sessionId: session2 });
  removeGrant(session2);
  await waitForTunnelDown(session2, 60_000);

  // Leave no profile behind for the next run.
  await okOp(ctx.conn, "browser.profile.delete", { profile: profileName });
});

// ---------------------------------------------------------------------------
// 0.9.22 regression: localStorage (LSNG) loss on a zero-wait persistent-
// profile close. Cookie + localStorage + IndexedDB must ALL survive an
// immediate browser.close -> browser.open(profile) round-trip.
// ---------------------------------------------------------------------------

test("profile: cookie, localStorage and IndexedDB survive a zero-wait close/reopen", async () => {
  const profileName = "e2e-persistent-storage";
  // Best-effort cleanup of a profile left behind by an interrupted previous
  // run (not_found is fine) so the first open below is always a fresh create.
  await callOp(ctx.conn, "browser.profile.delete", { profile: profileName });

  // --- Session one: open with the profile, write all three stores, close
  // with ZERO wait after the writes (the 0.9.21 regression shape: the LSNG
  // flush must not depend on idle time before the close). ---
  const open1 = await okOp(ctx.conn, "browser.open", { profile: profileName });
  expect(open1.result?.profileStatus).toBe("created");
  const session1 = open1.result?.sessionId as string;
  writeGrant(session1, open1.result?.grant);
  await waitForTunnelReady(session1, 90_000);

  await okOp(ctx.conn, "browser.navigate", {
    sessionId: session1,
    url: "https://login.poc.test/profile-probe",
  });

  // Wait (bounded) only for the page's OWN writes to complete — the probe
  // page renders "probe-writes: done" once the IndexedDB transaction has
  // committed. No artificial settle: the close below is issued immediately
  // after the writes land, which is exactly the regression window.
  await waitFor(
    async () => {
      const snap = await callOp(ctx.conn, "browser.snapshot", { sessionId: session1 });
      return snapshotText(snap).includes("probe-writes: done");
    },
    30_000,
    "probe page writes",
  );

  // Sanity: on the first visit every store reads ABSENT (the page renders
  // the pre-write read; nothing has been restored yet).
  const snap1 = await op(ctx.conn, "browser.snapshot", { sessionId: session1 });
  const text1 = snapshotText(snap1);
  expect(text1).toContain("cookie-probe: absent");
  expect(text1).toContain("ls-probe: absent");
  expect(text1).toContain("idb-probe: absent");

  // Zero-wait close: no sleep between the writes and the close.
  const close1 = await okOp(ctx.conn, "browser.close", { sessionId: session1 });
  expect(close1.result?.profileSaved).toBe(true);
  removeGrant(session1);
  await waitForTunnelDown(session1, 60_000);

  // --- Session two: reopen the same profile — all three stores must
  // restore from the saved profile, not from a fresh write. ---
  const open2 = await okOp(ctx.conn, "browser.open", { profile: profileName });
  expect(open2.result?.profileStatus).toBe("restored");
  const session2 = open2.result?.sessionId as string;
  writeGrant(session2, open2.result?.grant);
  await waitForTunnelReady(session2, 90_000);

  await okOp(ctx.conn, "browser.navigate", {
    sessionId: session2,
    url: "https://login.poc.test/profile-probe",
  });
  // The read-back renders asynchronously (IndexedDB); wait for the page's
  // write cycle to finish before asserting the rendered state.
  await waitFor(
    async () => {
      const snap = await callOp(ctx.conn, "browser.snapshot", { sessionId: session2 });
      return snapshotText(snap).includes("probe-writes: done");
    },
    30_000,
    "probe page read-back",
  );
  const snap2 = await op(ctx.conn, "browser.snapshot", { sessionId: session2 });
  const text2 = snapshotText(snap2);
  expect(text2).toContain("cookie-probe: present");
  expect(text2).toContain("ls-probe: present");
  expect(text2).toContain("idb-probe: present");

  await okOp(ctx.conn, "browser.close", { sessionId: session2 });
  removeGrant(session2);
  await waitForTunnelDown(session2, 60_000);

  // Leave no profile behind for the next run.
  await okOp(ctx.conn, "browser.profile.delete", { profile: profileName });
});

// ---------------------------------------------------------------------------
// 0.9.2 compact interactive-only snapshot mode (live, through the full
// agent->Hub->navigator contour): modes stay actionable, smaller and
// redaction-safe; snapshotMode rides includeSnapshot on navigate.
// ---------------------------------------------------------------------------

test("0.9.2: snapshot modes compact/interactive stay actionable, smaller and redaction-safe", async () => {
  const { sessionId } = await openSession();
  const sid = sessionId;

  try {
    await okOp(ctx.conn, "browser.navigate", { sessionId: sid, url: TARGET_URL });

    // Full snapshot (the backward-compatible default).
    const full = await okOp(ctx.conn, "browser.snapshot", { sessionId: sid });
    const fullText = snapshotText(full);
    expect(/\[ref=(?:f\d+)?e\d+\]/.test(fullText)).toBe(true);

    // Interactive mode: only actionable controls plus minimal context.
    const interactive = await okOp(ctx.conn, "browser.snapshot", {
      sessionId: sid,
      mode: "interactive",
    });
    const interactiveText = snapshotText(interactive);
    expect(interactiveText.length).toBeLessThan(fullText.length);
    // Static heading text is dropped in interactive mode.
    expect(interactiveText).not.toContain("POC login");
    // Every ref in the compacted output also exists in the full snapshot
    // (refs are preserved verbatim by construction).
    const interactiveRefs = [...interactiveText.matchAll(/\[ref=((?:f\d+)?e\d+)\]/g)].map(
      (m) => m[1],
    );
    expect(interactiveRefs.length).toBeGreaterThan(0);
    for (const ref of interactiveRefs) {
      expect(fullText).toContain(`[ref=${ref}]`);
    }

    // Act on a ref returned by the INTERACTIVE snapshot: refs stay
    // actionable (fill the username textbox). This must run before any
    // later navigation (modeOnlyNav/navIncluded below), which reloads the
    // page and invalidates the refs captured here (stale-ref fast-refusal).
    const userRef = /textbox[^\n]*\[ref=((?:f\d+)?e\d+)\]/.exec(interactiveText)?.[1];
    expect(userRef).toBeDefined();
    await okOp(ctx.conn, "browser.act", {
      sessionId: sid,
      action: "fill",
      ref: userRef,
      text: "alice",
    });

    // Compact mode keeps the static content but still carries the refs.
    const compact = await okOp(ctx.conn, "browser.snapshot", { sessionId: sid, mode: "compact" });
    const compactText = snapshotText(compact);
    expect(compactText).toContain("POC login");
    expect(/\[ref=(?:f\d+)?e\d+\]/.test(compactText)).toBe(true);

    // maxDepth is accepted and answered.
    await okOp(ctx.conn, "browser.snapshot", { sessionId: sid, mode: "full", maxDepth: 2 });

    // An invalid mode is rejected at the Hub DTO (bad_request).
    await errCodeOp(ctx.conn, "browser.snapshot", "bad_request", {
      sessionId: sid,
      mode: "minimal",
    });

    // 0.9.7: the snapshotMode companion rule relaxed — a mode with
    // includeSnapshot omitted implies the snapshot (normalized to true at
    // every surface), so this navigate now SUCCEEDS and returns a snapshot.
    const modeOnlyNav = await okOp(ctx.conn, "browser.navigate", {
      sessionId: sid,
      url: TARGET_URL,
      snapshotMode: "compact",
    });
    expect(snapshotText(modeOnlyNav).length).toBeGreaterThan(0);

    // An explicit includeSnapshot: false together with snapshotMode stays
    // contradictory and is rejected at the Hub DTO (bad_request).
    await errCodeOp(ctx.conn, "browser.navigate", "bad_request", {
      sessionId: sid,
      url: TARGET_URL,
      includeSnapshot: false,
      snapshotMode: "compact",
    });

    // navigate includeSnapshot + snapshotMode interactive returns the
    // compacted post-navigation snapshot in the result.
    const navIncluded = await okOp(ctx.conn, "browser.navigate", {
      sessionId: sid,
      url: TARGET_URL,
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    const includedText = snapshotText(navIncluded);
    expect(includedText.length).toBeGreaterThan(0);
    expect(includedText).not.toContain("POC login");
    expect(/\[ref=(?:f\d+)?e\d+\]/.test(includedText)).toBe(true);
    expect(navIncluded.result?.snapshotOmitted).toBeUndefined();

    // Redaction invariant in interactive mode: after fill_secret the
    // password never appears (values are redacted before compaction).
    await okOp(ctx.conn, "browser.fill_secret", { sessionId: sid, secretKey: "poc-login" });

    const afterFill = await okOp(ctx.conn, "browser.snapshot", {
      sessionId: sid,
      mode: "interactive",
    });
    const afterFillText = snapshotText(afterFill);
    expect(afterFillText).not.toContain(TARGET_PASSWORD);
    expect(afterFillText).toContain("[REDACTED]");
  } finally {
    await op(ctx.conn, "browser.close", { sessionId: sid });
    removeGrant(sid);
    await waitForTunnelDown(sid, 60_000);
  }
});

// ---------------------------------------------------------------------------
// F05: per-method op deadlines, structured op_timeout and the retry contract
// ---------------------------------------------------------------------------

test("F05a: a long browser.open succeeds under its matrix deadline", async () => {
  // callOp now carries the per-method matrix client deadline (180 s for
  // browser.open; the Hub clamps it to its enforced 170 s cap) instead of
  // the old fixed 60 s — a cold Camoucat launch is never cut off by a
  // deadline shorter than the Hub's own open wait.
  const open = await okOp(ctx.conn, "browser.open", {});
  const sessionId = open.result?.sessionId as string;
  expect(typeof sessionId).toBe("string");

  await okOp(ctx.conn, "browser.close", { sessionId });
});

test("F05b: an explicit short-deadline op answers one structured op_timeout without hanging", async () => {
  const open = await okOp(ctx.conn, "browser.open", {});
  const sessionId = open.result?.sessionId as string;
  try {
    // A navigator round-trip (TLS + Playwright capture) cannot complete
    // inside 10 ms, and the Hub arms its deadline timer BEFORE dispatching
    // the handler — so the enforced deadline is guaranteed to fire first.
    // The Hub aborts the in-flight work and answers ONE structured
    // op_timeout error; the wait derives from the deadline (+ a small
    // transport allowance), so the call cannot hang.
    const startedAt = Date.now();
    await errCodeOp(
      ctx.conn,
      "browser.screenshot",
      "op_timeout",
      { sessionId },
      { deadlineMs: 10 },
    );
    expect(Date.now() - startedAt).toBeLessThan(20_000);

    // The aborted in-flight capture did not poison the session: a follow-up
    // read-only op on the same session still succeeds. (The no-double-response
    // guarantee itself is unit-tested in server tunnel-ports.test.ts.)
    await okOp(ctx.conn, "browser.snapshot", { sessionId });
  } finally {
    await op(ctx.conn, "browser.close", { sessionId });
  }
});

test("F05c: a safe read-only op retried with the same idempotencyKey after a short-deadline timeout succeeds", async () => {
  const open = await okOp(ctx.conn, "browser.open", {});
  const sessionId = open.result?.sessionId as string;
  try {
    const idempotencyKey = "f05-retry-1";
    // First attempt: short deadline → structured op_timeout (browser.snapshot
    // is read-only and retryable per the matrix).
    await errCodeOp(
      ctx.conn,
      "browser.snapshot",
      "op_timeout",
      { sessionId },
      { deadlineMs: 10, idempotencyKey },
    );

    // Explicit retry with the SAME idempotencyKey and the matrix default
    // deadline: the read-only op is safe to re-run and succeeds.
    const retry = await okOp(ctx.conn, "browser.snapshot", { sessionId }, { idempotencyKey });
    expect(typeof retry.result?.snapshot).toBe("string");
  } finally {
    await op(ctx.conn, "browser.close", { sessionId });
  }
});

// ---------------------------------------------------------------------------
// HITP Phase 1 PR 5: the full human-takeover scenario. Manual-only like the
// rest of this compose suite - run with `bun run test:e2e:browser` from the
// repo root (NOT part of the default release-gating `bun run test:e2e`).
//
// The scenario runs on DEDICATED sessions opened through a dedicated
// operations-capable exclave connection, so the shared suite session and the
// other tests are never disturbed:
//
//   A. agent browser.request_takeover -> a waiting_human browser.takeover
//      operation; the operator sessions list shows takeover "requested" with
//      the reason; the operator mints a live ticket and authenticates the
//      live WS as a viewer (auth_ok + binary live frames whose 12-byte header
//      is parsed with the production codec, every frame acked for the credit
//      backpressure); the operator claims the exclusive lease (a second claim
//      conflicts 409), reconnects with a FRESH ticket + the leaseId and is
//      authenticated as the controller; operator input (mouse_move + click at
//      the /coords closed-shadow widget center) drives the page while every
//      session-scoped agent op fails takeover_active; the operator releases,
//      the controller is pushed takeover_state "none", and the agent consumes
//      the operation the way wait_for_operation does (operations.wait ->
//      ready, operations.claim -> browser.takeover, operations.get ->
//      consumed), after which browser.snapshot succeeds again and shows the
//      operator's click landed.
//   B. password masking: on /inline the agent arms a password via
//      fill_secret, then the operator drives the reveal PURELY through WS
//      input (click to reset focus, Tab to the username field, insert_text
//      sentinel, Tab to the Show-password toggle, Enter) -> the Hub answers
//      frame_suppressed reason "sensitive" as a JSON control frame with ZERO
//      pixel bytes; hiding the password again resumes binary frames.
//   C. recording suppression: a recordVideo session that suffers a takeover
//      claim closes with NO recording descriptor (fail-closed discard, proven
//      non-vacuous against a positive-control session on the same connection,
//      which advertises browser_direct_media_v1).
//   D. zero-leak: the op audit trail (ctx.opResponses) and every service log
//      are scanned for the lease ids, live tickets, the typed sentinel text
//      and the coordinate sentinels of this scenario.
//
// Leak-scan note (deliberate, pinned by the backend contract): the lease id
// IS whitelisted metadata of the Hub's "session.takeover" lifecycle log line
// (server/test/browser-takeover.test.ts pins the whitelist - "NEVER input,
// pixels, coordinates, typed text, tickets or secrets"). D1 therefore
// asserts the lease id appears in the Hub log ONLY on "session.takeover"
// lines and nowhere else, and nowhere at all in the agent audit trail or the
// navigator/exclave/target logs. Tickets, typed text and coordinates must
// appear nowhere at all.
// ---------------------------------------------------------------------------

/** Typed-text canary the operator inserts through the live WS in scenario B. */
const HITP_TYPED_SENTINEL = "hitp-type-sentinel-7f3a";
/** Coordinate canary the operator moves through the live WS in scenario A. */
const HITP_COORD_SENTINEL = { x: 641, y: 373 } as const;
/** The /coords closed-shadow widget center on the default viewport. */
const HITP_COORDS_WIDGET_CENTER = { x: 350, y: 175 } as const;

/**
 * Bun's WebSocket client accepts a headers option that the DOM lib
 * constructor type does not model (bun-types defers to lib.dom when the DOM
 * lib loads, and this workspace's tsconfig includes it). The cast is the
 * documented Bun client signature, nothing else.
 */
type HitpWsCtor = new (url: string, options: { headers: Record<string, string> }) => WebSocket;
const HITP_WS_CTOR = WebSocket as unknown as HitpWsCtor;

/** One parsed binary live frame (the production 12-byte header codec). */
interface HitpBinaryFrame {
  seq: number;
  width: number;
  height: number;
  jpegBytes: number;
  /** The first two JPEG bytes, hex - the SOI marker must be ffd8. */
  jpegMagic: string;
}

/** One received JSON control frame. */
interface HitpJsonFrame {
  raw: string;
  payload: Record<string, unknown>;
}

/**
 * The operator live-view WS client (ws://.../ws/browser/sessions/:id/live):
 * authenticates with the single-use ticket as the FIRST frame, parses every
 * binary frame with the production codec and returns the frame_ack credit for
 * EVERY binary frame and frame_suppressed control frame (the relay allows
 * only one unacked frame in flight).
 */
class HitpLiveWs {
  private readonly ws: WebSocket;
  private readonly opened: Promise<void>;
  readonly jsonFrames: HitpJsonFrame[] = [];
  readonly binaryFrames: HitpBinaryFrame[] = [];
  readonly suppressedFrames: { seq: number; reason: unknown; raw: string }[] = [];
  readonly decodeErrors: string[] = [];
  acksSent = 0;
  closeCode: number | null = null;

  constructor(sessionId: string, ticket: string, leaseId?: string) {
    const url = `${HUB.replace(/^http/, "ws")}/ws/browser/sessions/${sessionId}/live`;
    this.ws = new HITP_WS_CTOR(url, {
      headers: { authorization: `Bearer ${getHubToken()}` },
    });
    this.ws.binaryType = "arraybuffer";
    this.opened = new Promise<void>((resolve, reject) => {
      this.ws.addEventListener("open", () => {
        // The auth frame must be the FIRST frame, within 5 s of the upgrade.
        this.ws.send(
          JSON.stringify({
            type: "auth",
            ticket,
            ...(leaseId !== undefined ? { leaseId } : {}),
          }),
        );
        resolve();
      });
      this.ws.addEventListener("error", () => {
        reject(new Error("live WS failed before the open event"));
      });
    });
    this.ws.addEventListener("message", (event) => this.onMessage(event));
    this.ws.addEventListener("close", (event) => {
      this.closeCode = event.code;
    });
  }

  private onMessage(event: MessageEvent): void {
    const data: unknown = event.data;
    if (typeof data === "string") {
      let payload: Record<string, unknown>;
      try {
        payload = JSON.parse(data) as Record<string, unknown>;
      } catch {
        return;
      }
      this.jsonFrames.push({ raw: data, payload });
      if (payload.type === "frame_suppressed") {
        const seq = Number(payload.seq);
        this.suppressedFrames.push({ seq, reason: payload.reason, raw: data });
        this.ack(seq);
      }
      return;
    }
    let bytes: Uint8Array | null = null;
    if (data instanceof ArrayBuffer) {
      bytes = new Uint8Array(data);
    } else if (ArrayBuffer.isView(data)) {
      bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    }
    if (bytes === null) return;
    try {
      const frame = decodeLiveFrame(bytes);
      this.binaryFrames.push({
        seq: frame.header.seq,
        width: frame.header.width,
        height: frame.header.height,
        jpegBytes: frame.jpeg.length,
        jpegMagic: [frame.jpeg[0] ?? 0, frame.jpeg[1] ?? 0]
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(""),
      });
      this.ack(frame.header.seq);
    } catch (error) {
      this.decodeErrors.push(error instanceof Error ? error.message : String(error));
    }
  }

  /** Returns the frame_ack credit for one outbound frame sequence. */
  private ack(seq: number): void {
    this.ws.send(JSON.stringify({ type: "frame_ack", seq }));
    this.acksSent += 1;
  }

  async waitOpen(): Promise<void> {
    await this.opened;
  }

  /** Sends one operator input event under the controller lease. */
  sendInput(leaseId: string, event: Record<string, unknown>): void {
    this.ws.send(JSON.stringify({ type: "input", leaseId, event }));
  }

  close(): void {
    this.ws.close();
  }

  /** Polls the received JSON frames for one matching the predicate. */
  async waitForJson(
    predicate: (payload: Record<string, unknown>) => boolean,
    timeoutMs: number,
    label: string,
  ): Promise<HitpJsonFrame> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const found = this.jsonFrames.find((f) => predicate(f.payload));
      if (found !== undefined) return found;
      if (Date.now() > deadline) {
        throw new Error(
          `timed out waiting for ${label}; got ${JSON.stringify(
            this.jsonFrames.map((f) => f.payload),
          ).slice(0, 400)}`,
        );
      }
      await sleep(50);
    }
  }

  /** Polls until at least minCount binary frames arrived; answers the last. */
  async waitForBinary(
    minCount: number,
    timeoutMs: number,
    label: string,
  ): Promise<HitpBinaryFrame> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const last = this.binaryFrames[this.binaryFrames.length - 1];
      if (this.binaryFrames.length >= minCount && last !== undefined) return last;
      if (Date.now() > deadline) {
        throw new Error(
          `timed out waiting for ${label}; got ${this.binaryFrames.length} binary frames, ` +
            `${this.suppressedFrames.length} suppressed, decode errors: ${this.decodeErrors.join("; ")}`,
        );
      }
      await sleep(50);
    }
  }

  /** Polls until a frame_suppressed control frame arrived; answers the last. */
  async waitForSuppressed(
    timeoutMs: number,
    label: string,
  ): Promise<{ seq: number; reason: unknown; raw: string }> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const last = this.suppressedFrames[this.suppressedFrames.length - 1];
      if (last !== undefined) return last;
      if (Date.now() > deadline) {
        throw new Error(
          `timed out waiting for ${label}; got ${this.binaryFrames.length} binary frames ` +
            `and ${this.jsonFrames.length} JSON frames`,
        );
      }
      await sleep(50);
    }
  }
}

/** Module state shared by the HITP tests below (they run in file order). */
const hitp = {
  connPromise: null as Promise<WireConn> | null,
  exclaveId: "",
  sessionA: "",
  leaseA: "",
  operationIds: [] as string[],
  leaseIds: [] as string[],
  tickets: [] as string[],
  viewerWs: null as HitpLiveWs | null,
  controllerWs: null as HitpLiveWs | null,
};

/** The dedicated HITP exclave connection (operations.v1 + direct media). */
async function ensureHitpConn(): Promise<WireConn> {
  if (hitp.connPromise === null) {
    hitp.connPromise = (async () => {
      const creds = await mintExclave("browser-e2e-driver-hitp");
      hitp.exclaveId = creds.exclaveId;
      const { conn } = await connectExclave(creds, {
        capabilities: [OPERATIONS_CAPABILITY, BROWSER_DIRECT_MEDIA_CAPABILITY],
      });
      return conn;
    })();
  }
  return hitp.connPromise;
}

/** browser.open on the HITP connection + grant handoff + tunnel ready. */
async function openHitpSession(openParams: Record<string, unknown> = {}): Promise<string> {
  const conn = await ensureHitpConn();
  const open = await okOp(conn, "browser.open", openParams);
  const sessionId = open.result?.sessionId as string;
  expect(typeof sessionId).toBe("string");
  writeGrant(sessionId, open.result?.grant as Record<string, unknown>);
  await waitForTunnelReady(sessionId, 90_000);
  return sessionId;
}

/** Recorded close + grant removal + tunnel-down wait (cleanup paths). */
async function closeHitpSession(sessionId: string): Promise<void> {
  const conn = await ensureHitpConn();
  await op(conn, "browser.close", { sessionId });
  removeGrant(sessionId);
  await waitForTunnelDown(sessionId, 60_000).catch(() => {});
}

/** The safe admin projection of one live browser session. */
interface HitpSessionProjection {
  sessionId: string;
  exclaveId: string;
  status: string;
  urlHost: string | null;
  createdAt: string;
  grantExpiresAt: string;
  takeover: {
    status: string;
    operationId: string | null;
    reason: string | null;
    claimedBy: string | null;
    expiresAt: string | null;
    viewerCount: number;
  };
}

async function hitpListSessions(): Promise<HitpSessionProjection[]> {
  const res = await hubApi("/api/browser/sessions");
  const text = await res.text();
  expect(res.status, text).toBe(200);
  const body = JSON.parse(text) as { sessions: HitpSessionProjection[] };
  expect(Array.isArray(body.sessions)).toBe(true);
  return body.sessions;
}

/** POST live-ticket: mints a single-use ticket (recorded for the leak scan). */
async function hitpMintTicket(sessionId: string): Promise<string> {
  const res = await hubApi(`/api/browser/sessions/${sessionId}/live-ticket`, {
    method: "POST",
    body: JSON.stringify({}),
  });
  const text = await res.text();
  expect(res.status, text).toBe(200);
  const body = JSON.parse(text) as { ticket: string; expiresAt: string };
  expect(body.ticket).toMatch(/^[0-9a-f]{64}$/);
  hitp.tickets.push(body.ticket);
  return body.ticket;
}

interface HitpClaimAnswer {
  leaseId: string;
  status: string;
  operationId: string | null;
  expiresAt: string;
  claimedBy: string;
  takeover: Record<string, unknown>;
}

/** POST takeover/claim: mints the exclusive lease (recorded for the leak scan). */
async function hitpClaim(sessionId: string): Promise<HitpClaimAnswer> {
  const res = await hubApi(`/api/browser/sessions/${sessionId}/takeover/claim`, {
    method: "POST",
    body: JSON.stringify({}),
  });
  const text = await res.text();
  expect(res.status, text).toBe(200);
  const body = JSON.parse(text) as HitpClaimAnswer;
  expect(body.leaseId).toMatch(/^lse_[0-9a-f]{32}$/);
  hitp.leaseIds.push(body.leaseId);
  return body;
}

interface HitpReleaseAnswer {
  ok: boolean;
  released: boolean;
  operationId: string | null;
  takeover: Record<string, unknown>;
}

async function hitpRelease(sessionId: string, leaseId: string): Promise<HitpReleaseAnswer> {
  const res = await hubApi(`/api/browser/sessions/${sessionId}/takeover/release`, {
    method: "POST",
    body: JSON.stringify({ leaseId }),
  });
  const text = await res.text();
  expect(res.status, text).toBe(200);
  return JSON.parse(text) as HitpReleaseAnswer;
}

test("hitp A1: agent browser.request_takeover opens a waiting_human browser.takeover operation", async () => {
  const conn = await ensureHitpConn();
  const sessionId = await openHitpSession();
  hitp.sessionA = sessionId;
  await okOp(conn, "browser.navigate", { sessionId, url: "https://login.poc.test/coords" });
  const base = await okOp(conn, "browser.snapshot", { sessionId });
  expect(snapshotText(base)).toContain("not-clicked");
  const reason = "e2e-hitp-takeover-reason-a";
  const req = await okOp(conn, "browser.request_takeover", { sessionId, reason });
  expect(req.result?.status).toBe("waiting_human");
  expect(req.result?.sessionId).toBe(sessionId);
  const operationId = req.result?.operationId;
  expect(typeof operationId).toBe("string");
  hitp.operationIds.push(operationId as string);
  // Idempotent replay: the same request returns the SAME operation.
  const replay = await okOp(conn, "browser.request_takeover", { sessionId, reason });
  expect(replay.result?.operationId).toBe(operationId);
  expect(replay.result?.status).toBe("waiting_human");
});

test("hitp A2: the operator sessions list shows the takeover requested with the reason", async () => {
  const sessions = await hitpListSessions();
  const projection = sessions.find((s) => s.sessionId === hitp.sessionA);
  expect(projection).toBeDefined();
  expect(projection?.exclaveId).toBe(hitp.exclaveId);
  expect(projection?.urlHost).toBe("login.poc.test");
  expect(projection?.takeover.status).toBe("requested");
  expect(projection?.takeover.operationId).toBe(hitp.operationIds[0]);
  expect(projection?.takeover.reason).toBe("e2e-hitp-takeover-reason-a");
  expect(projection?.takeover.claimedBy).toBeNull();
  expect(projection?.takeover.viewerCount).toBe(0);
});

test("hitp A3: the operator live view authenticates as viewer and receives acked binary frames", async () => {
  const sessionId = hitp.sessionA;
  const ticket = await hitpMintTicket(sessionId);
  const viewer = new HitpLiveWs(sessionId, ticket);
  hitp.viewerWs = viewer;
  await viewer.waitOpen();
  const authOk = await viewer.waitForJson((p) => p.type === "auth_ok", 10_000, "viewer auth_ok");
  expect(authOk.payload.role).toBe("viewer");
  const takeover = authOk.payload.takeover as Record<string, unknown> | null;
  expect(takeover?.status).toBe("requested");
  // At least one binary live frame, parsed with the production 12-byte header
  // codec (seq u32, width u16, height u16, reserved u32 = 0) + JPEG payload.
  const frame = await viewer.waitForBinary(1, 15_000, "the first binary live frame");
  expect(frame.width).toBeGreaterThan(0);
  expect(frame.height).toBeGreaterThan(0);
  expect(frame.jpegBytes).toBeGreaterThan(0);
  expect(frame.jpegMagic).toBe("ffd8");
  expect(viewer.decodeErrors).toEqual([]);
  // The credit backpressure: every binary frame is acked.
  expect(viewer.acksSent).toBeGreaterThanOrEqual(1);
  // The sessions list reflects the connected viewer.
  const sessions = await hitpListSessions();
  const projection = sessions.find((s) => s.sessionId === sessionId);
  expect(projection?.takeover.viewerCount).toBe(1);
});

test("hitp A4: the operator claim mints the exclusive lease and the controller reconnect resumes it", async () => {
  const sessionId = hitp.sessionA;
  const operationId = hitp.operationIds[0] as string;
  const claim = await hitpClaim(sessionId);
  expect(claim.status).toBe("active");
  expect(claim.operationId).toBe(operationId);
  expect(typeof claim.claimedBy).toBe("string");
  expect(claim.takeover.status).toBe("active");
  hitp.leaseA = claim.leaseId;
  // A second claim conflicts with the structured 409.
  const second = await hubApi(`/api/browser/sessions/${sessionId}/takeover/claim`, {
    method: "POST",
    body: JSON.stringify({}),
  });
  expect(second.status).toBe(409);
  const secondBody = (await second.json()) as { error?: string };
  expect(secondBody.error).toBe("takeover_already_claimed");
  // The still-connected viewer is pushed the takeover_state transition.
  const viewer = hitp.viewerWs as HitpLiveWs;
  await viewer.waitForJson(
    (p) =>
      p.type === "takeover_state" &&
      (p.takeover as Record<string, unknown> | null)?.status === "active",
    10_000,
    "takeover_state active on the viewer",
  );
  // Reconnect as the controller: a FRESH single-use ticket + the same leaseId.
  viewer.close();
  const ticket = await hitpMintTicket(sessionId);
  const controller = new HitpLiveWs(sessionId, ticket, claim.leaseId);
  hitp.controllerWs = controller;
  await controller.waitOpen();
  const authOk = await controller.waitForJson(
    (p) => p.type === "auth_ok",
    10_000,
    "controller auth_ok",
  );
  expect(authOk.payload.role).toBe("controller");
  const takeover = authOk.payload.takeover as Record<string, unknown> | null;
  expect(takeover?.status).toBe("active");
});

test("hitp A5: operator input drives the page while agent ops fail takeover_active", async () => {
  const conn = await ensureHitpConn();
  const sessionId = hitp.sessionA;
  const controller = hitp.controllerWs as HitpLiveWs;
  const leaseId = hitp.leaseA;
  // The coordinate canary move (leak-scan sentinel) and the deterministic
  // click on the /coords closed-shadow widget center (350,175).
  controller.sendInput(leaseId, {
    action: "mouse_move",
    x: HITP_COORD_SENTINEL.x,
    y: HITP_COORD_SENTINEL.y,
  });
  controller.sendInput(leaseId, {
    action: "mouse_move",
    x: HITP_COORDS_WIDGET_CENTER.x,
    y: HITP_COORDS_WIDGET_CENTER.y,
  });
  controller.sendInput(leaseId, {
    action: "click",
    x: HITP_COORDS_WIDGET_CENTER.x,
    y: HITP_COORDS_WIDGET_CENTER.y,
    button: "left",
  });
  // The relay paces input at 20 Hz with a 50 ms flush; give the navigator a
  // moment to dispatch the queued click.
  await sleep(1500);
  // While the takeover is active every session-scoped agent op fails
  // takeover_active (browser.close is the only exemption - proven in C1).
  await errCodeOp(conn, "browser.snapshot", "takeover_active", { sessionId });
  await errCodeOp(conn, "browser.navigate", "takeover_active", {
    sessionId,
    url: TARGET_URL,
  });
  // browser.request_takeover is exempt from the gate and idempotent while
  // active: it returns the SAME operation, never a second one.
  const replay = await okOp(conn, "browser.request_takeover", {
    sessionId,
    reason: "e2e-hitp-takeover-reason-a",
  });
  expect(replay.result?.operationId).toBe(hitp.operationIds[0]);
  expect(replay.result?.status).toBe("waiting_human");
});

test("hitp A6: release returns control, the agent consumes the operation and sees the operator click", async () => {
  const conn = await ensureHitpConn();
  const sessionId = hitp.sessionA;
  const operationId = hitp.operationIds[0] as string;
  const release = await hitpRelease(sessionId, hitp.leaseA);
  expect(release.ok).toBe(true);
  expect(release.released).toBe(true);
  expect(release.operationId).toBe(operationId);
  expect(release.takeover.status).toBe("none");
  // The controller WS is pushed the demotion before it disconnects.
  const controller = hitp.controllerWs as HitpLiveWs;
  await controller.waitForJson(
    (p) =>
      p.type === "takeover_state" &&
      (p.takeover as Record<string, unknown> | null)?.status === "none",
    10_000,
    "takeover_state none on the controller",
  );
  controller.close();
  // The agent consumes the operation the way wait_for_operation does:
  // operations.wait until ready, then the one-shot operations.claim.
  let status = "";
  for (let attempt = 0; attempt < 5 && status !== "ready"; attempt++) {
    const wait = await okOp(conn, "operations.wait", { operationId, waitMs: 3000 });
    status = String(wait.result?.status ?? "");
  }
  expect(status).toBe("ready");
  const claim = await okOp(conn, "operations.claim", { operationId });
  expect(claim.result?.kind).toBe("browser.takeover");
  expect(claim.result?.sessionId).toBe(sessionId);
  const get = await okOp(conn, "operations.get", { operationId });
  expect(get.result?.status).toBe("consumed");
  // The takeover_active gate is lifted and the operator's coordinate click
  // landed on the closed-shadow widget.
  const snap = await okOp(conn, "browser.snapshot", { sessionId });
  expect(snapshotText(snap)).toContain("shadow-widget-clicked");
  await closeHitpSession(sessionId);
});

test("hitp B1: a revealed password suppresses live frames with zero pixel bytes (frame_suppressed)", async () => {
  const conn = await ensureHitpConn();
  const sessionId = await openHitpSession();
  try {
    await okOp(conn, "browser.navigate", { sessionId, url: "https://login.poc.test/inline" });
    // Arm the injected-password set (the reveal scan only runs while a
    // fill_secret password is armed) with the wrong-password secret created
    // in beforeAll. The field stays type=password (masked) for now.
    await okOp(conn, "browser.fill_secret", { sessionId, secretKey: "poc-login-wrong" });
    const req = await okOp(conn, "browser.request_takeover", {
      sessionId,
      reason: "e2e-hitp-takeover-reason-b",
    });
    hitp.operationIds.push(String(req.result?.operationId));
    // The operator watches as a viewer first: the masked page streams
    // binary frames (the control that makes the suppression meaningful).
    const ticket = await hitpMintTicket(sessionId);
    const viewer = new HitpLiveWs(sessionId, ticket);
    await viewer.waitOpen();
    const authOk = await viewer.waitForJson((p) => p.type === "auth_ok", 10_000, "viewer auth_ok");
    expect(authOk.payload.role).toBe("viewer");
    await viewer.waitForBinary(1, 15_000, "a masked binary frame");
    // Claim and reconnect as the controller.
    const claim = await hitpClaim(sessionId);
    viewer.close();
    const controllerTicket = await hitpMintTicket(sessionId);
    const controller = new HitpLiveWs(sessionId, controllerTicket, claim.leaseId);
    await controller.waitOpen();
    const controllerAuth = await controller.waitForJson(
      (p) => p.type === "auth_ok",
      10_000,
      "controller auth_ok",
    );
    expect(controllerAuth.payload.role).toBe("controller");
    // Drive the reveal PURELY through operator input. The /inline tab order
    // is username -> password -> Show-password toggle -> Log in; the click on
    // empty page space resets focus to the document so the Tab sequence
    // starts at the username field deterministically.
    controller.sendInput(claim.leaseId, { action: "click", x: 600, y: 500, button: "left" });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Tab" });
    controller.sendInput(claim.leaseId, { action: "insert_text", text: HITP_TYPED_SENTINEL });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Tab" });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Tab" });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Enter" });
    // The next capture refuses the revealed password fail-closed: a
    // frame_suppressed CONTROL frame - JSON text, ZERO pixel bytes.
    const suppressed = await controller.waitForSuppressed(20_000, "frame_suppressed sensitive");
    expect(suppressed.reason).toBe("sensitive");
    expect(suppressed.raw).toContain('"type":"frame_suppressed"');
    // Hide the password again through the same deterministic keyboard path;
    // binary frames must resume (the relay resets its dedup baseline on
    // suppression, so the next capture is a full frame).
    const binaryBefore = controller.binaryFrames.length;
    controller.sendInput(claim.leaseId, { action: "click", x: 600, y: 500, button: "left" });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Tab" });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Tab" });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Tab" });
    controller.sendInput(claim.leaseId, { action: "key_press", key: "Enter" });
    await controller.waitForBinary(binaryBefore + 1, 20_000, "binary frames after hide");
    controller.close();
  } finally {
    await closeHitpSession(sessionId);
  }
});

test("hitp C1: a claimed takeover discards the recordVideo recording at close (fail-closed)", async () => {
  const conn = await ensureHitpConn();
  // Suppressed path: recordVideo + takeover claim + close -> NO descriptor.
  const sessionId = await openHitpSession({ recordVideo: true });
  try {
    await okOp(conn, "browser.navigate", { sessionId, url: TARGET_URL });
    await sleep(3000);
    const req = await okOp(conn, "browser.request_takeover", {
      sessionId,
      reason: "e2e-hitp-takeover-reason-c",
    });
    hitp.operationIds.push(String(req.result?.operationId));
    await hitpClaim(sessionId);
    // browser.close is the one agent op exempt from the takeover_active gate
    // - it must work while the takeover is active.
    const close = await okOp(conn, "browser.close", { sessionId });
    // The recording was suppressed fail-closed at claim time: the close
    // answer carries NO recording descriptor. This connection advertises
    // browser_direct_media_v1, so an unsuppressed recording WOULD ride here
    // (proven by the positive control below).
    expect(close.result?.recording).toBeUndefined();
    // The navigator proves the suppression path ran (metadata-only logs).
    await waitFor(
      async () =>
        compose("logs", "--no-color", "navigator").includes(
          `"event":"session.takeover_recording_suppressed","sessionId":"${sessionId}"`,
        ),
      30_000,
      "navigator takeover_recording_suppressed log",
    );
    await waitFor(
      async () =>
        compose("logs", "--no-color", "navigator").includes(
          `"event":"session.recording_suppressed","sessionId":"${sessionId}"`,
        ),
      30_000,
      "navigator recording_suppressed log",
    );
  } finally {
    removeGrant(sessionId);
    await waitForTunnelDown(sessionId, 60_000).catch(() => {});
  }
  // Positive control on the SAME connection: recordVideo WITHOUT a takeover
  // closes WITH the descriptor - the suppressed assertion is not vacuous.
  const controlId = await openHitpSession({ recordVideo: true });
  try {
    await okOp(conn, "browser.navigate", { sessionId: controlId, url: TARGET_URL });
    await sleep(3000);
    const close = await okOp(conn, "browser.close", { sessionId: controlId });
    const recording = close.result?.recording as { mimeType?: string } | undefined;
    expect(recording?.mimeType).toBe("video/webm");
  } finally {
    removeGrant(controlId);
    await waitForTunnelDown(controlId, 60_000).catch(() => {});
  }
});

test("hitp D1: zero-leak - no lease, ticket, typed text or coordinate sentinel leaks", () => {
  const auditTrail = ctx.opResponses.join("\n");
  const hubLogs = compose("logs", "--no-color", "muzzle");
  const otherLogs = ["navigator", "exclave", "target"]
    .map((s) => compose("logs", "--no-color", s))
    .join("\n");
  const allLogs = `${hubLogs}\n${otherLogs}`;
  // No password material in the agent-side audit trail either (the existing
  // leak tests ran before this block added its own op replies).
  expect(auditTrail).not.toContain(TARGET_PASSWORD);
  expect(auditTrail).not.toContain("wrong-password-for-e2e");
  // The typed sentinel text and the coordinate canaries must appear NOWHERE
  // (neither in the agent-side audit trail nor in any service log).
  const contentSentinels = [
    HITP_TYPED_SENTINEL,
    `"x":${HITP_COORD_SENTINEL.x}`,
    `"x": ${HITP_COORD_SENTINEL.x}`,
    `"y":${HITP_COORD_SENTINEL.y}`,
    `"y": ${HITP_COORD_SENTINEL.y}`,
  ];
  for (const sentinel of contentSentinels) {
    expect(auditTrail).not.toContain(sentinel);
    expect(allLogs).not.toContain(sentinel);
  }
  // Live tickets are single-use operator credentials: never in agent replies,
  // never in any log.
  for (const ticket of hitp.tickets) {
    expect(auditTrail).not.toContain(ticket);
    expect(allLogs).not.toContain(ticket);
  }
  // Lease ids never reach the agent-side audit trail or the non-Hub logs.
  for (const leaseId of hitp.leaseIds) {
    expect(auditTrail).not.toContain(leaseId);
    expect(otherLogs).not.toContain(leaseId);
  }
  // Hub logs: the lease id is whitelisted metadata of the "session.takeover"
  // lifecycle line (the backend pins this whitelist in
  // server/test/browser-takeover.test.ts). It must appear NOWHERE else - no
  // access log line, no ops audit row, no relay or error line.
  for (const line of hubLogs.split("\n")) {
    for (const leaseId of hitp.leaseIds) {
      if (line.includes(leaseId)) {
        expect(line).toContain('"event":"session.takeover"');
      }
    }
  }
});
