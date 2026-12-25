/**
 * Phase 1 browser tests (ticket bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq):
 * - browser.open {recordVideo} opt-in pass-through + recording-session cap
 *   (record_video_disabled / rate_limited), browser_open({}) unchanged;
 * - browser.close carrying the recording descriptor for direct-media clients;
 * - the operator-authenticated Web-UI artifact relay
 *   GET /api/browser/sessions/:sessionId/artifacts/:artifactId (Range/206/416
 *   passthrough, ownership checks, 401/404/400, streaming without buffering,
 *   feature-disabled 404).
 *
 * Full in-process stack (real Hub + fake navigator control API) driven through
 * the real exclave mTLS ops wire for the op-level tests and through the
 * operator REST contour for the relay tests.
 */
import { afterEach, describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  BROWSER_DIRECT_MEDIA_CAPABILITY,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { MESSAGE_TYPE } from "@muzzle/wire";
import type { ServerConfig } from "../src/core/config";
import { type FakeNavigator, startFakeNavigator } from "./browser-helpers";
import {
  type MockExclaveCredentials,
  makeTestServer,
  openExclave,
  opResponse,
  sendOp,
  type TcpConnection,
  type TestContext,
} from "./helpers";

const NAVIGATOR_TOKEN = "test-navigator-token-phase1";
const INGRESS_HOST = "navigator.test";
const INGRESS_PORT = 9444;
const INGRESS_SPKI_PINS = ["sha256/dGVzdC1pbmdyZXNzLXNwa2ktcGluLWZvci10ZXN0cw=="];

interface BrowserStack {
  ctx: TestContext;
  navigator: FakeNavigator;
  creds: MockExclaveCredentials;
  conn: TcpConnection;
  cleanup: () => Promise<void>;
}

const stacks: BrowserStack[] = [];

afterEach(async () => {
  while (stacks.length > 0) {
    const stack = stacks.pop();
    await stack?.cleanup();
  }
});

let opIdCounter = 1;

interface OpReply {
  type: number;
  opId: number | null;
  result: Record<string, unknown>;
  code?: string;
  message?: string;
  details?: Record<string, unknown>;
}

async function callOp(
  conn: TcpConnection,
  method: string,
  params: Record<string, unknown> = {},
): Promise<OpReply> {
  const opId = opIdCounter++;
  sendOp(conn, opId, method, params);
  const frame = (await opResponse(conn, opId, 8000)) as Record<string, unknown>;
  return { result: {}, ...frame } as unknown as OpReply;
}

async function setupBrowserStack(
  overrides: Partial<ServerConfig> = {},
  connectOpts: { helloCapabilities?: readonly string[] } = {},
): Promise<BrowserStack> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-browser-phase1-"));
  const navigator = await startFakeNavigator(NAVIGATOR_TOKEN);
  const ctx = await makeTestServer({
    navigatorUrl: navigator.url,
    navigatorToken: NAVIGATOR_TOKEN,
    browserAllowInsecureNavigator: true,
    browserEgressIngressHost: INGRESS_HOST,
    browserEgressIngressPort: INGRESS_PORT,
    browserEgressIngressSpkiPins: INGRESS_SPKI_PINS,
    browserSessionIdleMs: 600_000,
    browserHealthMs: 60_000,
    ...overrides,
  });
  await ctx.login();
  const built = await ctx.buildMockExclave();
  const creds = built.credentials;
  const { connection } = await openExclave(ctx, creds, connectOpts);
  const stack: BrowserStack = {
    ctx,
    navigator,
    creds,
    conn: connection,
    cleanup: async () => {
      connection.close();
      await connection.closed.catch(() => {});
      await ctx.cleanup();
      await navigator.stop();
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
  stacks.push(stack);
  return stack;
}

async function openSessionId(
  stack: BrowserStack,
  params: Record<string, unknown> = {},
): Promise<string> {
  const res = await callOp(stack.conn, "browser.open", params);
  expect(res.type).toBe(MESSAGE_TYPE.RESULT);
  return res.result.sessionId as string;
}

describe("browser.open recordVideo opt-in (Phase 1)", () => {
  test("recordVideo:true is passed through to the navigator openSession", async () => {
    const stack = await setupBrowserStack();
    const sessionId = await openSessionId(stack, { recordVideo: true });
    expect(sessionId).toMatch(/^bs_/);
    const openBody = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
    expect(openBody.recordVideo).toBe(true);
  });

  test("browser_open({}) keeps the existing behavior: no recordVideo on the wire", async () => {
    const stack = await setupBrowserStack();
    await openSessionId(stack, {});
    const openBody = stack.navigator.openBodies.at(-1) as Record<string, unknown>;
    expect("recordVideo" in openBody).toBe(false);
  });

  test("a non-boolean recordVideo param is a bad_request (strict DTO)", async () => {
    const stack = await setupBrowserStack();
    const res = await callOp(stack.conn, "browser.open", { recordVideo: "yes" });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("bad_request");
  });

  test("recording cap 0 fails closed with record_video_disabled", async () => {
    const stack = await setupBrowserStack({ browserMaxRecordingSessions: 0 });
    const res = await callOp(stack.conn, "browser.open", { recordVideo: true });
    expect(res.type).toBe(MESSAGE_TYPE.ERROR);
    expect(res.code).toBe("record_video_disabled");
  });

  test("a second recording session beyond the cap answers rate_limited with the recording cap message", async () => {
    const stack = await setupBrowserStack({
      browserMaxSessions: 4,
      browserMaxSessionsPerExclave: 2,
      browserMaxRecordingSessions: 1,
    });
    await openSessionId(stack, { recordVideo: true });
    const second = await callOp(stack.conn, "browser.open", { recordVideo: true });
    expect(second.type).toBe(MESSAGE_TYPE.ERROR);
    expect(second.code).toBe("rate_limited");
    // 0.9.8: the agent-visible message names the recording cap and its limit.
    expect(second.message).toBe(
      "Recording session limit reached (1); close an active recording session or retry later.",
    );
    expect(second.details).toMatchObject({ cap: "recording", limit: 1 });
    // A non-recording open still works under the same caps.
    await openSessionId(stack, {});
  });
});

describe("browser.close recording descriptor (Phase 1)", () => {
  test("a direct-media client gets the recording metadata in the close result", async () => {
    const stack = await setupBrowserStack(
      {},
      { helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY] },
    );
    const sessionId = await openSessionId(stack, { recordVideo: true });
    const recording: MediaArtifactDescriptor = {
      artifactId: "c".repeat(32),
      mimeType: "video/webm",
      byteLength: 1234,
      sha256: "d".repeat(64),
      expiresAt: Date.now() + 300_000,
    };
    stack.navigator.closeRecording = recording;
    const res = await callOp(stack.conn, "browser.close", { sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.ok).toBe(true);
    expect(res.result.recording).toEqual(recording);
  });

  test("a client without browser_direct_media_v1 gets no recording in the close result", async () => {
    const stack = await setupBrowserStack();
    const sessionId = await openSessionId(stack, { recordVideo: true });
    stack.navigator.closeRecording = {
      artifactId: "c".repeat(32),
      mimeType: "video/webm",
      byteLength: 1234,
      sha256: "d".repeat(64),
      expiresAt: Date.now() + 300_000,
    };
    const res = await callOp(stack.conn, "browser.close", { sessionId });
    expect(res.type).toBe(MESSAGE_TYPE.RESULT);
    expect(res.result.ok).toBe(true);
    expect(res.result.recording).toBeUndefined();
  });
});

describe("admin relay: GET /api/browser/sessions/:sessionId/artifacts/:artifactId", () => {
  test("requires admin auth (401 without a token)", async () => {
    const stack = await setupBrowserStack();
    const res = await fetch(
      `${stack.ctx.baseUrl}/api/browser/sessions/bs_x/artifacts/${"e".repeat(32)}`,
    );
    expect(res.status).toBe(401);
  });

  test("unknown session / malformed ids answer 404", async () => {
    const stack = await setupBrowserStack();
    const unknown = await stack.ctx.api(
      `/api/browser/sessions/bs_nope/artifacts/${"e".repeat(32)}`,
    );
    expect(unknown.status).toBe(404);
    const sessionId = await openSessionId(stack, {});
    const malformed = await stack.ctx.api(`/api/browser/sessions/${sessionId}/artifacts/not-an-id`);
    expect(malformed.status).toBe(404);
  });

  test("an artifact bound to another session answers 404 (ownership)", async () => {
    const stack = await setupBrowserStack({
      browserMaxSessions: 4,
      browserMaxSessionsPerExclave: 2,
    });
    const sessionId = await openSessionId(stack, {});
    const other = await openSessionId(stack, {});
    const descriptor = stack.navigator.putArtifact(other, "image/jpeg", Buffer.from("0123456789"));
    const res = await stack.ctx.api(
      `/api/browser/sessions/${sessionId}/artifacts/${descriptor.artifactId}`,
    );
    expect(res.status).toBe(404);
  });

  test("relays 200 full and 206/416 Range answers with streaming headers", async () => {
    const stack = await setupBrowserStack();
    const sessionId = await openSessionId(stack, {});
    const payload = Buffer.from("0123456789abcdef");
    const descriptor = stack.navigator.putArtifact(sessionId, "image/jpeg", payload);
    const base = `/api/browser/sessions/${sessionId}/artifacts/${descriptor.artifactId}`;

    const full = await stack.ctx.api(base);
    expect(full.status).toBe(200);
    expect(full.headers.get("accept-ranges")).toBe("bytes");
    expect(full.headers.get("content-length")).toBe("16");
    expect(Buffer.from(await full.arrayBuffer()).equals(payload)).toBe(true);

    const ranged = await stack.ctx.api(base, { headers: { range: "bytes=4-9" } });
    expect(ranged.status).toBe(206);
    expect(ranged.headers.get("content-range")).toBe("bytes 4-9/16");
    expect(ranged.headers.get("content-length")).toBe("6");
    expect(Buffer.from(await ranged.arrayBuffer()).equals(payload.subarray(4, 10))).toBe(true);

    const unsat = await stack.ctx.api(base, { headers: { range: "bytes=16-" } });
    expect(unsat.status).toBe(416);
    expect(unsat.headers.get("content-range")).toBe("bytes */16");

    const multi = await stack.ctx.api(base, { headers: { range: "bytes=0-1,3-4" } });
    expect(multi.status).toBe(416);
    expect(multi.headers.get("content-range")).toBe("bytes */16");

    // RFC 9110 optional whitespace around the commas (A37): the OWS
    // multi-range is relayed upstream and answers 416, not a Hub-side 400.
    const owsMulti = await stack.ctx.api(base, { headers: { range: "bytes=0-1, 3-4" } });
    expect(owsMulti.status).toBe(416);
    expect(owsMulti.headers.get("content-range")).toBe("bytes */16");
  });

  test("a malformed Range header answers 400 at the Hub (never relayed)", async () => {
    const stack = await setupBrowserStack();
    const sessionId = await openSessionId(stack, {});
    const descriptor = stack.navigator.putArtifact(
      sessionId,
      "image/jpeg",
      Buffer.from("0123456789"),
    );
    const res = await stack.ctx.api(
      `/api/browser/sessions/${sessionId}/artifacts/${descriptor.artifactId}`,
      { headers: { range: "bytes=zz" } },
    );
    expect(res.status).toBe(400);
  });

  test("a closed session's recording is relayable inside the bounded window; a foreign artifactId is 404", async () => {
    const stack = await setupBrowserStack(
      {},
      { helloCapabilities: [BROWSER_DIRECT_MEDIA_CAPABILITY] },
    );
    const sessionId = await openSessionId(stack, { recordVideo: true });
    const recording = stack.navigator.putArtifact(
      sessionId,
      "video/webm",
      Buffer.from("webm-bytes-0123456789"),
    );
    stack.navigator.closeRecording = recording;
    const close = await callOp(stack.conn, "browser.close", { sessionId });
    expect(close.type).toBe(MESSAGE_TYPE.RESULT);

    // The closed recording relays (full + range).
    const base = `/api/browser/sessions/${sessionId}/artifacts/${recording.artifactId}`;
    const full = await stack.ctx.api(base);
    expect(full.status).toBe(200);
    expect(Buffer.from(await full.arrayBuffer()).toString()).toBe("webm-bytes-0123456789");
    const ranged = await stack.ctx.api(base, { headers: { range: "bytes=-4" } });
    expect(ranged.status).toBe(206);
    // "webm-bytes-0123456789" is 21 bytes — the suffix clamps from the end.
    expect(ranged.headers.get("content-range")).toBe("bytes 17-20/21");

    // A different artifactId under the closed session answers 404.
    const foreign = await stack.ctx.api(
      `/api/browser/sessions/${sessionId}/artifacts/${"f".repeat(32)}`,
    );
    expect(foreign.status).toBe(404);
  });

  test("the route answers 404 when the browser feature is disabled", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "muzzle-browser-off-"));
    const ctx = await makeTestServer({});
    try {
      await ctx.login();
      const res = await ctx.api(`/api/browser/sessions/bs_x/artifacts/${"e".repeat(32)}`);
      expect(res.status).toBe(404);
    } finally {
      await ctx.cleanup();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("an upstream 404 maps to 404 (and only 200/206/416 pass through)", async () => {
    const stack = await setupBrowserStack();
    const sessionId = await openSessionId(stack, {});
    // Active session, but the artifact id is unknown to the navigator.
    const res = await stack.ctx.api(
      `/api/browser/sessions/${sessionId}/artifacts/${"e".repeat(32)}`,
    );
    expect(res.status).toBe(404);
    expect((await res.text()).toLowerCase()).not.toContain("not_found");
  });

  test("an upstream 401/500 maps to 502 and the raw upstream body never leaks", async () => {
    const stack = await setupBrowserStack();
    const sessionId = await openSessionId(stack, {});
    const descriptor = stack.navigator.putArtifact(
      sessionId,
      "video/webm",
      Buffer.from("0123456789"),
    );
    const base = `/api/browser/sessions/${sessionId}/artifacts/${descriptor.artifactId}`;
    for (const upstreamStatus of [401, 403, 500, 429]) {
      stack.navigator.artifactStatusOverride = upstreamStatus;
      const res = await stack.ctx.api(base);
      expect(res.status).toBe(502);
      const text = await res.text();
      expect(text).not.toContain("LEAK-MARKER-7f3a");
      expect(text).not.toContain("upstream_error");
    }
    stack.navigator.artifactStatusOverride = null;
    // Sanity: passthrough statuses still relay after the overrides clear.
    const ok = await stack.ctx.api(base);
    expect(ok.status).toBe(200);
  });
});
