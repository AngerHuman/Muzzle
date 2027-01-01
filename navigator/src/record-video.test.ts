/**
 * Phase 1 tests (ticket bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq):
 * opt-in Playwright recordVideo capture, close-time finalization with the
 * bounded media-retention window, fill_secret suppression, tmpfs wipe, and the
 * :9300 control-API artifact route (GET /sessions/:id/artifacts/:id) with
 * Range support — against a fake browser launcher, a real EgressIngress and a
 * real control API server.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import type { Browser, BrowserContext, Page } from "playwright-core";
import { ArtifactStore } from "./artifact-store";
import { startControlApi } from "./control-api";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import { ffmpegAvailable, NavigatorError } from "./sessions";

// ---------------------------------------------------------------------------
// SessionService wiring (ticket 6f274): the stateful session operations are
// bound instance properties of a constructor-injected SessionService; the
// control API server below is started against the SAME instance.
// ---------------------------------------------------------------------------

let service: SessionService;
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let fillSecret: SessionService["fillSecret"];
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];
let revokeStaleHubSessions: SessionService["revokeStaleHubSessions"];
let sessionCount: SessionService["sessionCount"];

function useService(next: SessionService): void {
  service = next;
  ({
    closeSession,
    configureBrowserLaunch,
    fillSecret,
    killAll,
    openSession,
    revokeStaleHubSessions,
    sessionCount,
  } = next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const CONTROL_TOKEN = "control-token-record-video";
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const GRANT_EXPIRES_AT = Date.now() + 3_600_000;

let dir: string;
let ingress: EgressIngress;
let ingressPort: number;
let store: ArtifactStore;
let control: ReturnType<typeof startControlApi>;
let controlBase: string;
/** Fake Playwright browser-registry dir holding an executable ffmpeg build. */
let registryDir: string;
let savedPwBrowsersPath: string | undefined;

interface FakeControls {
  /** The options newContext was called with (assert recordVideo presence). */
  contextOptions: unknown;
  /** Written into the recordVideo dir by context.close (null: no video). */
  webmBytes: Buffer | null;
  /**
   * When true, context.close writes the bytes to `target.bin` and makes
   * `recording.webm` a SYMLINK to it — the capture must reject the symlink
   * (O_NOFOLLOW) instead of following it.
   */
  webmSymlink?: boolean;
}

function makeRecordingBrowser(controls: FakeControls): Browser {
  const frame = {
    evaluate: async () => false,
    url: () => "https://example.com/",
    locator: () => ({}),
  };
  const page = {
    frames: () => [frame],
    locator: () => ({
      ariaSnapshot: async () => '- heading "Fake"',
      // ref+field fill path: password target type + origin + fill + tracking.
      evaluate: async () => ({
        tag: "input",
        typeProp: "password",
        typeAttr: "password",
        ownTypeAccessor: false,
        ownTagAccessor: false,
        sameOriginWithTop: true,
      }),
      elementHandle: async () => ({
        evaluate: async () => ({
          tag: "input",
          typeProp: "password",
          typeAttr: "password",
          ownTypeAccessor: false,
          ownTagAccessor: false,
          sameOriginWithTop: true,
        }),
        fill: async () => {},
        dispose: async () => {},
      }),
      fill: async () => {},
    }),
    evaluate: async () => true,
    url: () => "https://example.com/",
    title: async () => "Fake",
    screenshot: async () => Buffer.alloc(8, 0xab),
  } as unknown as Page;
  const context = {
    newPage: async () => page,
    close: async () => {
      const opts = controls.contextOptions as { recordVideo?: { dir: string } } | undefined;
      if (opts?.recordVideo !== undefined && controls.webmBytes !== null) {
        if (controls.webmSymlink === true) {
          const target = join(opts.recordVideo.dir, "target.bin");
          writeFileSync(target, controls.webmBytes);
          symlinkSync(target, join(opts.recordVideo.dir, "recording.webm"));
        } else {
          writeFileSync(join(opts.recordVideo.dir, "recording.webm"), controls.webmBytes);
        }
      }
    },
  } as unknown as BrowserContext;
  return {
    newContext: async (options: unknown) => {
      controls.contextOptions = options;
      return context;
    },
    close: async () => {},
  } as unknown as Browser;
}

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: "bs_rec-1",
    exclaveId: "ex_rec-1",
    token: TOKEN,
    grantExpiresAt: GRANT_EXPIRES_AT,
    hubBootId: BOOT_ID,
    ...overrides,
  };
}

/** Raw header-only media GET against the ingress, returns status/headers/body. */
async function mediaGet(
  sessionId: string,
  artifactId: string,
  range?: string,
): Promise<{ status: number; headers: Record<string, string>; body: Buffer }> {
  const sock = tls.connect({ host: "127.0.0.1", port: ingressPort, rejectUnauthorized: false });
  await new Promise<void>((resolve, reject) => {
    sock.once("secureConnect", () => resolve());
    sock.once("error", reject);
  });
  sock.on("error", () => {});
  let buf = Buffer.alloc(0);
  const chunks: Buffer[] = [];
  sock.on("data", (c: Buffer) => {
    buf = Buffer.concat([buf, c]);
    chunks.push(c);
  });
  const req =
    `GET /media/artifacts/${artifactId} HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer ${TOKEN}\r\n` +
    `x-muzzle-session-id: ${sessionId}\r\nx-muzzle-exclave-id: ex_rec-1\r\n` +
    `x-muzzle-hub-boot-id: ${BOOT_ID}\r\nx-muzzle-grant-expires-at: ${GRANT_EXPIRES_AT}\r\n` +
    (range !== undefined ? `Range: ${range}\r\n` : "") +
    "Connection: close\r\n\r\n";
  sock.write(req);
  const headEnd = await new Promise<number>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("media head timeout")), 5_000);
    const check = (): void => {
      const idx = buf.indexOf("\r\n\r\n");
      if (idx !== -1) {
        clearTimeout(timer);
        resolve(idx + 4);
      }
    };
    sock.on("data", check);
    check();
  });
  const head = buf.subarray(0, headEnd).toString("latin1");
  const lines = head.split("\r\n");
  const status = Number((lines[0] ?? "").split(" ")[1] ?? "0");
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    const idx = line.indexOf(":");
    if (idx !== -1) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
  }
  const bodyStart = headEnd;
  let body = buf.subarray(bodyStart);
  const length = Number(headers["content-length"] ?? "0");
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("media body timeout")), 5_000);
    const check = (): void => {
      if (buf.length >= bodyStart + length) {
        clearTimeout(timer);
        resolve();
      }
    };
    sock.on("data", check);
    sock.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
    check();
  });
  body = buf.subarray(bodyStart, bodyStart + length);
  sock.destroy();
  return { status, headers, body };
}

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-record-"));
  const result = Bun.spawnSync({
    cmd: [
      "openssl",
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      "ingress.key",
      "-out",
      "ingress.crt",
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
    ],
    cwd: dir,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (result.exitCode !== 0) throw new Error("openssl failed");
  // Hermetic browser registry: a fake pinned ffmpeg build so the recordVideo
  // pre-check does not depend on the host's ms-playwright cache.
  registryDir = join(dir, "pw-browsers");
  mkdirSync(join(registryDir, "ffmpeg-9999"), { recursive: true });
  const fakeFfmpeg = join(registryDir, "ffmpeg-9999", "ffmpeg-linux");
  writeFileSync(fakeFfmpeg, "#!/bin/sh\n");
  chmodSync(fakeFfmpeg, 0o755);
  savedPwBrowsersPath = process.env.PLAYWRIGHT_BROWSERS_PATH;
  process.env.PLAYWRIGHT_BROWSERS_PATH = registryDir;
  store = new ArtifactStore({ log: () => {} });
  ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(dir, "ingress.key"),
    tlsCertPath: join(dir, "ingress.crt"),
    artifacts: store,
  });
  ingressPort = await ingress.start();
  useService(
    new SessionService({ egressIngress: ingress, artifactStore: store, profileStore: null }),
  );
  control = startControlApi({ port: 0, token: CONTROL_TOKEN, service });
  controlBase = `http://127.0.0.1:${control.port}`;
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
  delete process.env.NAVIGATOR_MEDIA_RETENTION_MS;
});

afterAll(async () => {
  if (savedPwBrowsersPath === undefined) delete process.env.PLAYWRIGHT_BROWSERS_PATH;
  else process.env.PLAYWRIGHT_BROWSERS_PATH = savedPwBrowsersPath;
  store.wipeAll();
  await ingress.stop().catch(() => {});
  await control.stop(true);
  rmSync(dir, { recursive: true, force: true });
});

function controlAuth(): Record<string, string> {
  return { authorization: `Bearer ${CONTROL_TOKEN}` };
}

describe("recordVideo opt-in and close-time capture", () => {
  test("without recordVideo the context gets no recordVideo and close returns no recording", async () => {
    const controls: FakeControls = { contextOptions: undefined, webmBytes: Buffer.from("x") };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rec-plain" }));
    expect((controls.contextOptions as Record<string, unknown>).recordVideo).toBeUndefined();
    const result = await closeSession("bs_rec-plain");
    expect(result.recording).toBeNull();
    // Full revoke: media answers 410 immediately (no retention window).
    const store2 = store.put({
      sessionId: "bs_rec-plain",
      exclaveId: "ex_rec-1",
      hubBootId: BOOT_ID,
      mimeType: "image/jpeg",
      data: Buffer.from("x"),
    });
    const res = await mediaGet("bs_rec-plain", store2.artifactId);
    expect(res.status).toBe(410);
  });

  test("recordVideo session: close returns the descriptor, raw tmpfs file is wiped, media serves it in the window", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = {
      contextOptions: undefined,
      webmBytes: Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3]), Buffer.alloc(100, 7)]),
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rec-1", recordVideo: true }));
    const opts = controls.contextOptions as { recordVideo?: { dir: string; size: unknown } };
    expect(opts.recordVideo).toBeDefined();
    expect(opts.recordVideo?.size).toEqual({ width: 640, height: 360 });
    const videoDir = opts.recordVideo?.dir as string;
    expect(videoDir.startsWith(tmpdir())).toBe(true);

    const result = await closeSession("bs_rec-1");
    const recording = result.recording;
    expect(recording).not.toBeNull();
    expect(recording?.mimeType).toBe("video/webm");
    expect(recording?.byteLength).toBe(104);
    expect(recording?.sha256).toMatch(/^[0-9a-f]{64}$/);
    // The raw tmpfs file/dir is wiped on close in every path.
    expect(existsSync(videoDir)).toBe(false);
    expect(store.artifactCount("bs_rec-1")).toBe(1);

    // Inside the retention window the ingress media path serves it (full + range).
    const full = await mediaGet("bs_rec-1", recording?.artifactId as string);
    expect(full.status).toBe(200);
    expect(full.headers["accept-ranges"]).toBe("bytes");
    expect(full.body.length).toBe(104);
    const ranged = await mediaGet("bs_rec-1", recording?.artifactId as string, "bytes=0-3");
    expect(ranged.status).toBe(206);
    expect(ranged.headers["content-range"]).toBe("bytes 0-3/104");
    expect(ranged.body.equals(Buffer.from([0x1a, 0x45, 0xdf, 0xa3]))).toBe(true);
  });

  test("the retention window ends in a full revoke: 410 on media, 404 on control, store wiped", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "1000"; // valid range 1000..3600000; out-of-range falls back to default
    const controls: FakeControls = {
      contextOptions: undefined,
      // EBML magic + payload — a stored video must start with the magic bytes.
      webmBytes: Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3]), Buffer.from("webm-data")]),
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rec-2", recordVideo: true }));
    const result = await closeSession("bs_rec-2");
    const recording = result.recording;
    expect(recording).not.toBeNull();

    // Control API serves the closed recording inside the window.
    const during = await fetch(
      `${controlBase}/sessions/bs_rec-2/artifacts/${recording?.artifactId}`,
      { headers: controlAuth() },
    );
    expect(during.status).toBe(200);
    expect(during.headers.get("accept-ranges")).toBe("bytes");
    expect((await during.arrayBuffer()).byteLength).toBe(13);

    // After the window: media 410, control 404, artifact wiped.
    await new Promise((resolve) => setTimeout(resolve, 1400));
    const afterMedia = await mediaGet("bs_rec-2", recording?.artifactId as string);
    expect(afterMedia.status).toBe(410);
    const afterControl = await fetch(
      `${controlBase}/sessions/bs_rec-2/artifacts/${recording?.artifactId}`,
      { headers: controlAuth() },
    );
    expect(afterControl.status).toBe(404);
    expect(store.artifactCount("bs_rec-2")).toBe(0);
  });

  test("a fill_secret during recording suppresses the video (fail-closed) and revokes fully", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = {
      contextOptions: undefined,
      webmBytes: Buffer.from("webm-with-secret"),
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rec-3", recordVideo: true }));
    const fill = await fillSecret("bs_rec-3", {
      ref: "e1",
      field: "password",
      password: "s3cret-pw",
      expectedHost: "example.com",
    });
    expect(fill.status).toBe("filled");
    const result = await closeSession("bs_rec-3");
    expect(result.recording).toBeNull(); // suppressed — no video artifact
    expect(store.artifactCount("bs_rec-3")).toBe(0);
    // No retention window: the store is empty and the session is revoked.
    const probe = await mediaGet("bs_rec-3", "0".repeat(32));
    expect(probe.status).toBe(410);
  });

  test("an over-cap video is discarded and the session revokes fully", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = {
      contextOptions: undefined,
      // 20 MiB + 1 — over MEDIA_MAX_VIDEO_ARTIFACT_BYTES.
      webmBytes: Buffer.alloc(20 * 1024 * 1024 + 1, 9),
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rec-4", recordVideo: true }));
    const videoDir = (controls.contextOptions as { recordVideo?: { dir: string } }).recordVideo
      ?.dir as string;
    const result = await closeSession("bs_rec-4");
    expect(result.recording).toBeNull();
    expect(existsSync(videoDir)).toBe(false); // raw file wiped anyway
    expect(store.artifactCount("bs_rec-4")).toBe(0);
  });

  test("HITP PR 2: takeover-state active:true suppresses the recording at close (fail-closed, irreversible across active:false, videoDir wiped)", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = {
      contextOptions: undefined,
      webmBytes: Buffer.concat([Buffer.from([0x1a, 0x45, 0xdf, 0xa3]), Buffer.from("webm-data")]),
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rec-takeover", recordVideo: true }));
    const videoDir = (controls.contextOptions as { recordVideo?: { dir: string } }).recordVideo
      ?.dir as string;
    // The operator takeover suppresses recording IRREVERSIBLY — even though
    // no password was ever filled in this session.
    const res = await fetch(`${controlBase}/sessions/bs_rec-takeover/takeover-state`, {
      method: "POST",
      headers: { ...controlAuth(), "content-type": "application/json" },
      body: JSON.stringify({ active: true }),
    });
    expect(res.status).toBe(200);
    expect((await res.json()) as Record<string, unknown>).toEqual({ ok: true, active: true });
    // active:false must NOT lift the suppression — recordingSuppressed is
    // IRREVERSIBLE for the rest of the session, so the close below still
    // discards the recording (pinned end-to-end here).
    const release = await fetch(`${controlBase}/sessions/bs_rec-takeover/takeover-state`, {
      method: "POST",
      headers: { ...controlAuth(), "content-type": "application/json" },
      body: JSON.stringify({ active: false }),
    });
    expect(release.status).toBe(200);
    expect((await release.json()) as Record<string, unknown>).toEqual({ ok: true, active: false });
    const result = await closeSession("bs_rec-takeover");
    expect(result.recording).toBeNull(); // suppressed — no recording descriptor
    expect(existsSync(videoDir)).toBe(false); // raw tmpfs dir wiped
    expect(store.artifactCount("bs_rec-takeover")).toBe(0);
    // No retention window: the session is revoked fully.
    const probe = await mediaGet("bs_rec-takeover", "0".repeat(32));
    expect(probe.status).toBe(410);
  });
});

describe("control API: GET /sessions/:id/artifacts/:id (Range-aware, Hub-only relay source)", () => {
  test("requires the control token (401) and validates path DTOs (404)", async () => {
    const controls: FakeControls = { contextOptions: undefined, webmBytes: null };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_ctrl-1" }));
    const descriptor = store.put({
      sessionId: "bs_ctrl-1",
      exclaveId: "ex_rec-1",
      hubBootId: BOOT_ID,
      mimeType: "image/jpeg",
      data: Buffer.from("0123456789abcdef"),
    });
    const noAuth = await fetch(
      `${controlBase}/sessions/bs_ctrl-1/artifacts/${descriptor.artifactId}`,
    );
    expect(noAuth.status).toBe(401);
    const badId = await fetch(`${controlBase}/sessions/bs_ctrl-1/artifacts/not-an-id`, {
      headers: controlAuth(),
    });
    expect(badId.status).toBe(404);
    const unknownSession = await fetch(
      `${controlBase}/sessions/bs_nope/artifacts/${descriptor.artifactId}`,
      { headers: controlAuth() },
    );
    expect(unknownSession.status).toBe(404);
  });

  test("200 full, 206 single range, 416 unsatisfiable/multi, 400 syntax, 405 POST", async () => {
    const controls: FakeControls = { contextOptions: undefined, webmBytes: null };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_ctrl-2" }));
    const payload = Buffer.from("0123456789abcdef");
    const descriptor = store.put({
      sessionId: "bs_ctrl-2",
      exclaveId: "ex_rec-1",
      hubBootId: BOOT_ID,
      mimeType: "image/jpeg",
      data: payload,
    });
    const url = `${controlBase}/sessions/bs_ctrl-2/artifacts/${descriptor.artifactId}`;

    const full = await fetch(url, { headers: controlAuth() });
    expect(full.status).toBe(200);
    expect(full.headers.get("accept-ranges")).toBe("bytes");
    expect(full.headers.get("content-length")).toBe("16");
    expect(Buffer.from(await full.arrayBuffer()).equals(payload)).toBe(true);

    const ranged = await fetch(url, {
      headers: { ...controlAuth(), range: "bytes=4-9" },
    });
    expect(ranged.status).toBe(206);
    expect(ranged.headers.get("content-range")).toBe("bytes 4-9/16");
    expect(ranged.headers.get("content-length")).toBe("6");
    expect(Buffer.from(await ranged.arrayBuffer()).equals(payload.subarray(4, 10))).toBe(true);

    const unsat = await fetch(url, { headers: { ...controlAuth(), range: "bytes=16-" } });
    expect(unsat.status).toBe(416);
    expect(unsat.headers.get("content-range")).toBe("bytes */16");

    const multi = await fetch(url, { headers: { ...controlAuth(), range: "bytes=0-1,3-4" } });
    expect(multi.status).toBe(416);

    const bad = await fetch(url, { headers: { ...controlAuth(), range: "bytes=zz" } });
    expect(bad.status).toBe(400);

    const post = await fetch(url, { method: "POST", headers: controlAuth() });
    expect(post.status).toBe(405);
  });

  test("openSession rejects a non-boolean recordVideo (422)", async () => {
    const res = await fetch(`${controlBase}/sessions`, {
      method: "POST",
      headers: { ...controlAuth(), "content-type": "application/json" },
      body: JSON.stringify(openInput({ sessionId: "bs_ctrl-3", recordVideo: "yes" })),
    });
    expect(res.status).toBe(422);
  });

  test("closeSession carries the recording descriptor in its JSON answer", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = {
      contextOptions: undefined,
      webmBytes: Buffer.concat([
        Buffer.from([0x1a, 0x45, 0xdf, 0xa3]),
        Buffer.from("webm-bytes-here"),
      ]),
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    const open = await fetch(`${controlBase}/sessions`, {
      method: "POST",
      headers: { ...controlAuth(), "content-type": "application/json" },
      body: JSON.stringify(openInput({ sessionId: "bs_ctrl-4", recordVideo: true })),
    });
    expect(open.status).toBe(201);
    expect(sessionCount()).toBe(1);
    const close = await fetch(`${controlBase}/sessions/bs_ctrl-4/close`, {
      method: "POST",
      headers: { ...controlAuth(), "content-type": "application/json" },
      body: "{}",
    });
    expect(close.status).toBe(200);
    const body = (await close.json()) as { ok: boolean; recording?: { mimeType: string } };
    expect(body.ok).toBe(true);
    expect(body.recording?.mimeType).toBe("video/webm");
    expect(sessionCount()).toBe(0);
  });
});

describe("recordVideo ffmpeg pre-check", () => {
  test("ffmpegAvailable detects an executable ffmpeg-<rev> binary in the registry dir", () => {
    expect(ffmpegAvailable()).toBe(true);
    const empty = join(dir, "pw-empty");
    mkdirSync(empty, { recursive: true });
    process.env.PLAYWRIGHT_BROWSERS_PATH = empty;
    expect(ffmpegAvailable()).toBe(false);
    // A non-executable ffmpeg file does not count.
    const noexec = join(dir, "pw-noexec");
    mkdirSync(join(noexec, "ffmpeg-1"), { recursive: true });
    const bin = join(noexec, "ffmpeg-1", "ffmpeg-linux");
    writeFileSync(bin, "not-executable");
    chmodSync(bin, 0o644);
    process.env.PLAYWRIGHT_BROWSERS_PATH = noexec;
    expect(ffmpegAvailable()).toBe(false);
    // Missing registry dir entirely.
    process.env.PLAYWRIGHT_BROWSERS_PATH = join(dir, "pw-missing");
    expect(ffmpegAvailable()).toBe(false);
    process.env.PLAYWRIGHT_BROWSERS_PATH = registryDir;
  });

  test("recordVideo open fails cleanly with record_video_unavailable when ffmpeg is missing", async () => {
    const empty = join(dir, "pw-empty-open");
    mkdirSync(empty, { recursive: true });
    process.env.PLAYWRIGHT_BROWSERS_PATH = empty;
    const controls: FakeControls = { contextOptions: undefined, webmBytes: Buffer.from("x") };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    let caught: unknown;
    try {
      await openSession(openInput({ sessionId: "bs_rec-noffmpeg", recordVideo: true }));
    } catch (err) {
      caught = err;
    }
    process.env.PLAYWRIGHT_BROWSERS_PATH = registryDir;
    expect(caught).toBeInstanceOf(NavigatorError);
    expect((caught as NavigatorError).code).toBe("record_video_unavailable");
    // No session registered, and newContext was never reached.
    expect(sessionCount()).toBe(0);
    expect(controls.contextOptions).toBeUndefined();
  });

  test("recordVideo open proceeds when the pinned ffmpeg is present", async () => {
    const controls: FakeControls = { contextOptions: undefined, webmBytes: null };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rec-ffmpeg-ok", recordVideo: true }));
    const opts = controls.contextOptions as { recordVideo?: { dir: string } };
    expect(opts.recordVideo?.dir).toBeDefined();
    expect(sessionCount()).toBe(1);
    const result = await closeSession("bs_rec-ffmpeg-ok");
    // No video finalized (webmBytes null) — immediate full revoke.
    expect(result.recording).toBeNull();
  });
});

const WEBM = Buffer.concat([
  Buffer.from([0x1a, 0x45, 0xdf, 0xa3]),
  Buffer.from("payload-0123456789"),
]);

describe("review fixes: videoDir wipe, stale-boot closed recordings, eviction, capture TOCTOU", () => {
  test("immediateRevoke close wipes the raw video dir (no tmpfs leak)", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = { contextOptions: undefined, webmBytes: WEBM };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rev-1", recordVideo: true }));
    const videoDir = (controls.contextOptions as { recordVideo: { dir: string } }).recordVideo.dir;
    expect(existsSync(videoDir)).toBe(true);
    // immediateRevoke (taint / grant expiry / killAll path): no retention, and
    // the raw dir must be wiped unconditionally even though captureRecording
    // never runs on this path.
    const result = await closeSession("bs_rev-1", { immediateRevoke: true });
    expect(result.recording).toBeNull();
    expect(existsSync(videoDir)).toBe(false);
  });

  test("killAll wipes the raw video dir of a recording session", async () => {
    const controls: FakeControls = { contextOptions: undefined, webmBytes: WEBM };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_rev-2", recordVideo: true }));
    const videoDir = (controls.contextOptions as { recordVideo: { dir: string } }).recordVideo.dir;
    expect(existsSync(videoDir)).toBe(true);
    await killAll();
    expect(existsSync(videoDir)).toBe(false);
  });

  test("revokeStaleHubSessions clears stale-boot closed recordings (timer, :9300 stream, store, ingress)", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = { contextOptions: undefined, webmBytes: WEBM };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_stale-1", recordVideo: true }));
    const result = await closeSession("bs_stale-1");
    const recording = result.recording;
    expect(recording).not.toBeNull();
    // Inside the window the control route serves it.
    const during = await fetch(
      `${controlBase}/sessions/bs_stale-1/artifacts/${recording?.artifactId}`,
      { headers: controlAuth() },
    );
    expect(during.status).toBe(200);

    // A Hub restart mints a new boot id: the stale closed recording must be
    // fully cleared — timer cleared, :9300 streams cancelled, artifact deleted,
    // media-only ingress session revoked.
    const revoked = await revokeStaleHubSessions("some-other-boot-id");
    expect(revoked).toBe(0); // the session itself was already closed
    const afterControl = await fetch(
      `${controlBase}/sessions/bs_stale-1/artifacts/${recording?.artifactId}`,
      { headers: controlAuth() },
    );
    expect(afterControl.status).toBe(404);
    expect(store.artifactCount("bs_stale-1")).toBe(0);
    const afterMedia = await mediaGet("bs_stale-1", recording?.artifactId as string);
    expect(afterMedia.status).toBe(410);
  });

  test("closed-recording eviction (cap) revokes the evicted entry: streams, store, ingress", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    // MAX_CLOSED_RECORDINGS is 8 — register 9 closed recordings; the first is
    // evicted and must be fully wiped (not just dropped from the map).
    let firstArtifactId = "";
    let lastArtifactId = "";
    for (let i = 0; i < 9; i += 1) {
      const sessionId = `bs_evict-${i}`;
      const controls: FakeControls = { contextOptions: undefined, webmBytes: WEBM };
      configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
      await openSession(openInput({ sessionId, recordVideo: true }));
      const result = await closeSession(sessionId);
      expect(result.recording).not.toBeNull();
      const artifactId = (result.recording as { artifactId: string }).artifactId;
      if (i === 0) firstArtifactId = artifactId;
      if (i === 8) lastArtifactId = artifactId;
    }
    // The first entry was evicted: control 404, store wiped, ingress revoked.
    const control = await fetch(`${controlBase}/sessions/bs_evict-0/artifacts/${firstArtifactId}`, {
      headers: controlAuth(),
    });
    expect(control.status).toBe(404);
    expect(store.artifactCount("bs_evict-0")).toBe(0);
    const media = await mediaGet("bs_evict-0", firstArtifactId);
    expect(media.status).toBe(410);
    // The last entry is still inside its window.
    const lastControl = await fetch(
      `${controlBase}/sessions/bs_evict-8/artifacts/${lastArtifactId}`,
      { headers: controlAuth() },
    );
    expect(lastControl.status).toBe(200);
  });

  test("a symlinked recording.webm is rejected (O_NOFOLLOW) and discarded", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = {
      contextOptions: undefined,
      webmBytes: WEBM,
      webmSymlink: true,
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_link-1", recordVideo: true }));
    const videoDir = (controls.contextOptions as { recordVideo: { dir: string } }).recordVideo.dir;
    const result = await closeSession("bs_link-1");
    expect(result.recording).toBeNull();
    // The raw dir (symlink + target) is wiped in every path.
    expect(existsSync(videoDir)).toBe(false);
    expect(store.artifactCount("bs_link-1")).toBe(0);
    const probe = await mediaGet("bs_link-1", "0".repeat(32));
    expect(probe.status).toBe(410);
  });

  test("a .webm without the EBML magic bytes is discarded (not stored as video/webm)", async () => {
    process.env.NAVIGATOR_MEDIA_RETENTION_MS = "60000";
    const controls: FakeControls = {
      contextOptions: undefined,
      webmBytes: Buffer.from("not-a-webm-at-all"),
    };
    configureBrowserLaunch({ launcher: async () => makeRecordingBrowser(controls) });
    await openSession(openInput({ sessionId: "bs_magic-1", recordVideo: true }));
    const result = await closeSession("bs_magic-1");
    expect(result.recording).toBeNull();
    expect(store.artifactCount("bs_magic-1")).toBe(0);
    const probe = await mediaGet("bs_magic-1", "0".repeat(32));
    expect(probe.status).toBe(410);
  });
});
