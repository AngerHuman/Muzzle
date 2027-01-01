/**
 * HITP Phase 1 PR 2 tests: the navigator live-frame, operator-input and
 * takeover-state endpoints (control-api.ts routes + session-service.ts
 * methods) against a fake browser launcher, a real egress ingress and a
 * real control API server (the input-gate.test.ts part-2 pattern).
 *
 * Coverage:
 * - live-frame: a new frame answers 200 image/jpeg with the X-Frame-*
 *   headers and the raw bytes, captured through withScreenshotProtection
 *   (scale:"css", password mask, 5 s timeout, default/override quality);
 *   the lastSha256 dedup answers "unchanged" with zero pixel bytes; the
 *   disclosure protection's refusal answers "suppressed" (sensitive /
 *   unmaskable) with zero pixel bytes and never as an error; other errors
 *   (screenshot_timeout) propagate like the existing screenshot errors.
 * - operator-input: all ten actions dispatch raw through the shared input
 *   gate (no humanization); a blocked browser-chrome combo answers 422
 *   shortcut_blocked over HTTP and InputGateError through the service.
 * - takeover-state: active:true suppresses recording fail-closed
 *   (irreversible, metadata-only log); active:false releases every held
 *   key/button (stuck-input release).
 * - zero-leak: no input payload, key, coordinate, text or pixel byte
 *   appears in the navigator's stdout log lines.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import {
  domEl,
  type FakeDomNode,
  makeHarness,
  type TicketField,
  type TicketPageSpec,
} from "../test/fake-browser";
import { createSessionFixture, type SessionFixture } from "../test/harness";
import { startControlApi } from "./control-api";
import { InputGateError } from "./input-gate";
import type { SessionService } from "./session-service";
import { NavigatorError } from "./sessions";

let captureLiveFrame: SessionService["captureLiveFrame"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let fillSecret: SessionService["fillSecret"];
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];
let operatorInput: SessionService["operatorInput"];
let sessionCount: SessionService["sessionCount"];
let setTakeoverState: SessionService["setTakeoverState"];

function useService(next: SessionService): void {
  ({
    captureLiveFrame,
    closeSession,
    configureBrowserLaunch,
    fillSecret,
    killAll,
    openSession,
    operatorInput,
    sessionCount,
    setTakeoverState,
  } = next);
}

const TOKEN = "a".repeat(64);
const CONTROL_TOKEN = "control-token-takeover-test";
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const SESSION = "bs_takeover-test";
const PASSWORD = "s3cret-takeover-pass";

let fixture: SessionFixture;
let openInput: SessionFixture["openInput"];
let control: ReturnType<typeof startControlApi>;
let controlBase: string;

beforeAll(async () => {
  fixture = await createSessionFixture({
    openInputDefaults: {
      sessionId: SESSION,
      exclaveId: "ex_takeover-test",
      token: TOKEN,
      hubBootId: BOOT_ID,
      maxResultBytes: 100_000,
    },
  });
  openInput = fixture.openInput;
  useService(fixture.service);
  control = startControlApi({ port: 0, token: CONTROL_TOKEN, service: fixture.service });
  controlBase = `http://127.0.0.1:${control.port}`;
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
});

afterAll(async () => {
  await control.stop(true);
  await fixture.dispose();
});

function controlAuth(): Record<string, string> {
  return { authorization: `Bearer ${CONTROL_TOKEN}` };
}

const postControl = (path: string, body: unknown) =>
  fetch(`${controlBase}${path}`, {
    method: "POST",
    headers: { ...controlAuth(), "content-type": "application/json" },
    body: JSON.stringify(body),
  });

const sha256Hex = (buf: Buffer): string => createHash("sha256").update(buf).digest("hex");

/** The SOF0 segment carrying the given CSS-pixel dimensions. */
function sof0Segment(width: number, height: number): Buffer {
  return Buffer.from([
    0xff,
    0xc0, // SOF0 marker
    0x00,
    0x11, // segment length (17)
    0x08, // sample precision
    (height >> 8) & 0xff,
    height & 0xff,
    (width >> 8) & 0xff,
    width & 0xff,
    0x03, // component count
    0x01,
    0x11,
    0x00,
    0x02,
    0x11,
    0x00,
    0x03,
    0x11,
    0x00,
  ]);
}

/**
 * A minimal but well-formed JPEG carrying a SOF0 segment with the given
 * CSS-pixel dimensions (the navigator parses the dimensions from the
 * capture itself) plus a distinctive payload fill byte.
 */
function fakeJpeg(width: number, height: number, fill = 0xab): Buffer {
  return Buffer.concat([
    Buffer.from([0xff, 0xd8]), // SOI
    sof0Segment(width, height),
    Buffer.alloc(32, fill),
    Buffer.from([0xff, 0xd9]), // EOI
  ]);
}

/**
 * A JPEG carrying APP0 (JFIF) and APP1 (Exif) segments BEFORE the SOF0 —
 * the dimension parser must skip non-SOF segments and still answer the
 * correct width/height.
 */
function fakeJpegWithAppSegments(width: number, height: number, fill = 0xab): Buffer {
  const app0 = Buffer.concat([
    Buffer.from([0xff, 0xe0, 0x00, 0x10]), // APP0, length 16 (2 + 14 payload)
    Buffer.from("JFIF\0", "latin1"),
    Buffer.from([0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]),
  ]);
  const app1 = Buffer.concat([
    Buffer.from([0xff, 0xe1, 0x00, 0x10]), // APP1, length 16 (2 + 14 payload)
    Buffer.from("Exif\0\0", "latin1"),
    Buffer.alloc(8, 0),
  ]);
  return Buffer.concat([
    Buffer.from([0xff, 0xd8]), // SOI
    app0,
    app1,
    sof0Segment(width, height),
    Buffer.alloc(32, fill),
    Buffer.from([0xff, 0xd9]), // EOI
  ]);
}

const PASSWORD_SELECTOR = 'input[type="password"]';

const passwordField = (id: string, extra: Partial<TicketField> = {}): TicketField => ({
  id,
  matches: [PASSWORD_SELECTOR],
  type: "password",
  ...extra,
});

/** A plain page spec whose capture returns the given JPEG bytes. */
const frameSpec = (
  jpeg: Buffer | ((options: Record<string, unknown>) => Buffer | Promise<Buffer>),
): TicketPageSpec => ({
  url: "https://example.com/",
  title: "Fake",
  frames: [
    {
      url: "https://example.com/",
      fields: [{ id: "txt", matches: [], tag: "input", type: "text", ref: "e1" }],
    },
  ],
  screenshotBody: typeof jpeg === "function" ? jpeg : () => jpeg,
});

const makeSession = async (spec: TicketPageSpec, openOverrides: Record<string, unknown> = {}) => {
  const harness = makeHarness(spec);
  configureBrowserLaunch({ launcher: async () => harness.browser });
  await openSession(openInput(openOverrides));
  return harness;
};

// ---------------------------------------------------------------------------
// live-frame
// ---------------------------------------------------------------------------

describe("live-frame: new frame, dedup, suppression", () => {
  test("a new frame answers 200 image/jpeg with X-Frame-* headers, raw bytes and the protected capture options", async () => {
    const jpeg = fakeJpeg(1280, 720, 0xab);
    const harness = await makeSession(frameSpec(jpeg));
    try {
      const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toBe("image/jpeg");
      expect(res.headers.get("x-frame-sha256")).toBe(sha256Hex(jpeg));
      expect(res.headers.get("x-frame-width")).toBe("1280");
      expect(res.headers.get("x-frame-height")).toBe("720");
      const body = Buffer.from(await res.arrayBuffer());
      expect(body.equals(jpeg)).toBe(true);
      // The capture ran through withScreenshotProtection: scale:"css"
      // (one JPEG pixel per CSS pixel at any DPR), the password mask, the
      // 5 s live-frame timeout and the default quality 65.
      expect(harness.state.screenshotOptions[0]).toMatchObject({
        type: "jpeg",
        quality: 65,
        timeout: 5000,
        maskColor: "#000000",
        scale: "css",
      });
      expect(harness.state.screenshotOptions[0]?.mask).toBeDefined();
      // An explicit quality rides through.
      const res2 = await postControl(`/sessions/${SESSION}/live-frame`, { quality: 40 });
      expect(res2.status).toBe(200);
      expect(harness.state.screenshotOptions[1]?.quality).toBe(40);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a matching lastSha256 answers unchanged with metadata only (zero pixel bytes)", async () => {
    const jpeg = fakeJpeg(1024, 768, 0xcd);
    const harness = await makeSession(frameSpec(jpeg));
    try {
      const sha = sha256Hex(jpeg);
      // Service level: the unchanged shape carries no jpeg property.
      const first = await captureLiveFrame(SESSION, {});
      expect(first.kind).toBe("frame");
      const second = await captureLiveFrame(SESSION, { lastSha256: sha });
      expect(second).toEqual({ kind: "unchanged", sha256: sha, width: 1024, height: 768 });
      expect("jpeg" in second).toBe(false);
      // HTTP level: 200 application/json, no pixel bytes in the body.
      const res = await postControl(`/sessions/${SESSION}/live-frame`, { lastSha256: sha });
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toBe("application/json");
      const body = (await res.json()) as Record<string, unknown>;
      expect(body).toEqual({ kind: "unchanged", sha256: sha, width: 1024, height: 768 });
      expect(JSON.stringify(body)).not.toContain(jpeg.toString("base64"));
      // A different lastSha256 re-sends the frame.
      const third = await captureLiveFrame(SESSION, { lastSha256: "0".repeat(64) });
      expect(third.kind).toBe("frame");
      expect(harness.state.screenshotOptions.length).toBe(4);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a revealed password answers suppressed/sensitive with zero pixel bytes (never an error)", async () => {
    const pwInput: FakeDomNode = domEl("input", [], { type: "password", value: PASSWORD });
    const jpeg = fakeJpeg(1280, 720, 0xef);
    const harness = await makeSession({
      url: "https://example.com/login",
      frames: [
        {
          url: "https://example.com/login",
          fields: [passwordField("pw", { ref: "e1" })],
          dom: [pwInput],
        },
      ],
      screenshotBody: () => jpeg,
    });
    try {
      const fill = await fillSecret(SESSION, {
        password: PASSWORD,
        ref: "e1",
        field: "password",
        expectedHost: "example.com",
      });
      expect(fill.status).toBe("filled");
      // Reveal the password in plain text — the pre-capture reveal scan
      // refuses the capture with screenshot_blocked_sensitive.
      pwInput.type = "text";
      const result = await captureLiveFrame(SESSION, {});
      expect(result).toEqual({ kind: "suppressed", reason: "sensitive" });
      // HTTP level: 200 JSON, no error, no pixel bytes.
      const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toBe("application/json");
      const body = (await res.json()) as Record<string, unknown>;
      expect(body).toEqual({ kind: "suppressed", reason: "sensitive" });
      expect(JSON.stringify(body)).not.toContain(jpeg.toString("base64"));
      expect(JSON.stringify(body)).not.toContain(PASSWORD);
      // The capture itself never ran (the scan refused before it).
      expect(harness.state.screenshotOptions).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an unmaskable capture answers suppressed/unmaskable with zero pixel bytes", async () => {
    // A raw capture failure inside the protection wrapper is sanitized to
    // screenshot_unmaskable — the live-frame endpoint answers the
    // suppressed shape instead of propagating the error.
    const harness = await makeSession(
      frameSpec(() => {
        throw new Error("raw playwright error echoing page content");
      }),
    );
    try {
      const result = await captureLiveFrame(SESSION, {});
      expect(result).toEqual({ kind: "suppressed", reason: "unmaskable" });
      const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(res.status).toBe(200);
      const body = (await res.json()) as Record<string, unknown>;
      expect(body).toEqual({ kind: "suppressed", reason: "unmaskable" });
      expect(JSON.stringify(body)).not.toContain("raw playwright error");
      expect(harness.state.screenshotOptions.length).toBe(2);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("other capture errors (screenshot_timeout) propagate like the existing screenshot errors", async () => {
    const harness = await makeSession(
      frameSpec(() => {
        throw new NavigatorError("screenshot timed out", "screenshot_timeout");
      }),
    );
    try {
      const err = await captureLiveFrame(SESSION, {}).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("screenshot_timeout");
      const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(res.status).toBe(500);
      const body = (await res.json()) as { error: string };
      expect(body.error).toBe("screenshot_timeout");
      expect(harness.state.screenshotOptions.length).toBe(2);
      // The refused capture left the session usable.
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a wedged capture answers screenshot_timeout WITHOUT tainting the session (taintOnTimeout: false)", async () => {
    // The capture never settles, so the withScreenshotProtection backstop
    // fires at LIVE_FRAME_TIMEOUT_MS + BACKSTOP_MARGIN_MS (10 s). With
    // taintOnTimeout:false the session must stay registered and usable — a
    // taint would close and remove it (every subsequent op would answer 404
    // unknown_session).
    const jpeg = fakeJpeg(1280, 720, 0x3c);
    const harness = await makeSession(
      frameSpec(() => new Promise<Buffer>(() => {})), // never resolves
    );
    try {
      const err = await captureLiveFrame(SESSION, {}).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("screenshot_timeout");
      // Not tainted: the session is still registered...
      expect(sessionCount()).toBe(1);
      // ...and still serves ops. Swap in a working capture body (the spec
      // is read live per call) — the next live-frame answers a real frame.
      harness.mainPage.spec.screenshotBody = () => jpeg;
      const frame = await captureLiveFrame(SESSION, {});
      expect(frame).toMatchObject({
        kind: "frame",
        sha256: sha256Hex(jpeg),
        width: 1280,
        height: 720,
      });
      const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(res.status).toBe(200);
      expect(res.headers.get("content-type")).toBe("image/jpeg");
      expect(res.headers.get("x-frame-sha256")).toBe(sha256Hex(jpeg));
    } finally {
      await closeSession(SESSION);
    }
  }, 20_000);

  test("a malformed (non-JPEG) capture fails closed: 500 navigator_error, no pixel bytes", async () => {
    // The capture body is not a JPEG at all — the dimension parse must fail
    // closed instead of answering dimensions (or pixels) from an
    // unverifiable capture.
    const garbage = Buffer.alloc(100, 0xab);
    const harness = await makeSession(frameSpec(garbage));
    try {
      const err = await captureLiveFrame(SESSION, {}).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBeUndefined();
      const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(res.status).toBe(500);
      const text = await res.text();
      expect((JSON.parse(text) as { error: string }).error).toBe("navigator_error");
      // No pixel bytes and no frame metadata leave the process.
      expect(text).not.toContain(garbage.toString("base64"));
      expect(text).not.toContain(garbage.toString("hex"));
      expect(res.headers.get("x-frame-sha256")).toBeNull();
      expect(res.headers.get("x-frame-width")).toBeNull();
      expect(harness.state.screenshotOptions.length).toBe(2);
      // The session is still usable.
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a JPEG with APP0/APP1 segments before SOF0 still answers the correct dimensions", async () => {
    // Real-world JPEGs carry APPn segments (JFIF/Exif metadata) before the
    // SOF — the parser must skip them and read the SOF0 dimensions.
    const jpeg = fakeJpegWithAppSegments(640, 480, 0x7e);
    const harness = await makeSession(frameSpec(jpeg));
    try {
      const result = await captureLiveFrame(SESSION, {});
      expect(result).toMatchObject({
        kind: "frame",
        sha256: sha256Hex(jpeg),
        width: 640,
        height: 480,
      });
      const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(res.status).toBe(200);
      expect(res.headers.get("x-frame-width")).toBe("640");
      expect(res.headers.get("x-frame-height")).toBe("480");
      expect(res.headers.get("x-frame-sha256")).toBe(sha256Hex(jpeg));
      expect(Buffer.from(await res.arrayBuffer()).equals(jpeg)).toBe(true);
      expect(harness.state.screenshotOptions.length).toBe(2);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a closed session answers 404 unknown_session", async () => {
    await makeSession(frameSpec(fakeJpeg(1280, 720)));
    await closeSession(SESSION);
    const res = await postControl(`/sessions/${SESSION}/live-frame`, {});
    expect(res.status).toBe(404);
    const body = (await res.json()) as { error: string };
    expect(body.error).toBe("unknown_session");
  });
});

// ---------------------------------------------------------------------------
// operator-input
// ---------------------------------------------------------------------------

describe("operator-input: raw dispatch through the shared input gate", () => {
  test("all ten actions dispatch raw (no humanization) through the service path", async () => {
    const harness = await makeSession(frameSpec(fakeJpeg(1280, 720)));
    try {
      await operatorInput(SESSION, { action: "mouse_move", x: 10, y: 20 });
      await operatorInput(SESSION, { action: "mouse_down", x: 30, y: 40 });
      await operatorInput(SESSION, { action: "mouse_up", x: 30, y: 40 });
      await operatorInput(SESSION, { action: "click", x: 50, y: 60 });
      await operatorInput(SESSION, { action: "click", x: 50, y: 60, button: "right" });
      await operatorInput(SESSION, { action: "dblclick", x: 70, y: 80 });
      await operatorInput(SESSION, { action: "wheel", x: 90, y: 100, deltaX: 5, deltaY: -120 });
      await operatorInput(SESSION, { action: "key_down", key: "Shift" });
      await operatorInput(SESSION, { action: "key_up", key: "Shift" });
      await operatorInput(SESSION, { action: "key_press", key: "Enter" });
      await operatorInput(SESSION, { action: "insert_text", text: "hello world" });
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 10, y: 20 },
        { type: "move", x: 30, y: 40 },
        { type: "down" },
        { type: "move", x: 30, y: 40 },
        { type: "up" },
        { type: "click", x: 50, y: 60 },
        { type: "click", x: 50, y: 60, button: "right" },
        { type: "dblclick", x: 70, y: 80 },
        { type: "move", x: 90, y: 100 },
        { type: "wheel", deltaX: 5, deltaY: -120 },
      ]);
      expect(harness.state.keyboardEvents).toEqual([
        { type: "down", key: "Shift" },
        { type: "up", key: "Shift" },
        { type: "press", key: "Enter" },
        { type: "insertText", text: "hello world" },
      ]);
      // The HTTP route answers the simple success shape.
      const res = await postControl(`/sessions/${SESSION}/operator-input`, {
        action: "mouse_move",
        x: 1,
        y: 2,
      });
      expect(res.status).toBe(200);
      expect((await res.json()) as Record<string, unknown>).toEqual({ ok: true });
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a blocked browser-chrome combo answers 422 shortcut_blocked over HTTP and InputGateError via the service", async () => {
    const harness = await makeSession(frameSpec(fakeJpeg(1280, 720)));
    try {
      // Stateful combo: hold Control, then press w — the atomic press check
      // cannot see the held modifier, the shared gate must refuse it.
      await operatorInput(SESSION, { action: "key_down", key: "Control" });
      const err = await operatorInput(SESSION, { action: "key_down", key: "w" }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(InputGateError);
      // HTTP level: the same refusal answers 422 shortcut_blocked.
      const res = await postControl(`/sessions/${SESSION}/operator-input`, {
        action: "key_down",
        key: "w",
      });
      expect(res.status).toBe(422);
      expect((await res.json()) as Record<string, unknown>).toEqual({ error: "shortcut_blocked" });
      // The atomic combo is refused too.
      const atomic = await postControl(`/sessions/${SESSION}/operator-input`, {
        action: "key_press",
        key: "Control+w",
      });
      expect(atomic.status).toBe(422);
      expect((await atomic.json()) as Record<string, unknown>).toEqual({
        error: "shortcut_blocked",
      });
      // Nothing was ever dispatched for the refused combos: only the
      // Control down reached the page.
      expect(harness.state.keyboardEvents).toEqual([{ type: "down", key: "Control" }]);
      // Releasing the modifier lifts the refusal.
      await operatorInput(SESSION, { action: "key_up", key: "Control" });
      await operatorInput(SESSION, { action: "key_down", key: "w" });
      expect(harness.state.keyboardEvents).toEqual([
        { type: "down", key: "Control" },
        { type: "up", key: "Control" },
        { type: "down", key: "w" },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an unknown session answers 404 unknown_session", async () => {
    const res = await postControl(`/sessions/bs_nonexistent/operator-input`, {
      action: "mouse_move",
      x: 1,
      y: 2,
    });
    expect(res.status).toBe(404);
    expect((await res.json()) as Record<string, unknown>).toEqual({ error: "unknown_session" });
  });
});

// ---------------------------------------------------------------------------
// takeover-state
// ---------------------------------------------------------------------------

describe("takeover-state", () => {
  test("active:true answers ok and suppresses recording fail-closed (irreversible, metadata-only log)", async () => {
    await makeSession(frameSpec(fakeJpeg(1280, 720)));
    try {
      const written: string[] = [];
      const original = process.stdout.write;
      process.stdout.write = ((chunk: unknown) => {
        written.push(String(chunk));
        return true;
      }) as typeof process.stdout.write;
      try {
        const res = await postControl(`/sessions/${SESSION}/takeover-state`, { active: true });
        expect(res.status).toBe(200);
        expect((await res.json()) as Record<string, unknown>).toEqual({ ok: true, active: true });
        // Irreversible and idempotent: a repeat active:true still answers ok.
        const again = await postControl(`/sessions/${SESSION}/takeover-state`, { active: true });
        expect(again.status).toBe(200);
      } finally {
        process.stdout.write = original;
      }
      const logs = written.join("");
      expect(logs).toContain("session.takeover_recording_suppressed");
      expect(logs).toContain(SESSION);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("active:false releases every held modifier, plain key and mouse button (stuck-input release)", async () => {
    const harness = await makeSession(frameSpec(fakeJpeg(1280, 720)));
    try {
      await operatorInput(SESSION, { action: "key_down", key: "Control" });
      await operatorInput(SESSION, { action: "key_down", key: "a" });
      await operatorInput(SESSION, { action: "mouse_down", x: 5, y: 6 });
      await operatorInput(SESSION, { action: "mouse_down", x: 5, y: 6, button: "right" });
      const res = await postControl(`/sessions/${SESSION}/takeover-state`, { active: false });
      expect(res.status).toBe(200);
      expect((await res.json()) as Record<string, unknown>).toEqual({ ok: true, active: false });
      // Every held input was lifted with its original down spelling.
      expect(harness.state.keyboardEvents).toEqual([
        { type: "down", key: "Control" },
        { type: "down", key: "a" },
        { type: "up", key: "Control" },
        { type: "up", key: "a" },
      ]);
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 5, y: 6 },
        { type: "down" },
        { type: "move", x: 5, y: 6 },
        { type: "down", button: "right" },
        { type: "up", button: "left" },
        { type: "up", button: "right" },
      ]);
      // The gate state is clear: a key that was refused while Control was
      // held now dispatches.
      await operatorInput(SESSION, { action: "key_down", key: "w" });
      expect(harness.state.keyboardEvents.at(-1)).toEqual({ type: "down", key: "w" });
      await operatorInput(SESSION, { action: "key_up", key: "w" });
      // A repeat active:false on an empty gate dispatches nothing.
      const before = harness.state.keyboardEvents.length + harness.state.mouseEvents.length;
      await setTakeoverState(SESSION, { active: false });
      expect(harness.state.keyboardEvents.length + harness.state.mouseEvents.length).toBe(before);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an unknown session answers 404 unknown_session", async () => {
    const res = await postControl(`/sessions/bs_nonexistent/takeover-state`, { active: true });
    expect(res.status).toBe(404);
    expect((await res.json()) as Record<string, unknown>).toEqual({ error: "unknown_session" });
  });
});

// ---------------------------------------------------------------------------
// Zero-leak: no input payload, key, coordinate, text or pixel byte in logs
// ---------------------------------------------------------------------------

describe("zero-leak audit (navigator stdout logs)", () => {
  test("operator input, live frames and takeover state never log payloads, keys, coords, text or pixels", async () => {
    const SENTINEL_TEXT = "operator-sentinel-text-987";
    const SENTINEL_KEY = "SentinelKeyF13";
    const jpeg = fakeJpeg(1280, 720, 0x5a);
    const harness = await makeSession(frameSpec(jpeg));
    const written: string[] = [];
    const original = process.stdout.write;
    process.stdout.write = ((chunk: unknown) => {
      written.push(String(chunk));
      return true;
    }) as typeof process.stdout.write;
    try {
      await operatorInput(SESSION, { action: "key_down", key: SENTINEL_KEY });
      await operatorInput(SESSION, { action: "key_up", key: SENTINEL_KEY });
      await operatorInput(SESSION, { action: "insert_text", text: SENTINEL_TEXT });
      await operatorInput(SESSION, { action: "mouse_move", x: 31337, y: 27182 });
      await operatorInput(SESSION, { action: "click", x: 31337, y: 27182 });
      await captureLiveFrame(SESSION, {});
      await setTakeoverState(SESSION, { active: true });
      await setTakeoverState(SESSION, { active: false });
      const res = await postControl(`/sessions/${SESSION}/operator-input`, {
        action: "insert_text",
        text: SENTINEL_TEXT,
      });
      expect(res.status).toBe(200);
      const frame = await postControl(`/sessions/${SESSION}/live-frame`, {});
      expect(frame.status).toBe(200);
      await postControl(`/sessions/${SESSION}/takeover-state`, { active: true });
    } finally {
      process.stdout.write = original;
      await closeSession(SESSION);
    }
    const logs = written.join("");
    // No input payload: no typed text, no key name, no coordinates.
    expect(logs).not.toContain(SENTINEL_TEXT);
    expect(logs).not.toContain(SENTINEL_KEY);
    expect(logs).not.toContain("31337");
    expect(logs).not.toContain("27182");
    // No pixel bytes: neither the raw digest nor any encoding of the JPEG.
    expect(logs).not.toContain(sha256Hex(jpeg));
    expect(logs).not.toContain(jpeg.toString("base64"));
    expect(logs).not.toContain(jpeg.toString("hex"));
    // The password value never appears either.
    expect(logs).not.toContain(PASSWORD);
    // Sanity: the log capture actually caught the request lines.
    expect(logs).toContain('"event":"http"');
    expect(harness.state.keyboardEvents.length).toBeGreaterThan(0);
  });
});
