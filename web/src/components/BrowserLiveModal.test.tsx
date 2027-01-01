import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { json, settle } from "../../test/fixtures";
import { cleanup, render } from "../../test/render";
import {
  installStubWebSocket,
  lastSocket,
  restoreStubs,
  StubWebSocket,
} from "../../test/stub-websocket";
import type { BrowserSessionProjection } from "../shared/types";
import { BrowserLiveModal } from "./BrowserLiveModal";

const realFetch = globalThis.fetch;
// happy-dom exposes document.hidden / window.devicePixelRatio through the
// prototype chain, so an own-property override made by a test must be
// DELETED to restore the original behavior (re-defining from a captured own
// descriptor is a no-op when none existed).
const realDpr = Object.getOwnPropertyDescriptor(window, "devicePixelRatio");
const realHidden = Object.getOwnPropertyDescriptor(document, "hidden");
const canvasProto = Object.getPrototypeOf(document.createElement("canvas")) as {
  getContext: (kind: string) => unknown;
};
const realGetContext = canvasProto.getContext;

interface CtxCall {
  method: string;
  args: unknown[];
}
let ctxCalls: CtxCall[] = [];

interface FakeBitmap {
  closed: boolean;
  close: () => void;
}
let bitmaps: FakeBitmap[] = [];

function installCanvasStubs(): void {
  ctxCalls = [];
  bitmaps = [];
  canvasProto.getContext = ((kind: string) => {
    if (kind !== "2d") return null;
    return {
      setTransform: (...args: unknown[]) => ctxCalls.push({ method: "setTransform", args }),
      clearRect: (...args: unknown[]) => ctxCalls.push({ method: "clearRect", args }),
      drawImage: (...args: unknown[]) => ctxCalls.push({ method: "drawImage", args }),
    };
  }) as typeof realGetContext;
  (globalThis as Record<string, unknown>).createImageBitmap = async () => {
    const bitmap: FakeBitmap = {
      closed: false,
      close: () => {
        bitmap.closed = true;
      },
    };
    bitmaps.push(bitmap);
    return bitmap;
  };
}

afterEach(() => {
  cleanup();
  restoreStubs();
  globalThis.fetch = realFetch;
  canvasProto.getContext = realGetContext;
  delete (globalThis as Record<string, unknown>).createImageBitmap;
  delete (window as unknown as Record<string, unknown>).devicePixelRatio;
  if (realDpr !== undefined) Object.defineProperty(window, "devicePixelRatio", realDpr);
  delete (document as unknown as Record<string, unknown>).hidden;
  if (realHidden !== undefined) Object.defineProperty(document, "hidden", realHidden);
});

const SESSION_ID = "bs_0123456789abcdef0123456789abcdef";
const LEASE_ID = `lse_${"ab".repeat(16)}`;
const TICKET = "cd".repeat(32);

function session(overrides: Partial<BrowserSessionProjection> = {}): BrowserSessionProjection {
  return {
    sessionId: SESSION_ID,
    exclaveId: "ex_1",
    status: "active",
    urlHost: "login.poc.test",
    createdAt: "2026-12-12T09:59:00.000Z",
    grantExpiresAt: "2026-12-12T10:59:00.000Z",
    takeover: {
      status: "none",
      operationId: null,
      reason: null,
      claimedBy: null,
      expiresAt: null,
      viewerCount: 0,
    },
    ...overrides,
  };
}

interface Call {
  url: string;
  method: string;
  body: unknown;
}

function stubApi(overrides: { claimStatus?: number } = {}): Call[] {
  const calls: Call[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    const method = init?.method ?? "GET";
    const raw = typeof init?.body === "string" ? init.body : null;
    calls.push({ url, method, body: raw === null ? null : JSON.parse(raw) });

    if (method === "POST" && url.endsWith("/live-ticket")) {
      return json({ ticket: TICKET, expiresAt: "2026-12-12T10:00:30.000Z" });
    }
    if (method === "POST" && url.endsWith("/takeover/claim")) {
      if (overrides.claimStatus === 409) {
        return json({ error: "takeover_already_claimed", message: "Already claimed." }, 409);
      }
      return json({
        leaseId: LEASE_ID,
        status: "active",
        operationId: "op_1",
        expiresAt: "2026-12-12T10:14:00.000Z",
        claimedBy: "Ops",
        takeover: {
          status: "active",
          operationId: "op_1",
          reason: null,
          claimedBy: "Ops",
          expiresAt: "2026-12-12T10:14:00.000Z",
        },
      });
    }
    if (method === "POST" && url.endsWith("/takeover/release")) {
      return json({
        ok: true,
        released: true,
        operationId: "op_1",
        takeover: {
          status: "none",
          operationId: "op_1",
          reason: null,
          claimedBy: null,
          expiresAt: null,
        },
      });
    }
    return json({ error: "not found" }, 404);
  }) as typeof fetch;
  return calls;
}

/** Flushes promise chains and zero timers inside act (several rounds). */
async function flush(rounds = 3): Promise<void> {
  for (let index = 0; index < rounds; index += 1) await settle();
}

function text(): string {
  return document.body.textContent ?? "";
}

function canvas(): HTMLCanvasElement {
  const element = document.querySelector("canvas");
  if (element === null) throw new Error("no canvas");
  return element;
}

function captureInput(): HTMLInputElement {
  const element = document.querySelector(".browser-live__capture");
  if (element === null) throw new Error("no capture input");
  return element as HTMLInputElement;
}

function button(label: string): HTMLButtonElement {
  const found = [...document.querySelectorAll("button")].find(
    (candidate) => candidate.textContent === label,
  );
  if (found === undefined) throw new Error(`no button ${label}`);
  return found;
}

function clickButton(label: string): void {
  act(() => {
    button(label).dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true }));
  });
}

/** Stubs the canvas display rect (happy-dom returns zeros). */
function stubRect(rect: { left: number; top: number; width: number; height: number }): void {
  canvas().getBoundingClientRect = () =>
    ({
      ...rect,
      x: rect.left,
      y: rect.top,
      right: rect.left + rect.width,
      bottom: rect.top + rect.height,
      toJSON: () => ({}),
    }) as DOMRect;
}

/** Builds one binary live frame: 12-byte big-endian header + JPEG bytes. */
function liveFrame(
  seq: number,
  width: number,
  height: number,
  jpeg: number[] = [0xff, 0xd8, 0xff, 0xd9],
  reserved = 0,
): ArrayBuffer {
  const buffer = new ArrayBuffer(12 + jpeg.length);
  const view = new DataView(buffer);
  view.setUint32(0, seq);
  view.setUint16(4, width);
  view.setUint16(6, height);
  view.setUint32(8, reserved);
  new Uint8Array(buffer, 12).set(jpeg);
  return buffer;
}

function sentFrames(ws: StubWebSocket): Array<Record<string, unknown>> {
  return ws.sent.map((frame) => JSON.parse(frame) as Record<string, unknown>);
}

function sentOfType(ws: StubWebSocket, type: string): Array<Record<string, unknown>> {
  return sentFrames(ws).filter((frame) => frame.type === type);
}

async function mountModal(overrides: { claimStatus?: number } = {}): Promise<Call[]> {
  installStubWebSocket();
  installCanvasStubs();
  const calls = stubApi(overrides);
  render(<BrowserLiveModal session={session()} onClose={() => {}} notify={() => {}} />);
  await flush();
  return calls;
}

function openSocket(): StubWebSocket {
  const ws = lastSocket();
  act(() => {
    ws.fireOpen();
  });
  return ws;
}

function authOk(
  ws: StubWebSocket,
  role: "controller" | "viewer",
  overrides: { takeover?: Record<string, unknown>; viewport?: unknown } = {},
): void {
  act(() => {
    ws.fireMessage({
      type: "auth_ok",
      role,
      takeover: overrides.takeover ?? {
        status: role === "controller" ? "active" : "none",
        operationId: null,
        reason: null,
        claimedBy: role === "controller" ? "Ops" : null,
        expiresAt: null,
      },
      viewport: overrides.viewport ?? { width: 800, height: 600 },
    });
  });
}

/** Mounts, authenticates as viewer, claims the lease and re-authenticates as controller. */
async function mountAsController(): Promise<{ calls: Call[]; ws: StubWebSocket }> {
  const calls = await mountModal();
  const viewer = openSocket();
  authOk(viewer, "viewer");
  await flush();
  clickButton("Take Control");
  await flush();
  const controller = lastSocket();
  act(() => {
    controller.fireOpen();
  });
  authOk(controller, "controller");
  await flush();
  return { calls, ws: controller };
}

function pointer(type: string, init: { clientX: number; clientY: number; button?: number }): void {
  act(() => {
    canvas().dispatchEvent(
      new window.PointerEvent(type, {
        bubbles: true,
        cancelable: true,
        clientX: init.clientX,
        clientY: init.clientY,
        button: init.button ?? 0,
        pointerId: 1,
      }),
    );
  });
}

/** Fires a paste event with a stubbed clipboardData (happy-dom has no ClipboardEvent). */
function firePaste(input: HTMLInputElement, text: string | null): { defaultPrevented: boolean } {
  let defaultPrevented = false;
  act(() => {
    const event = new window.Event("paste", { bubbles: true, cancelable: true });
    Object.defineProperty(event, "clipboardData", {
      value:
        text === null ? null : { getData: (type: string) => (type === "text/plain" ? text : "") },
    });
    input.dispatchEvent(event);
    defaultPrevented = event.defaultPrevented;
  });
  return { defaultPrevented };
}

/** Fires a beforeinput with an explicit inputType (happy-dom may not read it from init). */
function fireBeforeInput(input: HTMLInputElement, data: string, inputType: string): void {
  act(() => {
    const event = new window.InputEvent("beforeinput", {
      data,
      bubbles: true,
      cancelable: true,
    });
    Object.defineProperty(event, "inputType", { value: inputType });
    input.dispatchEvent(event);
  });
}

describe("BrowserLiveModal auth and frames", () => {
  test("mints a ticket, opens the socket as arraybuffer and authenticates as the first frame", async () => {
    const calls = await mountModal();
    const mint = calls.find((call) => call.url.endsWith("/live-ticket"));
    expect(mint?.method).toBe("POST");
    expect(mint?.body).toEqual({});

    const ws = lastSocket();
    expect(ws.url).toBe(`ws://localhost/ws/browser/sessions/${SESSION_ID}/live`);
    expect(ws.binaryType).toBe("arraybuffer");
    expect(ws.sent).toHaveLength(0);

    openSocket();
    // The auth frame is the FIRST frame, with the ticket and no lease.
    expect(sentFrames(ws)[0]).toEqual({ type: "auth", ticket: TICKET });

    authOk(ws, "viewer");
    await flush();
    expect(text()).toContain("Watching");
    // The initial visibility report rides the auth_ok.
    expect(sentOfType(ws, "visibility")[0]).toEqual({ type: "visibility", hidden: false });
  });

  test("decodes a binary frame (header + JPEG), draws it at DPR 1 and acks the seq", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });

    act(() => {
      ws.fireBinary(liveFrame(7, 800, 600));
    });
    await flush();

    expect(sentOfType(ws, "frame_ack")[0]).toEqual({ type: "frame_ack", seq: 7 });
    expect(bitmaps).toHaveLength(1);
    // DPR 1: the backing store is the frame size; the transform is identity.
    expect(canvas().width).toBe(800);
    expect(canvas().height).toBe(600);
    expect(ctxCalls.some((call) => call.method === "setTransform")).toBe(true);
    const draw = ctxCalls.find((call) => call.method === "drawImage");
    expect(draw?.args.slice(1)).toEqual([0, 0, 800, 600]);
    expect(bitmaps[0]?.closed).toBe(true);
  });

  test("sizes the backing store for DPR 2 while the transform scales by DPR", async () => {
    Object.defineProperty(window, "devicePixelRatio", { value: 2, configurable: true });
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();

    act(() => {
      ws.fireBinary(liveFrame(8, 800, 600));
    });
    await flush();

    expect(canvas().width).toBe(1600);
    expect(canvas().height).toBe(1200);
    const transform = ctxCalls.find((call) => call.method === "setTransform");
    expect(transform?.args).toEqual([2, 0, 0, 2, 0, 0]);
  });

  test("acks and drops a malformed binary frame (reserved != 0) without drawing", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();

    act(() => {
      ws.fireBinary(liveFrame(9, 800, 600, [0xff, 0xd8], 1));
    });
    await flush();

    expect(sentOfType(ws, "frame_ack")[0]).toEqual({ type: "frame_ack", seq: 9 });
    expect(bitmaps).toHaveLength(0);
    expect(ctxCalls.find((call) => call.method === "drawImage")).toBeUndefined();
  });

  test("frame_suppressed acks, clears the canvas and overlays; the next frame recovers", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });

    act(() => {
      ws.fireBinary(liveFrame(1, 800, 600));
    });
    await flush();
    expect(bitmaps).toHaveLength(1);

    act(() => {
      ws.fireMessage({ type: "frame_suppressed", seq: 2, reason: "sensitive" });
    });
    await flush();

    expect(sentOfType(ws, "frame_ack").map((frame) => frame.seq)).toEqual([1, 2]);
    expect(ctxCalls.some((call) => call.method === "clearRect")).toBe(true);
    expect(text()).toContain("Content hidden");
    expect(text()).toContain("revealed password");
    expect(canvas().style.visibility).toBe("hidden");

    // The next real frame clears the overlay (no stale redaction).
    act(() => {
      ws.fireBinary(liveFrame(3, 800, 600));
    });
    await flush();
    expect(text()).not.toContain("Content hidden");
    expect(canvas().style.visibility).toBe("");
  });

  test("unknown, malformed and invalid frames are ignored without crashing", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();
    const before = ws.sent.length;

    act(() => {
      ws.fireRaw("this is not json");
      ws.fireMessage({ type: "mystery.frame" });
      ws.fireMessage({ type: "auth_ok", role: "superuser" });
      ws.fireMessage({ type: "frame_suppressed", seq: "not-a-number", reason: "odd" });
      ws.fireBinary(new ArrayBuffer(2)); // truncated: no seq to ack
    });
    await flush();

    expect(ws.sent.length).toBe(before);
    expect(text()).toContain("Watching");
  });

  test("maps the close codes to readable notices", async () => {
    const cases: Array<[number, string]> = [
      [4001, "authentication failed"],
      [4002, "maximum number of live viewers"],
      [4004, "browser session ended"],
      [4401, "admin session was revoked or expired"],
      [1006, "code 1006"],
    ];
    for (const [code, expected] of cases) {
      cleanup();
      restoreStubs();
      await mountModal();
      const ws = openSocket();
      authOk(ws, "viewer");
      await flush();
      act(() => {
        ws.fireClose(code, "test");
      });
      await flush();
      expect(text()).toContain(expected);
    }
  });
});

describe("BrowserLiveModal input (controller)", () => {
  test("Take Control claims the lease over REST and reconnects as controller", async () => {
    const calls = await mountModal();
    const viewer = openSocket();
    authOk(viewer, "viewer");
    await flush();

    clickButton("Take Control");
    await flush();

    const claim = calls.find((call) => call.url.endsWith("/takeover/claim"));
    expect(claim?.method).toBe("POST");
    expect(claim?.body).toEqual({});

    // The viewer socket was replaced by a controller socket carrying the lease.
    const controller = lastSocket();
    expect(controller).not.toBe(viewer);
    expect(viewer.readyState).toBe(StubWebSocket.CLOSED);
    act(() => {
      controller.fireOpen();
    });
    expect(sentFrames(controller)[0]).toEqual({
      type: "auth",
      ticket: TICKET,
      leaseId: LEASE_ID,
    });

    authOk(controller, "controller");
    await flush();
    expect(text()).toContain("You have control");
    expect(text()).not.toContain("Take Control");
    expect(
      [...document.querySelectorAll("button")].some((b) => b.textContent === "Release Control"),
    ).toBe(true);
  });

  test("a 409 on claim states the conflict", async () => {
    await mountModal({ claimStatus: 409 });
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();

    clickButton("Take Control");
    await flush();
    expect(text()).toContain("already claimed by another operator");
  });

  test("pointer coordinates map through the rect to CSS viewport pixels at DPR 1", async () => {
    const { ws } = await mountAsController();
    stubRect({ left: 10, top: 20, width: 400, height: 300 });

    pointer("pointerdown", { clientX: 210, clientY: 170 });
    const input = sentOfType(ws, "input")[0];
    expect(input?.leaseId).toBe(LEASE_ID);
    expect(input?.event).toEqual({ action: "mouse_down", x: 400, y: 300, button: "left" });

    pointer("pointerup", { clientX: 210, clientY: 170 });
    const up = sentOfType(ws, "input")[1];
    expect(up?.event).toEqual({ action: "mouse_up", x: 400, y: 300, button: "left" });
  });

  test("the same mapping holds at DPR 2 (coordinates are DPR-independent)", async () => {
    Object.defineProperty(window, "devicePixelRatio", { value: 2, configurable: true });
    const { ws } = await mountAsController();
    stubRect({ left: 10, top: 20, width: 400, height: 300 });

    pointer("pointerdown", { clientX: 210, clientY: 170, button: 2 });
    const input = sentOfType(ws, "input")[0];
    expect(input?.event).toEqual({ action: "mouse_down", x: 400, y: 300, button: "right" });
  });

  test("coordinates clamp to the viewport", async () => {
    const { ws } = await mountAsController();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });

    pointer("pointerdown", { clientX: -100, clientY: -50 });
    pointer("pointerup", { clientX: 10_000, clientY: 10_000 });
    const events = sentOfType(ws, "input").map((frame) => frame.event);
    expect(events[0]).toEqual({ action: "mouse_down", x: 0, y: 0, button: "left" });
    expect(events[1]).toEqual({ action: "mouse_up", x: 800, y: 600, button: "left" });
  });

  test("mouse_move coalesces to the latest position within the flush window", async () => {
    const { ws } = await mountAsController();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });

    // One synchronous block: the 50 ms flush timer cannot fire between moves.
    act(() => {
      for (const clientX of [110, 210, 310]) {
        canvas().dispatchEvent(
          new window.PointerEvent("pointermove", {
            bubbles: true,
            cancelable: true,
            clientX,
            clientY: 225,
            pointerId: 1,
          }),
        );
      }
    });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 120));
    });

    const moves = sentOfType(ws, "input").filter(
      (frame) => (frame.event as { action?: string }).action === "mouse_move",
    );
    expect(moves).toHaveLength(1);
    expect(moves[0]?.event).toEqual({ action: "mouse_move", x: 620, y: 450 });
  });

  test("wheel sends clamped deltas at the mapped position and prevents page scroll", async () => {
    const { ws } = await mountAsController();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });

    let defaultPrevented = false;
    act(() => {
      const event = new window.WheelEvent("wheel", {
        bubbles: true,
        cancelable: true,
        deltaX: -3,
        deltaY: 50_000,
      });
      // happy-dom's WheelEvent does not read clientX/clientY from the init.
      Object.defineProperty(event, "clientX", { value: 200 });
      Object.defineProperty(event, "clientY", { value: 150 });
      canvas().dispatchEvent(event);
      defaultPrevented = event.defaultPrevented;
    });

    expect(defaultPrevented).toBe(true);
    const input = sentOfType(ws, "input")[0];
    expect(input?.event).toEqual({
      action: "wheel",
      x: 400,
      y: 300,
      deltaX: -3,
      deltaY: 10_000,
    });
  });

  test("keyboard: key_down/key_up from KeyboardEvent.key, insert_text from beforeinput, Escape stays local", async () => {
    const { ws } = await mountAsController();
    const input = captureInput();

    act(() => {
      input.dispatchEvent(
        new window.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }),
      );
    });
    act(() => {
      input.dispatchEvent(
        new window.KeyboardEvent("keyup", { key: "Enter", bubbles: true, cancelable: true }),
      );
    });
    act(() => {
      input.dispatchEvent(
        new window.InputEvent("beforeinput", {
          data: "héllo",
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    act(() => {
      input.dispatchEvent(
        new window.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }),
      );
    });

    const events = sentOfType(ws, "input").map((frame) => frame.event);
    expect(events).toEqual([
      { action: "key_down", key: "Enter" },
      { action: "key_up", key: "Enter" },
      { action: "insert_text", text: "héllo" },
    ]);
  });

  test("no input is sent as a viewer, and none while the tab is hidden", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });

    pointer("pointerdown", { clientX: 100, clientY: 100 });
    expect(sentOfType(ws, "input")).toHaveLength(0);

    // Controller, but the tab is hidden: input pauses.
    cleanup();
    restoreStubs();
    const { ws: controller } = await mountAsController();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });
    Object.defineProperty(document, "hidden", { value: true, configurable: true });
    pointer("pointerdown", { clientX: 100, clientY: 100 });
    expect(sentOfType(controller, "input")).toHaveLength(0);
  });
});

describe("BrowserLiveModal takeover lifecycle", () => {
  test("Release Control posts the lease and demotes to viewer", async () => {
    const { calls, ws } = await mountAsController();
    clickButton("Release Control");
    await flush();

    const release = calls.find((call) => call.url.endsWith("/takeover/release"));
    expect(release?.method).toBe("POST");
    expect(release?.body).toEqual({ leaseId: LEASE_ID });
    expect(text()).toContain("Watching");
    expect(text()).toContain("Take Control");

    // Input stops being accepted once the lease is gone.
    stubRect({ left: 0, top: 0, width: 400, height: 300 });
    const before = sentOfType(ws, "input").length;
    pointer("pointerdown", { clientX: 100, clientY: 100 });
    expect(sentOfType(ws, "input").length).toBe(before);
  });

  test("a takeover_state demotion drops the lease and says so", async () => {
    const { ws } = await mountAsController();
    act(() => {
      ws.fireMessage({
        type: "takeover_state",
        takeover: {
          status: "none",
          operationId: "op_1",
          reason: null,
          claimedBy: null,
          expiresAt: null,
        },
      });
    });
    await flush();
    expect(text()).toContain("control lease ended");
    expect(text()).toContain("Watching");
  });

  test("an error frame surfaces the hub's refusal message", async () => {
    const { ws } = await mountAsController();
    act(() => {
      ws.fireMessage({ type: "error", code: "shortcut_blocked", message: "Shortcut blocked." });
    });
    await flush();
    expect(text()).toContain("Shortcut blocked.");
  });

  test("an unexpected controller disconnect shows the grace banner and reconnects with the lease", async () => {
    const { calls, ws } = await mountAsController();
    const mintsBefore = calls.filter((call) => call.url.endsWith("/live-ticket")).length;

    act(() => {
      ws.fireClose(1006, "abnormal");
    });
    await flush();

    expect(text()).toContain("reconnecting within the control grace");
    // A fresh ticket was minted for the reconnect attempt.
    expect(calls.filter((call) => call.url.endsWith("/live-ticket")).length).toBe(mintsBefore + 1);

    const reconnected = lastSocket();
    expect(reconnected).not.toBe(ws);
    act(() => {
      reconnected.fireOpen();
    });
    expect(sentFrames(reconnected)[0]).toEqual({
      type: "auth",
      ticket: TICKET,
      leaseId: LEASE_ID,
    });

    authOk(reconnected, "controller");
    await flush();
    expect(text()).not.toContain("reconnecting within the control grace");
    expect(text()).toContain("You have control");
  });

  test("the grace expiry drops the lease honestly", async () => {
    const calls = await mountModal();
    const viewer = openSocket();
    authOk(viewer, "viewer");
    await flush();
    clickButton("Take Control");
    await flush();
    const controller = lastSocket();
    act(() => {
      controller.fireOpen();
    });
    // The projection's expiresAt is the grace deadline while the grace runs:
    // 150 ms out, so the first retry tick (2 s) finds it elapsed.
    authOk(controller, "controller", {
      takeover: {
        status: "active",
        operationId: "op_1",
        reason: null,
        claimedBy: "Ops",
        expiresAt: new Date(Date.now() + 150).toISOString(),
      },
    });
    await flush();

    act(() => {
      controller.fireClose(1006, "abnormal");
    });
    await flush();
    expect(text()).toContain("reconnecting within the control grace");

    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 2_300));
    });
    expect(text()).toContain("grace elapsed");
    expect(text()).not.toContain("reconnecting within the control grace");
    expect(calls.some((call) => call.url.endsWith("/takeover/release"))).toBe(false);
  });

  test("unmount closes the socket and stops the timers", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();

    cleanup();
    expect(ws.readyState).toBe(StubWebSocket.CLOSED);
    const before = ws.sent.length;
    // Late frames after unmount are inert (handlers detached, disposed flag).
    act(() => {
      ws.fireMessage({ type: "takeover_state", takeover: { status: "active" } });
      ws.fireClose(4004, "late");
    });
    await flush();
    expect(ws.sent.length).toBe(before);
  });
});

describe("BrowserLiveModal visibility", () => {
  test("reports the hidden flag on visibilitychange", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();

    Object.defineProperty(document, "hidden", { value: true, configurable: true });
    act(() => {
      document.dispatchEvent(new window.Event("visibilitychange"));
    });
    const reports = sentOfType(ws, "visibility");
    expect(reports[reports.length - 1]).toEqual({ type: "visibility", hidden: true });
  });

  test("binary frames are acked but not drawn while the tab is hidden", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();
    Object.defineProperty(document, "hidden", { value: true, configurable: true });

    act(() => {
      ws.fireBinary(liveFrame(5, 800, 600));
    });
    await flush();

    expect(sentOfType(ws, "frame_ack")[0]).toEqual({ type: "frame_ack", seq: 5 });
    expect(bitmaps).toHaveLength(0);
    expect(ctxCalls.find((call) => call.method === "drawImage")).toBeUndefined();
  });
});

describe("BrowserLiveModal paste (clipboard)", () => {
  test("a paste event sends the clipboard text as insert_text and prevents the default", async () => {
    const { ws } = await mountAsController();
    const { defaultPrevented } = firePaste(captureInput(), "pasted text");
    expect(defaultPrevented).toBe(true);
    const events = sentOfType(ws, "input").map((frame) => frame.event);
    expect(events).toEqual([{ action: "insert_text", text: "pasted text" }]);
  });

  test("a long paste is chunked to the wire text bound without loss", async () => {
    const { ws } = await mountAsController();
    const long = "a".repeat(1200);
    firePaste(captureInput(), long);
    const texts = sentOfType(ws, "input").map((frame) => (frame.event as { text: string }).text);
    expect(texts.map((chunk) => chunk.length)).toEqual([512, 512, 176]);
    expect(texts.join("")).toBe(long);
  });

  test("a beforeinput that still fires for a handled paste is deduplicated", async () => {
    const { ws } = await mountAsController();
    const input = captureInput();
    firePaste(input, "dup text");
    fireBeforeInput(input, "dup text", "insertFromPaste");
    const events = sentOfType(ws, "input").map((frame) => frame.event);
    expect(events).toEqual([{ action: "insert_text", text: "dup text" }]);
  });

  test("an insertFromPaste beforeinput without a paste event still sends the text", async () => {
    const { ws } = await mountAsController();
    fireBeforeInput(captureInput(), "fallback text", "insertFromPaste");
    const events = sentOfType(ws, "input").map((frame) => frame.event);
    expect(events).toEqual([{ action: "insert_text", text: "fallback text" }]);
  });

  test("an unreadable clipboard is not prevented and sends nothing", async () => {
    const { ws } = await mountAsController();
    const { defaultPrevented } = firePaste(captureInput(), null);
    expect(defaultPrevented).toBe(false);
    expect(sentOfType(ws, "input")).toHaveLength(0);
  });

  test("paste sends nothing as a viewer", async () => {
    await mountModal();
    const ws = openSocket();
    authOk(ws, "viewer");
    await flush();
    firePaste(captureInput(), "pasted text");
    expect(sentOfType(ws, "input")).toHaveLength(0);
  });
});

describe("BrowserLiveModal suppressed-frame input policy", () => {
  test("pointer input is blocked while suppressed; keyboard stays enabled for recovery", async () => {
    const { ws } = await mountAsController();
    stubRect({ left: 0, top: 0, width: 400, height: 300 });
    act(() => {
      ws.fireMessage({ type: "frame_suppressed", seq: 1, reason: "sensitive" });
    });
    await flush();
    expect(text()).toContain("Content hidden");

    // Pointer: blocked — the overlay covers the canvas and the handlers gate
    // on the suppressed state, so no click lands on hidden content.
    pointer("pointerdown", { clientX: 100, clientY: 100 });
    act(() => {
      canvas().dispatchEvent(
        new window.WheelEvent("wheel", { bubbles: true, cancelable: true, deltaY: 100 }),
      );
    });
    expect(sentOfType(ws, "input")).toHaveLength(0);

    // Keyboard: intentionally still enabled — Tab/Enter dismisses a reveal.
    act(() => {
      captureInput().dispatchEvent(
        new window.KeyboardEvent("keydown", { key: "Enter", bubbles: true, cancelable: true }),
      );
    });
    const events = sentOfType(ws, "input").map((frame) => frame.event);
    expect(events).toEqual([{ action: "key_down", key: "Enter" }]);
  });
});
