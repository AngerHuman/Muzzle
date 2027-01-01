import {
  decodeLiveFrameHeader,
  LIVE_FRAME_HEADER_BYTES,
  type LiveFrameHeader,
  MAX_OPERATOR_WHEEL_DELTA,
  OPERATOR_TEXT_MAX_LENGTH,
} from "@muzzle/protocol/browser-live-frame";
import type { PointerEvent as ReactPointerEvent } from "react";
import { useEffect, useId, useRef, useState } from "react";
import {
  apiErrorMessage,
  apiErrorStatus,
  browserLiveWsUrl,
  claimBrowserTakeover,
  createBrowserLiveTicket,
  releaseBrowserTakeover,
} from "../api";
import {
  BROWSER_TAKEOVER_LIMITS,
  type BrowserLiveRole,
  type BrowserSessionProjection,
  type BrowserTakeoverProjection,
  isBrowserLiveAuthOkFrame,
  isBrowserLiveErrorFrame,
  isBrowserLiveFrameSuppressedFrame,
  isBrowserLiveTakeoverStateFrame,
  isBrowserTakeoverProjection,
  type OperatorInputEvent,
  type OperatorMouseButton,
} from "../shared/types";
import { Button } from "./Button";
import type { Notify } from "./Toast";
import { DialogShell } from "./Ui";

// The binary live-frame codec and the pure numeric wire bounds come from the
// class-free @muzzle/protocol/browser-live-frame module (SSOT — declared once
// there, re-exported from browser-dto for the server/navigator consumers).
// Importing the class-free subpath keeps Validator subclasses out of the web
// typecheck program, which strictPropertyInitialization would reject.

/** The live-view WS close codes (server: live-relay.ts) and their notices. */
const CLOSE_CODE_NOTICES: Readonly<Record<number, string>> = {
  4001: "Live-view authentication failed (the ticket expired or was rejected).",
  4002: "This session already has the maximum number of live viewers.",
  4004: "The browser session ended.",
  4401: "Your admin session was revoked or expired.",
};

function closeCodeNotice(code: number): string {
  return CLOSE_CODE_NOTICES[code] ?? `The live-view connection closed (code ${code}).`;
}

/** The grace-reconnect retry interval (the server grace itself is 30 s). */
const GRACE_RETRY_MS = 2_000;
/** The mouse_move coalescing window (the Hub paces input at 20 Hz anyway). */
const MOVE_FLUSH_MS = 50;

/** The device pixel ratio, defensively (a test harness may leave it unset). */
function currentDpr(): number {
  const dpr = window.devicePixelRatio;
  return typeof dpr === "number" && Number.isFinite(dpr) && dpr > 0 ? dpr : 1;
}

/** The wheel delta clamped to the wire bound (MAX_OPERATOR_WHEEL_DELTA). */
function clampWheelDelta(delta: number): number {
  return Math.min(Math.max(Math.round(delta), -MAX_OPERATOR_WHEEL_DELTA), MAX_OPERATOR_WHEEL_DELTA);
}

/**
 * Splits text into chunks of at most `max` code units for the wire's
 * insert_text bound (OPERATOR_TEXT_MAX_LENGTH). Iterates code points so a
 * surrogate pair is never split across two chunks.
 */
function chunkText(text: string, max: number): string[] {
  const chunks: string[] = [];
  let current = "";
  for (const char of text) {
    if (current.length + char.length > max && current !== "") {
      chunks.push(current);
      current = "";
    }
    current += char;
  }
  if (current !== "") chunks.push(current);
  return chunks;
}

/** The PointerEvent button number mapped onto the wire vocabulary. */
function buttonOf(event: { button: number }): OperatorMouseButton {
  if (event.button === 1) return "middle";
  if (event.button === 2) return "right";
  return "left";
}

/** The session id as shown in the modal chrome. */
function shortSessionId(sessionId: string): string {
  return sessionId.length > 16 ? `${sessionId.slice(0, 16)}…` : sessionId;
}

export interface BrowserLiveModalProps {
  /** The session row the live view opens for (header + initial takeover). */
  session: BrowserSessionProjection;
  onClose: () => void;
  notify: Notify;
}

/**
 * The operator live view (HITP Phase 1 PR 5): a DialogShell modal that watches
 * one browser session over `/ws/browser/sessions/:id/live` and — after an
 * exclusive lease claim — drives it.
 *
 * Protocol, briefly (server: live-transport.ts / live-relay.ts): the socket
 * authenticates the admin session at upgrade; the single-use live ticket
 * arrives as the FIRST JSON frame (`{type:"auth", ticket, leaseId?}`) within
 * 5 s — never in the URL. Binary frames are a 12-byte big-endian header
 * (seq u32, width u16, height u16, reserved u32 = 0) + JPEG; every binary
 * frame AND every `frame_suppressed` control frame consumes one credit that
 * `frame_ack` returns, so both are acked on receipt. `frame_suppressed`
 * carries zero pixel bytes: the canvas is cleared and an overlay replaces it
 * (no stale image is kept). Close codes 4001/4002/4004/4401 map onto readable
 * notices.
 *
 * Rendering: the frame dimensions are CSS pixels; the canvas backing store is
 * sized frame × devicePixelRatio while the CSS display size follows the
 * element rect, so pointer coordinates map through the rect into CSS viewport
 * pixels independent of DPR. Input goes out as OperatorInputDto events
 * (mouse_move coalesced at ~20 Hz, mouse_down/up with the button, wheel with
 * clamped deltas, key_down/key_up from KeyboardEvent.key, insert_text for
 * paste/IME text). Keys, coordinates and typed text are never logged or
 * rendered anywhere but the canvas.
 *
 * Takeover: Take Control claims the lease over REST and reconnects the socket
 * with the lease id so the relay authenticates the role `controller`; Release
 * Control releases it (the relay demotes the socket to viewer via
 * `takeover_state`). An unexpected controller disconnect starts the server's
 * 30 s grace: the modal shows a reconnecting banner and retries with a fresh
 * ticket + the same lease until the grace deadline, then drops the lease
 * honestly. Visibility is reported (`{type:"visibility", hidden}`) and
 * rendering/input pause while the tab is hidden.
 */
export function BrowserLiveModal({ session, onClose, notify }: BrowserLiveModalProps) {
  const titleId = useId();
  const [phase, setPhase] = useState<"connecting" | "live" | "closed">("connecting");
  const [role, setRole] = useState<BrowserLiveRole | null>(null);
  const [takeover, setTakeover] = useState<BrowserTakeoverProjection | null>(session.takeover);
  const [viewport, setViewport] = useState<{ width: number; height: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [suppressed, setSuppressed] = useState<"sensitive" | "unmaskable" | null>(null);
  const [graceEndsAt, setGraceEndsAt] = useState<number | null>(null);
  const [busy, setBusy] = useState<"claim" | "release" | null>(null);
  /** The ticking clock for the grace countdown (only while a grace runs). */
  const [now, setNow] = useState(() => Date.now());

  const canvasRef = useRef<HTMLCanvasElement>(null);
  const captureRef = useRef<HTMLInputElement>(null);
  const socketRef = useRef<WebSocket | null>(null);
  const leaseRef = useRef<string | null>(null);
  const roleRef = useRef<BrowserLiveRole | null>(null);
  const viewportRef = useRef<{ width: number; height: number } | null>(null);
  const takeoverRef = useRef<BrowserTakeoverProjection | null>(session.takeover);
  const graceRef = useRef<number | null>(null);
  const suppressedRef = useRef<"sensitive" | "unmaskable" | null>(null);
  const disposedRef = useRef(false);
  const reconnectTimerRef = useRef<number | null>(null);
  const moveTimerRef = useRef<number | null>(null);
  const pendingMoveRef = useRef<{ x: number; y: number } | null>(null);
  /** The last paste handled via the paste event, for beforeinput dedup. */
  const lastPasteRef = useRef<{ text: string; at: number } | null>(null);

  // Mirrors for the render path (refs above are what the socket handlers read).
  const applyRole = (next: BrowserLiveRole | null): void => {
    roleRef.current = next;
    setRole(next);
  };
  const applyViewport = (next: { width: number; height: number } | null): void => {
    viewportRef.current = next;
    setViewport(next);
  };
  const applyTakeover = (next: BrowserTakeoverProjection | null): void => {
    takeoverRef.current = next;
    setTakeover(next);
  };
  const applyGrace = (endsAt: number | null): void => {
    graceRef.current = endsAt;
    setGraceEndsAt(endsAt);
  };
  const applySuppressed = (next: "sensitive" | "unmaskable" | null): void => {
    suppressedRef.current = next;
    setSuppressed(next);
  };

  const clearReconnectTimer = (): void => {
    if (reconnectTimerRef.current !== null) {
      window.clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  };

  /** One JSON control frame to the hub; false when the socket is not open. */
  const sendFrame = (payload: unknown): boolean => {
    const ws = socketRef.current;
    if (ws === null || ws.readyState !== WebSocket.OPEN) return false;
    try {
      ws.send(JSON.stringify(payload));
      return true;
    } catch {
      return false;
    }
  };

  const sendFrameOn = (ws: WebSocket, payload: unknown): void => {
    if (ws.readyState !== WebSocket.OPEN) return;
    try {
      ws.send(JSON.stringify(payload));
    } catch {
      // A dying socket drops the frame; its close handler owns the recovery.
    }
  };

  /** One operator-input event, only from the live controller while visible. */
  const sendInput = (event: OperatorInputEvent): void => {
    const leaseId = leaseRef.current;
    if (leaseId === null || roleRef.current !== "controller") return;
    if (document.hidden) return;
    sendFrame({ type: "input", leaseId, event });
  };

  /**
   * Text insertion (paste, IME), chunked to the wire's insert_text bound so
   * no text is lost to the 512-char cap.
   */
  const sendInsertText = (text: string): void => {
    for (const chunk of chunkText(text, OPERATOR_TEXT_MAX_LENGTH)) {
      sendInput({ action: "insert_text", text: chunk });
    }
  };

  const clearCanvas = (): void => {
    const canvas = canvasRef.current;
    if (canvas === null) return;
    canvas.getContext("2d")?.clearRect(0, 0, canvas.width, canvas.height);
  };

  /** Maps a client point onto CSS viewport pixels via the canvas rect (DPR-independent). */
  const mapPoint = (clientX: number, clientY: number): { x: number; y: number } | null => {
    const canvas = canvasRef.current;
    const vp = viewportRef.current;
    if (canvas === null || vp === null) return null;
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return null;
    const x = ((clientX - rect.left) / rect.width) * vp.width;
    const y = ((clientY - rect.top) / rect.height) * vp.height;
    return {
      x: Math.min(Math.max(Math.round(x), 0), vp.width),
      y: Math.min(Math.max(Math.round(y), 0), vp.height),
    };
  };

  const drawFrame = async (
    ws: WebSocket,
    header: LiveFrameHeader,
    jpeg: ArrayBuffer,
  ): Promise<void> => {
    if (typeof createImageBitmap !== "function") {
      setNotice("This browser cannot decode live frames (createImageBitmap is unavailable).");
      return;
    }
    let bitmap: ImageBitmap;
    try {
      bitmap = await createImageBitmap(new Blob([jpeg], { type: "image/jpeg" }));
    } catch {
      // A corrupt JPEG must not break the channel; the next frame retries.
      return;
    }
    if (disposedRef.current || socketRef.current !== ws) {
      bitmap.close();
      return;
    }
    const canvas = canvasRef.current;
    if (canvas === null) {
      bitmap.close();
      return;
    }
    const dpr = currentDpr();
    const backingWidth = Math.max(1, Math.round(header.width * dpr));
    const backingHeight = Math.max(1, Math.round(header.height * dpr));
    if (canvas.width !== backingWidth) canvas.width = backingWidth;
    if (canvas.height !== backingHeight) canvas.height = backingHeight;
    const ctx = canvas.getContext("2d");
    if (ctx === null) {
      bitmap.close();
      setNotice("Canvas rendering is unavailable in this browser.");
      return;
    }
    // The backing store is frame × DPR; the transform draws in CSS pixels.
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, header.width, header.height);
    ctx.drawImage(bitmap, 0, 0, header.width, header.height);
    bitmap.close();
    applyViewport({ width: header.width, height: header.height });
    applySuppressed(null);
  };

  const handleBinaryFrame = (data: ArrayBuffer, ws: WebSocket): void => {
    const bytes = new Uint8Array(data);
    // The credit returns for EVERY binary frame — even one we cannot render —
    // or the relay's latest-frame-wins backpressure stalls the channel.
    if (bytes.length >= 4) {
      sendFrameOn(ws, { type: "frame_ack", seq: new DataView(data).getUint32(0) });
    }
    let header: LiveFrameHeader;
    try {
      header = decodeLiveFrameHeader(bytes);
    } catch {
      return; // malformed header (truncated, reserved != 0, zero dims): acked, dropped
    }
    if (document.hidden) return; // rendering pauses while hidden; the ack above stands
    // slice() copies exactly the JPEG bytes into a fresh ArrayBuffer (a
    // subarray view would carry the header bytes in its buffer).
    void drawFrame(ws, header, data.slice(LIVE_FRAME_HEADER_BYTES));
  };

  const handleServerFrame = (data: unknown, ws: WebSocket): void => {
    if (data instanceof ArrayBuffer) {
      handleBinaryFrame(data, ws);
      return;
    }
    if (typeof data !== "string") return;
    let payload: unknown;
    try {
      payload = JSON.parse(data);
    } catch {
      return;
    }
    const type = (payload as { type?: unknown } | null)?.type;
    if (typeof type !== "string") return;
    switch (type) {
      case "auth_ok": {
        if (!isBrowserLiveAuthOkFrame(payload)) return;
        applyRole(payload.role);
        if (payload.takeover !== null && isBrowserTakeoverProjection(payload.takeover)) {
          applyTakeover(payload.takeover);
        }
        if (payload.viewport !== null) applyViewport(payload.viewport);
        setPhase("live");
        setNotice(null);
        applyGrace(null);
        clearReconnectTimer();
        if (leaseRef.current !== null && payload.role !== "controller") {
          // The lease no longer matches the live takeover (expired/released
          // while we were away): drop it honestly instead of claiming control.
          leaseRef.current = null;
          setNotice("The control lease is no longer valid; you are watching as a viewer.");
        }
        // The initial visibility report (the server defaults to visible).
        sendFrameOn(ws, { type: "visibility", hidden: document.hidden });
        if (payload.role === "controller") captureRef.current?.focus();
        return;
      }
      case "frame_suppressed": {
        if (!isBrowserLiveFrameSuppressedFrame(payload)) return;
        // Credit-consuming control frame: ack it like a binary frame.
        sendFrameOn(ws, { type: "frame_ack", seq: payload.seq });
        // Zero pixel bytes arrived: clear the stale image and overlay instead.
        clearCanvas();
        applySuppressed(payload.reason);
        return;
      }
      case "takeover_state": {
        if (!isBrowserLiveTakeoverStateFrame(payload)) return;
        applyTakeover(payload.takeover);
        if (payload.takeover.status !== "active" && leaseRef.current !== null) {
          // The lease ended (released, expired, cancelled): the relay demotes
          // this socket to a viewer; mirror that locally.
          leaseRef.current = null;
          applyRole("viewer");
          applyGrace(null);
          clearReconnectTimer();
          setNotice("The control lease ended; you are watching as a viewer.");
        }
        return;
      }
      case "error": {
        if (!isBrowserLiveErrorFrame(payload)) return;
        setNotice(payload.message);
        return;
      }
      default:
        // Unknown frame types are ignored so old and new clients coexist.
        return;
    }
  };

  const scheduleGraceRetry = (leaseId: string, endsAt: number): void => {
    clearReconnectTimer();
    const tick = (): void => {
      reconnectTimerRef.current = null;
      if (disposedRef.current) return;
      if (Date.now() >= endsAt) {
        // The grace elapsed: the server expired the lease while we were away.
        leaseRef.current = null;
        applyGrace(null);
        applyRole(null);
        setPhase("closed");
        setNotice(
          "The control grace elapsed and the lease expired. Reopen the live view to keep watching.",
        );
        return;
      }
      if (socketRef.current === null) void connectRef.current(leaseId);
      scheduleGraceRetry(leaseId, endsAt);
    };
    reconnectTimerRef.current = window.setTimeout(tick, GRACE_RETRY_MS);
  };

  const startGraceReconnect = (leaseId: string): void => {
    // The projection's expiresAt IS the disconnect-grace deadline while the
    // grace runs; fall back to the protocol limit when it is absent/stale.
    const projected = takeoverRef.current?.expiresAt;
    const projectedMs = projected == null ? Number.NaN : Date.parse(projected);
    const nowMs = Date.now();
    const endsAt = Number.isNaN(projectedMs)
      ? nowMs + BROWSER_TAKEOVER_LIMITS.disconnectGraceMs
      : Math.min(nowMs + BROWSER_TAKEOVER_LIMITS.disconnectGraceMs, projectedMs);
    applyGrace(endsAt);
    setNotice(null);
    setPhase("connecting");
    // First attempt immediately; further attempts are timer-driven so a
    // refusing server cannot spin the reconnect loop.
    void connectRef.current(leaseId);
    scheduleGraceRetry(leaseId, endsAt);
  };

  const handleSocketClose = (code: number, ws: WebSocket, leaseId: string | undefined): void => {
    if (socketRef.current !== ws) return;
    socketRef.current = null;
    if (disposedRef.current) return;
    applyRole(null);
    setPhase("closed");
    const wasController = leaseId !== undefined && leaseRef.current === leaseId;
    if (wasController && code !== 4004 && code !== 4401) {
      // Unexpected controller disconnect: the server started the 30 s grace.
      // A grace reconnect that itself drops must not restart the grace — the
      // existing timer keeps driving the attempts until the deadline.
      if (graceRef.current === null) startGraceReconnect(leaseId);
      return;
    }
    leaseRef.current = null;
    applyGrace(null);
    clearReconnectTimer();
    setNotice(closeCodeNotice(code));
  };

  const connect = async (leaseId?: string): Promise<void> => {
    if (disposedRef.current) return;
    // Detach the previous socket first: its close must not read as a drop.
    const previous = socketRef.current;
    socketRef.current = null;
    if (previous !== null) {
      previous.onopen = null;
      previous.onmessage = null;
      previous.onclose = null;
      previous.onerror = null;
      try {
        previous.close();
      } catch {
        // Best effort; the socket is being replaced either way.
      }
    }
    setPhase("connecting");
    setNotice(null);
    let ticket: string;
    try {
      const minted = await createBrowserLiveTicket(session.sessionId);
      if (disposedRef.current) return; // the pending mint is abandoned on close
      ticket = minted.ticket;
    } catch (cause) {
      if (disposedRef.current) return;
      setPhase("closed");
      setNotice(apiErrorMessage(cause, "A live-view ticket could not be minted."));
      return;
    }
    if (disposedRef.current) return;
    let ws: WebSocket;
    try {
      ws = new WebSocket(browserLiveWsUrl(session.sessionId));
    } catch {
      setPhase("closed");
      setNotice("The live-view socket could not be opened.");
      return;
    }
    ws.binaryType = "arraybuffer";
    socketRef.current = ws;
    ws.onopen = () => {
      if (socketRef.current !== ws || disposedRef.current) return;
      // The auth frame must be the FIRST frame (the server allows 5 s).
      ws.send(
        JSON.stringify({
          type: "auth",
          ticket,
          ...(leaseId !== undefined ? { leaseId } : {}),
        }),
      );
    };
    ws.onmessage = (event: MessageEvent) => {
      if (socketRef.current === ws && !disposedRef.current) {
        handleServerFrameRef.current(event.data, ws);
      }
    };
    ws.onclose = (event: CloseEvent) => {
      if (socketRef.current === ws) handleSocketCloseRef.current(event.code, ws, leaseId);
    };
    ws.onerror = () => {
      // onclose follows; the close handler owns the recovery.
    };
  };

  // Latest-handler refs: the socket callbacks are assigned once at connect
  // time, so they read the current render's handlers through these refs
  // (every handler above only touches refs and stable setState).
  const handleServerFrameRef = useRef(handleServerFrame);
  handleServerFrameRef.current = handleServerFrame;
  const handleSocketCloseRef = useRef(handleSocketClose);
  handleSocketCloseRef.current = handleSocketClose;
  const connectRef = useRef(connect);
  connectRef.current = connect;
  const sendFrameRef = useRef(sendFrame);
  sendFrameRef.current = sendFrame;
  const clearReconnectTimerRef = useRef(clearReconnectTimer);
  clearReconnectTimerRef.current = clearReconnectTimer;
  const mapPointRef = useRef(mapPoint);
  mapPointRef.current = mapPoint;
  const sendInputRef = useRef(sendInput);
  sendInputRef.current = sendInput;
  const sendInsertTextRef = useRef(sendInsertText);
  sendInsertTextRef.current = sendInsertText;

  // Mount: open the live view. Cleanup: close the socket, stop every timer
  // and detach every listener. A pending ticket mint is abandoned through the
  // disposed flag — request()/sendJson carry no AbortSignal, so the flag (not
  // an aborted fetch) is the cancellation mechanism.
  useEffect(() => {
    disposedRef.current = false;
    void connectRef.current();
    return () => {
      disposedRef.current = true;
      clearReconnectTimerRef.current();
      if (moveTimerRef.current !== null) {
        window.clearTimeout(moveTimerRef.current);
        moveTimerRef.current = null;
      }
      pendingMoveRef.current = null;
      const ws = socketRef.current;
      socketRef.current = null;
      if (ws !== null) {
        ws.onopen = null;
        ws.onmessage = null;
        ws.onclose = null;
        ws.onerror = null;
        try {
          ws.close();
        } catch {
          // Best effort on unmount.
        }
      }
    };
  }, []);

  // Visibility: report the hidden flag on every change (the initial report
  // rides the auth_ok handling); rendering and input pause while hidden.
  useEffect(() => {
    const onVisibility = (): void => {
      sendFrameRef.current({ type: "visibility", hidden: document.hidden });
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  }, []);

  // The grace countdown clock (only while a grace banner is up).
  useEffect(() => {
    if (graceEndsAt === null) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1_000);
    return () => window.clearInterval(timer);
  }, [graceEndsAt]);

  // Wheel needs a non-passive listener (React's synthetic wheel is passive,
  // so preventDefault there would not stop the page scroll).
  useEffect(() => {
    const canvas = canvasRef.current;
    if (canvas === null) return;
    const onWheel = (event: WheelEvent): void => {
      if (roleRef.current !== "controller") return;
      // Pointer input is blocked while a frame is suppressed (see the pointer
      // handlers below): the overlay covers the canvas AND the handlers gate
      // on the suppressed state, so no click can land on hidden content.
      if (suppressedRef.current !== null) return;
      event.preventDefault();
      const point = mapPointRef.current(event.clientX, event.clientY);
      if (point === null) return;
      sendInputRef.current({
        action: "wheel",
        x: point.x,
        y: point.y,
        deltaX: clampWheelDelta(event.deltaX),
        deltaY: clampWheelDelta(event.deltaY),
      });
    };
    canvas.addEventListener("wheel", onWheel, { passive: false });
    return () => canvas.removeEventListener("wheel", onWheel);
  }, []);

  // Keyboard capture on the hidden input: key_down/key_up from
  // KeyboardEvent.key, insert_text for text that arrives without key events
  // (paste, IME composition). Typing never reaches beforeinput because
  // keydown is prevented — Playwright's keyboard.down types printable keys,
  // so key frames alone produce the text exactly once.
  //
  // Keyboard input intentionally stays ENABLED while a frame is suppressed:
  // the operator needs Tab/Enter to dismiss a password reveal (keyboard
  // recovery) even though no pixels are being sent. Only pointer input is
  // blocked then (the overlay covers the canvas and the pointer handlers gate
  // on the suppressed state).
  useEffect(() => {
    const input = captureRef.current;
    if (input === null) return;
    const onKeyDown = (event: KeyboardEvent): void => {
      if (roleRef.current !== "controller") return;
      if (event.key === "Escape") return; // DialogShell closes the modal
      const isPaste = (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "v";
      if (isPaste) {
        // Let the LOCAL paste happen: the paste listener turns the clipboard
        // text into insert_text frames (the remote clipboard is not ours).
        return;
      }
      event.preventDefault();
      if (event.repeat) return;
      sendInputRef.current({ action: "key_down", key: event.key });
    };
    const onKeyUp = (event: KeyboardEvent): void => {
      if (roleRef.current !== "controller") return;
      if (event.key === "Escape") return;
      event.preventDefault();
      sendInputRef.current({ action: "key_up", key: event.key });
    };
    const onPaste = (event: ClipboardEvent): void => {
      if (roleRef.current !== "controller") return;
      // beforeinput's data is often null for insertFromPaste in real
      // browsers, so the clipboard text is read here instead. When the
      // clipboard is unreadable, do not preventDefault — beforeinput falls
      // back to carrying the text.
      const text = event.clipboardData?.getData("text/plain") ?? "";
      if (text === "") return;
      event.preventDefault();
      // Remember the paste so a beforeinput that still fires for it (some
      // browsers dispatch insertFromPaste despite the prevented default) is
      // deduplicated instead of sent twice.
      lastPasteRef.current = { text, at: Date.now() };
      sendInsertTextRef.current(text);
    };
    const onBeforeInput = (event: InputEvent): void => {
      if (roleRef.current !== "controller") return;
      const data = event.data;
      if (data === null || data === "") return;
      if (event.inputType === "insertFromPaste") {
        const last = lastPasteRef.current;
        if (last !== null && last.text === data && Date.now() - last.at < 1_000) {
          // Already sent via the paste listener — do not duplicate.
          lastPasteRef.current = null;
          event.preventDefault();
          return;
        }
      }
      event.preventDefault();
      sendInsertTextRef.current(data);
    };
    input.addEventListener("keydown", onKeyDown);
    input.addEventListener("keyup", onKeyUp);
    input.addEventListener("paste", onPaste);
    input.addEventListener("beforeinput", onBeforeInput);
    return () => {
      input.removeEventListener("keydown", onKeyDown);
      input.removeEventListener("keyup", onKeyUp);
      input.removeEventListener("paste", onPaste);
      input.removeEventListener("beforeinput", onBeforeInput);
    };
  }, []);

  const takeControl = async (): Promise<void> => {
    if (busy !== null || leaseRef.current !== null) return;
    setBusy("claim");
    setNotice(null);
    try {
      const claim = await claimBrowserTakeover(session.sessionId);
      if (disposedRef.current) return;
      leaseRef.current = claim.leaseId;
      if (claim.takeover !== null && isBrowserTakeoverProjection(claim.takeover)) {
        applyTakeover(claim.takeover);
      }
      notify(
        "Control claimed",
        "You hold the exclusive operator lease for this session.",
        "success",
      );
      // Reconnect with the lease so the relay authenticates us as controller.
      void connectRef.current(claim.leaseId);
    } catch (cause) {
      if (disposedRef.current) return;
      setNotice(
        apiErrorStatus(cause) === 409
          ? "This takeover was already claimed by another operator."
          : apiErrorMessage(cause, "The takeover could not be claimed."),
      );
    } finally {
      if (!disposedRef.current) setBusy(null);
    }
  };

  const releaseControl = async (): Promise<void> => {
    const leaseId = leaseRef.current;
    if (busy !== null || leaseId === null) return;
    setBusy("release");
    setNotice(null);
    try {
      const released = await releaseBrowserTakeover(session.sessionId, leaseId);
      if (disposedRef.current) return;
      leaseRef.current = null;
      if (released.takeover !== null && isBrowserTakeoverProjection(released.takeover)) {
        applyTakeover(released.takeover);
      }
      // The relay also pushes takeover_state; mirror the demotion locally.
      applyRole("viewer");
      notify("Control released", "The agent can continue operating the session.", "success");
    } catch (cause) {
      if (disposedRef.current) return;
      setNotice(apiErrorMessage(cause, "The control lease could not be released."));
    } finally {
      if (!disposedRef.current) setBusy(null);
    }
  };

  // --- pointer handlers (React props; pointer events are not passive) --------------
  //
  // Pointer input is blocked while a frame is suppressed: the redaction
  // overlay covers the canvas AND these handlers gate on the suppressed
  // state, so no click can land on content whose pixels were withheld.
  // Keyboard input intentionally stays enabled then (see the keyboard
  // effect): the operator needs Tab/Enter to dismiss a reveal.

  const onPointerDown = (event: ReactPointerEvent<HTMLCanvasElement>): void => {
    if (roleRef.current !== "controller") return;
    if (suppressedRef.current !== null) return;
    const point = mapPoint(event.clientX, event.clientY);
    if (point === null) return;
    event.preventDefault();
    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch {
      // Pointer capture is best effort (a harness may not implement it).
    }
    sendInput({ action: "mouse_down", x: point.x, y: point.y, button: buttonOf(event) });
    captureRef.current?.focus();
  };

  const onPointerMove = (event: ReactPointerEvent<HTMLCanvasElement>): void => {
    if (roleRef.current !== "controller") return;
    if (suppressedRef.current !== null) return;
    const point = mapPoint(event.clientX, event.clientY);
    if (point === null) return;
    // Coalesce: only the latest position within the flush window is sent.
    pendingMoveRef.current = point;
    if (moveTimerRef.current === null) {
      moveTimerRef.current = window.setTimeout(() => {
        moveTimerRef.current = null;
        const pending = pendingMoveRef.current;
        pendingMoveRef.current = null;
        if (pending !== null) {
          sendInput({ action: "mouse_move", x: pending.x, y: pending.y });
        }
      }, MOVE_FLUSH_MS);
    }
  };

  const onPointerUp = (event: ReactPointerEvent<HTMLCanvasElement>): void => {
    if (roleRef.current !== "controller") return;
    if (suppressedRef.current !== null) return;
    const point = mapPoint(event.clientX, event.clientY);
    if (point === null) return;
    sendInput({ action: "mouse_up", x: point.x, y: point.y, button: buttonOf(event) });
    try {
      event.currentTarget.releasePointerCapture(event.pointerId);
    } catch {
      // Best effort, mirroring the capture above.
    }
  };

  const isController = role === "controller";
  const takeoverActive = takeover?.status === "active";
  const canTakeControl = !isController && leaseRef.current === null && !takeoverActive;
  const graceSecondsLeft =
    graceEndsAt === null ? 0 : Math.max(0, Math.ceil((graceEndsAt - now) / 1000));

  return (
    <DialogShell
      open
      eyebrow="Browser live view"
      title={session.urlHost ?? shortSessionId(session.sessionId)}
      titleId={titleId}
      onClose={onClose}
      blocked={busy !== null}
      className="browser-live"
      actions={
        <div className="dialog__actions">
          {canTakeControl ? (
            <Button
              variant="primary"
              size="small"
              icon="play"
              loading={busy === "claim"}
              onClick={() => void takeControl()}
            >
              Take Control
            </Button>
          ) : null}
          {isController ? (
            <Button
              variant="danger"
              size="small"
              icon="pause"
              loading={busy === "release"}
              onClick={() => void releaseControl()}
            >
              Release Control
            </Button>
          ) : null}
          <Button variant="ghost" size="small" onClick={onClose} disabled={busy !== null}>
            Close
          </Button>
        </div>
      }
    >
      <div className="browser-live__meta">
        <span title={session.sessionId}>Session {shortSessionId(session.sessionId)}</span>
        <span>Exclave {session.exclaveId}</span>
        <span className={`status-pill status-pill--${isController ? "active" : "offline"}`}>
          <span className="status-dot" />
          {isController ? "You have control" : role === "viewer" ? "Watching" : "Connecting…"}
        </span>
        {takeoverActive && takeover?.claimedBy != null && !isController ? (
          <span>Controlled by {takeover.claimedBy}</span>
        ) : null}
        {takeover?.status === "requested" && takeover.reason != null ? (
          <span>Reason: {takeover.reason}</span>
        ) : null}
        {viewport !== null ? (
          <span>
            Viewport {viewport.width}×{viewport.height}
          </span>
        ) : null}
      </div>

      {graceEndsAt !== null ? (
        <p className="browser-live__banner" role="status">
          Connection lost — reconnecting within the control grace ({graceSecondsLeft}s left).
        </p>
      ) : null}

      {notice !== null ? (
        <p className="browser-live__notice" role="alert">
          {notice}
        </p>
      ) : null}

      <div className="browser-live__stage">
        <canvas
          ref={canvasRef}
          className="browser-live__canvas"
          style={suppressed !== null ? { visibility: "hidden" } : undefined}
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={onPointerUp}
          onContextMenu={(event) => event.preventDefault()}
        />
        {suppressed !== null ? (
          <div className="browser-live__suppressed" role="status">
            {suppressed === "sensitive"
              ? "Content hidden — a sensitive field (for example a revealed password) is on screen. No pixels are sent for it."
              : "Content hidden — this page cannot be masked safely, so no pixels are sent."}
          </div>
        ) : null}
        {phase === "connecting" && suppressed === null ? (
          <div className="browser-live__overlay">Connecting…</div>
        ) : null}
      </div>

      <input
        ref={captureRef}
        className="browser-live__capture"
        type="text"
        aria-label="Keyboard capture — typing is sent to the remote browser"
        disabled={!isController}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
      />
      <p className="browser-live__hint">
        {isController
          ? "Click the view to capture the keyboard; typing goes to the remote page. Escape closes this dialog."
          : "Watch-only mode. Take Control to send pointer and keyboard input."}
      </p>
    </DialogShell>
  );
}
