import { isRecord } from "./validation";

type MuzzleSocket<T> = Bun.ServerWebSocket<T>;

/**
 * Sends a pre-serialized text frame; false means the frame did not go out whole.
 *
 * Bun reports the byte count it accepted (or `false` when the socket cannot take it)
 * and does not throw for either, so discarding the return value reports a dropped or
 * truncated frame as delivered.
 *
 * Bun reports `-1` when backpressure applied to the send buffer: the socket is
 * alive and slowly draining, not broken. That is NOT a failed send — treating it
 * as one evicts healthy slow admin channels in a storm (T20). The frame may be
 * buffered or dropped by Bun either way and the console re-reads state over
 * REST, so backpressure reads as accepted here.
 */
export function trySendText<T>(ws: MuzzleSocket<T>, text: string): boolean {
  try {
    const accepted = ws.send(text);
    if (typeof accepted === "number") {
      if (accepted === -1) return true;
      return accepted === Buffer.byteLength(text, "utf8");
    }
    return accepted === true;
  } catch {
    return false;
  }
}

/** Sends a JSON payload; returns false when the socket is already gone. */
export function trySendJson<T>(ws: MuzzleSocket<T>, payload: unknown): boolean {
  return trySendText(ws, JSON.stringify(payload));
}

export function closeSocket<T>(ws: MuzzleSocket<T>, code: number, reason: string): void {
  try {
    ws.close(code, reason);
  } catch {
    // Socket is already gone.
  }
}

/** Parses a JSON object WS message; anything else is ignored. */
export function parseWsPayload(message: string | Buffer): Record<string, unknown> | undefined {
  const text = typeof message === "string" ? message : message.toString("utf8");

  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }

  if (!isRecord(parsed)) return undefined;
  return parsed as Record<string, unknown>;
}
