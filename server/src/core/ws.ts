type MuzzleSocket<T> = Bun.ServerWebSocket<T>;

/** Sends a pre-serialized text frame; returns false when the socket is gone. */
export function trySendText<T>(ws: MuzzleSocket<T>, text: string): boolean {
  try {
    ws.send(text);
    return true;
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

  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
  return parsed as Record<string, unknown>;
}
