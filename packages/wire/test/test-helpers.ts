/**
 * Shared helpers for the wire test suites. Not part of the package's public
 * API: `index.ts` does not export this file.
 */

import {
  decodeFrame,
  getMessageEntry,
  MESSAGE_TYPE,
  type MessageEntry,
  WireError,
  type WireFrame,
  type WireMessage,
} from "../src/index";

/** Runs `fn` and returns the code of the `WireError` it threw; anything else propagates. */
export function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof WireError) return error.code;
    throw error;
  }
  throw new Error("expected a WireError");
}

/** The registry entry for an assigned type byte; throws for a reserved or unassigned id. */
export function entryOf(type: MESSAGE_TYPE): MessageEntry {
  const entry = getMessageEntry(type);
  if (entry === undefined) throw new Error(`no entry for ${MESSAGE_TYPE[type]}`);
  return entry;
}

/** Decodes the first frame a reader emitted; fails loudly when it emitted none. */
export function decodeFirst(frames: WireFrame[]): WireMessage {
  const frame = frames[0];
  if (frame === undefined) throw new Error("reader emitted no frame");
  return decodeFrame(frame);
}
