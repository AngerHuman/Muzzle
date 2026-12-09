import { WireError } from "./errors";

/**
 * The whole JSON layer: strict UTF-8 in, `JSON.parse` out, and back. No scanner
 * and no key/string/array/token caps — `bodyLen` is bounded before a body byte
 * is buffered, so anything that arrives is small enough to parse. Only what
 * `JSON.parse` cannot do survives: strict UTF-8, and a depth limit.
 */

/** Maximum container nesting depth of a decoded body. */
export const JSON_MAX_DEPTH = 32;

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

/** UTF-8 byte length of a string, without allocating the bytes twice. */
export function utf8ByteLength(text: string): number {
  return TEXT_ENCODER.encode(text).length;
}

function reasonOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Iterative, so a deeply nested body cannot drive a recursion the peer controls.
 * Each container level adds one; primitives cost nothing.
 */
function checkDepth(root: unknown): void {
  const stack: { value: unknown; depth: number }[] = [{ value: root, depth: 1 }];
  while (stack.length > 0) {
    const entry = stack.pop();
    if (entry === undefined) break;
    const { value, depth } = entry;
    if (typeof value !== "object" || value === null) continue;
    if (depth > JSON_MAX_DEPTH) {
      throw new WireError("bad_schema", `body nests deeper than ${JSON_MAX_DEPTH}`, false, {
        limit: JSON_MAX_DEPTH,
      });
    }
    for (const child of Object.values(value)) stack.push({ value: child, depth: depth + 1 });
  }
}

/**
 * `JSON.stringify` turns `NaN`/`Infinity` into `null`; the replacer throws
 * instead. `undefined` and unknown extra fields stay untouched.
 */
function rejectNonFinite(_key: string, value: unknown): unknown {
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new WireError("bad_schema", "non-finite numbers are not JSON", false, {
      value: String(value),
    });
  }
  return value;
}

/** Serializes a body. Nothing to preflight: encode is ours, not the peer's. */
export function encodeJsonBody(value: unknown): Uint8Array {
  let text: string | undefined;
  try {
    text = JSON.stringify(value, rejectNonFinite);
  } catch (error) {
    if (error instanceof WireError) throw error;
    throw new WireError("bad_schema", "value is not JSON-serializable", false, {
      reason: reasonOf(error),
    });
  }
  if (text === undefined) throw new WireError("bad_schema", "value is not JSON-serializable");
  return TEXT_ENCODER.encode(text);
}

/** Decodes UTF-8, parses JSON and bounds the nesting depth. */
export function decodeJsonBody(body: Uint8Array): unknown {
  let text: string;
  try {
    text = TEXT_DECODER.decode(body);
  } catch (error) {
    throw new WireError("bad_frame", "body is not valid UTF-8", false, { reason: reasonOf(error) });
  }

  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    throw new WireError("bad_frame", "body is not valid JSON", false, { reason: reasonOf(error) });
  }

  checkDepth(value);
  return value;
}
