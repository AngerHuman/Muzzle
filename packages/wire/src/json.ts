import { WireError } from "./errors";

/**
 * JSON preflight for message bodies.
 *
 * The scanner is deliberately not a JSON parser: it validates UTF-8 and the
 * resource limits the parser must never see violated, then `JSON.parse` does
 * the syntax work. It is linear, allocation-light and immune to braces,
 * commas or escapes inside strings.
 */

export const JSON_MAX_DEPTH = 12;
export const JSON_MAX_KEYS_PER_OBJECT = 64;
export const JSON_MAX_KEY_BYTES = 256;
export const JSON_MAX_STRING_BYTES = 65_536;
export const JSON_MAX_ARRAY_LENGTH = 16_384;
export const JSON_MAX_TOTAL_TOKENS = 32_768;

const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const OBJECT_OPEN = 0x7b;
const OBJECT_CLOSE = 0x7d;
const ARRAY_OPEN = 0x5b;
const ARRAY_CLOSE = 0x5d;
const COMMA = 0x2c;
const COLON = 0x3a;

function badFrame(message: string, details?: Record<string, unknown>): never {
  throw new WireError("bad_frame", message, false, details);
}

function badSchema(message: string, details?: Record<string, unknown>): never {
  throw new WireError("bad_schema", message, false, details);
}

function isContinuation(byte: number | undefined): boolean {
  return byte !== undefined && byte >= 0x80 && byte <= 0xbf;
}

function isHexDigit(byte: number | undefined): byte is number {
  return (
    byte !== undefined &&
    ((byte >= 0x30 && byte <= 0x39) ||
      (byte >= 0x41 && byte <= 0x46) ||
      (byte >= 0x61 && byte <= 0x66))
  );
}

/** Value of one hex digit; the caller has already validated it. */
function hexValue(byte: number): number {
  if (byte <= 0x39) return byte - 0x30;
  if (byte <= 0x46) return byte - 0x41 + 10;
  return byte - 0x61 + 10;
}

/** Reads the four hex digits of a `\uXXXX` escape, starting right after the `u`. */
function readHex4(bytes: Uint8Array, index: number): number {
  let value = 0;
  for (let offset = 0; offset < 4; offset++) {
    const byte = bytes[index + offset];
    if (!isHexDigit(byte)) badFrame("invalid \\u escape", { offset: index + offset });
    value = value * 16 + hexValue(byte);
  }
  return value;
}

/**
 * Returns the length of a valid UTF-8 sequence starting at `index`, or throws
 * `bad_frame`. Rejects overlongs, surrogates and code points above U+10FFFF.
 */
export function utf8SequenceLength(bytes: Uint8Array, index: number): number {
  const b0 = bytes[index];
  if (b0 === undefined) badFrame("truncated UTF-8 sequence", { index });
  if (b0 <= 0x7f) return 1;

  if (b0 >= 0xc2 && b0 <= 0xdf) {
    if (!isContinuation(bytes[index + 1])) badFrame("invalid UTF-8 continuation", { index });
    return 2;
  }

  if (b0 === 0xe0) {
    const b1 = bytes[index + 1];
    if (b1 === undefined || b1 < 0xa0 || b1 > 0xbf) badFrame("overlong UTF-8", { index });
    if (!isContinuation(bytes[index + 2])) badFrame("invalid UTF-8 continuation", { index });
    return 3;
  }
  if (b0 >= 0xe1 && b0 <= 0xec) {
    if (!isContinuation(bytes[index + 1]) || !isContinuation(bytes[index + 2])) {
      badFrame("invalid UTF-8 continuation", { index });
    }
    return 3;
  }
  if (b0 === 0xed) {
    const b1 = bytes[index + 1];
    if (b1 === undefined || b1 < 0x80 || b1 > 0x9f) badFrame("UTF-8 surrogate", { index });
    if (!isContinuation(bytes[index + 2])) badFrame("invalid UTF-8 continuation", { index });
    return 3;
  }
  if (b0 >= 0xee && b0 <= 0xef) {
    if (!isContinuation(bytes[index + 1]) || !isContinuation(bytes[index + 2])) {
      badFrame("invalid UTF-8 continuation", { index });
    }
    return 3;
  }

  if (b0 === 0xf0) {
    const b1 = bytes[index + 1];
    if (b1 === undefined || b1 < 0x90 || b1 > 0xbf) badFrame("overlong UTF-8", { index });
    if (!isContinuation(bytes[index + 2]) || !isContinuation(bytes[index + 3])) {
      badFrame("invalid UTF-8 continuation", { index });
    }
    return 4;
  }
  if (b0 >= 0xf1 && b0 <= 0xf3) {
    if (
      !isContinuation(bytes[index + 1]) ||
      !isContinuation(bytes[index + 2]) ||
      !isContinuation(bytes[index + 3])
    ) {
      badFrame("invalid UTF-8 continuation", { index });
    }
    return 4;
  }
  if (b0 === 0xf4) {
    const b1 = bytes[index + 1];
    if (b1 === undefined || b1 < 0x80 || b1 > 0x8f) badFrame("UTF-8 out of range", { index });
    if (!isContinuation(bytes[index + 2]) || !isContinuation(bytes[index + 3])) {
      badFrame("invalid UTF-8 continuation", { index });
    }
    return 4;
  }

  badFrame(`invalid UTF-8 lead byte 0x${b0.toString(16)}`, { index });
}

function isValidEscape(byte: number | undefined): boolean {
  return (
    byte === 0x22 || // "
    byte === 0x5c || // \
    byte === 0x2f || // /
    byte === 0x62 || // b
    byte === 0x66 || // f
    byte === 0x6e || // n
    byte === 0x72 || // r
    byte === 0x74 // t
  );
}

interface ScannedString {
  /** Index just past the closing quote. */
  readonly end: number;
  /** Raw byte length of the encoded content, escapes counted at wire size. */
  readonly bytes: number;
}

/**
 * Scans one string starting at its opening quote. Enforces the per-string byte
 * cap on the raw encoded content, and rejects escapes that spell half of a
 * surrogate pair: `\uD83D\uDE00` is a valid pair, a lone `\uD800` or `\uDE00`
 * is `bad_frame`.
 */
function scanString(bytes: Uint8Array, start: number): ScannedString {
  let length = 0;
  let i = start + 1;

  while (i < bytes.length) {
    const byte = bytes[i];
    if (byte === undefined) break;

    if (byte === QUOTE) return { end: i + 1, bytes: length };

    if (byte === BACKSLASH) {
      const escaped = bytes[i + 1];
      if (escaped === undefined) badFrame("truncated string escape");

      if (escaped === 0x75) {
        // \uXXXX; a surrogate code point must arrive as an escaped pair.
        const unit = readHex4(bytes, i + 2);

        if (unit >= 0xdc00 && unit <= 0xdfff) {
          badFrame("unpaired low surrogate escape", { offset: i });
        }

        if (unit >= 0xd800 && unit <= 0xdbff) {
          if (bytes[i + 6] !== BACKSLASH || bytes[i + 7] !== 0x75) {
            badFrame("unpaired high surrogate escape", { offset: i });
          }
          const low = readHex4(bytes, i + 8);
          if (low < 0xdc00 || low > 0xdfff) {
            badFrame("unpaired high surrogate escape", { offset: i });
          }
          length += 12;
          i += 12;
        } else {
          length += 6;
          i += 6;
        }
      } else if (isValidEscape(escaped)) {
        length += 2;
        i += 2;
      } else {
        badFrame(`invalid string escape 0x${escaped.toString(16)}`, { offset: i });
      }

      if (length > JSON_MAX_STRING_BYTES) {
        badSchema("JSON string exceeds the byte limit", {
          limit: JSON_MAX_STRING_BYTES,
        });
      }
      continue;
    }

    if (byte < 0x20) badFrame("unescaped control character in string", { offset: i });

    if (byte < 0x80) {
      length += 1;
      i += 1;
    } else {
      const sequence = utf8SequenceLength(bytes, i);
      length += sequence;
      i += sequence;
    }

    if (length > JSON_MAX_STRING_BYTES) {
      badSchema("JSON string exceeds the byte limit", {
        limit: JSON_MAX_STRING_BYTES,
      });
    }
  }

  badFrame("unterminated JSON string", { offset: start });
}

function isPrimitiveStart(byte: number): boolean {
  // number, true, false, null — anything but structural/whitespace/colon
  return (
    byte !== 0x20 &&
    byte !== 0x09 &&
    byte !== 0x0a &&
    byte !== 0x0d &&
    byte !== COLON &&
    byte !== COMMA &&
    byte !== OBJECT_OPEN &&
    byte !== OBJECT_CLOSE &&
    byte !== ARRAY_OPEN &&
    byte !== ARRAY_CLOSE
  );
}

interface Container {
  kind: "object" | "array";
  keys: number;
  elements: number;
  expectKey: boolean;
}

/**
 * Validates body limits and UTF-8 before `JSON.parse` is ever called.
 *
 * Throws `bad_frame` for malformed UTF-8/escapes/control characters and
 * `bad_schema` for depth, token, key, string and array-length violations.
 * Tokens are objects, arrays, keys and values; keys are additionally checked
 * against the per-key byte cap, separately from value strings.
 */
export function preflightJson(bytes: Uint8Array): void {
  const stack: Container[] = [];
  let tokens = 0;
  let i = 0;

  const countToken = (): void => {
    tokens += 1;
    if (tokens > JSON_MAX_TOTAL_TOKENS) {
      badSchema("JSON exceeds the total token limit", {
        limit: JSON_MAX_TOTAL_TOKENS,
      });
    }
  };

  const countArrayElement = (): void => {
    const top = stack[stack.length - 1];
    if (top !== undefined && top.kind === "array") {
      top.elements += 1;
      if (top.elements > JSON_MAX_ARRAY_LENGTH) {
        badSchema("JSON array exceeds the length limit", {
          limit: JSON_MAX_ARRAY_LENGTH,
        });
      }
    }
  };

  while (i < bytes.length) {
    const byte = bytes[i];
    if (byte === undefined) break;

    if (byte === QUOTE) {
      const scanned = scanString(bytes, i);
      const top = stack[stack.length - 1];
      if (top !== undefined && top.kind === "object" && top.expectKey) {
        // A key: counted as a token and as a key, with its own byte cap.
        countToken();
        top.keys += 1;
        if (top.keys > JSON_MAX_KEYS_PER_OBJECT) {
          badSchema("JSON object exceeds the key limit", {
            limit: JSON_MAX_KEYS_PER_OBJECT,
          });
        }
        if (scanned.bytes > JSON_MAX_KEY_BYTES) {
          badSchema("JSON key exceeds the byte limit", {
            limit: JSON_MAX_KEY_BYTES,
            bytes: scanned.bytes,
          });
        }
        top.expectKey = false;
      } else {
        countToken();
        countArrayElement();
      }
      i = scanned.end;
      continue;
    }

    if (byte < 0x80) {
      switch (byte) {
        case OBJECT_OPEN: {
          if (stack.length + 1 > JSON_MAX_DEPTH) {
            badSchema("JSON exceeds the depth limit", {
              limit: JSON_MAX_DEPTH,
            });
          }
          countToken();
          countArrayElement();
          stack.push({ kind: "object", keys: 0, elements: 0, expectKey: true });
          break;
        }
        case ARRAY_OPEN: {
          if (stack.length + 1 > JSON_MAX_DEPTH) {
            badSchema("JSON exceeds the depth limit", {
              limit: JSON_MAX_DEPTH,
            });
          }
          countToken();
          countArrayElement();
          stack.push({ kind: "array", keys: 0, elements: 0, expectKey: false });
          break;
        }
        case OBJECT_CLOSE:
        case ARRAY_CLOSE:
          stack.pop();
          break;
        case COMMA: {
          const top = stack[stack.length - 1];
          if (top !== undefined && top.kind === "object") top.expectKey = true;
          break;
        }
        default: {
          if (isPrimitiveStart(byte)) {
            // A number/true/false/null literal: one token, then skip to its end.
            countToken();
            countArrayElement();
            i += 1;
            while (i < bytes.length) {
              const next = bytes[i];
              if (next === undefined) break;
              // Non-ASCII bytes fall back to the outer loop's UTF-8 validation.
              if (next >= 0x80 || !isPrimitiveStart(next)) break;
              i += 1;
            }
            continue;
          }
          // Whitespace and colon need no state.
          break;
        }
      }
      i += 1;
      continue;
    }

    i += utf8SequenceLength(bytes, i);
  }
}

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

/** UTF-8 byte length of a string, without allocating the bytes twice. */
export function utf8ByteLength(text: string): number {
  return TEXT_ENCODER.encode(text).length;
}

/**
 * `JSON.stringify` silently turns `NaN`/`Infinity` into `null`, which would
 * let a broken value pass as valid JSON. A replacer runs on every value
 * (nested ones included) and throws instead. `undefined` and unknown extra
 * fields are untouched: forward compatibility depends on them surviving.
 */
function rejectNonFinite(_key: string, value: unknown): unknown {
  if (typeof value === "number" && !Number.isFinite(value)) {
    throw new WireError("bad_schema", "non-finite numbers are not JSON", false, {
      value: String(value),
    });
  }
  return value;
}

/** Serializes and preflights a message body. */
export function encodeJsonBody(value: unknown): Uint8Array {
  let text: string | undefined;
  try {
    text = JSON.stringify(value, rejectNonFinite);
  } catch (error) {
    if (error instanceof WireError) throw error;
    throw new WireError("bad_schema", "value is not JSON-serializable", false, {
      reason: error instanceof Error ? error.message : String(error),
    });
  }
  if (text === undefined) {
    throw new WireError("bad_schema", "value is not JSON-serializable");
  }

  const bytes = TEXT_ENCODER.encode(text);
  preflightJson(bytes);
  return bytes;
}

/** Preflights, decodes UTF-8 and parses a message body. */
export function decodeJsonBody(bytes: Uint8Array): unknown {
  preflightJson(bytes);

  let text: string;
  try {
    text = TEXT_DECODER.decode(bytes);
  } catch (error) {
    throw new WireError("bad_frame", "body is not valid UTF-8", false, {
      reason: error instanceof Error ? error.message : String(error),
    });
  }

  try {
    return JSON.parse(text);
  } catch (error) {
    throw new WireError("bad_frame", "body is not valid JSON", false, {
      reason: error instanceof Error ? error.message : String(error),
    });
  }
}
