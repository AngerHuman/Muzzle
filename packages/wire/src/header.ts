import { WireError } from "./errors";
import { PROTOCOL_VERSION } from "./version";

/**
 * The v2 frame header (`docs/design/muzzle-tunnel.md`, "Wire-контракт v2"),
 * big-endian, exactly 10 bytes in every frame:
 *
 * ```
 * offset  size  field
 *  0       4     magic       4D 5A 32 00 ("MZ2\0")
 *  4       1     version     0x02
 *  5       1     type        registry
 *  6       4     bodyLen     0..512 KiB global cap, then per-type maxBody
 * 10       N     body        UTF-8 JSON
 * ```
 *
 * No `seq` and no `flags`: TCP+TLS already give ordering, integrity and
 * de-duplication, and the magic in every frame catches desync. There is no
 * `corr` either: correlation (opId/eventId) lives in the body, so header and
 * body can never disagree about it.
 */

export const HEADER_BYTES = 10;

/**
 * `4D 5A 32 00` = "MZ2\0". Present in every frame, not only the first.
 * Deliberately module-private: a shared mutable view would let one caller
 * rewrite the magic for everybody. Read it through `wireMagicBytes()`.
 */
const WIRE_MAGIC = new Uint8Array([0x4d, 0x5a, 0x32, 0x00]);

/** A copy of the frame magic, safe for tests and diagnostics to hold on to. */
export function wireMagicBytes(): Uint8Array {
  return WIRE_MAGIC.slice();
}

/** Global body cap: 512 KiB. Per-type `maxBody` is always tighter. */
export const WIRE_MAX_BODY = 524_288;

export interface FrameHeader {
  readonly version: number;
  readonly type: number;
  readonly bodyLen: number;
}

/** Header fields a caller supplies; `version` defaults to 2 and `bodyLen` is
 * derived from the encoded body by `encodeWireFrame`. */
export interface FrameHeaderInput {
  readonly version?: number;
  readonly type: number;
  readonly bodyLen: number;
}

function fail(message: string, details?: Record<string, unknown>): never {
  throw new WireError("bad_frame", message, false, details);
}

/**
 * Encodes exactly 10 bytes. Structural validation only (magic/version/type/
 * bodyLen); per-type limits and `bodyLen = 0` rules belong to the frame layer,
 * which knows the registry.
 */
export function encodeHeader(header: FrameHeaderInput): Uint8Array {
  const version = header.version ?? PROTOCOL_VERSION;
  if (version !== PROTOCOL_VERSION) {
    throw new WireError("bad_version", `cannot encode version ${String(version)}`, false, {
      version,
      supported: [PROTOCOL_VERSION],
    });
  }
  const type = header.type;
  if (!Number.isInteger(type) || type < 0 || type > 0xff) {
    fail(`type must be a u8, got ${String(type)}`, { type });
  }
  const bodyLen = header.bodyLen;
  if (!Number.isSafeInteger(bodyLen) || bodyLen < 0 || bodyLen > 0xffffffff) {
    fail(`bodyLen must be a u32, got ${String(bodyLen)}`, { bodyLen });
  }

  const out = new Uint8Array(HEADER_BYTES);
  out.set(WIRE_MAGIC, 0);
  const view = new DataView(out.buffer);
  view.setUint8(4, version);
  view.setUint8(5, type);
  view.setUint32(6, bodyLen, false);
  return out;
}

/**
 * Decodes the first 10 bytes of `bytes`. Validates magic and version;
 * `bodyLen` size limits need the registry and live in `WireFrameReader`.
 */
export function decodeHeader(bytes: Uint8Array): FrameHeader {
  if (bytes.length < HEADER_BYTES) {
    fail(`truncated header: ${bytes.length} of ${HEADER_BYTES} bytes`, {
      received: bytes.length,
    });
  }

  for (let i = 0; i < WIRE_MAGIC.length; i++) {
    if (bytes[i] !== WIRE_MAGIC[i]) {
      fail("bad magic", {
        received: Array.from(bytes.subarray(0, WIRE_MAGIC.length)),
      });
    }
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, HEADER_BYTES);
  const version = view.getUint8(4);
  if (version !== PROTOCOL_VERSION) {
    throw new WireError(
      "bad_version",
      `unsupported version ${version}, expected ${PROTOCOL_VERSION}`,
      false,
      { version, supported: [PROTOCOL_VERSION] },
    );
  }

  const type = view.getUint8(5);
  const bodyLen = view.getUint32(6, false);

  return { version, type, bodyLen };
}
