/**
 * The shared sudo grant and request-field contracts (0.10.12 DRY-01 / DRY-15):
 * ONE owner for the signed grant schema — the full payload DTO, the grant
 * envelope DTO and the envelope parser/hardening helper — and for the sudo
 * command/args/cwd/timeout field rules. The Hub
 * (server/src/features/sudo/signing.ts, validation.ts), the executor
 * (clients/execd/src/verify.ts, server.ts, runner.ts) and the MCP client
 * (clients/basic/src/tools/sudo.ts) all read the rules here, so the three
 * reject the same malformed payloads, envelopes and field shapes instead of
 * maintaining independent copies.
 *
 * Runtime-pure (no node:/bun: imports): envelope decoding uses atob +
 * TextDecoder (the same technique as sudo.ts readGrantJti), never Buffer.
 * Signature verification stays with the node-capable callers, and
 * transport-specific envelope shapes, messages and error mapping stay at the
 * callers — this module owns the rules, not the error text.
 */

import {
  Custom,
  IsArrayOf,
  IsIn,
  IsInt,
  IsString,
  isAbsolutePath,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import {
  SUDO_GRANT_ALGS,
  SUDO_REQUEST_LIMITS,
  type SudoGrantAlg,
  type SudoGrantEnvelope,
} from "./sudo";
import { BASE64URL_RE, SHA256_HEX_RE } from "./wire-shapes";

// --- the signed grant payload (DRY-01) -------------------------------------------

/**
 * The jti alphabet: the jti is interpolated into the systemd scope unit name
 * (`muzzle-exec-<jti>` in execd runner.ts), so only the unit-safe alphabet
 * survives — a space, `/`, `.` or `@` would break the unit name or collide
 * with systemd's own naming. Rejected at the trust boundary, not discovered
 * at spawn time.
 */
export const GRANT_JTI_RE = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * The decoded grant claim as one DTO (AGENTS.md: grant payloads are validated
 * through `@muzzle/validator`, never handwritten checks). Lengths come from
 * the shared `SUDO_REQUEST_LIMITS`, so the executor and the Hub reject the
 * same shapes. There is no `profile` field to check: v2 dropped it from the
 * contract.
 */
export class SudoGrantPayloadDto extends Validator {
  @IsIn([1])
  v: 1;

  @MaxLength(64)
  @MinLength(1)
  @IsString()
  kid: string;

  @IsIn(SUDO_GRANT_ALGS)
  @IsString()
  alg: SudoGrantAlg;

  @Matches(GRANT_JTI_RE)
  @IsString()
  jti: string;

  @MaxLength(SUDO_REQUEST_LIMITS.maxRequestIdLength)
  @MinLength(1)
  @IsString()
  requestId: string;

  @MaxLength(128)
  @MinLength(1)
  @IsString()
  exclaveId: string;

  @MaxLength(SUDO_REQUEST_LIMITS.maxHostIdLength)
  @MinLength(1)
  @IsString()
  hostId: string;

  @Min(1)
  @IsInt()
  callerUid: number;

  @Custom(isAbsolutePath)
  @MaxLength(SUDO_REQUEST_LIMITS.maxExecPathLength)
  @MinLength(1)
  @IsString()
  execPath: string;

  @Matches(SHA256_HEX_RE)
  @IsString()
  binarySha256: string;

  @IsArrayOf("string", {
    maxSize: SUDO_REQUEST_LIMITS.maxArgs,
    itemMaxLength: SUDO_REQUEST_LIMITS.maxArgLength,
    itemNoNul: true,
  })
  argv: string[];

  @Custom(isAbsolutePath)
  @MaxLength(SUDO_REQUEST_LIMITS.maxCwdLength)
  @MinLength(1)
  @IsString()
  cwd: string;

  @Min(0)
  @IsInt()
  runAsUid: number;

  @Min(0)
  @IsInt()
  runAsGid: number;

  @Max(SUDO_REQUEST_LIMITS.maxTimeoutMs)
  @Min(SUDO_REQUEST_LIMITS.minTimeoutMs)
  @IsInt()
  timeoutMs: number;

  @Max(SUDO_REQUEST_LIMITS.maxOutputBytes)
  @Min(1024)
  @IsInt()
  maxOutputBytes: number;

  @Min(0)
  @IsInt()
  iat: number;

  @Min(0)
  @IsInt()
  exp: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

// --- the grant envelope (DRY-01) ----------------------------------------------------

/** The refusal message both envelope fields carry (pinned by the execd UDS contract). */
export const GRANT_ENVELOPE_CARRY_MESSAGE = "`grant` must carry payloadB64 and sigB64.";

/**
 * The grant envelope as a nested DTO; both fields carry the exact refusal
 * message the execd UDS contract pins. Nested validation rebuilds the
 * envelope from the two declared fields and rejects unknown keys
 * (SSOT P0 F02). The base64url alphabet and size cap are NOT DTO rules —
 * they are the hardening helper below, applied before any decode.
 */
export class SudoGrantEnvelopeDto extends Validator {
  @IsString({ message: GRANT_ENVELOPE_CARRY_MESSAGE })
  payloadB64: string;

  @IsString({ message: GRANT_ENVELOPE_CARRY_MESSAGE })
  sigB64: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * Envelope hardening before any decoding: both halves must be strict
 * base64url within the shared size cap. The strict alphabet check comes
 * first because base64url decoders drop outside characters silently, so an
 * un-checked half could decode to a different byte string than the signer
 * covered. The alphabet is ASCII, so the string length IS the byte length.
 */
export function isWellFormedGrantEnvelope(envelope: unknown): envelope is SudoGrantEnvelope {
  if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope)) return false;
  const { payloadB64, sigB64 } = envelope as Record<string, unknown>;
  return (
    typeof payloadB64 === "string" &&
    typeof sigB64 === "string" &&
    BASE64URL_RE.test(payloadB64) &&
    BASE64URL_RE.test(sigB64) &&
    payloadB64.length + sigB64.length <= SUDO_REQUEST_LIMITS.maxGrantEnvelopeBytes
  );
}

/**
 * Decodes the payload half (base64url JSON) or `null` when unreadable.
 * UTF-8-safe (TextDecoder over the atob bytes): a claim carrying non-ASCII
 * argv/cwd must decode to the same strings the signer serialized — a latin1
 * read would mojibake them while the signature still verified.
 */
export function decodeGrantPayload(payloadB64: string): unknown | null {
  try {
    const base64 = payloadB64.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

// --- the sudo request field rules (DRY-15) ------------------------------------------

/** Unicode control category: NUL/C0, DEL and C1 never ride an argv path. */
const CONTROL_CHAR_RE = /\p{Cc}/u;

/**
 * `command` is a bare binary name: no path separator, no NUL, and not the
 * relative-path dots — the path lives in `execPath` and the gate matches on
 * the name. This unifies the forms the surfaces used to enforce locally (the
 * executor already refused ".", ".." and NUL; the Hub's copy allowed them) in
 * the fail-closed direction.
 */
export function isBareCommandName(value: unknown): boolean {
  return (
    typeof value === "string" &&
    !value.includes("/") &&
    !value.includes("\0") &&
    value !== "." &&
    value !== ".."
  );
}

/** `execPath` adds the control-char ban on top of the absolute-path shape. */
export function isSudoExecPath(value: unknown): boolean {
  return isAbsolutePath(value) && !CONTROL_CHAR_RE.test(value);
}

/**
 * The shared argv limits every sudo surface enforces — item count, per-item
 * length and the NUL ban — derived from `SUDO_REQUEST_LIMITS`. Callers spread
 * these into their own `@IsArrayOf` options next to their own messages, so
 * the limits cannot drift while the error text stays at the boundary.
 */
export const SUDO_ARGS_LIMITS = {
  maxSize: SUDO_REQUEST_LIMITS.maxArgs,
  itemMaxLength: SUDO_REQUEST_LIMITS.maxArgLength,
  itemNoNul: true,
} as const;

/**
 * `timeoutMs` is clamped into range, never rejected (the Hub wire contract:
 * a present-but-huge value is capped, not refused). Callers that reject
 * out-of-range values instead keep their own Min/Max decorators over the same
 * `SUDO_REQUEST_LIMITS` bounds.
 */
export function clampSudoTimeoutMs(value: unknown): unknown {
  return typeof value === "number" && Number.isInteger(value)
    ? Math.min(Math.max(value, SUDO_REQUEST_LIMITS.minTimeoutMs), SUDO_REQUEST_LIMITS.maxTimeoutMs)
    : value;
}
