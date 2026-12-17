import { verify as cryptoVerify } from "node:crypto";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import { EXECD_MAX_GRANT_ENVELOPE_BYTES } from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import {
  SUDO_GRANT_ALGS,
  SUDO_GRANT_DOMAIN_PREFIX,
  SUDO_REQUEST_LIMITS,
  type SudoGrantAlg,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import {
  Custom,
  compile,
  IsArrayOf,
  IsIn,
  IsInt,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  MinLength,
} from "@muzzle/validator";
import type { ExecdRuntimeConfig, GrantKeySet } from "./config";

/**
 * Grant verification: everything the executor does *before* it trusts a single
 * field of a `sudo.request` result. The v2 allow-all gate has no policy and no
 * profiles, so the list is short and every check is a binding, not a judgement:
 *
 * 1. envelope hardening (strict base64url, 16 KiB) before decoding;
 * 2. signature over `domainPrefix || payloadB64` with the pinned `kid`;
 * 3. `payload.hostId === host.hostId` — the grant is minted for this machine;
 * 4. `payload.callerUid === SO_PEERCRED.uid` — the grant names who it runs for;
 * 5. `host.allowedExclaves.includes(payload.exclaveId)` — this exclave is
 *    paired with this host (`host.json`, SIGHUP-reloadable);
 * 6. `iat`/`exp`/TTL against the compiled-in ceiling.
 *
 * What the command *is* is settled on the Hub, not here: the executor runs
 * whatever the signed claim says, inside the fixed-PATH/root-owned-binary
 * envelope `runner.ts` enforces. Any failure is a typed refusal — never an
 * exception — so the server can answer a stable UDS error code; the
 * message/details still distinguish the failure modes (unknown kid vs
 * algorithm drift vs bad signature) without widening the code vocabulary.
 */

/** Strict base64url alphabet; `Buffer.from(..., "base64url")` silently drops anything else. */
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * The jti is interpolated into the systemd scope unit name
 * (`muzzle-exec-<jti>` in `runner.ts`): only the unit-safe alphabet survives
 * — a space, `/`, `.` or `@` would break the unit name or collide with
 * systemd's own naming, so the shape is rejected here, at the trust boundary
 * (F10), rather than discovered by `systemd-run` at spawn time.
 */
const JTI_RE = /^[A-Za-z0-9_-]{1,128}$/;

export type VerifyGrantOutcome =
  | { ok: true; payload: SudoGrantPayload }
  | { ok: false; code: ExecdErrorCode; message: string; details?: Record<string, unknown> };

export interface VerifyGrantInput {
  envelope: SudoGrantEnvelope;
  keys: GrantKeySet;
  /** The host state `host.json` says this machine is (read through the getter). */
  host: HostState;
  /** The compiled-in TTL/skew ceilings. */
  limits: Pick<ExecdRuntimeConfig, "maxGrantTtlSec" | "clockSkewSec">;
  /** `SO_PEERCRED.uid` of the connection that sent the grant. */
  callerUid: number;
  nowMs: number;
}

function refuse(
  code: ExecdErrorCode,
  message: string,
  details?: Record<string, unknown>,
): VerifyGrantOutcome {
  return details === undefined
    ? { ok: false, code, message }
    : { ok: false, code, message, details };
}

/** An absolute path without a `..` segment — the shape `cwd` and `execPath` share. */
function isAbsolutePath(value: unknown): boolean {
  return typeof value === "string" && value.startsWith("/") && !value.split("/").includes("..");
}

/** `argv` entries are NUL-free; the array shape itself is `IsArrayOf`'s job. */
function noNulArgv(value: unknown): boolean {
  if (!Array.isArray(value)) return true;
  return value.every((entry) => typeof entry !== "string" || !entry.includes("\0"));
}

/**
 * The decoded grant claim as one DTO (AGENTS.md: grant payloads are validated
 * through `@muzzle/validator`, never handwritten checks). Lengths come from the
 * shared `SUDO_REQUEST_LIMITS`, so the executor and the Hub reject the same
 * shapes. There is no `profile` field to check: v2 dropped it from the contract.
 */
class SudoGrantPayloadDto {
  @IsIn([1])
  v: 1;

  @MaxLength(64)
  @MinLength(1)
  @IsString()
  kid: string;

  @IsIn(SUDO_GRANT_ALGS)
  @IsString()
  alg: SudoGrantAlg;

  @Matches(JTI_RE)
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

  @Custom(noNulArgv)
  @IsArrayOf("string", {
    maxSize: SUDO_REQUEST_LIMITS.maxArgs,
    itemMaxLength: SUDO_REQUEST_LIMITS.maxArgLength,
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

  static readonly validator = compile(SudoGrantPayloadDto, { abortEarly: true });
}

/**
 * Structural validation of the decoded claim. Lengths come from the shared
 * `SUDO_REQUEST_LIMITS`, so the executor and the Hub reject the same shapes.
 */
function isGrantPayload(value: unknown): value is SudoGrantPayload {
  return SudoGrantPayloadDto.validator.validate(value).ok;
}

/**
 * Verifies one envelope end to end. The caller must still claim the `jti`
 * atomically before spawning, and still re-check the binary: this function
 * proves *who may run what claim*, `runner.ts` proves the file is what the
 * claim pinned.
 */
export function verifyGrant(input: VerifyGrantInput): VerifyGrantOutcome {
  const { envelope } = input;
  const payloadB64 = envelope?.payloadB64;
  const sigB64 = envelope?.sigB64;

  // 1. Envelope hardening: decode only after the alphabet and size are known.
  if (
    typeof payloadB64 !== "string" ||
    typeof sigB64 !== "string" ||
    !BASE64URL_RE.test(payloadB64) ||
    !BASE64URL_RE.test(sigB64) ||
    Buffer.byteLength(payloadB64, "ascii") + Buffer.byteLength(sigB64, "ascii") >
      EXECD_MAX_GRANT_ENVELOPE_BYTES
  ) {
    return refuse("grant_invalid_signature", "Malformed grant envelope.");
  }

  let decoded: unknown;
  try {
    decoded = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
  } catch {
    return refuse("grant_invalid_signature", "Grant payload is not JSON.");
  }
  if (!isGrantPayload(decoded)) {
    return refuse("grant_invalid_signature", "Grant payload has an invalid shape.");
  }
  const payload: SudoGrantPayload = decoded;

  // 2. Signature over the envelope's payloadB64 verbatim — re-serialising the
  // claim could shift bytes and would prove nothing. The failure modes keep
  // one UDS code (`grant_invalid_signature`) but are distinguishable in the
  // message/details: an unpinned kid, an algorithm drift and a bad signature
  // are different operator actions (F47).
  const key = input.keys.byKid.get(payload.kid);
  if (key === undefined) {
    return refuse("grant_invalid_signature", "Grant kid is not pinned on this host.", {
      reason: "unknown_kid",
      kid: payload.kid,
    });
  }
  if (payload.alg !== key.alg) {
    return refuse("grant_invalid_signature", "Grant algorithm does not match the pinned kid.", {
      reason: "alg_mismatch",
      kid: payload.kid,
      alg: payload.alg,
    });
  }
  let signatureValid = false;
  try {
    signatureValid = cryptoVerify(
      null,
      Buffer.concat([
        Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
        Buffer.from(payloadB64, "ascii"),
      ]),
      key.key,
      Buffer.from(sigB64, "base64url"),
    );
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) {
    return refuse("grant_invalid_signature", "Grant signature does not verify.", {
      reason: "bad_signature",
      kid: payload.kid,
    });
  }

  // 3. Local bindings: this host, this caller, this exclave.
  if (payload.hostId !== input.host.hostId) {
    return refuse("grant_host_mismatch", "Grant is for another host.", {
      reason: "host",
      hostId: payload.hostId,
    });
  }
  if (payload.callerUid !== input.callerUid) {
    return refuse("peer_unauthorized", "Grant caller does not match the connected uid.", {
      reason: "caller_uid",
      callerUid: payload.callerUid,
    });
  }
  // `host.json` is the whole authorization for the exclave: no policy file, no
  // profiles. The list is read per call, so a SIGHUP that admits a new exclave
  // takes effect without a restart.
  if (!input.host.allowedExclaves.includes(payload.exclaveId)) {
    return refuse("peer_unauthorized", "Exclave is not allowed on this host.", {
      reason: "exclave",
      exclaveId: payload.exclaveId,
    });
  }

  // 4. Freshness: no grant from the future, no expired grant, no TTL the host
  // would never mint (the Hub mints `<= maxGrantTtlSec`; a longer claim means
  // the signer and this host disagree about the contract).
  const nowSec = Math.floor(input.nowMs / 1000);
  if (payload.iat > nowSec + input.limits.clockSkewSec) {
    return refuse("grant_expired", "Grant is issued in the future.", { reason: "iat" });
  }
  if (nowSec >= payload.exp) {
    return refuse("grant_expired", "Grant has expired.", { reason: "exp" });
  }
  if (payload.exp <= payload.iat) {
    return refuse("grant_expired", "Grant expires before it was issued.", { reason: "ttl" });
  }
  if (payload.exp - payload.iat > input.limits.maxGrantTtlSec) {
    return refuse("grant_expired", "Grant TTL exceeds the host ceiling.", { reason: "ttl" });
  }

  return { ok: true, payload };
}

/** Re-exported for tests that want the algorithm list next to the verifier. */
export type { SudoGrantAlg };
