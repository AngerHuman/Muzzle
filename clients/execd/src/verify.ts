import { verify as cryptoVerify } from "node:crypto";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import { EXECD_MAX_GRANT_ENVELOPE_BYTES } from "@muzzle/protocol/execd";
import {
  SUDO_GRANT_ALGS,
  SUDO_GRANT_DOMAIN_PREFIX,
  SUDO_REQUEST_LIMITS,
  type SudoGrantAlg,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import type { ExecdConfig, GrantKeySet } from "./config";
import type { LoadedPolicy, SudoProfile } from "./policy";
import { selectProfile } from "./policy";

/**
 * Grant verification: everything the executor does *before* it trusts a
 * single field of a `sudo.request` result. Order matters and mirrors
 * `server/src/features/sudo/signing.ts` byte for byte:
 *
 * 1. envelope hardening (strict base64url, 16 KiB) before decoding;
 * 2. signature over `domainPrefix || payloadB64` with the pinned `kid`;
 * 3. local claims (`v`, `hostId`, `callerUid`, `iat`/`exp`, TTL ceiling);
 * 4. the local policy ceiling (profile, argv, cwd, runAs, caps).
 *
 * Any failure is a typed refusal — never an exception — so the server can
 * answer a stable UDS error code; the message/details still distinguish the
 * failure modes (unknown kid vs algorithm drift vs bad signature) without
 * widening the code vocabulary.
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
  | { ok: true; payload: SudoGrantPayload; profile: SudoProfile }
  | { ok: false; code: ExecdErrorCode; message: string; details?: Record<string, unknown> };

export interface VerifyGrantInput {
  envelope: SudoGrantEnvelope;
  keys: GrantKeySet;
  config: Pick<
    ExecdConfig,
    "hostId" | "maxGrantTtlSec" | "clockSkewSec" | "maxTimeoutMs" | "maxOutputBytes"
  >;
  /** `SO_PEERCRED.uid` of the connection that sent the grant. */
  callerUid: number;
  policy: LoadedPolicy;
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

function isAbsolutePath(value: string): boolean {
  return value.startsWith("/") && !value.split("/").includes("..");
}

/**
 * Structural validation of the decoded claim. Lengths come from the shared
 * `SUDO_REQUEST_LIMITS`, so the executor and the Hub reject the same shapes.
 */
function isGrantPayload(value: unknown): value is SudoGrantPayload {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const p = value as Record<string, unknown>;
  const stringIn = (key: string, max: number, min = 1): boolean =>
    typeof p[key] === "string" &&
    (p[key] as string).length >= min &&
    (p[key] as string).length <= max;

  if (p.v !== 1) return false;
  if (!stringIn("kid", 64) || !(SUDO_GRANT_ALGS as readonly string[]).includes(p.alg as string)) {
    return false;
  }
  if (typeof p.jti !== "string" || !JTI_RE.test(p.jti)) return false;
  if (!stringIn("requestId", SUDO_REQUEST_LIMITS.maxRequestIdLength)) {
    return false;
  }
  if (!stringIn("exclaveId", 128) || !stringIn("hostId", SUDO_REQUEST_LIMITS.maxHostIdLength)) {
    return false;
  }
  if (typeof p.callerUid !== "number" || !Number.isSafeInteger(p.callerUid) || p.callerUid < 1) {
    return false;
  }
  if (p.profile !== null && !stringIn("profile", SUDO_REQUEST_LIMITS.maxProfileLength)) {
    return false;
  }
  if (!stringIn("execPath", SUDO_REQUEST_LIMITS.maxExecPathLength)) return false;
  if (!isAbsolutePath(p.execPath as string)) return false;
  if (typeof p.binarySha256 !== "string" || !SHA256_HEX_RE.test(p.binarySha256)) return false;
  if (!Array.isArray(p.argv) || p.argv.length > SUDO_REQUEST_LIMITS.maxArgs) return false;
  for (const arg of p.argv) {
    if (typeof arg !== "string" || arg.length > SUDO_REQUEST_LIMITS.maxArgLength) return false;
    if (arg.includes("\0")) return false;
  }
  if (!stringIn("cwd", SUDO_REQUEST_LIMITS.maxCwdLength)) return false;
  if (!isAbsolutePath(p.cwd as string)) return false;
  for (const key of ["runAsUid", "runAsGid"] as const) {
    if (typeof p[key] !== "number" || !Number.isSafeInteger(p[key]) || (p[key] as number) < 0) {
      return false;
    }
  }
  if (
    typeof p.timeoutMs !== "number" ||
    !Number.isSafeInteger(p.timeoutMs) ||
    p.timeoutMs < SUDO_REQUEST_LIMITS.minTimeoutMs ||
    p.timeoutMs > SUDO_REQUEST_LIMITS.maxTimeoutMs
  ) {
    return false;
  }
  if (
    typeof p.maxOutputBytes !== "number" ||
    !Number.isSafeInteger(p.maxOutputBytes) ||
    p.maxOutputBytes < 1024 ||
    p.maxOutputBytes > SUDO_REQUEST_LIMITS.maxOutputBytes
  ) {
    return false;
  }
  for (const key of ["iat", "exp"] as const) {
    if (typeof p[key] !== "number" || !Number.isSafeInteger(p[key]) || (p[key] as number) < 0) {
      return false;
    }
  }
  return true;
}

/**
 * Verifies one envelope end to end and applies the local policy ceiling.
 * The caller must still claim the `jti` atomically before spawning.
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

  // 3. Local claims.
  if (payload.hostId !== input.config.hostId) {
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

  const nowSec = Math.floor(input.nowMs / 1000);
  if (payload.iat > nowSec + input.config.clockSkewSec) {
    return refuse("grant_expired", "Grant is issued in the future.", { reason: "iat" });
  }
  if (nowSec >= payload.exp) {
    return refuse("grant_expired", "Grant has expired.", { reason: "exp" });
  }
  if (payload.exp <= payload.iat) {
    return refuse("grant_expired", "Grant expires before it was issued.", { reason: "ttl" });
  }
  if (payload.exp - payload.iat > input.config.maxGrantTtlSec) {
    return refuse("grant_expired", "Grant TTL exceeds the host ceiling.", { reason: "ttl" });
  }

  // 4. The local policy is the ceiling: it can only narrow the grant.
  if (input.policy.policyHash === null) {
    return refuse("policy_unavailable", "Host sudo policy is unavailable.");
  }
  if (!input.policy.allowedExclaves.includes(payload.exclaveId)) {
    return refuse("policy_denied", "Exclave is not allowed by the host policy.", {
      reason: "exclave",
      exclaveId: payload.exclaveId,
    });
  }

  const profile = selectProfile(input.policy, {
    execPath: payload.execPath,
    argv: payload.argv,
    cwd: payload.cwd,
    ...(payload.profile === null ? {} : { profile: payload.profile }),
  });
  if (profile === null) {
    return refuse("policy_denied", "Grant does not match any host policy profile.", {
      reason: "profile",
      profile: payload.profile,
      execPath: payload.execPath,
    });
  }
  if (payload.runAsUid !== profile.runAsUid || payload.runAsGid !== profile.runAsGid) {
    return refuse("policy_denied", "Grant identity differs from the policy profile.", {
      reason: "run_as",
    });
  }
  // Timeout and output caps are *clamped*, not rejected: the Hub always mints
  // its own defaults (60 s / 1 MiB), while a narrow host profile may allow
  // less. `runner.ts` applies `min(grant, profile, config)` at spawn time, so a
  // generous grant can only be narrowed by the local ceiling — rejecting here
  // would make every narrow profile unusable.

  return { ok: true, payload, profile };
}

/** Re-exported for tests that want the algorithm list next to the verifier. */
export type { SudoGrantAlg };
