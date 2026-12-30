import { describe, expect, test } from "bun:test";
import { createHash, sign as cryptoSign, generateKeyPairSync, type KeyObject } from "node:crypto";
import type { SudoPublicKeyInfo } from "@muzzle/protocol/admin";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import fc from "fast-check";
import { MAX_GRANT_ENVELOPE_BYTES, verifyGrantSignature } from "./signing";
import { SudoError, type SudoRequestsCursor } from "./types";
import { encodeCursor, parseBeforeCursor } from "./validation";

/**
 * Property/fuzz coverage for the two sudo-gate boundary parsers:
 * `parseBeforeCursor` (the audit-history paging cursor) and
 * `verifyGrantSignature` (the grant-envelope verifier the executor mirrors).
 * Bounded `fc.assert` style mirrors `server/test/x509.test.ts`.
 *
 * The signing oracle below signs inside the test with real Ed25519 keys —
 * independent of `ensureSudoSigningKeys` — so a verifier that drifted from
 * the documented signing input (`SUDO_GRANT_DOMAIN_PREFIX || payloadB64`)
 * fails here. The deterministic ML-DSA coverage in `signing.test.ts` is
 * untouched.
 */

// ---------------------------------------------------------------------------
// parseBeforeCursor
// ---------------------------------------------------------------------------

const arbCanonicalDate = fc.date({ noInvalidDate: true }).map((d) => d.toISOString());
const arbCursorId = fc.string({ minLength: 1, maxLength: 64 });

function expectBeforeError(run: () => unknown): SudoError {
  let thrown: unknown;
  try {
    run();
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(SudoError);
  const error = thrown as SudoError;
  expect(error.code).toBe("bad_request");
  expect(error.details?.reason).toBe("before");
  return error;
}

const MONTH_NAMES = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
] as const;

/**
 * Loose date shapes `Date.parse` accepts but the canonical re-encode rejects:
 * non-zero-padded components, date-only, space separator, missing
 * milliseconds, a numeric offset and month names. These are the inputs the
 * canonical-ISO check exists for — without it they would parse as cursors.
 */
const arbLooseDate = fc
  .record({
    year: fc.integer({ min: 1970, max: 2099 }),
    month: fc.integer({ min: 1, max: 12 }),
    day: fc.integer({ min: 1, max: 28 }),
    hour: fc.integer({ min: 0, max: 23 }),
    minute: fc.integer({ min: 0, max: 59 }),
    second: fc.integer({ min: 0, max: 59 }),
  })
  .chain((p) => {
    const pad = (n: number) => String(n).padStart(2, "0");
    const dateOnly = `${p.year}-${pad(p.month)}-${pad(p.day)}`;
    const dateTime = `${dateOnly}T${pad(p.hour)}:${pad(p.minute)}:${pad(p.second)}`;
    return fc.constantFrom(
      `${p.year}-${p.month}-${p.day}`,
      dateOnly,
      `${dateOnly} ${pad(p.hour)}:${pad(p.minute)}:${pad(p.second)}`,
      `${dateTime}Z`,
      `${dateTime}.000+01:00`,
      `${MONTH_NAMES[p.month - 1]} ${p.day}, ${p.year}`,
    );
  });

const encodeJson = (json: string): string => Buffer.from(json, "utf8").toString("base64url");

describe("property: parseBeforeCursor", () => {
  test("canonical {createdAt, id} cursors round-trip through encodeCursor", () => {
    fc.assert(
      fc.property(fc.record({ createdAt: arbCanonicalDate, id: arbCursorId }), (cursor) => {
        expect(parseBeforeCursor(encodeCursor(cursor))).toEqual(cursor);
      }),
      { numRuns: 200 },
    );
  });

  test("an arbitrary string is a canonical cursor value or exactly one bad_request with reason before", () => {
    // Base64url of arbitrary bytes reaches the JSON stage instead of stopping
    // at the alphabet check every time.
    const arbBase64urlNoise = fc
      .uint8Array({ maxLength: 48 })
      .map((bytes) => Buffer.from(bytes).toString("base64url"));
    // Clean canonical cursors keep the accept path reachable; wire-level
    // corruption of a valid cursor (padding, injected noise, truncation,
    // extension, broken shapes) is pinned REJECTED by the dedicated test
    // below, so it does not belong to this either-verdict oracle.
    const arbCleanCursor = fc
      .record({ createdAt: arbCanonicalDate, id: arbCursorId })
      .map((cursor) => encodeCursor(cursor));

    let accepted = 0;
    let rejected = 0;
    fc.assert(
      fc.property(fc.oneof(fc.string(), arbBase64urlNoise, arbCleanCursor), (raw) => {
        let cursor: SudoRequestsCursor | undefined;
        let thrown: unknown;
        try {
          cursor = parseBeforeCursor(raw);
        } catch (error) {
          thrown = error;
        }
        if (thrown !== undefined) {
          rejected += 1;
          expect(thrown).toBeInstanceOf(SudoError);
          const error = thrown as SudoError;
          expect(error.code).toBe("bad_request");
          expect(error.details?.reason).toBe("before");
          return;
        }
        accepted += 1;
        if (cursor === undefined) throw new Error("parser returned undefined");
        // Whatever is accepted must be canonical in value: the ISO date
        // re-encodes to itself and the id is a non-empty string — a broken
        // cursor can never silently restart the pagination.
        expect(new Date(cursor.createdAt).toISOString()).toBe(cursor.createdAt);
        expect(typeof cursor.id).toBe("string");
        expect(cursor.id.length).toBeGreaterThan(0);
      }),
      { numRuns: 300 },
    );
    expect(rejected).toBeGreaterThan(0);
    expect(accepted).toBeGreaterThan(0);
  });

  test("padding and injected noise on a valid cursor are rejected with the single before error", () => {
    // Node's base64url decoder silently ignores `=` padding and non-alphabet
    // bytes; without the byte-exact canonical re-encode check in decodeCursor
    // these corrupted strings would decode to the valid cursor value and the
    // pagination would silently continue from a non-canonical string.
    fc.assert(
      fc.property(fc.record({ createdAt: arbCanonicalDate, id: arbCursorId }), (cursor) => {
        const clean = encodeCursor(cursor);
        const corrupted = [
          `${clean}=`,
          `${clean}==`,
          `${clean.slice(0, 4)}!${clean.slice(4)}`,
          `${clean.slice(0, 4)}+${clean.slice(4)}`,
          `${clean.slice(0, 4)}/${clean.slice(4)}`,
        ];
        for (const raw of corrupted) {
          expectBeforeError(() => parseBeforeCursor(raw));
        }
        // Generator honesty: the clean cursor itself still round-trips.
        expect(parseBeforeCursor(clean)).toEqual(cursor);
      }),
      { numRuns: 200 },
    );
  });

  test("a Date.parse-able but non-canonical createdAt is rejected with the single before error", () => {
    fc.assert(
      fc.property(arbLooseDate, arbCursorId, (looseDate, id) => {
        // Generator honesty: the loose date must be one Date.parse accepts
        // (otherwise the rejection would not exercise the re-encode check)
        // and must not already be canonical.
        expect(Number.isFinite(Date.parse(looseDate))).toBe(true);
        expect(new Date(looseDate).toISOString()).not.toBe(looseDate);
        const raw = encodeJson(JSON.stringify({ createdAt: looseDate, id }));
        expectBeforeError(() => parseBeforeCursor(raw));
      }),
      { numRuns: 200 },
    );
  });

  test("malformed cursor shapes are rejected with the single before error", () => {
    const arbMalformedJson = fc.oneof(
      fc.record({ createdAt: arbCanonicalDate }).map((o) => JSON.stringify(o)),
      fc.record({ id: arbCursorId }).map((o) => JSON.stringify(o)),
      fc.record({ createdAt: arbCanonicalDate, id: fc.constant("") }).map((o) => JSON.stringify(o)),
      fc.record({ createdAt: arbCanonicalDate, id: fc.integer() }).map((o) => JSON.stringify(o)),
      fc.record({ createdAt: fc.integer(), id: arbCursorId }).map((o) => JSON.stringify(o)),
      fc.constant("[1,2]"),
      fc.constant("42"),
      fc.constant('"sr_3"'),
      fc.constant("null"),
      fc.constant("{not json"),
    );
    fc.assert(
      fc.property(arbMalformedJson.map(encodeJson), (raw) => {
        expectBeforeError(() => parseBeforeCursor(raw));
      }),
      { numRuns: 200 },
    );
  });
});

// ---------------------------------------------------------------------------
// verifyGrantSignature
// ---------------------------------------------------------------------------

interface TestKey {
  info: SudoPublicKeyInfo;
  privateKey: KeyObject;
}

/** A real Ed25519 key pair with the kid/spkiSha256 derivation the Hub uses. */
function makeEd25519Key(): TestKey {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
  return {
    privateKey,
    info: {
      kid: spkiSha256.slice(0, 16),
      alg: "ed25519",
      pubPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      spkiSha256,
    },
  };
}

/**
 * The independent signing oracle: signs `prefix || payloadB64` inside the
 * test, mirroring the documented signing input rather than the server's
 * signer. `prefix` is parameterized so a signature over the bare payload
 * (no domain separation) can be proven unacceptable.
 */
function signEnvelope(
  payload: unknown,
  privateKey: KeyObject,
  prefix: string = SUDO_GRANT_DOMAIN_PREFIX,
): SudoGrantEnvelope {
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signature = cryptoSign(
    null,
    Buffer.concat([Buffer.from(prefix, "utf8"), Buffer.from(payloadB64, "ascii")]),
    privateKey,
  );
  return { payloadB64, sigB64: signature.toString("base64url") };
}

/**
 * A grant claim with every field the payload contract carries, fuzzed.
 *
 * 0.10.12 (DRY-01): the Hub's verifyGrantSignature now validates the full
 * shared @muzzle/protocol/sudo-dto payload schema (it previously checked only
 * `v`/kid/alg before casting), so the fuzzed claims must CONFORM to that
 * contract — the property under test here is signature/tamper evidence, not
 * shape leniency. Schema-invalid claims are covered deterministically below.
 */
const arbUnitSafeName = fc.stringMatching(/^[A-Za-z0-9_-]{1,32}$/);
const arbAbsolutePath = arbUnitSafeName.map((segment) => `/${segment}`);

function arbPayload(kid: string) {
  return fc.record({
    v: fc.constant(1),
    kid: fc.constant(kid),
    alg: fc.constant("ed25519"),
    jti: arbUnitSafeName,
    requestId: fc.string({ minLength: 1, maxLength: 32 }),
    exclaveId: fc.string({ minLength: 1, maxLength: 16 }),
    hostId: fc.string({ minLength: 8, maxLength: 16 }),
    callerUid: fc.integer({ min: 1, max: 65535 }),
    execPath: arbAbsolutePath,
    binarySha256: fc.stringMatching(/^[0-9a-f]{64}$/),
    argv: fc.array(fc.string({ maxLength: 8 }), { maxLength: 4 }),
    cwd: arbAbsolutePath,
    runAsUid: fc.integer({ min: 0, max: 65535 }),
    runAsGid: fc.integer({ min: 0, max: 65535 }),
    timeoutMs: fc.integer({ min: 1000, max: 600000 }),
    maxOutputBytes: fc.integer({ min: 1024, max: 1048576 }),
    iat: fc.integer({ min: 0, max: 2000000000 }),
    exp: fc.integer({ min: 0, max: 2000000000 }),
  });
}

interface MutationContext {
  key: TestKey;
  other: TestKey;
  payload: Record<string, unknown>;
  envelope: SudoGrantEnvelope;
}

interface Mutation {
  name: string;
  apply: (ctx: MutationContext) => { envelope: unknown; keys: SudoPublicKeyInfo[] };
}

/**
 * Every mutation must make the verifier answer `null` without throwing: a
 * substituted payload, signature, kid, alg, v, key set, base64url alphabet,
 * envelope size or domain prefix is never accepted.
 */
function mutations(): Mutation[] {
  return [
    {
      name: "payload field changed, signature kept",
      apply: ({ payload, envelope, key }) => ({
        envelope: {
          ...envelope,
          payloadB64: Buffer.from(JSON.stringify({ ...payload, tampered: true }), "utf8").toString(
            "base64url",
          ),
        },
        keys: [key.info],
      }),
    },
    {
      name: "signature byte flipped",
      apply: ({ envelope, key }) => {
        const sig = Buffer.from(envelope.sigB64, "base64url");
        sig[0] = (sig[0] ?? 0) ^ 0xff;
        return { envelope: { ...envelope, sigB64: sig.toString("base64url") }, keys: [key.info] };
      },
    },
    {
      name: "kid substituted, validly signed by the same key",
      apply: ({ payload, key, other }) => ({
        envelope: signEnvelope({ ...payload, kid: other.info.kid }, key.privateKey),
        keys: [key.info],
      }),
    },
    {
      name: "alg mismatched, validly signed",
      apply: ({ payload, key }) => ({
        envelope: signEnvelope({ ...payload, alg: "ml-dsa-65" }, key.privateKey),
        keys: [key.info],
      }),
    },
    {
      name: "v !== 1, validly signed",
      apply: ({ payload, key }) => ({
        envelope: signEnvelope({ ...payload, v: 2 }, key.privateKey),
        keys: [key.info],
      }),
    },
    {
      name: "genuine envelope against a different key set",
      apply: ({ envelope, other }) => ({ envelope, keys: [other.info] }),
    },
    {
      name: "genuine envelope against an empty key set",
      apply: ({ envelope }) => ({ envelope, keys: [] }),
    },
    {
      name: "standard-base64 char in payloadB64",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, payloadB64: `ab+${envelope.payloadB64}` },
        keys: [key.info],
      }),
    },
    {
      name: "padding appended to sigB64",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, sigB64: `${envelope.sigB64}=` },
        keys: [key.info],
      }),
    },
    {
      name: "oversize payloadB64",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, payloadB64: "A".repeat(MAX_GRANT_ENVELOPE_BYTES) },
        keys: [key.info],
      }),
    },
    {
      name: "oversize sigB64",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, sigB64: "A".repeat(MAX_GRANT_ENVELOPE_BYTES) },
        keys: [key.info],
      }),
    },
    {
      name: "payloadB64 not JSON",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, payloadB64: encodeJson("not json") },
        keys: [key.info],
      }),
    },
    {
      name: "payloadB64 JSON that is not an object",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, payloadB64: encodeJson("42") },
        keys: [key.info],
      }),
    },
    {
      name: "payloadB64 wrong type",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, payloadB64: 42 },
        keys: [key.info],
      }),
    },
    {
      name: "sigB64 wrong type",
      apply: ({ envelope, key }) => ({
        envelope: { ...envelope, sigB64: null },
        keys: [key.info],
      }),
    },
    {
      name: "envelope itself null",
      apply: ({ key }) => ({ envelope: null, keys: [key.info] }),
    },
    {
      name: "signature over the bare payload (no domain prefix)",
      apply: ({ payload, key }) => ({
        envelope: signEnvelope(payload, key.privateKey, ""),
        keys: [key.info],
      }),
    },
    {
      name: "signature over a foreign domain prefix",
      apply: ({ payload, key }) => ({
        envelope: signEnvelope(payload, key.privateKey, "muzzle-other-v1\0"),
        keys: [key.info],
      }),
    },
  ];
}

describe("property: verifyGrantSignature", () => {
  test("a genuinely signed envelope returns the exact payload, with any key-list shape", () => {
    const key = makeEd25519Key();
    const other = makeEd25519Key();
    fc.assert(
      fc.property(
        arbPayload(key.info.kid),
        fc.boolean(),
        fc.boolean(),
        (payload, withOther, swapped) => {
          // The wire form is the JSON-canonical claim; the signature covers its
          // payloadB64 verbatim.
          const wire = JSON.parse(JSON.stringify(payload)) as SudoGrantPayload;
          const envelope = signEnvelope(wire, key.privateKey);
          const keys = withOther
            ? swapped
              ? [other.info, key.info]
              : [key.info, other.info]
            : [key.info];
          expect(verifyGrantSignature(envelope, keys)).toEqual(wire);
        },
      ),
      { numRuns: 100 },
    );
  });

  test("every mutation of a genuine envelope answers null, never throws, never accepts", () => {
    const key = makeEd25519Key();
    const other = makeEd25519Key();
    const all = mutations();
    // Deterministic floor: every mutation is exercised at least once per run,
    // so removing any single verifier check fails here regardless of seed.
    const checkMutation = (mutation: Mutation, payload: Record<string, unknown>): void => {
      const envelope = signEnvelope(payload, key.privateKey);
      const { envelope: mutated, keys } = mutation.apply({ key, other, payload, envelope });
      let result: unknown;
      let thrown: unknown;
      try {
        result = verifyGrantSignature(mutated as SudoGrantEnvelope, keys);
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeUndefined();
      expect(result).toBeNull();
    };

    const samplePayload = JSON.parse(
      JSON.stringify(fc.sample(arbPayload(key.info.kid), 1)[0]),
    ) as Record<string, unknown>;
    for (const mutation of all) checkMutation(mutation, samplePayload);

    fc.assert(
      fc.property(
        arbPayload(key.info.kid),
        fc.integer({ min: 0, max: all.length - 1 }),
        (payload, index) => {
          const wire = JSON.parse(JSON.stringify(payload)) as Record<string, unknown>;
          const mutation = all[index];
          if (mutation === undefined) throw new Error("mutation index out of range");
          checkMutation(mutation, wire);
        },
      ),
      { numRuns: 150 },
    );
  });

  test("validly signed claims that violate the shared payload schema are refused (DRY-01)", () => {
    // 0.10.12: the Hub validates the full shared payload DTO, not just
    // v/kid/alg — so a claim the executor would refuse is refused here too,
    // even when the signature itself is genuine.
    const key = makeEd25519Key();
    const base = JSON.parse(JSON.stringify(fc.sample(arbPayload(key.info.kid), 1)[0])) as Record<
      string,
      unknown
    >;
    const invalidClaims: Array<[string, Record<string, unknown>]> = [
      ["relative execPath", { ...base, execPath: "usr/bin/git" }],
      ["execPath with a .. segment", { ...base, execPath: "/usr/../bin/git" }],
      ["NUL in argv", { ...base, argv: ["a\0b"] }],
      ["jti outside the unit-safe alphabet", { ...base, jti: "bad jti" }],
      ["timeoutMs below the floor", { ...base, timeoutMs: 1 }],
      ["timeoutMs above the ceiling", { ...base, timeoutMs: 600_001 }],
      ["callerUid below 1", { ...base, callerUid: 0 }],
      ["unknown claim key", { ...base, profile: "root" }],
      [
        "missing claim field",
        Object.fromEntries(Object.entries(base).filter(([name]) => name !== "cwd")),
      ],
    ];
    for (const [label, claim] of invalidClaims) {
      const envelope = signEnvelope(claim, key.privateKey);
      expect(verifyGrantSignature(envelope, [key.info]), label).toBeNull();
    }
  });
});
