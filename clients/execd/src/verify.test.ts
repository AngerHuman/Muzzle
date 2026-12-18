import { describe, expect, test } from "bun:test";
import {
  createHash,
  createPublicKey,
  sign as cryptoSign,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import type { HostState } from "@muzzle/protocol/host-state";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { ensureSudoSigningKeys } from "../../../server/src/features/sudo/signing";
import type { GrantKeySet } from "./config";
import { verifyGrant } from "./verify";

/**
 * The executor side of the grant contract. Mirrors
 * `server/src/features/sudo/signing.test.ts`: the signer here reimplements
 * only the two lines the server signs, so a drift in the domain prefix or the
 * base64url handling fails this suite, not a pilot host.
 */

const NOW_SEC = 1_765_000_000;
const NOW_MS = NOW_SEC * 1000;

interface TestKeys {
  keys: GrantKeySet;
  kid: string;
  privateKey: KeyObject;
}

function makeKeys(): TestKeys {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
  const kid = spkiSha256.slice(0, 16);
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const entry = { kid, alg: "ed25519" as const, pubPem, spkiSha256, key: publicKey };
  return { keys: { keys: [entry] }, kid, privateKey };
}

/**
 * The host state the executor would have loaded: the grant fixtures all ride
 * `ex_test`, and an empty `allowedExclaves` is an explicit deny-all.
 */
function hostState(overrides: Partial<HostState> = {}): HostState {
  return {
    v: 1,
    hostId: "host_test",
    allowedUids: [1000],
    allowedExclaves: ["ex_test"],
    ...overrides,
  };
}

function payload(overrides: Partial<SudoGrantPayload> = {}): SudoGrantPayload {
  return {
    v: 1,
    kid: "",
    alg: "ed25519",
    jti: "0194f0c0-1111-7222-8333-444455556666",
    requestId: "sr_test",
    exclaveId: "ex_test",
    hostId: "host_test",
    callerUid: 1000,
    execPath: "/usr/bin/git",
    binarySha256: "ab".repeat(32),
    argv: ["status"],
    cwd: "/repo",
    runAsUid: 0,
    runAsGid: 0,
    timeoutMs: 30_000,
    maxOutputBytes: 262_144,
    iat: NOW_SEC - 1,
    exp: NOW_SEC + 30,
    ...overrides,
  };
}

function sign(claim: SudoGrantPayload, privateKey: TestKeys["privateKey"]): SudoGrantEnvelope {
  const payloadB64 = Buffer.from(JSON.stringify(claim), "utf8").toString("base64url");
  const signature = cryptoSign(
    null,
    Buffer.concat([
      Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
      Buffer.from(payloadB64, "ascii"),
    ]),
    privateKey,
  );
  return { payloadB64, sigB64: signature.toString("base64url") };
}

function input(
  keys: TestKeys,
  envelope: SudoGrantEnvelope,
  overrides: Record<string, unknown> = {},
) {
  return {
    envelope,
    keys: keys.keys,
    host: hostState(),
    limits: { maxGrantTtlSec: 60, clockSkewSec: 5 },
    callerUid: 1000,
    nowMs: NOW_MS,
    ...overrides,
  };
}

describe("verifyGrant", () => {
  test("accepts a valid Ed25519 grant and returns the verified claim", () => {
    const keys = makeKeys();
    const claim = payload({ kid: keys.kid });
    const outcome = verifyGrant(input(keys, sign(claim, keys.privateKey)));
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) throw new Error("expected a verified grant");
    // The complete claim comes back verbatim — the executor trusts exactly
    // what the Hub signed, field for field.
    expect(outcome.payload).toEqual(claim);
    // No profile rides the outcome any more: the claim is the whole answer.
    expect("profile" in outcome).toBe(false);
  });

  test("observes the exact signing input the Hub produces", () => {
    const keys = makeKeys();
    // Signing input is `domainPrefix || payloadB64` verbatim. Here the
    // envelope carries pretty-printed JSON while the signature covers the
    // compact bytes: same JSON value, different bytes, must not verify.
    const claim = payload({ kid: keys.kid });
    const canonical = sign(claim, keys.privateKey);
    const prettyPayloadB64 = Buffer.from(JSON.stringify(claim, null, 2)).toString("base64url");
    const outcome = verifyGrant(
      input(keys, { payloadB64: prettyPayloadB64, sigB64: canonical.sigB64 }),
    );
    expect(outcome.ok).toBe(false);
    if (outcome.ok) throw new Error("expected refusal");
    expect(outcome.code).toBe("grant_invalid_signature");
  });

  test("rejects tampered payloadB64", () => {
    const keys = makeKeys();
    const good = sign(payload({ kid: keys.kid }), keys.privateKey);
    const decoded = JSON.parse(Buffer.from(good.payloadB64, "base64url").toString("utf8"));
    decoded.argv = ["push"];
    const envelope = {
      payloadB64: Buffer.from(JSON.stringify(decoded)).toString("base64url"),
      sigB64: good.sigB64,
    };
    const outcome = verifyGrant(input(keys, envelope));
    expect(outcome.ok).toBe(false);
    if (outcome.ok) throw new Error("expected refusal");
    expect(outcome.code).toBe("grant_invalid_signature");
    // A bad signature is distinguishable from an unknown kid (F47): same
    // UDS code, different reason in the details.
    expect(outcome.details).toEqual({ reason: "bad_signature", kid: keys.kid });
  });

  test("rejects an unknown kid and an alg mismatch, distinguishable in details (F47)", () => {
    const keys = makeKeys();
    const unknownKid = verifyGrant(
      input(keys, sign(payload({ kid: "0".repeat(16) }), keys.privateKey)),
    );
    expect(unknownKid.ok).toBe(false);
    if (unknownKid.ok) throw new Error("expected refusal");
    expect(unknownKid.code).toBe("grant_invalid_signature");
    expect(unknownKid.message).toBe("Grant kid is not pinned on this host.");
    expect(unknownKid.details).toEqual({ reason: "unknown_kid", kid: "0".repeat(16) });

    const algMismatch = verifyGrant(
      input(keys, sign(payload({ kid: keys.kid, alg: "ml-dsa-65" }), keys.privateKey)),
    );
    expect(algMismatch.ok).toBe(false);
    if (algMismatch.ok) throw new Error("expected refusal");
    expect(algMismatch.code).toBe("grant_invalid_signature");
    expect(algMismatch.message).toBe("Grant algorithm does not match the pinned kid.");
    expect(algMismatch.details).toEqual({
      reason: "alg_mismatch",
      kid: keys.kid,
      alg: "ml-dsa-65",
    });
  });

  test("hardens the envelope before decoding, with the exact message per failure", () => {
    const keys = makeKeys();
    const cases: Array<{ label: string; envelope: SudoGrantEnvelope; message: string }> = [
      {
        label: "oversize",
        envelope: { payloadB64: "a".repeat(16 * 1024), sigB64: "a".repeat(16 * 1024) },
        message: "Malformed grant envelope.",
      },
      {
        label: "bad alphabet",
        envelope: { payloadB64: "not base64url!", sigB64: "abc" },
        message: "Malformed grant envelope.",
      },
      {
        label: "not JSON",
        envelope: { payloadB64: "bm90LWpzb24", sigB64: "abc" },
        message: "Grant payload is not JSON.",
      },
      {
        label: "invalid shape",
        envelope: { payloadB64: Buffer.from("{}", "utf8").toString("base64url"), sigB64: "abc" },
        message: "Grant payload has an invalid shape.",
      },
    ];
    for (const c of cases) {
      const outcome = verifyGrant(input(keys, c.envelope));
      expect(outcome.ok, c.label).toBe(false);
      if (outcome.ok) throw new Error("expected refusal");
      expect(outcome.code, c.label).toBe("grant_invalid_signature");
      expect(outcome.message, c.label).toBe(c.message);
    }
  });

  test("rejects a jti that is not systemd-unit safe (F10)", () => {
    const keys = makeKeys();
    // The jti rides into the scope unit name: space, "/", ".", "@" and the
    // over-length/empty shapes all break the unit or the naming rules.
    for (const jti of ["has space", "with/slash", "dot.dot", "at@sign", "", "x".repeat(129)]) {
      const outcome = verifyGrant(
        input(keys, sign(payload({ kid: keys.kid, jti }), keys.privateKey)),
      );
      expect(outcome.ok, JSON.stringify(jti)).toBe(false);
      if (outcome.ok) throw new Error("expected refusal");
      expect(outcome.code).toBe("grant_invalid_signature");
    }
    // The unit-safe alphabet (UUID, base64url chars) passes.
    const accepted = verifyGrant(
      input(keys, sign(payload({ kid: keys.kid, jti: "0f9c1e2a-3b4c_4d5e" }), keys.privateKey)),
    );
    expect(accepted.ok).toBe(true);
  });

  test("binds the grant to the host and the connected uid", () => {
    const keys = makeKeys();
    const wrongHost = verifyGrant(
      input(keys, sign(payload({ kid: keys.kid, hostId: "host_other" }), keys.privateKey)),
    );
    expect(wrongHost.ok).toBe(false);
    if (wrongHost.ok) throw new Error("expected refusal");
    expect(wrongHost.code).toBe("grant_host_mismatch");

    const wrongUid = verifyGrant(
      input(keys, sign(payload({ kid: keys.kid, callerUid: 1001 }), keys.privateKey)),
    );
    expect(wrongUid.ok).toBe(false);
    if (wrongUid.ok) throw new Error("expected refusal");
    expect(wrongUid.code).toBe("peer_unauthorized");
  });

  test("enforces the freshness window with the exact verdict of each branch", () => {
    const keys = makeKeys();
    // Independent expectations per branch of verify.ts step 4, in check
    // order: future iat -> expired -> exp <= iat -> TTL ceiling.
    const cases: Array<{
      label: string;
      iat: number;
      exp: number;
      message: string;
      reason: string;
    }> = [
      {
        label: "issued in the future",
        iat: NOW_SEC + 30,
        exp: NOW_SEC + 60,
        message: "Grant is issued in the future.",
        reason: "iat",
      },
      {
        label: "already expired",
        iat: NOW_SEC - 10,
        exp: NOW_SEC,
        message: "Grant has expired.",
        reason: "exp",
      },
      {
        // iat inside the allowed clock skew and exp still in the future, but
        // exp <= iat. The old test missed this branch: its iat was far in the
        // future, so the future-iat check answered first.
        label: "expires before it was issued",
        iat: NOW_SEC + 3,
        exp: NOW_SEC + 2,
        message: "Grant expires before it was issued.",
        reason: "ttl",
      },
      {
        label: "TTL over the host ceiling",
        iat: NOW_SEC,
        exp: NOW_SEC + 120,
        message: "Grant TTL exceeds the host ceiling.",
        reason: "ttl",
      },
    ];
    for (const c of cases) {
      const outcome = verifyGrant(
        input(keys, sign(payload({ kid: keys.kid, iat: c.iat, exp: c.exp }), keys.privateKey)),
      );
      expect(outcome.ok, c.label).toBe(false);
      if (outcome.ok) throw new Error("expected refusal");
      expect(outcome.code, c.label).toBe("grant_expired");
      expect(outcome.message, c.label).toBe(c.message);
      expect(outcome.details, c.label).toEqual({ reason: c.reason });
    }
  });

  test("host.json is the whole authorization: an exclave must be allow-listed", () => {
    const keys = makeKeys();
    const envelope = sign(payload({ kid: keys.kid }), keys.privateKey);

    const excluded = verifyGrant(
      input(keys, envelope, { host: hostState({ allowedExclaves: ["ex_other"] }) }),
    );
    expect(excluded.ok).toBe(false);
    if (excluded.ok) throw new Error("expected refusal");
    expect(excluded.code).toBe("peer_unauthorized");
    expect(excluded.details).toEqual({ reason: "exclave", exclaveId: "ex_test" });

    const denyAll = verifyGrant(
      input(keys, envelope, { host: hostState({ allowedExclaves: [] }) }),
    );
    expect(denyAll.ok).toBe(false);
    if (denyAll.ok) throw new Error("expected refusal");
    expect(denyAll.code).toBe("peer_unauthorized");

    // A second exclave on the same host is admitted by listing it — that is
    // the multi-exclave union `--sudo-gate` writes and SIGHUP reloads.
    const union = verifyGrant(
      input(keys, envelope, {
        host: hostState({ allowedExclaves: ["ex_other", "ex_test"] }),
      }),
    );
    expect(union.ok).toBe(true);
  });

  test("rejects payload shapes that drift from the contract, one field at a time", () => {
    const keys = makeKeys();
    const rejects: [string, Partial<SudoGrantPayload>][] = [
      ["v=2", { v: 2 as never }],
      ["kid too long", { kid: "k".repeat(65) }],
      ["kid empty", { kid: "" }],
      ["unknown alg", { alg: "rsa-2048" as never }],
      ["jti empty", { jti: "" }],
      ["jti too long", { jti: "x".repeat(129) }],
      ["requestId too long", { requestId: "r".repeat(129) }],
      ["exclaveId empty", { exclaveId: "" }],
      ["hostId too long", { hostId: "h".repeat(129) }],
      ["callerUid 0", { callerUid: 0 }],
      ["callerUid float", { callerUid: 1000.5 }],
      ["relative execPath", { execPath: "usr/bin/git" }],
      ["execPath with ..", { execPath: "/usr/../bin/git" }],
      ["execPath too long", { execPath: `/${"a".repeat(1024)}` }],
      ["bad sha", { binarySha256: "AB".repeat(32) }],
      ["argv not an array", { argv: "status" as never }],
      ["argv too big", { argv: Array.from({ length: 129 }, () => "a") }],
      ["argv item too long", { argv: ["a".repeat(1025)] }],
      ["argv item NUL", { argv: ["a\0b"] }],
      ["relative cwd", { cwd: "repo" }],
      ["runAsUid negative", { runAsUid: -1 }],
      ["timeoutMs below min", { timeoutMs: 999 }],
      ["timeoutMs above max", { timeoutMs: 600_001 }],
      ["maxOutputBytes below floor", { maxOutputBytes: 512 }],
      ["maxOutputBytes above cap", { maxOutputBytes: 2_097_152 }],
      ["iat negative", { iat: -1 }],
    ];
    for (const [label, overrides] of rejects) {
      const outcome = verifyGrant(
        input(keys, sign(payload({ kid: keys.kid, ...overrides }), keys.privateKey)),
      );
      expect(outcome.ok, label).toBe(false);
      if (!outcome.ok) expect(outcome.code).toBe("grant_invalid_signature");
    }
  });

  test("accepts boundary-valid shapes and carries the signed claim verbatim", () => {
    const keys = makeKeys();
    const claim = payload({
      kid: keys.kid,
      callerUid: 1,
      runAsUid: 0,
      runAsGid: 0,
      timeoutMs: 1_000,
      maxOutputBytes: 1024,
      argv: [],
      cwd: "/",
      iat: NOW_SEC - 1,
      exp: NOW_SEC + 59, // TTL 60 = the host ceiling
    }) as SudoGrantPayload & { extraUnknownKey: string };
    claim.extraUnknownKey = "ignored";
    const outcome = verifyGrant(input(keys, sign(claim, keys.privateKey), { callerUid: 1 }));
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) throw new Error("expected a verified grant");
    // The unknown key neither breaks verification (forward compatibility: a
    // newer Hub may add fields) nor gets stripped: the signature covers
    // payloadB64 byte-for-byte, so the outcome carries the signed claim
    // verbatim and the executor simply never reads the undeclared field.
    expect(outcome.payload).toEqual(claim);
    expect((outcome.payload as unknown as Record<string, unknown>).extraUnknownKey).toBe("ignored");
  });

  test("finds the pinned key by kid across a rotation window (the second key verifies)", () => {
    const first = makeKeys();
    const second = makeKeys();
    const combined: GrantKeySet = { keys: [...first.keys.keys, ...second.keys.keys] };
    const verify = (claim: SudoGrantPayload, privateKey: KeyObject) =>
      verifyGrant({
        envelope: sign(claim, privateKey),
        keys: combined,
        host: hostState(),
        limits: { maxGrantTtlSec: 60, clockSkewSec: 5 },
        callerUid: 1000,
        nowMs: NOW_MS,
      });

    // A grant signed by the SECOND key must verify against the set: the kid
    // lookup is a find over the array, not a first-entry shortcut.
    const secondOutcome = verify(payload({ kid: second.kid }), second.privateKey);
    expect(secondOutcome.ok).toBe(true);
    if (!secondOutcome.ok) throw new Error("expected a verified grant");
    expect(secondOutcome.payload.kid).toBe(second.kid);

    // And the first key still verifies its own grants.
    const firstOutcome = verify(payload({ kid: first.kid }), first.privateKey);
    expect(firstOutcome.ok).toBe(true);
    if (!firstOutcome.ok) throw new Error("expected a verified grant");
    expect(firstOutcome.payload.kid).toBe(first.kid);
  });

  test("the claim's argv and identity are accepted as signed (no local policy)", () => {
    const keys = makeKeys();
    // The Hub decides what may run; the executor only binds the claim to this
    // host, this caller, this exclave and this freshness window.
    for (const overrides of [
      { argv: ["push"] },
      { runAsUid: 1000, runAsGid: 1000 },
      { cwd: "/" },
      { execPath: "/usr/bin/uname" },
    ]) {
      const outcome = verifyGrant(
        input(keys, sign(payload({ kid: keys.kid, ...overrides }), keys.privateKey)),
      );
      expect(outcome.ok, JSON.stringify(overrides)).toBe(true);
    }
  });
});

// --- cross-package interop ----------------------------------------------------------

/**
 * True when this runtime can generate keys for `alg`. ONLY an unsupported
 * algorithm skips its interop test — any other setup failure below must fail
 * the test loudly, never silently pass. ed25519 is always expected to be
 * supported, so it never skips.
 */
function canGenerateKeys(alg: "ed25519" | "ml-dsa-65"): boolean {
  try {
    if (alg === "ed25519") generateKeyPairSync("ed25519");
    else generateKeyPairSync("ml-dsa-65");
    return true;
  } catch {
    return false;
  }
}

describe("verifyGrant interop with the Hub signer", () => {
  for (const alg of ["ed25519", "ml-dsa-65"] as const) {
    const testWithAlg = canGenerateKeys(alg) ? test : test.skip;
    testWithAlg(`verifies a grant produced by server/.../signing.ts (${alg})`, () => {
      // ":memory:" keeps the signer's key store off the filesystem, so the
      // only way this test fails is a real contract drift — there is no
      // catch-all here: an ensureSudoSigningKeys failure is a bug, not a skip.
      const signer = ensureSudoSigningKeys({ dbPath: ":memory:", sudoSigningAlg: alg });

      const key = signer.active;
      const keys: GrantKeySet = {
        keys: [
          {
            kid: key.kid,
            alg: key.alg,
            pubPem: key.pubPem,
            spkiSha256: key.spkiSha256,
            key: createPublicKey(key.pubPem),
          },
        ],
      };

      const claim = payload({ kid: key.kid, alg: key.alg });
      const envelope = signer.signGrant(claim);
      const outcome = verifyGrant({
        envelope,
        keys,
        host: hostState(),
        limits: { maxGrantTtlSec: 60, clockSkewSec: 5 },
        callerUid: 1000,
        nowMs: NOW_MS,
      });
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) throw new Error("expected the Hub-signed grant to verify");
      // The complete Hub-signed claim comes back verbatim.
      expect(outcome.payload).toEqual(claim);
    });
  }
});
