import { afterEach, describe, expect, test } from "bun:test";
import { createHash, createPublicKey, generateKeyPairSync } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_EXECD_JTI_DB_PATH,
  DEFAULT_EXECD_SOCKET_GROUP,
  DEFAULT_EXECD_SOCKET_PATH,
} from "@muzzle/protocol/execd";
import { DEFAULT_EXECD_STATE_DIR, DEFAULT_HOST_STATE_PATH } from "@muzzle/protocol/host-state";
import { EXECD_DEFAULTS, ExecdStartupError, loadGrantKeys, loadHostState } from "./config";
import { EXECD_PATHS } from "./paths";

/**
 * The two loaders under a non-root user: every valid load passes
 * `enforcePermissions: false` (the test user cannot produce root-owned
 * files), while the permission rule itself is tested through a
 * world-writable file — its mode check fails under any uid, so the test is
 * deterministic whether it runs as root or not.
 */

const dirs: string[] = [];
const NO_PERMISSIONS = { enforcePermissions: false };

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-config-"));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Writes `value` as pretty JSON; the chmod pins the umask-masked mode. */
function writeJson(dir: string, name: string, value: unknown, mode = 0o644): string {
  const file = join(dir, name);
  writeFileSync(file, JSON.stringify(value, null, 2));
  chmodSync(file, mode);
  return file;
}

function writeRaw(dir: string, name: string, raw: string, mode = 0o644): string {
  const file = join(dir, name);
  writeFileSync(file, raw);
  chmodSync(file, mode);
  return file;
}

function validHostState(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    hostId: "host_0194f0c0-1111-7222-8333-444455556666",
    allowedUids: [1000],
    allowedExclaves: ["ex_b9b8d009"],
    ...overrides,
  };
}

interface TestKey {
  kid: string;
  pubPem: string;
  /** The full 64-hex sha256 of the SPKI DER, derived independently here. */
  spkiSha256: string;
}

/** The same derivation the loader applies: kid = sha256(spkiDer).slice(0, 16). */
function makeEd25519Key(): TestKey {
  const { publicKey } = generateKeyPairSync("ed25519");
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
  return {
    kid: spkiSha256.slice(0, 16),
    pubPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    spkiSha256,
  };
}

function keyEntry(key: TestKey, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { kid: key.kid, alg: "ed25519", pubPem: key.pubPem, ...overrides };
}

/**
 * The canonical RFC 7469 pin of a key's SPKI digest — `sha256/` + the base64
 * of exactly 32 bytes (43 chars + one '=' pad), re-derived from the PEM the
 * same way the loader derives it.
 */
function spkiPinOf(key: TestKey): string {
  const publicKey = createPublicKey({ key: key.pubPem, format: "pem" });
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  return `sha256/${createHash("sha256").update(spkiDer).digest("base64")}`;
}

describe("loadHostState", () => {
  test("loads a valid host.json field by field", () => {
    const file = writeJson(makeDir(), "host.json", validHostState());
    expect(loadHostState(file, NO_PERMISSIONS)).toEqual({
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000],
      allowedExclaves: ["ex_b9b8d009"],
    });
  });

  test("keeps the list order from the file", () => {
    const file = writeJson(
      makeDir(),
      "host.json",
      validHostState({ allowedUids: [1001, 1000], allowedExclaves: ["ex_b", "ex_a"] }),
    );
    const state = loadHostState(file, NO_PERMISSIONS);
    expect(state.allowedUids).toEqual([1001, 1000]);
    expect(state.allowedExclaves).toEqual(["ex_b", "ex_a"]);
  });

  test("an empty allow list is a valid deny-all posture, not an error", () => {
    // The executor boots and serves nobody: the same rule the empty grant-key
    // set follows. A *broken* file is the startup failure, not an empty one.
    const file = writeJson(makeDir(), "host.json", validHostState({ allowedUids: [] }));
    expect(loadHostState(file, NO_PERMISSIONS).allowedUids).toEqual([]);
  });

  test("rejects a missing file, broken JSON and non-object roots, each with its own message", () => {
    const dir = makeDir();
    const missing = join(dir, "absent.json");
    const cases: Array<[string, RegExp]> = [
      [missing, /absent\.json/],
      [writeRaw(dir, "broken.json", "{ nope"), /is not valid JSON/],
      [writeJson(dir, "array.json", []), /must contain a JSON object/],
      [writeJson(dir, "null.json", null), /must contain a JSON object/],
      [writeJson(dir, "string.json", "host"), /must contain a JSON object/],
      [writeJson(dir, "number.json", 1), /must contain a JSON object/],
    ];
    for (const [file, message] of cases) {
      expect(() => loadHostState(file, NO_PERMISSIONS)).toThrow(message);
    }
    // A missing file is a named startup error, not a generic fs failure.
    try {
      loadHostState(missing, NO_PERMISSIONS);
      expect.unreachable("the missing file must fail");
    } catch (error) {
      expect(error).toBeInstanceOf(ExecdStartupError);
      expect((error as Error).name).toBe("ExecdStartupError");
    }
  });

  test("rejects every field violation, naming the offending field", () => {
    const dir = makeDir();
    // `undefined` overrides disappear through JSON.stringify: they are the
    // Each case pins the message regex of the field it breaks, so a wrong-field regression fails here.
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ v: 2 }, /v must be 1/],
      [{ hostId: undefined }, /hostId must be/],
      [{ hostId: "host" }, /hostId must be/], // shorter than 8
      [{ hostId: "host/one" }, /hostId must be/], // "/" is outside the alphabet
      [{ allowedUids: undefined }, /allowedUids must be an array/],
      [{ allowedUids: [0] }, /whole numbers >= 1/], // uid 0 is the executor
      [{ allowedUids: [1000, 1000] }, /repeats the uid 1000/], // duplicate
      [{ allowedUids: [1000.5] }, /whole numbers >= 1/], // not a whole number
      [{ allowedUids: "1000" }, /allowedUids must be an array/], // not an array
      [{ allowedExclaves: undefined }, /allowedExclaves must be an array/],
      [{ allowedExclaves: [""] }, /allowedExclaves entries must be non-empty/], // empty id
      [{ allowedExclaves: ["ex_a", "ex_a"] }, /repeats "ex_a"/], // duplicate
      [{ allowedExclaves: [42] }, /allowedExclaves entries must be non-empty/], // not a string
    ];
    for (const [index, [overrides, message]] of cases.entries()) {
      const file = writeJson(dir, `host-${index}.json`, validHostState(overrides));
      expect(() => loadHostState(file, NO_PERMISSIONS)).toThrow(message);
    }
  });

  test("names the offending field in the error message", () => {
    const dir = makeDir();
    const file = writeJson(dir, "host.json", validHostState({ allowedUids: [0] }));
    expect(() => loadHostState(file, NO_PERMISSIONS)).toThrow(/allowedUids/);
  });

  test("rejects an unknown top-level key (fail closed, SSOT-02 shared schema)", () => {
    const dir = makeDir();
    const file = writeJson(dir, "host.json", validHostState({ extraField: true }));
    // The refusal comes from the shared @muzzle/protocol/host-state validator
    // (the executor-local allowlist is gone), so installer and executor refuse
    // the same file with the same reason.
    expect(() => loadHostState(file, NO_PERMISSIONS)).toThrow(
      /unknown key "extraField" \(expected only v, hostId, allowedUids, allowedExclaves\)/,
    );
  });
});

describe("compiled-in defaults and paths parity (SSOT-12)", () => {
  test("EXECD_DEFAULTS derives the socket group and replay path from the protocol constants", () => {
    expect(EXECD_DEFAULTS.socketGroup).toBe(DEFAULT_EXECD_SOCKET_GROUP);
    expect(EXECD_DEFAULTS.jtiDbPath).toBe(DEFAULT_EXECD_JTI_DB_PATH);
    expect(EXECD_DEFAULTS.socketPath).toBe(DEFAULT_EXECD_SOCKET_PATH);
  });

  test("EXECD_PATHS derives the state dir and host-state file from the protocol constants", () => {
    expect(EXECD_PATHS.stateDir).toBe(DEFAULT_EXECD_STATE_DIR);
    expect(EXECD_PATHS.hostState).toBe(DEFAULT_HOST_STATE_PATH);
    expect(EXECD_PATHS.socket).toBe(DEFAULT_EXECD_SOCKET_PATH);
  });
});

describe("loadGrantKeys", () => {
  test("loads a valid key set and derives spkiSha256 from the PEM", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const file = writeJson(dir, "grant-keys.json", { v: 1, keys: [keyEntry(key)] });
    const set = loadGrantKeys(file, NO_PERMISSIONS);
    expect(set.keys).toHaveLength(1);
    expect(set.keys[0]?.kid).toBe(key.kid);
    expect(set.keys[0]?.alg).toBe("ed25519");
    expect(set.keys[0]?.pubPem).toBe(key.pubPem);
    expect(set.keys[0]?.spkiSha256).toBe(key.spkiSha256);
  });

  test("an empty key list is a valid deny-all set, not an error", () => {
    const dir = makeDir();
    const file = writeJson(dir, "grant-keys.json", { v: 1, keys: [] });
    const set = loadGrantKeys(file, NO_PERMISSIONS);
    expect(set.keys).toEqual([]);
  });

  test("loads two keys for the rotation window", () => {
    const dir = makeDir();
    const first = makeEd25519Key();
    const second = makeEd25519Key();
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [keyEntry(first), keyEntry(second)],
    });
    const set = loadGrantKeys(file, NO_PERMISSIONS);
    expect(set.keys.map((entry) => entry.kid)).toEqual([first.kid, second.kid]);
  });

  test("rejects a kid that does not match the PEM", () => {
    const dir = makeDir();
    const a = makeEd25519Key();
    const b = makeEd25519Key();
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [keyEntry(a, { kid: b.kid })], // b's kid on a's PEM
    });
    expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(/does not match the PEM/);
  });

  test("rejects an alg that does not match the PEM", () => {
    const dir = makeDir();
    const { publicKey } = generateKeyPairSync("ml-dsa-65");
    const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
    const kid = createHash("sha256").update(spkiDer).digest("hex").slice(0, 16);
    const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
    // The kid is correct for this key — the lie is only the algorithm.
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [{ kid, alg: "ed25519", pubPem }],
    });
    expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(
      /declares alg "ed25519" but the PEM carries/,
    );
  });

  test("rejects a duplicate kid", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [keyEntry(key), keyEntry(key)],
    });
    expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(/duplicate grant key kid/);
  });

  test("accepts an optional canonical spkiSha256 pin that matches the PEM (T15)", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const pin = spkiPinOf(key);
    expect(pin).toMatch(/^sha256\/[A-Za-z0-9+/]{43}=$/);
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [keyEntry(key, { spkiSha256: pin })],
    });
    const set = loadGrantKeys(file, NO_PERMISSIONS);
    expect(set.keys).toHaveLength(1);
    // The derived hex digest is unchanged by the optional pin.
    expect(set.keys[0]?.spkiSha256).toBe(key.spkiSha256);
  });

  test("rejects a non-canonical spkiSha256 pin (T15)", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const badPins: unknown[] = ["sha256/AAAA", "not-a-pin", 42];
    for (const [index, bad] of badPins.entries()) {
      const file = writeJson(dir, `grant-keys-bad-${index}.json`, {
        v: 1,
        keys: [keyEntry(key, { spkiSha256: bad })],
      });
      expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(
        /keys\[0\]\.spkiSha256 must be a canonical/,
      );
    }
  });

  test("rejects a canonical spkiSha256 pin that does not match the PEM (T15)", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const other = makeEd25519Key();
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [keyEntry(key, { spkiSha256: spkiPinOf(other) })],
    });
    expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(
      /spkiSha256 .* does not match the PEM/,
    );
  });

  test("rejects unknown keys at the top level and inside an entry (fail closed, T15)", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const topLevel = writeJson(dir, "grant-keys-top.json", { v: 1, keys: [], futureField: 1 });
    expect(() => loadGrantKeys(topLevel, NO_PERMISSIONS)).toThrow(
      /the top level carries an unknown key "futureField"/,
    );
    const inEntry = writeJson(dir, "grant-keys-entry.json", {
      v: 1,
      keys: [keyEntry(key, { typos: "kid" })],
    });
    expect(() => loadGrantKeys(inEntry, NO_PERMISSIONS)).toThrow(
      /keys\[0\] carries an unknown key "typos"/,
    );
  });

  test("rejects malformed entries, naming the broken field", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const cases: Array<[Record<string, unknown>, RegExp]> = [
      [{ v: 2, keys: [] }, /v must be 1/],
      [{ v: 1 }, /keys must be an array/], // keys missing
      [{ v: 1, keys: "nope" }, /keys must be an array/], // keys not an array
      [{ v: 1, keys: ["nope"] }, /keys\[0\] must be an object/], // entry not an object
      [
        { v: 1, keys: [keyEntry(key, { kid: "ZZZZZZZZZZZZZZZZ" })] },
        /keys\[0\]\.kid must be 16 lowercase hex chars/,
      ], // kid alphabet
      [
        { v: 1, keys: [keyEntry(key, { kid: key.kid.slice(0, 15) })] },
        /keys\[0\]\.kid must be 16 lowercase hex chars/,
      ], // kid length
      [{ v: 1, keys: [keyEntry(key, { alg: "rsa" })] }, /keys\[0\]\.alg must be one of/], // unknown alg
      [{ v: 1, keys: [keyEntry(key, { alg: undefined })] }, /keys\[0\]\.alg must be one of/], // alg missing
      [
        { v: 1, keys: [keyEntry(key, { pubPem: "" })] },
        /keys\[0\]\.pubPem must be a non-empty PEM public key/,
      ], // empty PEM
      [
        { v: 1, keys: [keyEntry(key, { pubPem: "-----BEGIN PUBLIC KEY-----\nnope\n" })] },
        /keys\[0\]\.pubPem is not a parseable PEM public key/,
      ],
      [
        { v: 1, keys: [keyEntry(key, { pubPem: 42 })] },
        /keys\[0\]\.pubPem must be a non-empty PEM public key/,
      ], // PEM not a string
    ];
    for (const [index, [value, message]] of cases.entries()) {
      const file = writeJson(dir, `grant-keys-${index}.json`, value);
      expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(message);
    }
  });
});

describe("the root-owned file rule", () => {
  test("a 0o666 file fails with enforcement and loads without it", () => {
    const dir = makeDir();
    const hostState = writeJson(dir, "host.json", validHostState(), 0o666);
    const keys = makeEd25519Key();
    const grantKeys = writeJson(dir, "grant-keys.json", { v: 1, keys: [keyEntry(keys)] }, 0o666);

    // The default enforces root ownership and the write bits; 0o666 breaks
    // the write bits under any uid, so this is deterministic for root and
    // non-root alike.
    expect(() => loadHostState(hostState)).toThrow(ExecdStartupError);
    expect(() => loadGrantKeys(grantKeys)).toThrow(ExecdStartupError);
    expect(() => loadHostState(hostState, NO_PERMISSIONS)).not.toThrow();
    expect(() => loadGrantKeys(grantKeys, NO_PERMISSIONS)).not.toThrow();
  });

  test("a symlink is rejected even without enforcement", () => {
    const dir = makeDir();
    const target = writeJson(dir, "target.json", validHostState());
    const link = join(dir, "link.json");
    symlinkSync(target, link);
    expect(() => loadHostState(link, NO_PERMISSIONS)).toThrow(/regular file/);
  });

  test("a directory is rejected", () => {
    expect(() => loadHostState(makeDir(), NO_PERMISSIONS)).toThrow(ExecdStartupError);
  });
});
