import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ExecdStartupError, loadExecutorConfig, loadGrantKeys } from "./config";

/**
 * The config loaders under a non-root user: every valid load passes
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

function validExecutor(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    hostId: "host_0194f0c0-1111-7222-8333-444455556666",
    socketPath: "/run/muzzle/exec.sock",
    socketGroup: "muzzle-sudo",
    jtiDbPath: "/var/lib/muzzle-execd/jti.db",
    allowedUids: [1000],
    maxGrantTtlSec: 60,
    clockSkewSec: 5,
    maxConcurrentExecs: 2,
    maxConcurrentPerUid: 2,
    maxTimeoutMs: 600_000,
    maxOutputBytes: 1_048_576,
    useSystemdScope: true,
    ...overrides,
  };
}

interface TestKey {
  kid: string;
  pubPem: string;
}

/** The same derivation the loader applies: kid = sha256(spkiDer).slice(0, 16). */
function makeEd25519Key(): TestKey {
  const { publicKey } = generateKeyPairSync("ed25519");
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  return {
    kid: createHash("sha256").update(spkiDer).digest("hex").slice(0, 16),
    pubPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  };
}

function keyEntry(key: TestKey, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { kid: key.kid, alg: "ed25519", pubPem: key.pubPem, ...overrides };
}

describe("loadExecutorConfig", () => {
  test("loads a valid executor.json field by field", () => {
    const file = writeJson(makeDir(), "executor.json", validExecutor());
    expect(loadExecutorConfig(file, NO_PERMISSIONS)).toEqual({
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      socketPath: "/run/muzzle/exec.sock",
      socketGroup: "muzzle-sudo",
      jtiDbPath: "/var/lib/muzzle-execd/jti.db",
      allowedUids: [1000],
      maxGrantTtlSec: 60,
      clockSkewSec: 5,
      maxConcurrentExecs: 2,
      maxConcurrentPerUid: 2,
      maxConnections: 128,
      maxTimeoutMs: 600_000,
      maxOutputBytes: 1_048_576,
      useSystemdScope: true,
      maxTasksPerExec: 256,
      maxMemoryBytesPerExec: 536_870_912,
      requireSystemdScopeForRoot: true,
    });
  });

  test("keeps multiple allowedUids in order and ignores unknown fields", () => {
    const file = writeJson(
      makeDir(),
      "executor.json",
      // `defaultTimeoutMs` is the removed key: still accepted as a deprecated
      // no-op so existing executor.json files keep loading.
      validExecutor({ allowedUids: [1000, 1001], futureField: "x", defaultTimeoutMs: 60_000 }),
    );
    const config = loadExecutorConfig(file, NO_PERMISSIONS);
    expect(config.allowedUids).toEqual([1000, 1001]);
    expect("defaultTimeoutMs" in config).toBe(false);
  });

  test("rejects a missing file with a named ExecdStartupError", () => {
    const missing = join(makeDir(), "absent.json");
    expect(() => loadExecutorConfig(missing, NO_PERMISSIONS)).toThrow(ExecdStartupError);
    try {
      loadExecutorConfig(missing, NO_PERMISSIONS);
      expect.unreachable("the missing file must fail");
    } catch (error) {
      expect(error).toBeInstanceOf(ExecdStartupError);
      expect((error as Error).name).toBe("ExecdStartupError");
      expect((error as Error).message).toContain("absent.json");
    }
  });

  test("rejects broken JSON and non-object roots", () => {
    const dir = makeDir();
    const cases = [
      writeRaw(dir, "broken.json", "{ nope"),
      writeJson(dir, "array.json", []),
      writeJson(dir, "null.json", null),
      writeJson(dir, "string.json", "executor"),
      writeJson(dir, "number.json", 1),
    ];
    for (const file of cases) {
      expect(() => loadExecutorConfig(file, NO_PERMISSIONS)).toThrow(ExecdStartupError);
    }
  });

  test("rejects every field violation", () => {
    const dir = makeDir();
    // `undefined` overrides disappear through JSON.stringify: they are the
    // "field absent" cases, and absence is as fatal as a wrong value.
    const cases: Array<Record<string, unknown>> = [
      { v: 2 },
      { hostId: undefined },
      { hostId: "host" }, // shorter than 8
      { hostId: "host/one" }, // "/" is outside the alphabet
      { socketPath: "run/muzzle/exec.sock" }, // not absolute
      { socketGroup: "" },
      { jtiDbPath: "var/lib/muzzle-execd/jti.db" }, // not absolute
      { allowedUids: [] },
      { allowedUids: [0] }, // uid 0 is the executor, never a caller
      { allowedUids: [1000, 1000] }, // duplicate
      { allowedUids: [1000.5] }, // not a whole number
      { allowedUids: "1000" }, // not an array
      { maxGrantTtlSec: 61 },
      { maxGrantTtlSec: 4 },
      { clockSkewSec: 61 },
      { maxConcurrentExecs: 0 },
      { maxConcurrentExecs: 65 },
      { maxConcurrentExecs: 2, maxConcurrentPerUid: 3 }, // above the global cap
      { maxTimeoutMs: 999 },
      { maxTimeoutMs: 600_001 },
      { maxOutputBytes: 512 },
      { maxOutputBytes: 2_097_152 },
      { useSystemdScope: "yes" },
      { useSystemdScope: undefined }, // required, no default
      { maxTasksPerExec: 15 }, // below the 16 floor
      { maxTasksPerExec: 4_097 }, // above the 4096 ceiling
      { maxTasksPerExec: 256.5 }, // not a whole number
      { maxTasksPerExec: "256" }, // not a number
      { maxMemoryBytesPerExec: 64 * 1024 * 1024 - 1 }, // below 64 MiB
      { maxMemoryBytesPerExec: 16 * 1024 * 1024 * 1024 + 1 }, // above 16 GiB
      { maxMemoryBytesPerExec: 0 },
      { requireSystemdScopeForRoot: "yes" }, // not a boolean
    ];
    for (const [index, overrides] of cases.entries()) {
      const file = writeJson(dir, `executor-${index}.json`, validExecutor(overrides));
      expect(() => loadExecutorConfig(file, NO_PERMISSIONS)).toThrow(ExecdStartupError);
    }
  });

  test("names the offending field in the error message", () => {
    const dir = makeDir();
    const file = writeJson(dir, "executor.json", validExecutor({ allowedUids: [] }));
    expect(() => loadExecutorConfig(file, NO_PERMISSIONS)).toThrow(/allowedUids/);
  });

  test("the optional ceiling knobs default when absent", () => {
    const file = writeJson(makeDir(), "executor.json", validExecutor());
    const config = loadExecutorConfig(file, NO_PERMISSIONS);
    expect(config.maxTasksPerExec).toBe(256);
    expect(config.maxMemoryBytesPerExec).toBe(536_870_912);
    expect(config.requireSystemdScopeForRoot).toBe(true);
  });

  test("the optional ceiling knobs accept explicit in-range values", () => {
    const dir = makeDir();
    const file = writeJson(
      dir,
      "executor.json",
      validExecutor({
        // Both integer extremes are valid; the range is inclusive.
        maxTasksPerExec: 4_096,
        maxMemoryBytesPerExec: 16 * 1024 * 1024 * 1024,
        requireSystemdScopeForRoot: false,
      }),
    );
    const config = loadExecutorConfig(file, NO_PERMISSIONS);
    expect(config.maxTasksPerExec).toBe(4_096);
    expect(config.maxMemoryBytesPerExec).toBe(17_179_869_184);
    expect(config.requireSystemdScopeForRoot).toBe(false);

    const narrow = writeJson(
      dir,
      "narrow.json",
      validExecutor({ maxTasksPerExec: 16, maxMemoryBytesPerExec: 64 * 1024 * 1024 }),
    );
    const narrowConfig = loadExecutorConfig(narrow, NO_PERMISSIONS);
    expect(narrowConfig.maxTasksPerExec).toBe(16);
    expect(narrowConfig.maxMemoryBytesPerExec).toBe(67_108_864);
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
    expect(set.keys[0]?.spkiSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(set.byKid.get(key.kid)).toEqual(set.keys[0]);
  });

  test("an empty key list is a valid deny-all set, not an error", () => {
    const dir = makeDir();
    const file = writeJson(dir, "grant-keys.json", { v: 1, keys: [] });
    const set = loadGrantKeys(file, NO_PERMISSIONS);
    expect(set.keys).toEqual([]);
    expect(set.byKid.size).toBe(0);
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
    expect(set.byKid.size).toBe(2);
  });

  test("rejects a kid that does not match the PEM", () => {
    const dir = makeDir();
    const a = makeEd25519Key();
    const b = makeEd25519Key();
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [keyEntry(a, { kid: b.kid })], // b's kid on a's PEM
    });
    expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(ExecdStartupError);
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
    expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(/alg/);
  });

  test("rejects a duplicate kid", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const file = writeJson(dir, "grant-keys.json", {
      v: 1,
      keys: [keyEntry(key), keyEntry(key)],
    });
    expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(/duplicate/);
  });

  test("rejects malformed entries", () => {
    const dir = makeDir();
    const key = makeEd25519Key();
    const cases: Array<Record<string, unknown>> = [
      { v: 2, keys: [] },
      { v: 1 }, // keys missing
      { v: 1, keys: "nope" }, // keys not an array
      { v: 1, keys: ["nope"] }, // entry not an object
      { v: 1, keys: [keyEntry(key, { kid: "ZZZZZZZZZZZZZZZZ" })] }, // kid alphabet
      { v: 1, keys: [keyEntry(key, { kid: key.kid.slice(0, 15) })] }, // kid length
      { v: 1, keys: [keyEntry(key, { alg: "rsa" })] }, // unknown alg
      { v: 1, keys: [keyEntry(key, { alg: undefined })] }, // alg missing
      { v: 1, keys: [keyEntry(key, { pubPem: "" })] }, // empty PEM
      { v: 1, keys: [keyEntry(key, { pubPem: "-----BEGIN PUBLIC KEY-----\nnope\n" })] },
      { v: 1, keys: [keyEntry(key, { pubPem: 42 })] }, // PEM not a string
    ];
    for (const [index, value] of cases.entries()) {
      const file = writeJson(dir, `grant-keys-${index}.json`, value);
      expect(() => loadGrantKeys(file, NO_PERMISSIONS)).toThrow(ExecdStartupError);
    }
  });
});

describe("the root-owned file rule", () => {
  test("a 0o666 file fails with enforcement and loads without it", () => {
    const dir = makeDir();
    const executor = writeJson(dir, "executor.json", validExecutor(), 0o666);
    const keys = makeEd25519Key();
    const grantKeys = writeJson(dir, "grant-keys.json", { v: 1, keys: [keyEntry(keys)] }, 0o666);

    // The default enforces root ownership and the write bits; 0o666 breaks
    // the write bits under any uid, so this is deterministic for root and
    // non-root alike.
    expect(() => loadExecutorConfig(executor)).toThrow(ExecdStartupError);
    expect(() => loadGrantKeys(grantKeys)).toThrow(ExecdStartupError);
    expect(() => loadExecutorConfig(executor, NO_PERMISSIONS)).not.toThrow();
    expect(() => loadGrantKeys(grantKeys, NO_PERMISSIONS)).not.toThrow();
  });

  test("a symlink is rejected even without enforcement", () => {
    const dir = makeDir();
    const target = writeJson(dir, "target.json", validExecutor());
    const link = join(dir, "link.json");
    symlinkSync(target, link);
    expect(() => loadExecutorConfig(link, NO_PERMISSIONS)).toThrow(/regular file/);
  });

  test("a directory is rejected", () => {
    expect(() => loadExecutorConfig(makeDir(), NO_PERMISSIONS)).toThrow(ExecdStartupError);
  });
});
