import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HostState } from "@muzzle/protocol/host-state";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig, type GrantKeySet } from "./config";
import { createHostSnapshot, HostSnapshotHolder, reloadSnapshot } from "./host-snapshot";

/**
 * The snapshot contract: immutable generations, one atomic reference swap,
 * and the keep-previous / deny-all reload semantics preserved exactly — a
 * request in flight keeps reading the generation it started with while the
 * next request sees the new one.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-snapshot-"));
  dirs.push(dir);
  return dir;
}

function config(overrides: Partial<ExecdRuntimeConfig> = {}): ExecdRuntimeConfig {
  return { ...EXECD_DEFAULTS, ...overrides };
}

function hostState(overrides: Partial<HostState> = {}): HostState {
  return {
    v: 1,
    hostId: "host_0194f0c0-1111-7222-8333-444455556666",
    allowedUids: [1000],
    allowedExclaves: ["ex_test"],
    ...overrides,
  };
}

const emptyKeys: GrantKeySet = { keys: [] };

function writeKeys(path: string): string {
  const { publicKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  const kid = createHash("sha256").update(der).digest("hex").slice(0, 16);
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  writeFileSync(path, JSON.stringify({ v: 1, keys: [{ kid, alg: "ed25519", pubPem }] }));
  return kid;
}

function writeHost(path: string, body: unknown): void {
  writeFileSync(path, JSON.stringify(body));
}

describe("createHostSnapshot", () => {
  test("freezes the generation so no reader can mutate it under another", () => {
    const snap = createHostSnapshot(config(), hostState(), emptyKeys);
    expect(Object.isFrozen(snap)).toBe(true);
    expect(snap.config.maxConcurrentExecs).toBe(EXECD_DEFAULTS.maxConcurrentExecs);
    expect(snap.host.hostId).toBe(hostState().hostId);
    expect(snap.keys.keys).toHaveLength(0);
    expect(() => {
      (snap as { host: HostState }).host = hostState({ allowedUids: [1] });
    }).toThrow();
  });

  test("the freeze is deep: config, host, allow lists, key set, array and entries", () => {
    const entry = { kid: "0123456789abcdef" } as GrantKeySet["keys"][number];
    const keys: GrantKeySet = { keys: [entry] };
    const host = hostState();
    const cfg = config();
    const snap = createHostSnapshot(cfg, host, keys);

    expect(Object.isFrozen(snap.config)).toBe(true);
    expect(Object.isFrozen(snap.host)).toBe(true);
    expect(Object.isFrozen(snap.host.allowedUids)).toBe(true);
    expect(Object.isFrozen(snap.host.allowedExclaves)).toBe(true);
    expect(Object.isFrozen(snap.keys)).toBe(true);
    expect(Object.isFrozen(snap.keys.keys)).toBe(true);
    expect(Object.isFrozen(snap.keys.keys[0])).toBe(true);

    // Test files are ESM, i.e. strict mode: every mutation below throws
    // instead of silently no-op'ing.
    expect(() => (cfg as { maxConcurrentExecs: number }).maxConcurrentExecs++).toThrow();
    expect(() => (host.allowedUids as number[]).push(1)).toThrow();
    expect(() => (host.allowedExclaves as string[]).push("ex_x")).toThrow();
    expect(() => ((host as { hostId: string }).hostId = "host_other")).toThrow();
    expect(() => (keys.keys as GrantKeySet["keys"]).push(entry)).toThrow();
    expect(() => ((keys as { keys: unknown }).keys = [])).toThrow();
    expect(() => ((entry as { kid: string }).kid = "fedcba9876543210")).toThrow();
    // The snapshot still reads exactly what it was built from.
    expect(snap.host.allowedUids).toEqual([1000]);
    expect(snap.keys.keys.map((key) => key.kid)).toEqual(["0123456789abcdef"]);
  });
});

describe("HostSnapshotHolder", () => {
  test("swap is one atomic reference change: old readers keep the old generation", () => {
    const holder = new HostSnapshotHolder(createHostSnapshot(config(), hostState(), emptyKeys));
    // A request in flight holds this reference across the swap.
    const inFlight = holder.get();

    const nextKeys: GrantKeySet = {
      keys: [{ kid: "0123456789abcdef" } as GrantKeySet["keys"][number]],
    };
    holder.swap(createHostSnapshot(config(), hostState({ allowedUids: [1000, 1001] }), nextKeys));

    // The next request sees the new generation...
    const after = holder.get();
    expect(after.host.allowedUids).toEqual([1000, 1001]);
    expect(after.keys.keys.map((key) => key.kid)).toEqual(["0123456789abcdef"]);
    // ...while the in-flight request still reads the old one, untouched.
    expect(inFlight.host.allowedUids).toEqual([1000]);
    expect(inFlight.keys.keys).toHaveLength(0);
    expect(holder.get()).not.toBe(inFlight);
  });

  test("config rides over untouched across swaps (a reload never widens a ceiling)", () => {
    const cfg = config({ maxConcurrentExecs: 7 });
    const holder = new HostSnapshotHolder(createHostSnapshot(cfg, hostState(), emptyKeys));
    holder.swap(createHostSnapshot(cfg, hostState({ allowedUids: [1, 2] }), emptyKeys));
    expect(holder.get().config).toBe(cfg);
    expect(holder.get().config.maxConcurrentExecs).toBe(7);
  });

  test("a swap moves host AND keys together as one generation, never a mix", () => {
    const holder = new HostSnapshotHolder(createHostSnapshot(config(), hostState(), emptyKeys));
    // A request in flight holds the old generation across the swap.
    const inFlight = holder.get();

    const nextHost = hostState({ allowedUids: [1000, 1001], allowedExclaves: ["ex_test", "ex_2"] });
    const nextKeys: GrantKeySet = {
      keys: [{ kid: "0123456789abcdef" } as GrantKeySet["keys"][number]],
    };
    holder.swap(createHostSnapshot(config(), nextHost, nextKeys));

    // The next request sees the new host and the new keys from the SAME
    // generation — full-generation atomicity, not two independent updates.
    const after = holder.get();
    expect(after.host).toBe(nextHost);
    expect(after.keys).toBe(nextKeys);
    expect(after.host.allowedUids).toEqual([1000, 1001]);
    expect(after.keys.keys.map((key) => key.kid)).toEqual(["0123456789abcdef"]);
    // The in-flight request still reads the old host and the old keys.
    expect(inFlight.host.allowedUids).toEqual([1000]);
    expect(inFlight.host.allowedExclaves).toEqual(["ex_test"]);
    expect(inFlight.keys.keys).toHaveLength(0);
  });
});

describe("reloadSnapshot (the SIGHUP decision at the snapshot level)", () => {
  test("a healthy reload builds a new frozen generation with the same config", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    const kid = writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000, 1001],
      allowedExclaves: ["ex_test", "ex_second"],
    });

    const current = createHostSnapshot(config(), hostState(), emptyKeys);
    const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

    expect(next.errors).toEqual([]);
    expect(Object.isFrozen(next.snapshot)).toBe(true);
    expect(next.snapshot.config).toBe(current.config);
    expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(next.snapshot.host.allowedUids).toEqual([1000, 1001]);
    expect(next.snapshot.host.allowedExclaves).toEqual(["ex_test", "ex_second"]);
    // The previous generation is untouched.
    expect(current.host.allowedUids).toEqual([1000]);
    expect(current.keys.keys).toHaveLength(0);
  });

  test("a corrupt key file keeps the previous keys inside the new snapshot", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    writeFileSync(keysPath, "{ broken");
    writeHost(hostPath, hostState());

    const previousKeys: GrantKeySet = { keys: [] };
    const current = createHostSnapshot(config(), hostState(), previousKeys);
    const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

    expect(next.snapshot.keys).toBe(previousKeys);
    expect(next.errors[0]).toContain("keeping previous keys");
  });

  test("a deleted key file becomes an explicit deny-all generation", () => {
    const dir = tempDir();
    const hostPath = join(dir, "host.json");
    writeHost(hostPath, hostState());

    const current = createHostSnapshot(config(), hostState(), {
      keys: [{ kid: "old" } as GrantKeySet["keys"][number]],
    });
    const next = reloadSnapshot({ keysPath: join(dir, "missing.json"), hostPath }, current, {
      enforcePermissions: false,
    });

    expect(next.snapshot.keys.keys).toEqual([]);
    expect(next.errors).toEqual([]);
  });

  test("a broken or absent host.json keeps the previous host state", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    writeKeys(keysPath);
    const previous = hostState();

    for (const hostPath of [join(dir, "missing.json"), join(dir, "broken.json")]) {
      if (hostPath.endsWith("broken.json")) writeFileSync(hostPath, "{ nope");
      const current = createHostSnapshot(config(), previous, emptyKeys);
      const next = reloadSnapshot({ keysPath, hostPath }, current, {
        enforcePermissions: false,
      });
      expect(next.snapshot.host).toBe(previous);
      expect(next.errors).toHaveLength(1);
      expect(next.errors[0]).toContain("keeping previous state");
    }
  });

  test("a changed hostId is refused: the identity is immutable mid-flight", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-9999-7222-8333-444455556666",
      allowedUids: [1000, 1002],
      allowedExclaves: ["ex_test"],
    });

    const previous = hostState();
    const current = createHostSnapshot(config(), previous, emptyKeys);
    const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

    expect(next.snapshot.host).toBe(previous);
    expect(next.snapshot.host.hostId).toBe(previous.hostId);
    // The uid list rode along with the refused file, so it is not applied.
    expect(next.snapshot.host.allowedUids).toEqual([1000]);
    expect(next.errors).toHaveLength(1);
    expect(next.errors[0]).toContain("hostId changed");
    expect(next.errors[0]).toContain("immutable");
  });

  test("the SIGHUP pattern: swap(reloadSnapshot(...)) moves the holder in one step", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    const kid = writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000, 1003],
      allowedExclaves: ["ex_test", "ex_third"],
    });

    const holder = new HostSnapshotHolder(createHostSnapshot(config(), hostState(), emptyKeys));
    const inFlight = holder.get();

    const next = reloadSnapshot({ keysPath, hostPath }, holder.get(), {
      enforcePermissions: false,
    });
    holder.swap(next.snapshot);

    expect(holder.get().keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(holder.get().host.allowedUids).toEqual([1000, 1003]);
    // The generation an in-flight request holds never changes under it.
    expect(inFlight.keys.keys).toHaveLength(0);
    expect(inFlight.host.allowedUids).toEqual([1000]);
  });
});
