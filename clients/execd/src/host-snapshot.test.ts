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

/** A factory, not a shared const: createHostSnapshot freezes its inputs. */
function emptyKeys(): GrantKeySet {
  return { keys: [] };
}

/** A real in-memory key set (the non-empty "previous keys" fixture). */
function makeKeySet(): { keys: GrantKeySet; kid: string } {
  const { publicKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  const spkiSha256 = createHash("sha256").update(der).digest("hex");
  const kid = spkiSha256.slice(0, 16);
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  return {
    keys: { keys: [{ kid, alg: "ed25519", pubPem, spkiSha256, key: publicKey }] },
    kid,
  };
}

function writeKeys(path: string): string {
  const { keys, kid } = makeKeySet();
  const entry = keys.keys[0];
  if (entry === undefined) throw new Error("expected one key");
  writeFileSync(
    path,
    JSON.stringify({ v: 1, keys: [{ kid: entry.kid, alg: entry.alg, pubPem: entry.pubPem }] }),
  );
  return kid;
}

function writeHost(path: string, body: unknown): void {
  writeFileSync(path, JSON.stringify(body));
}

describe("createHostSnapshot", () => {
  test("freezes the generation so no reader can mutate it under another", () => {
    const snap = createHostSnapshot(config(), hostState(), emptyKeys());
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
  test("a swap moves host AND keys together as one generation, never a mix", () => {
    const holder = new HostSnapshotHolder(createHostSnapshot(config(), hostState(), emptyKeys()));
    // A request in flight holds the old generation across the swap.
    const inFlight = holder.get();

    const nextHost = hostState({ allowedUids: [1000, 1001], allowedExclaves: ["ex_test", "ex_2"] });
    const nextKeySet = makeKeySet();
    const nextKeys = nextKeySet.keys;
    const nextSnapshot = createHostSnapshot(config(), nextHost, nextKeys);
    holder.swap(nextSnapshot);

    // The next request sees the new host and the new keys from the SAME
    // generation — full-generation atomicity, not two independent updates.
    expect(holder.get()).toBe(nextSnapshot);
    const after = holder.get();
    expect(after.host).toBe(nextHost);
    expect(after.keys).toBe(nextKeys);
    expect(after.host.allowedUids).toEqual([1000, 1001]);
    expect(after.keys.keys.map((key) => key.kid)).toEqual([nextKeySet.kid]);
    // The in-flight request still reads the old host and the old keys.
    expect(inFlight).not.toBe(after);
    expect(inFlight.host.allowedUids).toEqual([1000]);
    expect(inFlight.host.allowedExclaves).toEqual(["ex_test"]);
    expect(inFlight.keys.keys).toHaveLength(0);
  });
});

describe("reloadSnapshot (the SIGHUP decision at the snapshot level)", () => {
  test("a healthy reload builds a new frozen generation; the config identity and ceilings ride over", () => {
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

    // A non-default ceiling makes "the reload never widens a ceiling" observable.
    const cfg = config({ maxConcurrentExecs: 7 });
    const current = createHostSnapshot(cfg, hostState(), emptyKeys());
    const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

    expect(next.errors).toEqual([]);
    // A FRESH frozen generation, not the current one mutated in place.
    expect(next.snapshot).not.toBe(current);
    expect(Object.isFrozen(next.snapshot)).toBe(true);
    // The config is the same reference with the same ceiling: a SIGHUP can
    // change host and keys, never the compiled-in limits.
    expect(next.snapshot.config).toBe(cfg);
    expect(next.snapshot.config.maxConcurrentExecs).toBe(7);
    expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(next.snapshot.host.allowedUids).toEqual([1000, 1001]);
    expect(next.snapshot.host.allowedExclaves).toEqual(["ex_test", "ex_second"]);
    // The previous generation is untouched.
    expect(current.host.allowedUids).toEqual([1000]);
    expect(current.keys.keys).toHaveLength(0);
  });

  test("a corrupt key file keeps the previous NON-EMPTY keys but still loads a valid host", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    writeFileSync(keysPath, "{ broken");
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000, 1001],
      allowedExclaves: ["ex_test"],
    });

    const previousKeys = makeKeySet();
    const previousHost = hostState();
    const cfg = config();
    const current = createHostSnapshot(cfg, previousHost, previousKeys.keys);
    const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

    // Exactly one error, naming the keys file and the keep-previous decision.
    expect(next.errors).toHaveLength(1);
    expect(next.errors[0]).toContain(keysPath);
    expect(next.errors[0]).toContain("keeping previous keys");
    // The kept half is the previous key set BY IDENTITY (keeping an empty set
    // would make this assertion vacuous — the fixture is non-empty).
    expect(next.snapshot.keys).toBe(previousKeys.keys);
    expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([previousKeys.kid]);
    // The unaffected half is actually loaded from disk, not kept.
    expect(next.snapshot.host).not.toBe(previousHost);
    expect(next.snapshot.host.allowedUids).toEqual([1000, 1001]);
    // A fresh frozen generation on the same config.
    expect(next.snapshot).not.toBe(current);
    expect(Object.isFrozen(next.snapshot)).toBe(true);
    expect(next.snapshot.config).toBe(cfg);
  });

  test("a deleted key file becomes an explicit deny-all generation while the host reloads", () => {
    const dir = tempDir();
    const hostPath = join(dir, "host.json");
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-1111-7222-8333-444455556666",
      allowedUids: [1000, 1001],
      allowedExclaves: ["ex_test"],
    });

    const previousKeys = makeKeySet();
    const current = createHostSnapshot(config(), hostState(), previousKeys.keys);
    const next = reloadSnapshot({ keysPath: join(dir, "missing.json"), hostPath }, current, {
      enforcePermissions: false,
    });

    // No error: a deleted keys file is the deliberate deny-all posture.
    expect(next.errors).toEqual([]);
    expect(next.snapshot.keys.keys).toEqual([]);
    // ...and the host half still reloaded from disk.
    expect(next.snapshot.host.allowedUids).toEqual([1000, 1001]);
  });

  test("a broken or absent host.json keeps the previous host but still loads valid keys", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const kid = writeKeys(keysPath);
    const previousHost = hostState();

    for (const hostPath of [join(dir, "missing.json"), join(dir, "broken.json")]) {
      if (hostPath.endsWith("broken.json")) writeFileSync(hostPath, "{ nope");
      const current = createHostSnapshot(config(), previousHost, emptyKeys());
      const next = reloadSnapshot({ keysPath, hostPath }, current, {
        enforcePermissions: false,
      });
      // Exactly one error, naming the host file and the keep-previous decision.
      expect(next.errors).toHaveLength(1);
      expect(next.errors[0]).toContain(hostPath);
      expect(next.errors[0]).toContain("keeping previous state");
      // The kept half is the previous host BY IDENTITY...
      expect(next.snapshot.host).toBe(previousHost);
      // ...and the unaffected keys half is actually loaded from disk.
      expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([kid]);
    }
  });

  test("a changed hostId is refused: the identity is immutable mid-flight, keys still load", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    const kid = writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: "host_0194f0c0-9999-7222-8333-444455556666",
      allowedUids: [1000, 1002],
      allowedExclaves: ["ex_test"],
    });

    const previousHost = hostState();
    const current = createHostSnapshot(config(), previousHost, emptyKeys());
    const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

    expect(next.errors).toHaveLength(1);
    expect(next.errors[0]).toContain(hostPath);
    expect(next.errors[0]).toContain("hostId changed");
    expect(next.errors[0]).toContain("immutable");
    // The refused file is not applied — not even its uid list...
    expect(next.snapshot.host).toBe(previousHost);
    expect(next.snapshot.host.hostId).toBe(previousHost.hostId);
    expect(next.snapshot.host.allowedUids).toEqual([1000]);
    // ...but the valid keys half still reloads.
    expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([kid]);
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

    const holder = new HostSnapshotHolder(createHostSnapshot(config(), hostState(), emptyKeys()));
    const inFlight = holder.get();

    const next = reloadSnapshot({ keysPath, hostPath }, holder.get(), {
      enforcePermissions: false,
    });
    holder.swap(next.snapshot);

    // The holder now IS the reloaded generation...
    expect(holder.get()).toBe(next.snapshot);
    expect(holder.get().keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(holder.get().host.allowedUids).toEqual([1000, 1003]);
    // ...and the generation an in-flight request holds never changes under it.
    expect(inFlight).not.toBe(holder.get());
    expect(inFlight.keys.keys).toHaveLength(0);
    expect(inFlight.host.allowedUids).toEqual([1000]);
  });
});
