import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { HostState } from "@muzzle/protocol/host-state";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig, type GrantKeySet } from "./config";
import { createHostSnapshot, type HostSnapshot, reloadSnapshot } from "./host-snapshot";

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

const HOST_ID = "host_0194f0c0-1111-7222-8333-444455556666";

describe("createHostSnapshot", () => {
  test("the freeze is deep: generation, config, host, allow lists, key set, array, entries", () => {
    const entry = { kid: "0123456789abcdef" } as GrantKeySet["keys"][number];
    const keys: GrantKeySet = { keys: [entry] };
    const host = hostState();
    const cfg = config();
    const snap = createHostSnapshot(cfg, host, keys);

    expect(Object.isFrozen(snap)).toBe(true);
    expect(Object.isFrozen(snap.config)).toBe(true);
    expect(Object.isFrozen(snap.host)).toBe(true);
    expect(Object.isFrozen(snap.host.allowedUids)).toBe(true);
    expect(Object.isFrozen(snap.host.allowedExclaves)).toBe(true);
    expect(Object.isFrozen(snap.keys)).toBe(true);
    expect(Object.isFrozen(snap.keys.keys)).toBe(true);
    expect(Object.isFrozen(snap.keys.keys[0])).toBe(true);

    // ESM strict mode: every mutation below throws instead of silently no-op'ing.
    expect(() => {
      (snap as { host: HostState }).host = hostState({ allowedUids: [1] });
    }).toThrow();
    expect(() => (cfg as { maxConcurrentExecs: number }).maxConcurrentExecs++).toThrow();
    expect(() => (host.allowedUids as number[]).push(1)).toThrow();
    expect(() => (host.allowedExclaves as string[]).push("ex_x")).toThrow();
    expect(() => ((host as { hostId: string }).hostId = "host_other")).toThrow();
    expect(() => (keys.keys as GrantKeySet["keys"]).push(entry)).toThrow();
    expect(() => ((keys as { keys: unknown }).keys = [])).toThrow();
    expect(() => ((entry as { kid: string }).kid = "fedcba9876543210")).toThrow();
    expect(snap.host.allowedUids).toEqual([1000]);
    expect(snap.keys.keys.map((key) => key.kid)).toEqual(["0123456789abcdef"]);
  });
});

describe("reloadSnapshot (the SIGHUP decision)", () => {
  test("a healthy reload builds a fresh frozen generation; config identity and ceilings ride over", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    const kid = writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: HOST_ID,
      allowedUids: [1000, 1001],
      allowedExclaves: ["ex_test", "ex_second"],
    });

    const cfg = config({ maxConcurrentExecs: 7 });
    const current = createHostSnapshot(cfg, hostState(), emptyKeys());
    const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

    expect(next.errors).toEqual([]);
    expect(next.snapshot).not.toBe(current);
    expect(Object.isFrozen(next.snapshot)).toBe(true);
    expect(next.snapshot.config).toBe(cfg);
    expect(next.snapshot.config.maxConcurrentExecs).toBe(7);
    expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(next.snapshot.host.allowedUids).toEqual([1000, 1001]);
    expect(next.snapshot.host.allowedExclaves).toEqual(["ex_test", "ex_second"]);
    expect(current.host.allowedUids).toEqual([1000]);
    expect(current.keys.keys).toHaveLength(0);
  });

  test("keys-file failures: corrupt keeps the previous keys, deleted is deny-all", () => {
    const cases = [
      { label: "corrupt", content: "{ broken", errors: 1, kept: true },
      { label: "deleted", content: null, errors: 0, kept: false },
    ];
    for (const c of cases) {
      const dir = tempDir();
      const keysPath = join(dir, "keys.json");
      const hostPath = join(dir, "host.json");
      if (c.content !== null) writeFileSync(keysPath, c.content);
      writeHost(hostPath, {
        v: 1,
        hostId: HOST_ID,
        allowedUids: [1000, 1001],
        allowedExclaves: ["ex_test"],
      });

      // Non-empty previous keys: keeping an empty set would be vacuous.
      const previousKeys = makeKeySet();
      const cfg = config();
      const current = createHostSnapshot(cfg, hostState(), previousKeys.keys);
      const next = reloadSnapshot({ keysPath, hostPath }, current, { enforcePermissions: false });

      expect(next.errors, c.label).toHaveLength(c.errors);
      if (c.kept) {
        expect(next.errors[0], c.label).toContain(keysPath);
        expect(next.errors[0], c.label).toContain("keeping previous keys");
        // Kept BY IDENTITY, and the valid host half still loaded from disk.
        expect(next.snapshot.keys, c.label).toBe(previousKeys.keys);
        expect(
          next.snapshot.keys.keys.map((key) => key.kid),
          c.label,
        ).toEqual([previousKeys.kid]);
      } else {
        expect(next.snapshot.keys.keys, c.label).toEqual([]);
      }
      expect(next.snapshot.host.allowedUids, c.label).toEqual([1000, 1001]);
      expect(next.snapshot).not.toBe(current);
      expect(Object.isFrozen(next.snapshot), c.label).toBe(true);
      expect(next.snapshot.config, c.label).toBe(cfg);
    }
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
      expect(next.errors).toHaveLength(1);
      expect(next.errors[0]).toContain(hostPath);
      expect(next.errors[0]).toContain("keeping previous state");
      expect(next.snapshot.host).toBe(previousHost);
      expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([kid]);
    }
  });

  test("a changed hostId is refused: identity is immutable, keys still load", () => {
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
    expect(next.snapshot.host).toBe(previousHost);
    expect(next.snapshot.host.allowedUids).toEqual([1000]);
    expect(next.snapshot.keys.keys.map((key) => key.kid)).toEqual([kid]);
  });

  test("the SIGHUP pattern: one closure assignment moves the reader to the new generation", () => {
    const dir = tempDir();
    const keysPath = join(dir, "keys.json");
    const hostPath = join(dir, "host.json");
    const kid = writeKeys(keysPath);
    writeHost(hostPath, {
      v: 1,
      hostId: HOST_ID,
      allowedUids: [1000, 1003],
      allowedExclaves: ["ex_test", "ex_third"],
    });

    let current: HostSnapshot = createHostSnapshot(config(), hostState(), emptyKeys());
    const read = (): HostSnapshot => current;
    const inFlight = read();

    const next = reloadSnapshot({ keysPath, hostPath }, read(), { enforcePermissions: false });
    current = next.snapshot;

    expect(read()).toBe(next.snapshot);
    expect(read().keys.keys.map((key) => key.kid)).toEqual([kid]);
    expect(read().host.allowedUids).toEqual([1000, 1003]);
    expect(inFlight).not.toBe(read());
    expect(inFlight.keys.keys).toHaveLength(0);
    expect(inFlight.host.allowedUids).toEqual([1000]);
  });
});
