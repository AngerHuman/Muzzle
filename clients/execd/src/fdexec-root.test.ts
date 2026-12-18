import { afterEach, describe, expect, test } from "bun:test";
import {
  createHash,
  sign as cryptoSign,
  generateKeyPairSync,
  type KeyObject,
  randomUUID,
} from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import { SUDO_GRANT_DOMAIN_PREFIX, type SudoGrantPayload } from "@muzzle/protocol/sudo";
import { type AuditEntry, createAuditSink } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig, type GrantKeySet } from "./config";
import { createHostSnapshot, HostSnapshotHolder } from "./host-snapshot";
import { JtiStore } from "./jti-store";
import { type ExecdSpawnFn, Executor, RunnerError } from "./runner";
import { testShimPath } from "./test-shim";

/**
 * ROOT-ONLY fd-exec tests: the full Executor pipeline as uid 0, where the
 * ownership rules production enforces actually hold (root-owned payloads, a
 * root-owned shim, enforceShimOwnership at its production default).
 *
 * The file skips itself unless the test process runs as root, so the normal
 * `bun test clients/execd/src` run stays green everywhere; run it with:
 *
 *   sudo -n bun test clients/execd/src/fdexec-root.test.ts
 *
 * (or `bun run test:execd-root`). It covers what a non-root process cannot:
 * the production ownership checks, a root run through the real
 * `systemd-run --scope` with the pinned descriptor riding along, and the
 * end-to-end swap proof through the whole pipeline.
 */

const isRoot = process.getuid?.() === 0;
/**
 * The calling agent is never root in this protocol (the grant DTO requires
 * callerUid >= 1): the unprivileged agent calls, the payload runs as root via
 * runAsUid. The test process is root, but the emulated caller is not.
 */
const CALLER_UID = 1000;
const CALLER = { uid: CALLER_UID, pid: 0 };
const testAsRoot = isRoot ? test : test.skip;
const systemdHost = existsSync("/run/systemd/system") && Bun.which("systemd-run") !== null;
const testAsRootWithSystemd = isRoot && systemdHost ? test : test.skip;

const dirs: string[] = [];
const executors: Executor[] = [];
const stores: JtiStore[] = [];

afterEach(async () => {
  for (const executor of executors.splice(0)) await executor.shutdown();
  for (const store of stores.splice(0)) store.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/**
 * Root-owned, non-writable parent for the test tree: the path-chain check
 * walks every directory up to `/`, and /tmp (1777) would refuse every
 * payload. The first candidate that exists with the right ownership wins.
 */
function rootOwnedParent(): string {
  for (const candidate of ["/root", "/var/lib", "/opt", "/usr/local/lib"]) {
    try {
      const stats = statSync(candidate);
      if (stats.isDirectory() && stats.uid === 0 && (stats.mode & 0o022) === 0) return candidate;
    } catch {
      // Try the next candidate.
    }
  }
  throw new Error("root fd-exec tests need a root-owned non-writable parent directory");
}

function tempDir(): string {
  const dir = mkdtempSync(join(rootOwnedParent(), "muzzle-fdexec-root-"));
  dirs.push(dir);
  return dir;
}

function sha256Of(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function config(overrides: Partial<ExecdRuntimeConfig> = {}): ExecdRuntimeConfig {
  return {
    ...EXECD_DEFAULTS,
    maxConcurrentPerUid: 2,
    maxTimeoutMs: 10_000,
    maxOutputBytes: 65_536,
    // PGID-mode tests opt out of the root scope requirement; the scope test
    // below opts back in explicitly.
    requireSystemdScopeForRoot: false,
    ...overrides,
  };
}

function hostState(): HostState {
  return {
    v: 1,
    hostId: "host_fdexec_root",
    allowedUids: [CALLER_UID],
    allowedExclaves: ["ex_test"],
  };
}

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
  return { keys: { keys: [entry], byKid: new Map([[kid, entry]]) }, kid, privateKey };
}

function signGrant(claim: SudoGrantPayload, privateKey: KeyObject) {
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

interface Harness {
  keys: TestKeys;
  executor: Executor;
  holder: HostSnapshotHolder;
  jti: JtiStore;
  entries(): AuditEntry[];
}

function setup(
  options: { configOverrides?: Partial<ExecdRuntimeConfig>; seams?: { spawn?: ExecdSpawnFn } } = {},
): Harness {
  const dir = tempDir();
  // Stage the shim inside the test tree: the production path-chain rule
  // (fdexec.ts assertShimUsable, enforcement on) refuses a shim under /tmp,
  // where the shared test shim lives — every ancestor up to / must be
  // root-owned and non-writable, which tempDir()'s root-owned parent
  // guarantees. The shim is root-owned here, so the production ownership
  // rule (enforceShimOwnership default) applies unrelaxed.
  const shimPath = join(dir, "muzzle-execd-shim");
  copyFileSync(testShimPath(), shimPath);
  chmodSync(shimPath, 0o755);
  const keys = makeKeys();
  const auditLines: string[] = [];
  const audit = createAuditSink((line) => auditLines.push(line));
  const jti = JtiStore.open(join(dir, "jti.db"));
  stores.push(jti);
  const holder = new HostSnapshotHolder(
    createHostSnapshot(config({ shimPath, ...options.configOverrides }), hostState(), keys.keys),
  );
  const executor = new Executor({ snapshot: () => holder.get(), jti, audit }, options.seams ?? {});
  executors.push(executor);
  return {
    keys,
    executor,
    holder,
    jti,
    entries: () => auditLines.map((line) => JSON.parse(line) as AuditEntry),
  };
}

function grantPayload(keys: TestKeys, overrides: Partial<SudoGrantPayload> = {}): SudoGrantPayload {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    v: 1,
    kid: keys.kid,
    alg: "ed25519",
    jti: randomUUID(),
    requestId: "sr_fdexec_root",
    exclaveId: "ex_test",
    hostId: "host_fdexec_root",
    callerUid: CALLER_UID,
    execPath: "/bin/true",
    binarySha256: "ab".repeat(32),
    argv: [],
    cwd: "/",
    runAsUid: 0,
    runAsGid: 0,
    timeoutMs: 5_000,
    maxOutputBytes: 65_536,
    iat: nowSec - 1,
    exp: nowSec + 30,
    ...overrides,
  };
}

/** Compiles a tiny root-owned binary from the given C source. */
function compile(dir: string, name: string, source: string): string {
  const src = join(dir, `${name}.c`);
  const bin = join(dir, name);
  writeFileSync(src, source);
  const cc = ["musl-gcc", "cc", "gcc"].find(
    (candidate) =>
      Bun.spawnSync([candidate, "--version"], {
        stdin: "ignore",
        stdout: "ignore",
        stderr: "ignore",
      }).exitCode === 0,
  );
  if (cc === undefined) throw new Error("root fd-exec tests need a C compiler");
  const built = Bun.spawnSync([cc, "-O2", "-o", bin, src], {
    stdin: "ignore",
    stdout: "ignore",
    stderr: "pipe",
  });
  if (built.exitCode !== 0) throw new Error(`cc failed: ${built.stderr.toString()}`);
  chmodSync(bin, 0o755);
  return bin;
}

/** Compiles a tiny printer binary owned by root (the test process is root). */
function compilePrinter(dir: string, name: string, text: string): string {
  return compile(dir, name, `#include <stdio.h>\nint main(void){printf("${text}\\n");return 0;}\n`);
}

/**
 * Compiles a payload that reports whether it inherited the pinned fd 3: the
 * shim marks the descriptor close-on-exec for ELF payloads, so a correct run
 * prints FD3-CLOSED and exits 0.
 */
function compileFdChecker(dir: string, name: string): string {
  return compile(
    dir,
    name,
    "#include <fcntl.h>\n#include <stdio.h>\n#include <errno.h>\n" +
      'int main(void){if(fcntl(3,F_GETFD)==-1&&errno==EBADF){printf("FD3-CLOSED\\n");return 0;}' +
      'printf("FD3-OPEN\\n");return 1;}\n',
  );
}

async function expectRunnerError(
  promise: Promise<unknown>,
  code: ExecdErrorCode,
): Promise<RunnerError> {
  try {
    await promise;
  } catch (error) {
    if (!(error instanceof RunnerError)) throw error;
    expect(error.code).toBe(code);
    return error;
  }
  throw new Error(`expected a RunnerError with code ${code}`);
}

describe("fd-exec as root: full pipeline", () => {
  testAsRoot("a root exec runs through the shim in PGID mode", async () => {
    const dir = tempDir();
    const payload = compilePrinter(dir, "payload-pgid", "PGID-ROOT-OK");
    const harness = setup({ configOverrides: { useSystemdScope: false } });
    const claim = grantPayload(harness.keys, {
      execPath: payload,
      binarySha256: sha256Of(payload),
    });

    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("PGID-ROOT-OK\n");
    expect(harness.entries().some((entry) => entry.event === "exec" && entry.status === "ok")).toBe(
      true,
    );
  });

  testAsRootWithSystemd(
    "a root exec runs through systemd-run --scope with the pinned fd",
    async () => {
      const dir = tempDir();
      const payload = compilePrinter(dir, "payload-scope", "SCOPE-ROOT-OK");
      // Production defaults for the scope branch: useSystemdScope +
      // requireSystemdScopeForRoot both true, descriptor riding on fd 3.
      const harness = setup({ configOverrides: { requireSystemdScopeForRoot: true } });
      const claim = grantPayload(harness.keys, {
        execPath: payload,
        binarySha256: sha256Of(payload),
      });

      const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

      expect(result.exitCode).toBe(0);
      expect(result.stdout).toBe("SCOPE-ROOT-OK\n");
    },
  );

  testAsRoot("a root PGID exec payload does not inherit the pinned fd 3", async () => {
    const dir = tempDir();
    const payload = compileFdChecker(dir, "fdcheck-pgid");
    const harness = setup({ configOverrides: { useSystemdScope: false } });
    const claim = grantPayload(harness.keys, {
      execPath: payload,
      binarySha256: sha256Of(payload),
    });

    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("FD3-CLOSED\n");
  });

  testAsRootWithSystemd(
    "a root scope exec payload does not inherit the pinned fd 3 either",
    async () => {
      const dir = tempDir();
      const payload = compileFdChecker(dir, "fdcheck-scope");
      const harness = setup({ configOverrides: { requireSystemdScopeForRoot: true } });
      const claim = grantPayload(harness.keys, {
        execPath: payload,
        binarySha256: sha256Of(payload),
      });

      const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

      expect(result.exitCode).toBe(0);
      expect(result.stdout).toBe("FD3-CLOSED\n");
    },
  );

  testAsRoot("a swap between the hash and the spawn still runs the ORIGINAL binary", async () => {
    const dir = tempDir();
    const payload = compilePrinter(dir, "payload-swap", "VERSION-1-ORIGINAL");
    const swapped = compilePrinter(dir, "payload-swapped", "VERSION-2-SWAPPED");
    const grantedHash = sha256Of(payload);

    // The spawn seam performs the swap in the hash-to-spawn window, then
    // delegates to the real spawn — the exact TOCTOU the fd-exec closes.
    let didSwap = false;
    const swappingSpawn: ExecdSpawnFn = (argv, options) => {
      if (!didSwap) {
        didSwap = true;
        renameSync(payload, join(dir, "payload.orig"));
        copyFileSync(swapped, payload);
        chmodSync(payload, 0o755);
      }
      return Bun.spawn(argv, options as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
    };
    const harness = setup({
      configOverrides: { useSystemdScope: false },
      seams: { spawn: swappingSpawn },
    });
    const claim = grantPayload(harness.keys, {
      execPath: payload,
      binarySha256: grantedHash,
    });

    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    // The swap really happened on disk...
    expect(didSwap).toBe(true);
    expect(sha256Of(payload)).not.toBe(grantedHash);
    // ...and no wrong binary ran: the pinned descriptor exec'd the original.
    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("VERSION-1-ORIGINAL\n");
  });

  testAsRoot(
    "a missing shim fails closed before the jti is spent (production ownership rules on)",
    async () => {
      const dir = tempDir();
      const payload = compilePrinter(dir, "payload-noshim", "SHOULD-NOT-RUN");
      const harness = setup({
        configOverrides: { useSystemdScope: false, shimPath: join(dir, "no-shim") },
      });
      const claim = grantPayload(harness.keys, {
        execPath: payload,
        binarySha256: sha256Of(payload),
      });

      const error = await expectRunnerError(
        harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER),
        "exec_failed",
      );
      expect(error.details).toMatchObject({ reason: "shim_missing" });
      // Before the claim: the grant stays valid for a retry.
      expect(harness.jti.claim(claim.jti, claim.exp, Date.now()).ok).toBe(true);
    },
  );

  testAsRoot("a user-writable shim is refused even for root (the write-bit rule)", async () => {
    const dir = tempDir();
    const payload = compilePrinter(dir, "payload-badshim", "SHOULD-NOT-RUN");
    const badShim = join(dir, "writable-shim");
    copyFileSync(testShimPath(), badShim);
    chmodSync(badShim, 0o777);
    const harness = setup({
      configOverrides: { useSystemdScope: false, shimPath: badShim },
    });
    const claim = grantPayload(harness.keys, {
      execPath: payload,
      binarySha256: sha256Of(payload),
    });

    const error = await expectRunnerError(
      harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER),
      "exec_failed",
    );
    expect(error.details).toMatchObject({ reason: "shim_unsafe" });
  });

  testAsRoot(
    "a root-owned shim under a world-writable ancestor is refused (path-chain rule)",
    async () => {
      // The shim itself is root-owned, clean and executable — but one ancestor
      // directory is world-writable, so it could be swapped between the check
      // and the spawn. The chain rule refuses it (fdexec.ts assertShimUsable).
      const dir = tempDir();
      const payload = compilePrinter(dir, "payload-badchain", "SHOULD-NOT-RUN");
      const writableDir = join(dir, "writable");
      mkdirSync(writableDir);
      chmodSync(writableDir, 0o777);
      const badChainShim = join(writableDir, "muzzle-execd-shim");
      copyFileSync(testShimPath(), badChainShim);
      chmodSync(badChainShim, 0o755);
      const harness = setup({
        configOverrides: { useSystemdScope: false, shimPath: badChainShim },
      });
      const claim = grantPayload(harness.keys, {
        execPath: payload,
        binarySha256: sha256Of(payload),
      });

      const error = await expectRunnerError(
        harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER),
        "exec_failed",
      );
      expect(error.details).toMatchObject({ reason: "shim_unsafe" });
      expect(error.message).toContain("not root-owned and non-writable");
      // Refused before the jti is spent: the grant stays valid for a retry.
      expect(harness.jti.claim(claim.jti, claim.exp, Date.now()).ok).toBe(true);
    },
  );

  testAsRoot("cancel through the shim still kills the tree", async () => {
    const dir = tempDir();
    // A root-owned sleep copy as the long-running payload.
    const sleepReal = realpathSync(
      Bun.which("sleep", { PATH: "/usr/sbin:/usr/bin:/sbin:/bin" }) as string,
    );
    const payload = join(dir, "sleep");
    copyFileSync(sleepReal, payload);
    chmodSync(payload, 0o755);
    const harness = setup({ configOverrides: { useSystemdScope: false } });
    const claim = grantPayload(harness.keys, {
      execPath: payload,
      binarySha256: sha256Of(payload),
      argv: ["30"],
      timeoutMs: 30_000,
    });

    const running = harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);
    await Bun.sleep(300);
    expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);
    const result = await running;
    expect(result.signal).not.toBeNull();
    expect(harness.entries().some((entry) => entry.event === "cancelled")).toBe(true);
  });
});
