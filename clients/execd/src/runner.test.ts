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
  linkSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type ExecdErrorCode, encodeExecdOk, MAX_UDS_RESPONSE_BYTES } from "@muzzle/protocol/execd";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { type AuditEntry, createAuditSink } from "./audit";
import { type ExecdConfig, type GrantKeySet } from "./config";
import { JtiStore } from "./jti-store";
import { type LoadedPolicy, type SudoProfile } from "./policy";
import {
  assertRootOwnedPathChain,
  Executor,
  type ExecutorSeams,
  RunnerError,
  systemdScopeArgs,
} from "./runner";

/**
 * The runner pipeline against real binaries: no mocks for spawn, clocks and
 * key sets only. The executor requires root-owned, non-writable binaries, so
 * every test that reaches the binary checks discovers one through the same
 * fixed PATH the runner uses and skips itself when the host has none.
 */

const FIXED_PATH = "/usr/sbin:/usr/bin:/sbin:/bin";
const CALLER_UID = 1000;
const CALLER = { uid: CALLER_UID, pid: process.pid };
const RUN_AS = { uid: process.getuid?.() ?? 0, gid: process.getgid?.() ?? 0 };

const dirs: string[] = [];
const executors: Executor[] = [];
const stores: JtiStore[] = [];

afterEach(async () => {
  for (const executor of executors.splice(0)) await executor.shutdown();
  for (const store of stores.splice(0)) store.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

// --- host fixtures -------------------------------------------------------------------

interface Target {
  command: string;
  execPath: string;
}

/** The first candidate that resolves through the fixed PATH to a root-owned, non-writable file. */
function findTarget(candidates: string[]): Target | null {
  for (const command of candidates) {
    const resolved = Bun.which(command, { PATH: FIXED_PATH });
    if (resolved === null) continue;
    try {
      const execPath = realpathSync(resolved);
      const stats = statSync(execPath);
      if (stats.uid === 0 && (stats.mode & 0o022) === 0) return { command, execPath };
    } catch {
      // Unreadable candidate: try the next one.
    }
  }
  return null;
}

const echoTarget = findTarget(["echo", "env", "true"]);
const shTarget = findTarget(["sh"]);

/**
 * A large root-owned binary for the `prepare` cost tests (F03): hashing it
 * is slow enough to separate "hashed" from "not hashed" and one hash from
 * two, without mocks. Hosts without one ≥ 20 MiB on the fixed PATH skip.
 */
const bigTarget =
  (["dockerd", "containerd", "gh", "docker"]
    .map((command) => findTarget([command]))
    .find(
      (target): target is Target =>
        target !== null && statSync(target.execPath).size >= 20 * 1024 * 1024,
    ) ?? null);

/**
 * A root-owned binary carrying a setuid/setgid bit (F08): where the host has
 * none on the fixed PATH the tests skip themselves.
 */
const setuidTarget = findTarget(["passwd", "mount", "su"]);

const testWithBinary = echoTarget === null ? test.skip : test;
const testWithSh = shTarget === null ? test.skip : test;
const testWithBigBinary = bigTarget === null ? test.skip : test;
const testWithSetuid = setuidTarget === null ? test.skip : test;

/**
 * True when the host can reach `spawnProcess`'s systemd branch at all (the
 * same two inputs `runner.ts`'s `systemdScopeAvailable()` checks besides the
 * flags: the `systemd-run` binary and the real-systemd directory, which is
 * not exported — the literal mirrors `SYSTEMD_SYSTEM_DIR`). The spawn
 * fallback tests skip themselves on hosts without one.
 */
const systemdHostReady =
  Bun.which("systemd-run", { PATH: FIXED_PATH }) !== null && existsSync("/run/systemd/system");
const testWithSystemdHost = systemdHostReady ? test : test.skip;

function requireTarget(target: Target | null, what: string): Target {
  if (target === null) throw new Error(`test requires a root-owned ${what}`);
  return target;
}

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-runner-"));
  dirs.push(dir);
  return dir;
}

function sha256Of(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function outputSha256(stdout: string, stderr: string): string {
  return createHash("sha256")
    .update(Buffer.from(stdout, "utf8"))
    .update(Buffer.from([0x00]))
    .update(Buffer.from(stderr, "utf8"))
    .digest("hex");
}

// --- config, keys, policy --------------------------------------------------------------

function config(overrides: Partial<ExecdConfig> = {}): ExecdConfig {
  return {
    v: 1,
    hostId: "host_test",
    socketPath: "/run/muzzle/exec.sock",
    socketGroup: "muzzle-sudo",
    jtiDbPath: "/var/lib/muzzle-execd/jti.db",
    allowedUids: [CALLER_UID],
    maxGrantTtlSec: 60,
    clockSkewSec: 5,
    maxConcurrentExecs: 2,
    maxConcurrentPerUid: 1,
    defaultTimeoutMs: 5_000,
    maxTimeoutMs: 10_000,
    maxOutputBytes: 65_536,
    useSystemdScope: false,
    // Pinned to `false` so the suite is deterministic on root hosts too (the
    // base profiles run as the test uid); the `scope_required` test opts in
    // explicitly. The loader default (`true`) is covered in `config.test.ts`.
    requireSystemdScopeForRoot: false,
    ...overrides,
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

/** Mirrors `server/src/features/sudo/signing.ts` — the two lines the Hub signs. */
function signGrant(claim: SudoGrantPayload, privateKey: KeyObject): SudoGrantEnvelope {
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

function testProfile(execPath: string, name: string, overrides: Partial<SudoProfile> = {}) {
  return {
    name,
    execPath,
    argv: [{ regex: "^.*$" }],
    allowedCwd: ["/"],
    runAsUid: RUN_AS.uid,
    runAsGid: RUN_AS.gid,
    env: {},
    maxTimeoutMs: 10_000,
    maxOutputBytes: 1_048_576,
    ...overrides,
  } satisfies SudoProfile;
}

function shTestProfile(execPath: string, overrides: Partial<SudoProfile> = {}): SudoProfile {
  return testProfile(execPath, "sh-test", {
    argv: [{ literal: "-c" }, { regex: "^.*$" }],
    ...overrides,
  });
}

interface Harness {
  keys: TestKeys;
  executor: Executor;
  auditLines: string[];
  entries(): AuditEntry[];
}

function setup(
  profiles: SudoProfile[],
  options: {
    configOverrides?: Partial<ExecdConfig>;
    policyHash?: string | null;
    /** The internal spawn seam (F05); production never sets it. */
    seams?: ExecutorSeams;
  } = {},
): Harness {
  const dir = tempDir();
  const keys = makeKeys();
  const auditLines: string[] = [];
  const audit = createAuditSink((line) => auditLines.push(line));
  const currentPolicy: LoadedPolicy = {
    policyHash: options.policyHash === undefined ? "b".repeat(64) : options.policyHash,
    // Every grant the harness signs rides `ex_test`; an empty list is deny-all.
    allowedExclaves: ["ex_test"],
    profiles,
    error: null,
  };
  const jti = JtiStore.open(join(dir, "jti.db"));
  stores.push(jti);
  const executor = new Executor(
    {
      config: config(options.configOverrides),
      keys: () => keys.keys,
      policy: () => currentPolicy,
      jti,
      audit,
    },
    options.seams,
  );
  executors.push(executor);
  return {
    keys,
    executor,
    auditLines,
    entries: () => auditLines.map((line) => JSON.parse(line) as AuditEntry),
  };
}

function grantPayload(keys: TestKeys, overrides: Partial<SudoGrantPayload> = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    v: 1 as const,
    kid: keys.kid,
    alg: "ed25519" as const,
    jti: randomUUID(),
    requestId: "sr_runner_test",
    exclaveId: "ex_test",
    hostId: "host_test",
    callerUid: CALLER_UID,
    profile: null,
    execPath: echoTarget?.execPath ?? "/bin/true",
    binarySha256: echoTarget === null ? "ab".repeat(32) : sha256Of(echoTarget.execPath),
    argv: ["hi"],
    cwd: "/",
    runAsUid: RUN_AS.uid,
    runAsGid: RUN_AS.gid,
    timeoutMs: 5_000,
    maxOutputBytes: 65_536,
    iat: nowSec - 1,
    exp: nowSec + 30,
    ...overrides,
  } satisfies SudoGrantPayload;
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

/**
 * True while `pid` still exists. `process.kill(pid, 0)` throws ESRCH once the
 * child is reaped, so a `false` here proves the process is gone even on a
 * platform that does not surface `SIGKILL` through `signalCode`.
 */
function processAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/**
 * The SIGKILL-escalation fixture: `sh` traps SIGTERM to ignore it, and dash
 * propagates the ignored disposition to `sleep`, so the WHOLE tree survives
 * SIGTERM — only the `KILL_GRACE_MS` escalation can end it. The `echo $$`
 * lets the test read the spawned pid and check ESRCH directly.
 */
function trapTermScript(pidFile: string): string {
  return `echo $$ > ${pidFile}; trap "" TERM; sleep 60`;
}

// --- prepare ---------------------------------------------------------------------------

describe("Executor.prepare", () => {
  testWithBinary("resolves the binary, hashes it and returns the profile ceilings", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const dir = tempDir();
    // 0555: not owner-writable for the caller uid, and no group/world write.
    chmodSync(dir, 0o555);
    const cwd = realpathSync(dir);
    const harness = setup([testProfile(target.execPath, "echo-test", { allowedCwd: [cwd, "/"] })]);

    const result = await harness.executor.prepare(
      { command: target.command, args: ["hi"], cwd: dir },
      CALLER_UID,
    );

    expect(result).toEqual({
      hostId: "host_test",
      callerUid: CALLER_UID,
      profile: "echo-test",
      command: target.command,
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
      cwd,
      maxTimeoutMs: 10_000,
      maxOutputBytes: 1_048_576,
    });
    // A successful prepare never audits.
    expect(harness.auditLines).toHaveLength(0);
  });

  test("refuses a command that is not a bare name", async () => {
    const harness = setup([]);
    for (const command of ["", "echo/hi", ".", "..", "x".repeat(1025)]) {
      const error = await expectRunnerError(
        harness.executor.prepare({ command }, CALLER_UID),
        "policy_denied",
      );
      expect(error.details).toMatchObject({ reason: "command" });
    }
  });

  test("refuses an unknown command with binary_not_found", async () => {
    const harness = setup([]);
    await expectRunnerError(
      harness.executor.prepare({ command: "definitely-not-a-muzzle-binary" }, CALLER_UID),
      "binary_not_found",
    );
  });

  testWithBinary("refuses a command outside every profile", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([]); // deny-all profiles, but a loaded policy hash
    const error = await expectRunnerError(
      harness.executor.prepare({ command: target.command }, CALLER_UID),
      "policy_denied",
    );
    expect(error.details).toMatchObject({ reason: "profile" });
  });

  testWithBinary("refuses when the host policy is unavailable", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")], { policyHash: null });
    await expectRunnerError(
      harness.executor.prepare({ command: target.command }, CALLER_UID),
      "policy_unavailable",
    );
  });

  testWithBinary("refuses a named profile that does not match", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")]);
    const error = await expectRunnerError(
      harness.executor.prepare({ command: target.command, profile: "other" }, CALLER_UID),
      "policy_denied",
    );
    expect(error.details).toMatchObject({ reason: "profile" });
  });

  testWithBinary("refuses a cwd the caller can write or that is not a directory", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")]);

    // mkdtemp is 0700 and owned by the test uid: owner-writable => denied.
    const private0700 = tempDir();
    const ownerWritable = await expectRunnerError(
      harness.executor.prepare({ command: target.command, cwd: private0700 }, CALLER_UID),
      "policy_denied",
    );
    expect(ownerWritable.details).toMatchObject({ reason: "cwd" });

    // Group/world-writable is denied regardless of ownership (non-root tests
    // cannot chown, so the caller happens to be the owner as well).
    const groupWritable = tempDir();
    chmodSync(groupWritable, 0o775);
    const otherWritable = await expectRunnerError(
      harness.executor.prepare({ command: target.command, cwd: groupWritable }, CALLER_UID),
      "policy_denied",
    );
    expect(otherWritable.details).toMatchObject({ reason: "cwd" });

    // A file is not a directory; a missing path does not resolve at all.
    const filePath = join(tempDir(), "file.txt");
    writeFileSync(filePath, "x");
    const notADirectory = await expectRunnerError(
      harness.executor.prepare({ command: target.command, cwd: filePath }, CALLER_UID),
      "policy_denied",
    );
    expect(notADirectory.details).toMatchObject({ reason: "cwd" });

    const missing = await expectRunnerError(
      harness.executor.prepare(
        { command: target.command, cwd: join(tempDir(), "nope") },
        CALLER_UID,
      ),
      "policy_denied",
    );
    expect(missing.details).toMatchObject({ reason: "cwd" });
  });

  testWithBinary("enforces the argv limits with bad_request", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    // `rest` admits the full 128-arg tail; the limit checks fire before the
    // profile match, so the three violations never reach it.
    const harness = setup([
      testProfile(target.execPath, "echo-test", {
        argv: [],
        rest: { regex: "^.*$", maxItems: 128 },
      }),
    ]);

    await expectRunnerError(
      harness.executor.prepare(
        { command: target.command, args: Array.from({ length: 129 }, () => "x") },
        CALLER_UID,
      ),
      "bad_request",
    );
    await expectRunnerError(
      harness.executor.prepare({ command: target.command, args: ["a\0b"] }, CALLER_UID),
      "bad_request",
    );
    await expectRunnerError(
      harness.executor.prepare({ command: target.command, args: ["x".repeat(1025)] }, CALLER_UID),
      "bad_request",
    );
    // 128 args is exactly the cap and must pass the limit check.
    const result = await harness.executor.prepare(
      { command: target.command, args: Array.from({ length: 128 }, () => "x") },
      CALLER_UID,
    );
    expect(result.argv).toHaveLength(128);
  });

  testWithBigBinary("refuses a denied request before hashing the binary", async () => {
    const target = requireTarget(bigTarget, "big binary");
    const harness = setup([testProfile(target.execPath, "big-test")]);

    // Warm the page cache so both measurements read from memory.
    await harness.executor.prepare({ command: target.command, args: ["x"] }, CALLER_UID);

    const hashedStarted = Date.now();
    await harness.executor.prepare({ command: target.command, args: ["x"] }, CALLER_UID);
    const hashedMs = Date.now() - hashedStarted;

    // A request that fails the profile match must refuse WITHOUT the hash:
    // clearly cheaper than the successful (hashing) prepare above (F03).
    const deniedStarted = Date.now();
    await expectRunnerError(
      harness.executor.prepare(
        { command: target.command, args: ["x"], profile: "other" },
        CALLER_UID,
      ),
      "policy_denied",
    );
    const deniedMs = Date.now() - deniedStarted;

    expect(deniedMs).toBeLessThan(Math.max(1, hashedMs / 2));
  });

  testWithBigBinary("single-flights concurrent prepares of one binary", async () => {
    const target = requireTarget(bigTarget, "big binary");
    const harness = setup([testProfile(target.execPath, "big-test")]);
    const prepareOnce = () =>
      harness.executor.prepare({ command: target.command, args: ["x"] }, CALLER_UID);

    await prepareOnce(); // warm

    const concurrentStarted = Date.now();
    const [a, b] = await Promise.all([prepareOnce(), prepareOnce()]);
    const concurrentMs = Date.now() - concurrentStarted;

    const sequentialStarted = Date.now();
    await prepareOnce();
    await prepareOnce();
    const sequentialMs = Date.now() - sequentialStarted;

    // Both callers receive the same pinned hash ...
    expect(a.binarySha256).toBe(b.binarySha256);
    // ... and the pair costs one stream, not two (F03).
    expect(concurrentMs).toBeLessThan(sequentialMs);
  });
});

// --- setuid/setgid bits (F08) ----------------------------------------------------------------

describe("setuid/setgid bits", () => {
  testWithSetuid("a non-root profile refuses a setuid binary in prepare", async () => {
    const target = requireTarget(setuidTarget, "setuid binary");
    const harness = setup([testProfile(target.execPath, "setuid-test")]);

    const error = await expectRunnerError(
      harness.executor.prepare({ command: target.command, args: ["x"] }, CALLER_UID),
      "binary_unsafe",
    );
    expect(error.details).toMatchObject({ execPath: target.execPath });
  });

  testWithSetuid("a root profile may keep a setuid binary", async () => {
    const target = requireTarget(setuidTarget, "setuid binary");
    const harness = setup([
      testProfile(target.execPath, "setuid-root", { runAsUid: 0, runAsGid: 0 }),
    ]);

    const result = await harness.executor.prepare(
      { command: target.command, args: ["x"] },
      CALLER_UID,
    );
    expect(result.profile).toBe("setuid-root");
  });

  testWithSetuid(
    "exec refuses the setuid binary for a non-root runAs before spending the jti",
    async () => {
      const target = requireTarget(setuidTarget, "setuid binary");
      const harness = setup([testProfile(target.execPath, "setuid-test")]);
      const envelope = signGrant(
        grantPayload(harness.keys, {
          execPath: target.execPath,
          binarySha256: sha256Of(target.execPath),
          argv: ["x"],
        }),
        harness.keys.privateKey,
      );

      await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_unsafe");
      // The refusal lands before `jti.claim`: the retry refuses identically
      // instead of `grant_replayed`.
      await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_unsafe");
    },
  );
});

// --- exec ----------------------------------------------------------------------------

describe("Executor.exec", () => {
  testWithBinary("runs a signed grant and returns the capped output", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")]);
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });

    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    expect(result.jti).toBe(claim.jti);
    expect(result.requestId).toBe("sr_runner_test");
    expect(result.exitCode).toBe(0);
    expect(result.signal).toBeNull();
    expect(result.stdout).toBe("hi\n");
    expect(result.stderr).toBe("");
    expect(result.stdoutBytes).toBe(3);
    expect(result.stderrBytes).toBe(0);
    expect(result.stdoutTruncated).toBe(false);
    expect(result.stderrTruncated).toBe(false);
    expect(result.outputSha256).toBe(outputSha256("hi\n", ""));
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithBinary("refuses a replayed grant", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")]);
    const envelope = signGrant(
      grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
      }),
      harness.keys.privateKey,
    );

    const first = await harness.executor.exec(envelope, CALLER);
    expect(first.stdout).toBe("hi\n");
    await expectRunnerError(harness.executor.exec(envelope, CALLER), "grant_replayed");

    const entries = harness.entries();
    expect(entries.map((entry) => entry.event)).toEqual(["exec", "refused"]);
    expect(entries[1]?.status).toBe("error");
    expect(entries[1]?.reason).toBe("grant_replayed");
  });

  testWithBinary("detects a binary swapped after prepare (binary_changed)", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")]);
    const envelope = signGrant(
      grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: "cd".repeat(32), // the file's real hash differs
      }),
      harness.keys.privateKey,
    );

    await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_changed");
  });

  test("refuses a user-owned binary in a user-writable directory", async () => {
    // The P1 fixture: a user-owned executable under a mkdtemp parent. The
    // file check and the path-chain check both answer `binary_unsafe`, and
    // the refusal lands before `jti.claim`: the retry must refuse identically
    // instead of spending the grant into `grant_replayed`.
    const dir = tempDir();
    const binary = join(dir, "muzzle-user-owned");
    writeFileSync(binary, "#!/bin/sh\nexit 0\n");
    chmodSync(binary, 0o755);
    const harness = setup([testProfile(binary, "user-owned-bin")]);
    const claim = grantPayload(harness.keys, {
      execPath: binary,
      binarySha256: sha256Of(binary),
      argv: ["hi"],
    });
    const envelope = signGrant(claim, harness.keys.privateKey);

    await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_unsafe");
    await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_unsafe");
  });

  testWithBinary("refuses a root-owned binary under a user-writable parent", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    // The substitution vector the path-chain check closes: a root-owned file
    // (a hardlink shares the inode, so the file check passes) inside a
    // user-owned 0700 directory. The parent must share the binary's
    // filesystem; where the link fails (EXDEV) the copy fallback still lands
    // on `binary_unsafe` through the file check, so only the hardlink path
    // pins `details.directory`.
    const parent = realpathSync(mkdtempSync(join(process.cwd(), "muzzle-chain-")));
    dirs.push(parent);
    const linked = join(parent, target.command);
    let viaHardlink = true;
    try {
      linkSync(target.execPath, linked);
    } catch {
      viaHardlink = false;
      copyFileSync(target.execPath, linked);
      chmodSync(linked, 0o755);
    }
    const harness = setup([testProfile(linked, "chain-test")]);
    const claim = grantPayload(harness.keys, {
      execPath: linked,
      binarySha256: sha256Of(linked),
      argv: ["hi"],
    });

    const error = await expectRunnerError(
      harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER),
      "binary_unsafe",
    );
    if (viaHardlink) {
      expect(error.details).toMatchObject({ directory: parent });
    }
  });

  testWithBinary("root profiles fail closed without a systemd scope", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup(
      [testProfile(target.execPath, "root-test", { runAsUid: 0, runAsGid: 0 })],
      { configOverrides: { requireSystemdScopeForRoot: true } },
    );
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      runAsUid: 0,
      runAsGid: 0,
    });
    const envelope = signGrant(claim, harness.keys.privateKey);

    const error = await expectRunnerError(harness.executor.exec(envelope, CALLER), "exec_failed");
    expect(error.details).toMatchObject({ reason: "scope_required" });
    // The refusal must not spend the grant: the retry refuses identically
    // instead of `grant_replayed`.
    const retry = await expectRunnerError(harness.executor.exec(envelope, CALLER), "exec_failed");
    expect(retry.details).toMatchObject({ reason: "scope_required" });
  });

  test("refuses a grant minted for another uid (peer_unauthorized)", async () => {
    const harness = setup([]);
    const claim = grantPayload(harness.keys, { callerUid: CALLER_UID + 1 });
    const error = await expectRunnerError(
      harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER),
      "peer_unauthorized",
    );
    expect(error.details).toMatchObject({ reason: "caller_uid" });
  });

  testWithSh("times out a sleeping command and audits `timeout`", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    const harness = setup([shTestProfile(sh.execPath)]);
    const claim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "sleep 5"],
      timeoutMs: 1_000,
    });

    const started = Date.now();
    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    expect(result.signal).not.toBeNull();
    expect(result.exitCode).toBeNull();
    expect(Date.now() - started).toBeLessThan(4_000);
    expect(result.durationMs).toBeLessThan(4_000);
    const entry = harness.entries().find((item) => item.event === "timeout");
    expect(entry?.status).toBe("timeout");
    expect(entry?.jti).toBe(claim.jti);
  });

  testWithSh("cancel kills the tree and only the owning uid may cancel", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    const harness = setup([shTestProfile(sh.execPath)]);
    const claim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "sleep 30"],
      timeoutMs: 10_000,
    });

    const started = Date.now();
    const running = harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);
    await Bun.sleep(200);
    expect(harness.executor.cancel(claim.jti, CALLER_UID + 1)).toBe(false);
    expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);

    const result = await running;
    expect(result.signal).not.toBeNull();
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(harness.entries().some((entry) => entry.event === "cancelled")).toBe(true);
    expect(harness.executor.inFlight).toBe(0);
  });

  test("cancel during the binary re-check leaves the jti unspent and spawns nothing", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")]);
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });
    const envelope = signGrant(claim, harness.keys.privateKey);

    // `exec` runs synchronously up to `sha256File`, so the slot exists and
    // the cancel lands while the binary is still being hashed (F02): the
    // entry is flagged before the spawn, the grant stays unspent.
    const running = harness.executor.exec(envelope, CALLER);
    expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);

    const result = await running;
    expect(result.stdout).toBe("");
    expect(result.stderr).toBe("");
    expect(result.exitCode).toBeNull();
    expect(result.signal).toBe("SIGTERM");
    expect(harness.entries().some((entry) => entry.event === "cancelled")).toBe(true);

    // The jti was never claimed: the same envelope runs instead of replaying.
    const retry = await harness.executor.exec(envelope, CALLER);
    expect(retry.stdout).toBe("hi\n");
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithSh("a concurrent replay of an in-flight jti keeps the running slot", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    const harness = setup([shTestProfile(sh.execPath)], {
      configOverrides: { maxConcurrentPerUid: 2 },
    });
    const claim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "sleep 30"],
      timeoutMs: 10_000,
    });
    const envelope = signGrant(claim, harness.keys.privateKey);

    const running = harness.executor.exec(envelope, CALLER);
    await Bun.sleep(200);
    // The second call must be refused without deleting the first call's slot.
    await expectRunnerError(harness.executor.exec(envelope, CALLER), "grant_replayed");
    expect(harness.executor.inFlight).toBe(1);

    expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);
    const result = await running;
    expect(result.signal).not.toBeNull();
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithSh("the second concurrent exec for one uid is executor_busy", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    const harness = setup([shTestProfile(sh.execPath)]);
    const firstClaim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "sleep 2"],
    });
    const first = harness.executor.exec(signGrant(firstClaim, harness.keys.privateKey), CALLER);

    const secondClaim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "true"],
    });
    await expectRunnerError(
      harness.executor.exec(signGrant(secondClaim, harness.keys.privateKey), CALLER),
      "executor_busy",
    );
    // The refused call must not have deleted the running call's slot.
    expect(harness.executor.inFlight).toBe(1);

    const result = await first;
    expect(result.exitCode).toBe(0);
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithSh("truncates output past the cap without SIGPIPE", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    const harness = setup([shTestProfile(sh.execPath, { maxOutputBytes: 4_096 })]);
    const claim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "head -c 200000 /dev/zero"],
      // The Hub mints its 1 MiB default; the narrow profile must clamp it,
      // not refuse the grant (regression for the Phase 3 planning P0).
      maxOutputBytes: 1_048_576,
    });

    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    expect(result.exitCode).toBe(0);
    expect(result.stdoutTruncated).toBe(true);
    // `stdoutBytes` is what the process produced; the retained prefix is 4 KiB.
    expect(result.stdoutBytes).toBe(200_000);
    expect(Buffer.byteLength(result.stdout, "utf8")).toBe(4_096);
    expect(result.stderrBytes).toBe(0);
    expect(result.outputSha256).toBe(outputSha256("\0".repeat(4_096), ""));
  });

  testWithSh("shares one output budget so the frame fits the 4 MiB response cap", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    const harness = setup([shTestProfile(sh.execPath, { maxOutputBytes: 1_048_576 })], {
      configOverrides: { maxOutputBytes: 1_048_576 },
    });
    // 1 MiB of NUL bytes on EACH stream — the worst-case JSON inflation
    // (every raw byte escapes to six chars). Pre-fix each stream kept the
    // full 1 MiB cap, so the frame blew past 4 MiB and the caller got
    // `too_large` AFTER the root command had already run (F15).
    const claim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "head -c 1048576 /dev/zero; head -c 1048576 /dev/zero >&2"],
      maxOutputBytes: 1_048_576,
    });

    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    expect(result.exitCode).toBe(0);
    // Both streams produced their full 1 MiB; both are cut by the budget.
    expect(result.stdoutBytes).toBe(1_048_576);
    expect(result.stderrBytes).toBe(1_048_576);
    expect(result.stdoutTruncated).toBe(true);
    expect(result.stderrTruncated).toBe(true);
    // The retained pool is shared: together the two prefixes stay inside the
    // frame budget ...
    const retained =
      Buffer.byteLength(result.stdout, "utf8") + Buffer.byteLength(result.stderr, "utf8");
    expect(retained).toBeGreaterThan(0);
    expect(retained).toBeLessThanOrEqual(Math.floor((MAX_UDS_RESPONSE_BYTES - 8 * 1024) / 6));
    // ... so the ok frame fits `MAX_UDS_RESPONSE_BYTES` verbatim.
    expect(Buffer.byteLength(encodeExecdOk(1, result), "utf8")).toBeLessThanOrEqual(
      MAX_UDS_RESPONSE_BYTES,
    );
  });

  testWithBinary("audits one compact line per exec without raw output", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")]);
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });

    await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    const entries = harness.entries();
    expect(entries).toHaveLength(1);
    const [entry] = entries;
    expect(entry?.event).toBe("exec");
    expect(entry?.status).toBe("ok");
    expect(entry?.hostId).toBe("host_test");
    expect(entry?.jti).toBe(claim.jti);
    expect(entry?.requestId).toBe("sr_runner_test");
    expect(entry?.exclaveId).toBe("ex_test");
    expect(entry?.callerUid).toBe(CALLER_UID);
    expect(entry?.callerPid).toBe(process.pid);
    expect(entry?.profile).toBe("echo-test");
    expect(entry?.execPath).toBe(target.execPath);
    expect(entry?.binarySha256).toBe(sha256Of(target.execPath));
    // The raw argv stays out of the line: count + digest only (F24).
    expect(entry?.argvCount).toBe(1);
    expect(entry?.argvSha256).toBe(createHash("sha256").update("hi").digest("hex"));
    expect(entry?.cwd).toBe("/");
    expect(entry?.exitCode).toBe(0);
    expect(entry?.signal).toBeNull();
    expect(entry?.stdoutBytes).toBe(3);
    expect(entry?.stderrBytes).toBe(0);
    expect(entry?.outputSha256).toBe(outputSha256("hi\n", ""));
    expect(typeof entry?.durationMs).toBe("number");
    // Raw output and env never reach journald.
    const keys = Object.keys(entry ?? {});
    expect(keys).not.toContain("stdout");
    expect(keys).not.toContain("stderr");
    expect(keys).not.toContain("env");
    expect(keys).not.toContain("argv");
  });

  testWithSh(
    "shutdown during the binary re-check does not wait for the command timeout",
    async () => {
      const sh = requireTarget(shTarget, "sh binary");
      const harness = setup([shTestProfile(sh.execPath)]);
      const claim = grantPayload(harness.keys, {
        execPath: sh.execPath,
        binarySha256: sha256Of(sh.execPath),
        argv: ["-c", "sleep 30"],
        timeoutMs: 10_000,
      });
      const envelope = signGrant(claim, harness.keys.privateKey);

      // `shutdown()` lands while `sha256File` is still streaming: pre-fix the
      // exec spawned `sleep 30` anyway and `drain()` only settled when the
      // SIGKILL escalation killed it (seconds later). The flag `drain()` sets
      // must stop the exec before the spawn (F02).
      const running = harness.executor.exec(envelope, CALLER);
      const started = Date.now();
      await harness.executor.shutdown();
      const elapsed = Date.now() - started;

      const result = await running;
      expect(result.stdout).toBe("");
      expect(result.signal).toBe("SIGTERM");
      expect(elapsed).toBeLessThan(2_000);
      expect(harness.executor.inFlight).toBe(0);
    },
  );

  testWithSh("shutdown kills the running tree and is idempotent", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    const harness = setup([shTestProfile(sh.execPath)]);
    const claim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "sleep 30"],
      timeoutMs: 10_000,
    });

    const running = harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);
    await Bun.sleep(200);
    await harness.executor.shutdown();

    const result = await running;
    expect(result.signal).not.toBeNull();
    expect(harness.executor.inFlight).toBe(0);
    // Idempotent: a second shutdown resolves instead of double-signalling.
    await harness.executor.shutdown();
  });
});

// --- systemd-run start failure (P1: no silent PGID fallback for root) ----------------------

/**
 * The spawn seam the two fallback tests inject: `systemd-run` fails to
 * start; every other argv spawns for real. This is the only way to reach the
 * `spawnProcess` catch off a host where `systemd-run` starts fine.
 */
const failingSystemdRun = (argv: string[]) => {
  if (argv[0]?.endsWith("systemd-run")) throw new Error("systemd-run failed to start");
  return Bun.spawn(argv, { stdin: "ignore", stdout: "pipe", stderr: "pipe" });
};

describe("spawnProcess fallback on systemd-run failure", () => {
  testWithSystemdHost(
    "a root profile refuses with scope_required instead of demoting to the PGID spawn",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      // The pre-claim `systemdScopeAvailable()` check passes (the host has
      // systemd-run), so the refusal can only come from the spawn failing —
      // the exact silent-fallback hole this pins.
      const harness = setup(
        [testProfile(target.execPath, "root-test", { runAsUid: 0, runAsGid: 0 })],
        {
          configOverrides: { useSystemdScope: true, requireSystemdScopeForRoot: true },
          seams: { spawn: failingSystemdRun },
        },
      );
      const claim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
        runAsUid: 0,
        runAsGid: 0,
      });

      const error = await expectRunnerError(
        harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER),
        "exec_failed",
      );
      expect(error.details).toMatchObject({ reason: "scope_required" });
    },
  );

  testWithSystemdHost("a non-root profile still falls back to the PGID spawn", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup([testProfile(target.execPath, "echo-test")], {
      configOverrides: { useSystemdScope: true },
      seams: { spawn: failingSystemdRun },
    });
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });

    const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("hi\n");
  });
});

// --- SIGKILL escalation --------------------------------------------------------------------

describe("SIGKILL escalation", () => {
  /**
   * The shared shape of the three escalation cases: a child that ignores
   * SIGTERM, one of timeout / cancel / shutdown, and the proof that the
   * `KILL_GRACE_MS` timer actually fired. A missing killTimer would leave the
   * child sleeping forever, so every case must fail loudly (test timeout or
   * the < 6s bound) rather than pass quietly. The bound is timeout-or-cancel
   * latency + KILL_GRACE_MS + slack; KILL_GRACE_MS itself stays 3s.
   */
  testWithSh(
    "timeout escalates SIGTERM to SIGKILL and audits `timeout`",
    async () => {
      const sh = requireTarget(shTarget, "sh binary");
      const dir = tempDir();
      const pidFile = join(dir, "child.pid");
      const harness = setup([shTestProfile(sh.execPath)]);
      const claim = grantPayload(harness.keys, {
        execPath: sh.execPath,
        binarySha256: sha256Of(sh.execPath),
        argv: ["-c", trapTermScript(pidFile)],
        timeoutMs: 1_000,
      });

      const started = Date.now();
      const result = await harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);

      expect(Date.now() - started).toBeLessThan(6_000);
      const childPid = Number(readFileSync(pidFile, "utf8").trim());
      expect(childPid).toBeGreaterThan(0);
      // The escalation must be visible: either the kernel reports SIGKILL as
      // the death signal, or the process is simply gone (ESRCH).
      expect(result.signal === "SIGKILL" || !processAlive(childPid)).toBe(true);
      const entry = harness.entries().find((item) => item.event === "timeout");
      expect(entry?.status).toBe("timeout");
      expect(entry?.jti).toBe(claim.jti);
    },
    10_000,
  );

  testWithSh(
    "cancel escalates SIGTERM to SIGKILL against a TERM-ignoring child",
    async () => {
      const sh = requireTarget(shTarget, "sh binary");
      const dir = tempDir();
      const pidFile = join(dir, "child.pid");
      const harness = setup([shTestProfile(sh.execPath)]);
      const claim = grantPayload(harness.keys, {
        execPath: sh.execPath,
        binarySha256: sha256Of(sh.execPath),
        argv: ["-c", trapTermScript(pidFile)],
        timeoutMs: 10_000,
      });

      const started = Date.now();
      const running = harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);
      await Bun.sleep(200);
      expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);

      const result = await running;
      expect(Date.now() - started).toBeLessThan(6_000);
      const childPid = Number(readFileSync(pidFile, "utf8").trim());
      expect(childPid).toBeGreaterThan(0);
      expect(result.signal === "SIGKILL" || !processAlive(childPid)).toBe(true);
      expect(harness.entries().some((entry) => entry.event === "cancelled")).toBe(true);
      expect(harness.executor.inFlight).toBe(0);
    },
    10_000,
  );

  testWithSh(
    "shutdown escalates SIGTERM to SIGKILL against a TERM-ignoring child",
    async () => {
      const sh = requireTarget(shTarget, "sh binary");
      const dir = tempDir();
      const pidFile = join(dir, "child.pid");
      const harness = setup([shTestProfile(sh.execPath)]);
      const claim = grantPayload(harness.keys, {
        execPath: sh.execPath,
        binarySha256: sha256Of(sh.execPath),
        argv: ["-c", trapTermScript(pidFile)],
        timeoutMs: 10_000,
      });

      const started = Date.now();
      const running = harness.executor.exec(signGrant(claim, harness.keys.privateKey), CALLER);
      await Bun.sleep(200);
      await harness.executor.shutdown();

      const result = await running;
      expect(Date.now() - started).toBeLessThan(6_000);
      const childPid = Number(readFileSync(pidFile, "utf8").trim());
      expect(childPid).toBeGreaterThan(0);
      expect(result.signal === "SIGKILL" || !processAlive(childPid)).toBe(true);
      expect(harness.executor.inFlight).toBe(0);
    },
    10_000,
  );
});

// --- global concurrency ceiling --------------------------------------------------------------

describe("Executor.exec concurrency ceilings", () => {
  testWithSh("the global maxConcurrentExecs refuses another uid while a slot is busy", async () => {
    const sh = requireTarget(shTarget, "sh binary");
    // Per-uid allows 2, so the per-uid ceiling would admit a second uid; the
    // GLOBAL ceiling of 1 must be the one that refuses.
    const harness = setup([shTestProfile(sh.execPath)], {
      configOverrides: { maxConcurrentExecs: 1, maxConcurrentPerUid: 2 },
    });
    const firstClaim = grantPayload(harness.keys, {
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "sleep 5"],
      timeoutMs: 10_000,
    });
    const first = harness.executor.exec(signGrant(firstClaim, harness.keys.privateKey), CALLER);
    await Bun.sleep(200); // let the first call reserve its slot and spawn

    const otherCaller = { uid: CALLER_UID + 1, pid: process.pid };
    const secondClaim = grantPayload(harness.keys, {
      callerUid: CALLER_UID + 1,
      execPath: sh.execPath,
      binarySha256: sha256Of(sh.execPath),
      argv: ["-c", "true"],
    });
    const secondEnvelope = signGrant(secondClaim, harness.keys.privateKey);

    const error = await expectRunnerError(
      harness.executor.exec(secondEnvelope, otherCaller),
      "executor_busy",
    );
    // The refusal names the slot ceiling, not the per-uid one.
    expect(error.message).toContain("slot");
    expect(harness.executor.inFlight).toBe(1);

    harness.executor.cancel(firstClaim.jti, CALLER_UID);
    const firstResult = await first;
    expect(firstResult.signal).not.toBeNull();
    expect(harness.executor.inFlight).toBe(0);

    // The refused call never spent its jti: with the slot free, the same
    // envelope runs instead of replaying.
    const retry = await harness.executor.exec(secondEnvelope, otherCaller);
    expect(retry.exitCode).toBe(0);
    expect(harness.executor.inFlight).toBe(0);
  });
});

// --- path-chain helper -------------------------------------------------------------------

function chainError(execPath: string): RunnerError {
  try {
    assertRootOwnedPathChain(execPath);
  } catch (error) {
    if (error instanceof RunnerError) return error;
    throw error;
  }
  throw new Error("expected assertRootOwnedPathChain to refuse");
}

describe("assertRootOwnedPathChain", () => {
  testWithBinary("accepts the chain of a real fixed-PATH binary", () => {
    const target = requireTarget(echoTarget, "echo binary");
    expect(() => assertRootOwnedPathChain(target.execPath)).not.toThrow();
  });

  test("refuses a user-owned parent directory (the mkdtemp case)", () => {
    const dir = tempDir();
    const binary = join(dir, "muzzle-probe");
    writeFileSync(binary, "x");
    chmodSync(binary, 0o755);
    const error = chainError(binary);
    expect(error.code).toBe("binary_unsafe");
    expect(error.details).toMatchObject({ path: binary, directory: dir });
  });

  test("refuses a root-owned but group/world-writable parent", () => {
    // The temp root is world-writable on every Linux host (`/tmp` is
    // root-owned 1777): this pins the write-bit branch independently of the
    // test uid — the mkdtemp case above fails on ownership first. The file
    // itself need not exist; only the directories are stat'd.
    const error = chainError(join(tmpdir(), "muzzle-chain-probe"));
    expect(error.code).toBe("binary_unsafe");
    expect(error.details).toMatchObject({ directory: tmpdir() });
  });
});

// --- systemd scope argv --------------------------------------------------------------------

describe("systemdScopeArgs", () => {
  const jti = "0f9c1e2a-3b4c-4d5e-8f60-718293a4b5c6";

  function scopePayload(): SudoGrantPayload {
    return {
      v: 1,
      kid: "k".repeat(16),
      alg: "ed25519",
      jti,
      requestId: "sr_scope_args",
      exclaveId: "ex_test",
      hostId: "host_test",
      callerUid: CALLER_UID,
      profile: null,
      execPath: "/usr/bin/uname",
      binarySha256: "ab".repeat(32),
      argv: ["-a"],
      cwd: "/",
      runAsUid: 0,
      runAsGid: 0,
      timeoutMs: 5_000,
      maxOutputBytes: 65_536,
      iat: 0,
      exp: 30,
    } satisfies SudoGrantPayload;
  }

  test("pins the P1 ceilings and names the unit after the full jti", () => {
    const env = { PATH: FIXED_PATH, HOME: "/root", LANG: "C.UTF-8" };
    const spawn = systemdScopeArgs(scopePayload(), env, {});

    expect(spawn.unitName).toBe(`muzzle-exec-${jti.replaceAll("-", "")}`);
    expect(spawn.args).toContain("--quiet");
    expect(spawn.args).toContain("--collect");
    expect(spawn.args).toContain("--scope");
    expect(spawn.args).toContain(`--unit=${spawn.unitName}`);
    expect(spawn.args).toContain("--property=KillMode=control-group");
    expect(spawn.args).toContain("--property=TasksMax=256");
    expect(spawn.args).toContain("--property=MemoryMax=536870912");
    // Scope units expose no `Limit*`/`PrivateTmp` on systemd 255+ (they are
    // `[Service]` properties; `systemd-run --scope` answers "Unknown
    // assignment"), so the argv must not carry them. See `systemdScopeArgs`.
    expect(
      spawn.args.some(
        (arg) => arg.startsWith("--property=LimitCORE") || arg.startsWith("--property=PrivateTmp"),
      ),
    ).toBe(false);
    expect(spawn.args).toContain("--working-directory=/");
    expect(spawn.args).toContain("--uid=0");
    expect(spawn.args).toContain("--gid=0");
    expect(spawn.args).toContain(`--setenv=PATH=${FIXED_PATH}`);
    // The payload rides after `--`, verbatim.
    const dash = spawn.args.indexOf("--");
    expect(spawn.args.slice(dash + 1)).toEqual(["/usr/bin/uname", "-a"]);
  });

  test("honours explicit ceilings from the config", () => {
    const spawn = systemdScopeArgs(
      scopePayload(),
      {},
      {
        maxTasksPerExec: 4_096,
        maxMemoryBytesPerExec: 67_108_864,
      },
    );
    expect(spawn.args).toContain("--property=TasksMax=4096");
    expect(spawn.args).toContain("--property=MemoryMax=67108864");
  });
});
