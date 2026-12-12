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
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type ExecdErrorCode } from "@muzzle/protocol/execd";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { type AuditEntry, createAuditSink } from "./audit";
import { type ExecdConfig, type GrantKeySet } from "./config";
import { JtiStore } from "./jti-store";
import { type LoadedPolicy, type SudoProfile } from "./policy";
import { Executor, RunnerError } from "./runner";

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

const testWithBinary = echoTarget === null ? test.skip : test;
const testWithSh = shTarget === null ? test.skip : test;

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
  options: { configOverrides?: Partial<ExecdConfig>; policyHash?: string | null } = {},
): Harness {
  const dir = tempDir();
  const keys = makeKeys();
  const auditLines: string[] = [];
  const audit = createAuditSink((line) => auditLines.push(line));
  const currentPolicy: LoadedPolicy = {
    policyHash: options.policyHash === undefined ? "b".repeat(64) : options.policyHash,
    allowedExclaves: null,
    profiles,
    error: null,
  };
  const jti = JtiStore.open(join(dir, "jti.db"));
  stores.push(jti);
  const executor = new Executor({
    config: config(options.configOverrides),
    keys: () => keys.keys,
    policy: () => currentPolicy,
    jti,
    audit,
  });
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
    expect(entry?.argv).toEqual(["hi"]);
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
  });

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
