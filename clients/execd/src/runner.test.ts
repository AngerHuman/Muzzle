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
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type ExecdErrorCode,
  type ExecdExecResult,
  encodeExecdOk,
  MAX_UDS_RESPONSE_BYTES,
} from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  SUDO_REQUEST_LIMITS,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { KILL_GRACE_MS } from "./attempt-registry";
import { type AuditEntry, createAuditSink } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig, type GrantKeySet } from "./config";
import { RunnerError } from "./errors";
import { createHostSnapshot, type HostSnapshot } from "./host-snapshot";
import { FIXED_PATH } from "./invariants";
import { JtiStore } from "./jti-store";
import { EXECD_PATHS } from "./paths";
import {
  assertRootOwnedPathChain,
  assertSafeCwdAncestors,
  type ExecdSpawnFn,
  Executor,
  type ExecutorSeams,
  systemdScopeArgs,
  verifyTargetBinary,
  verifyWorkingDir,
} from "./runner";

/**
 * The runner pipeline against real binaries: no mocks for spawn, clocks and
 * key sets only. The executor requires root-owned, non-writable binaries, so
 * every test that reaches the binary checks discovers one through the same
 * fixed PATH the runner uses and skips itself when the host has none.
 *
 * There is no policy and no profile any more: `prepare` observes, `exec` runs
 * exactly the signed claim. The claim's `runAsUid`/`runAsGid` come from the
 * fixture (the test uid) so the suite works unprivileged; a root run is
 * exercised only through the fail-closed `scope_required` path.
 */

const CALLER_UID = process.getuid?.() ?? 1000;
const CALLER = { uid: CALLER_UID, pid: process.pid };
const RUN_AS = { uid: process.getuid?.() ?? 0, gid: process.getgid?.() ?? 0 };

/** Boundary inputs derived from SUDO_REQUEST_LIMITS so the caps cannot drift. */
const OVER_COMMAND = "x".repeat(SUDO_REQUEST_LIMITS.maxCommandLength + 1);
const OVER_ARG = "x".repeat(SUDO_REQUEST_LIMITS.maxArgLength + 1);
const OVER_ARGS_COUNT = SUDO_REQUEST_LIMITS.maxArgs + 1;
/** One char past `maxCwdLength` (the leading slash counts towards the cap). */
const OVER_CWD = `/${"a".repeat(SUDO_REQUEST_LIMITS.maxCwdLength)}`;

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

const echoTarget = findTarget(["echo"]);
/** `sleep` is the long-running payload: no shell may be the payload any more. */
const sleepTarget = findTarget(["sleep"]);
/** `head` streams a bounded amount to stdout, which is all the caps need. */
const headTarget = findTarget(["head"]);
const dashTarget = findTarget(["dash", "sh", "bash"]);

/**
 * A root-owned binary CARRYING a setuid/setgid bit: without the mode check the
 * fixture could pick an ordinary binary and the rule would never be under test.
 */
function findSetuidTarget(candidates: string[]): Target | null {
  for (const command of candidates) {
    const resolved = Bun.which(command, { PATH: FIXED_PATH });
    if (resolved === null) continue;
    try {
      const execPath = realpathSync(resolved);
      const stats = statSync(execPath);
      if (stats.uid === 0 && (stats.mode & 0o022) === 0 && (stats.mode & 0o6000) !== 0) {
        return { command, execPath };
      }
    } catch {}
  }
  return null;
}

const setuidTarget = findSetuidTarget(["passwd", "mount", "su", "chsh", "newgrp"]);

const testWithBinary = echoTarget === null ? test.skip : test;
const testWithSleep = sleepTarget === null ? test.skip : test;
const testWithHead = headTarget === null ? test.skip : test;
const testWithDenylisted = dashTarget === null ? test.skip : test;

/** Ownership fixtures assume a non-root uid (root owns its temp files); they skip on uid 0. */
const IS_ROOT = CALLER_UID === 0;
const testWithNonRoot = IS_ROOT ? test.skip : test;
// The setuid rule only fires for a NON-root runAsUid; a root run skips.
const testWithSetuid = setuidTarget === null || IS_ROOT ? test.skip : test;

/**
 * True when a hardlink to the echo binary can be created in the repo working
 * directory; the path-chain test needs a real hardlink (a copy would refuse on
 * ownership), so it skips where linking is impossible.
 */
const hardlinkAvailable = (() => {
  if (echoTarget === null) return false;
  const dir = mkdtempSync(join(process.cwd(), "muzzle-link-probe-"));
  try {
    linkSync(echoTarget.execPath, join(dir, "probe"));
    return true;
  } catch {
    return false;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
})();
const testWithHardlink = hardlinkAvailable && !IS_ROOT ? test : test.skip;

/**
 * True when the host can reach `spawnProcess`'s systemd branch at all (the
 * flags: the `systemd-run` binary and the real-systemd directory).
 */
const systemdHostReady =
  Bun.which("systemd-run", { PATH: FIXED_PATH }) !== null && existsSync(EXECD_PATHS.systemdDir);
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

// --- config, keys, host state ------------------------------------------------------------

function config(overrides: Partial<ExecdRuntimeConfig> = {}): ExecdRuntimeConfig {
  return {
    ...EXECD_DEFAULTS,
    maxConcurrentPerUid: 1,
    maxTimeoutMs: 10_000,
    maxOutputBytes: 65_536,
    // Pinned to `false` so the suite is deterministic on root hosts too (the
    // fixture claims run as the test uid); the `scope_required` test opts in
    // explicitly. The compiled-in default (`true`) is asserted separately.
    requireSystemdScopeForRoot: false,
    useSystemdScope: false,
    ...overrides,
  };
}

function hostState(overrides: Partial<HostState> = {}): HostState {
  return {
    v: 1,
    hostId: "host_test",
    allowedUids: [CALLER_UID],
    allowedExclaves: ["ex_test"],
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
  return { keys: { keys: [entry] }, kid, privateKey };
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

interface Harness {
  keys: TestKeys;
  executor: Executor;
  auditLines: string[];
  entries(): AuditEntry[];
  host: HostState;
  /** SIGHUP seam: swaps the snapshot the executor reads (one assignment). */
  swap(next: HostSnapshot): void;
  /** The replay store, so a test can prove a jti was never spent. */
  jti: JtiStore;
  /** Signs the claim with the harness key and runs it as the test caller. */
  execClaim(claim: SudoGrantPayload): Promise<ExecdExecResult>;
}

function setup(
  options: {
    configOverrides?: Partial<ExecdRuntimeConfig>;
    host?: Partial<HostState>;
    seams?: ExecutorSeams;
  } = {},
): Harness {
  const dir = tempDir();
  const keys = makeKeys();
  const auditLines: string[] = [];
  const audit = createAuditSink((line) => auditLines.push(line));
  const host = hostState(options.host);
  const jti = JtiStore.open(join(dir, "jti.db"));
  stores.push(jti);
  let current = createHostSnapshot(config(options.configOverrides), host, keys.keys);
  const executor = new Executor({ snapshot: () => current, jti, audit }, options.seams);
  executors.push(executor);
  return {
    keys,
    executor,
    auditLines,
    entries: () => auditLines.map((line) => JSON.parse(line) as AuditEntry),
    host,
    swap: (next) => {
      current = next;
    },
    jti,
    execClaim: (claim) => executor.exec(signGrant(claim, keys.privateKey), CALLER),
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
 * SIGKILL-escalation fixture: the tree IGNORES SIGTERM, so only the KILL_GRACE_MS
 * escalation can end it; the trap is installed BEFORE the pid file is written.
 */
function trapTermScript(pidFile: string): string {
  return `trap "" TERM; echo $$ > ${pidFile}; sleep 60`;
}

async function waitForFile(path: string, timeoutMs = 5_000): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    try {
      return readFileSync(path, "utf8");
    } catch {
      if (Date.now() >= deadline) throw new Error(`timed out waiting for ${path}`);
      await Bun.sleep(10);
    }
  }
}

/** Signals the moment a process spawned, so a cancel/shutdown can be placed AFTER it. */
function spawnGate(): { spawn: ExecdSpawnFn; spawned: Promise<void>; calls: { count: number } } {
  let markSpawned: () => void = () => {};
  const spawned = new Promise<void>((resolve) => {
    markSpawned = resolve;
  });
  const calls = { count: 0 };
  return {
    spawned,
    calls,
    spawn: (argv, options) => {
      calls.count += 1;
      const proc = Bun.spawn(argv, options as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
      markSpawned();
      return proc;
    },
  };
}

/** A claim for the long-running payload (`sleep`), correctly hashed. */
function sleepClaim(harness: Harness, argv: string[], overrides: Partial<SudoGrantPayload> = {}) {
  const sleep = requireTarget(sleepTarget, "sleep binary");
  return grantPayload(harness.keys, {
    execPath: sleep.execPath,
    binarySha256: sha256Of(sleep.execPath),
    argv,
    timeoutMs: 10_000,
    ...overrides,
  });
}

/** A claim for the streaming payload (`head`), correctly hashed. */
function headClaim(harness: Harness, argv: string[], overrides: Partial<SudoGrantPayload> = {}) {
  const head = requireTarget(headTarget, "head binary");
  return grantPayload(harness.keys, {
    execPath: head.execPath,
    binarySha256: sha256Of(head.execPath),
    argv,
    timeoutMs: 10_000,
    ...overrides,
  });
}

/**
 * A spawn seam that runs a shell *fixture* instead of the payload.
 *
 * Two cases cannot be expressed with a bare binary: a child that ignores
 * SIGTERM (the only way to prove the SIGKILL escalation) and a child that
 * floods both streams at once (the shared output budget). The runner's own
 * env/budget/kill logic is what those tests exercise, and a shell may no longer
 * be the *payload* — the denylist refuses it — so the fixture lives in the
 * spawn seam and the claim still names a real root-owned binary.
 */
function fixtureSpawn(script: string): ExecdSpawnFn {
  return (_argv, options) =>
    Bun.spawn(
      ["/bin/sh", "-c", script],
      options as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">,
    );
}

// --- prepare ---------------------------------------------------------------------------

describe("Executor.prepare", () => {
  testWithBinary("observes the binary and returns the host's compiled ceilings", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const dir = tempDir();
    // 0555: not owner-writable for the caller uid, and no group/world write.
    chmodSync(dir, 0o555);
    const cwd = realpathSync(dir);
    const harness = setup();

    const result = await harness.executor.prepare(
      { command: target.command, args: ["hi"], cwd: dir },
      CALLER_UID,
    );

    expect(result).toEqual({
      hostId: "host_test",
      callerUid: CALLER_UID,
      command: target.command,
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
      cwd,
      // The ceiling is the host's, not a profile's: `prepare` is observation.
      maxTimeoutMs: 10_000,
      maxOutputBytes: 65_536,
    });
    // A successful prepare never audits.
    expect(harness.auditLines).toHaveLength(0);
  });

  test("refuses an unknown command with binary_not_found", async () => {
    const harness = setup();
    await expectRunnerError(
      harness.executor.prepare({ command: "definitely-not-a-muzzle-binary" }, CALLER_UID),
      "binary_not_found",
    );
  });

  testWithDenylisted("refuses a resolved shell with binary_unsafe", async () => {
    // The denylist is a sanity guard (see `invariants.ts`): `prepare` must not
    // hand out a plan for `sh -c …`, and the refusal names the rule.
    const target = requireTarget(dashTarget, "shell binary");
    const harness = setup();
    const error = await expectRunnerError(
      harness.executor.prepare({ command: target.command }, CALLER_UID),
      "binary_unsafe",
    );
    expect(error.details).toMatchObject({ reason: "denylist", execPath: target.execPath });
    expect(error.message).toContain("denylist");
  });

  testWithBinary("refuses a cwd the caller can write or that is not a directory", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();

    // mkdtemp is 0700 and owned by the test uid: owner-writable => refused.
    const private0700 = tempDir();
    const ownerWritable = await expectRunnerError(
      harness.executor.prepare({ command: target.command, cwd: private0700 }, CALLER_UID),
      "bad_request",
    );
    expect(ownerWritable.details).toMatchObject({ reason: "cwd" });

    // Group/world-writable is refused regardless of ownership (non-root tests
    // cannot chown, so the caller happens to be the owner as well).
    const groupWritable = tempDir();
    chmodSync(groupWritable, 0o775);
    const otherWritable = await expectRunnerError(
      harness.executor.prepare({ command: target.command, cwd: groupWritable }, CALLER_UID),
      "bad_request",
    );
    expect(otherWritable.details).toMatchObject({ reason: "cwd" });

    // A file is not a directory; a missing path does not resolve at all.
    const filePath = join(tempDir(), "file.txt");
    writeFileSync(filePath, "x");
    const notADirectory = await expectRunnerError(
      harness.executor.prepare({ command: target.command, cwd: filePath }, CALLER_UID),
      "bad_request",
    );
    expect(notADirectory.details).toMatchObject({ reason: "cwd" });

    const missing = await expectRunnerError(
      harness.executor.prepare(
        { command: target.command, cwd: join(tempDir(), "nope") },
        CALLER_UID,
      ),
      "bad_request",
    );
    expect(missing.details).toMatchObject({ reason: "cwd" });
  });

  testWithBinary(
    "a malformed prepare never reaches the hash; a valid one hashes exactly once",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      const calls = { count: 0 };
      const harness = setup({
        seams: {
          hashFile: (path) => {
            calls.count += 1;
            return Promise.resolve(sha256Of(path));
          },
        },
      });

      await expectRunnerError(
        harness.executor.prepare({ command: target.command, args: ["a\0b"] }, CALLER_UID),
        "bad_request",
      );
      expect(calls.count).toBe(0);

      const result = await harness.executor.prepare({ command: target.command }, CALLER_UID);
      expect(calls.count).toBe(1);
      expect(result.binarySha256).toBe(sha256Of(target.execPath));
    },
  );

  testWithBinary("concurrent prepares of one binary share a single hash stream", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const hash = deferredHash();
    const calls = { count: 0 };
    const harness = setup({
      configOverrides: { maxConcurrentPerUid: 2 },
      seams: {
        hashFile: (path) => {
          calls.count += 1;
          return hash.hashFile(path);
        },
      },
    });

    const first = harness.executor.prepare({ command: target.command }, CALLER_UID);
    await hash.started;
    expect(calls.count).toBe(1);

    const second = harness.executor.prepare({ command: target.command }, CALLER_UID);
    expect(calls.count).toBe(1);

    hash.release(sha256Of(target.execPath));
    const [a, b] = await Promise.all([first, second]);
    expect(a.binarySha256).toBe(b.binarySha256);
    expect(a.binarySha256).toBe(sha256Of(target.execPath));
    expect(calls.count).toBe(1);

    await harness.executor.prepare({ command: target.command }, CALLER_UID);
    expect(calls.count).toBe(2);
  });

  test("the compiled default demands a systemd scope for root", () => {
    expect(EXECD_DEFAULTS.requireSystemdScopeForRoot).toBe(true);
    expect(EXECD_DEFAULTS.useSystemdScope).toBe(true);
    expect(EXECD_DEFAULTS.maxConcurrentPerUid).toBeLessThanOrEqual(
      EXECD_DEFAULTS.maxConcurrentExecs,
    );
  });
});

describe("Executor.prepare refusal contract parity", () => {
  test("every command failure answers the one bare-name message with reason command", async () => {
    const harness = setup();
    for (const command of ["", "echo/hi", ".", "..", OVER_COMMAND, 123, null]) {
      const error = await expectRunnerError(
        harness.executor.prepare({ command } as never, CALLER_UID),
        "bad_request",
      );
      expect(error.message).toBe("`command` must be a bare command name.");
      expect(error.details).toEqual({ reason: "command" });
    }
    const error = await expectRunnerError(
      harness.executor.prepare(null as never, CALLER_UID),
      "bad_request",
    );
    expect(error.message).toBe("`command` must be a bare command name.");
    expect(error.details).toEqual({ reason: "command" });
  });

  testWithBinary("args refusals carry the exact old messages and NO details", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();

    const tooMany = await expectRunnerError(
      harness.executor.prepare(
        { command: target.command, args: Array.from({ length: OVER_ARGS_COUNT }, () => "x") },
        CALLER_UID,
      ),
      "bad_request",
    );
    expect(tooMany.message).toBe(`Too many args (max ${SUDO_REQUEST_LIMITS.maxArgs}).`);
    expect(tooMany.details).toBeUndefined();

    for (const args of [["a\0b"], [OVER_ARG], [123]]) {
      const error = await expectRunnerError(
        harness.executor.prepare({ command: target.command, args: args as never }, CALLER_UID),
        "bad_request",
      );
      expect(error.message).toBe(
        `Every arg must be a NUL-free string of at most ${SUDO_REQUEST_LIMITS.maxArgLength} chars.`,
      );
      expect(error.details).toBeUndefined();
    }

    const atCap = await harness.executor.prepare(
      {
        command: target.command,
        args: Array.from({ length: SUDO_REQUEST_LIMITS.maxArgs }, () => "x"),
      },
      CALLER_UID,
    );
    expect(atCap.argv).toHaveLength(SUDO_REQUEST_LIMITS.maxArgs);
  });

  testWithBinary("a non-array args value is refused at the server boundary message", async () => {
    // Documented tightening: a string args value is refused (old code iterated chars).
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();
    const error = await expectRunnerError(
      harness.executor.prepare({ command: target.command, args: "abc" as never }, CALLER_UID),
      "bad_request",
    );
    expect(error.message).toBe("`args` must be an array of strings.");
    expect(error.details).toBeUndefined();
  });

  testWithBinary(
    "cwd is capped at maxCwdLength with an explicit message and reason cwd",
    async () => {
      // Deliberate tightening vs the old gap: the DTO enforces maxCwdLength.
      const target = requireTarget(echoTarget, "echo binary");
      const harness = setup();
      const error = await expectRunnerError(
        harness.executor.prepare({ command: target.command, cwd: OVER_CWD }, CALLER_UID),
        "bad_request",
      );
      expect(error.message).toBe(
        `\`cwd\` must be at most ${SUDO_REQUEST_LIMITS.maxCwdLength} characters.`,
      );
      expect(error.details).toEqual({ reason: "cwd" });
      const atCap = await expectRunnerError(
        harness.executor.prepare(
          { command: target.command, cwd: `/${"a".repeat(SUDO_REQUEST_LIMITS.maxCwdLength - 1)}` },
          CALLER_UID,
        ),
        "bad_request",
      );
      expect(atCap.message).toBe("`cwd` does not resolve to an existing path.");
      expect(atCap.details).toEqual({ reason: "cwd" });
    },
  );

  testWithBinary("a non-string or null cwd answers the DTO message with reason cwd", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();
    for (const cwd of [123, null]) {
      const error = await expectRunnerError(
        harness.executor.prepare({ command: target.command, cwd: cwd as never }, CALLER_UID),
        "bad_request",
      );
      expect(error.message).toBe("`cwd` must be a string.");
      expect(error.details).toEqual({ reason: "cwd" });
    }
    const result = await harness.executor.prepare({ command: target.command }, CALLER_UID);
    expect(result.cwd).toBe("/");
  });

  testWithBinary("refusal precedence matches the pre-refactor pipeline order", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const tooManyArgs = Array.from({ length: OVER_ARGS_COUNT }, () => "x");
    const cases: Array<{
      request: unknown;
      code: ExecdErrorCode;
      message: string | RegExp;
      details?: Record<string, unknown>;
    }> = [
      {
        request: { command: target.command, cwd: join(tempDir(), "nope"), args: tooManyArgs },
        code: "bad_request",
        message: "`cwd` does not resolve to an existing path.",
        details: { reason: "cwd" },
      },
      {
        request: { command: "definitely-not-on-the-fixed-path", cwd: OVER_CWD },
        code: "binary_not_found",
        message: /is not on the fixed PATH/,
      },
      {
        request: { command: target.command, cwd: OVER_CWD, args: tooManyArgs },
        code: "bad_request",
        message: `\`cwd\` must be at most ${SUDO_REQUEST_LIMITS.maxCwdLength} characters.`,
        details: { reason: "cwd" },
      },
      {
        request: { command: "echo/hi", cwd: OVER_CWD, args: tooManyArgs },
        code: "bad_request",
        message: "`command` must be a bare command name.",
        details: { reason: "command" },
      },
    ];
    for (const c of cases) {
      const harness = setup();
      const error = await expectRunnerError(
        harness.executor.prepare(c.request as never, CALLER_UID),
        c.code,
      );
      if (c.message instanceof RegExp) expect(error.message).toMatch(c.message);
      else expect(error.message).toBe(c.message);
      if (c.details !== undefined) expect(error.details).toEqual(c.details);
    }
  });
});

// --- exec ---------------------------------------------------------------------------

describe("Executor.exec", () => {
  testWithBinary("runs a signed grant and returns the capped output", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });

    const result = await harness.execClaim(claim);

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
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithBinary("a payload that exits 127 is a normal result, not a refusal", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup({ seams: { spawn: fixtureSpawn("exit 127") } });
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });

    const result = await harness.execClaim(claim);
    expect(result.exitCode).toBe(127);
    const line = JSON.parse(harness.auditLines[0] ?? "{}") as { status?: string };
    expect(line.status).toBe("ok");
  });

  testWithBinary("refuses a replayed grant", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();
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

  testWithBinary(
    "refuses a grant whose pinned sha256 does not match the binary (binary_changed)",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      const harness = setup();
      const envelope = signGrant(
        grantPayload(harness.keys, {
          execPath: target.execPath,
          binarySha256: "cd".repeat(32), // the file's real hash differs
        }),
        harness.keys.privateKey,
      );

      await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_changed");
    },
  );

  testWithNonRoot("refuses a user-owned binary in a user-writable directory", async () => {
    // The P1 fixture: a user-owned executable under a mkdtemp parent. The
    // file check and the path-chain check both answer `binary_unsafe`, and
    // the refusal lands before `jti.claim`: the retry must refuse identically
    // instead of spending the grant into `grant_replayed`.
    const dir = tempDir();
    const binary = join(dir, "muzzle-user-owned");
    writeFileSync(binary, "#!/bin/sh\nexit 0\n");
    chmodSync(binary, 0o755);
    const harness = setup();
    const claim = grantPayload(harness.keys, {
      execPath: binary,
      binarySha256: sha256Of(binary),
      argv: ["hi"],
    });
    const envelope = signGrant(claim, harness.keys.privateKey);

    await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_unsafe");
    await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_unsafe");
  });

  testWithHardlink("refuses a root-owned binary under a user-writable parent", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    // The substitution vector the path-chain check closes: a root-owned file
    // (a hardlink shares the inode, so the file check passes) inside a
    const parent = realpathSync(mkdtempSync(join(process.cwd(), "muzzle-chain-")));
    dirs.push(parent);
    const linked = join(parent, target.command);
    linkSync(target.execPath, linked);
    const harness = setup();
    const claim = grantPayload(harness.keys, {
      execPath: linked,
      binarySha256: sha256Of(linked),
      argv: ["hi"],
    });

    const error = await expectRunnerError(harness.execClaim(claim), "binary_unsafe");
    expect(error.details).toMatchObject({ directory: parent });
  });

  testWithDenylisted("refuses a signed grant for a shell (denylist)", async () => {
    // A grant cannot smuggle in what `prepare` would have refused: the same
    // guard runs again before the spawn.
    const target = requireTarget(dashTarget, "shell binary");
    const harness = setup();
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["-c", "true"],
    });

    const error = await expectRunnerError(harness.execClaim(claim), "binary_unsafe");
    expect(error.details).toMatchObject({ reason: "denylist" });
  });

  testWithSetuid(
    "exec refuses the setuid binary for a non-root runAs before spending the jti",
    async () => {
      const target = requireTarget(setuidTarget, "setuid binary");
      // Non-root runAsUid required: the setuid rule cannot fire for a root run.
      expect(statSync(target.execPath).mode & 0o6000).not.toBe(0);
      const harness = setup();
      const envelope = signGrant(
        grantPayload(harness.keys, {
          execPath: target.execPath,
          binarySha256: sha256Of(target.execPath),
          argv: ["x"],
          runAsUid: RUN_AS.uid,
          runAsGid: RUN_AS.gid,
        }),
        harness.keys.privateKey,
      );
      expect(RUN_AS.uid).not.toBe(0);

      const error = await expectRunnerError(
        harness.executor.exec(envelope, CALLER),
        "binary_unsafe",
      );
      expect(error.message).toBe("`execPath` carries a setuid/setgid bit.");
      expect(error.details).toEqual({ execPath: target.execPath });
      // The refusal lands before `jti.claim`: the retry refuses identically
      // instead of `grant_replayed`.
      await expectRunnerError(harness.executor.exec(envelope, CALLER), "binary_unsafe");
    },
  );

  testWithBinary("root runs fail closed without a systemd scope", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup({ configOverrides: { requireSystemdScopeForRoot: true } });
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

  test("refuses a grant minted for another uid or an unlisted exclave", async () => {
    const wrongUid = setup();
    const uidError = await expectRunnerError(
      wrongUid.execClaim(grantPayload(wrongUid.keys, { callerUid: CALLER_UID + 1 })),
      "peer_unauthorized",
    );
    expect(uidError.details).toMatchObject({ reason: "caller_uid" });

    const wrongExclave = setup({ host: { allowedExclaves: ["ex_other"] } });
    const exclaveError = await expectRunnerError(
      wrongExclave.execClaim(grantPayload(wrongExclave.keys)),
      "peer_unauthorized",
    );
    expect(exclaveError.details).toEqual({ reason: "exclave", exclaveId: "ex_test" });
  });

  testWithSleep("times out a sleeping command and audits `timeout`", async () => {
    const harness = setup();
    const claim = sleepClaim(harness, ["5"], { timeoutMs: 1_000 });

    const started = Date.now();
    const result = await harness.execClaim(claim);
    const elapsed = Date.now() - started;

    expect(result.signal).not.toBeNull();
    expect(result.exitCode).toBeNull();
    expect(elapsed).toBeGreaterThanOrEqual(900);
    expect(elapsed).toBeLessThan(4_000);
    expect(result.durationMs).toBeLessThan(4_000);
    const entry = harness.entries().find((item) => item.event === "timeout");
    expect(entry?.status).toBe("timeout");
    expect(entry?.jti).toBe(claim.jti);
  });

  testWithSleep("cancel kills the tree and only the owning uid may cancel", async () => {
    const gate = spawnGate();
    const harness = setup({ seams: { spawn: gate.spawn } });
    const claim = sleepClaim(harness, ["30"]);

    const running = harness.execClaim(claim);
    // Wait for the ACTUAL spawn — a pre-spawn cancel would prove nothing about tree kills.
    await gate.spawned;
    expect(gate.calls.count).toBe(1);
    expect(harness.executor.cancel(claim.jti, CALLER_UID + 1)).toBe(false);
    expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);

    const result = await running;
    expect(result.signal).toBe("SIGTERM");
    expect(harness.entries().some((entry) => entry.event === "cancelled")).toBe(true);
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithSleep("a concurrent replay of an in-flight jti keeps the running slot", async () => {
    const gate = spawnGate();
    const harness = setup({
      configOverrides: { maxConcurrentPerUid: 2 },
      seams: { spawn: gate.spawn },
    });
    const claim = sleepClaim(harness, ["30"]);
    const envelope = signGrant(claim, harness.keys.privateKey);

    const running = harness.executor.exec(envelope, CALLER);
    await gate.spawned;
    // The second call must be refused without deleting the first call's slot.
    await expectRunnerError(harness.executor.exec(envelope, CALLER), "grant_replayed");
    expect(harness.executor.inFlight).toBe(1);

    expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);
    const result = await running;
    expect(result.signal).toBe("SIGTERM");
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithSleep("the second concurrent exec for one uid is executor_busy", async () => {
    const harness = setup();
    const firstClaim = sleepClaim(harness, ["2"]);
    const first = harness.execClaim(firstClaim);

    const secondClaim = sleepClaim(harness, ["1"]);
    await expectRunnerError(harness.execClaim(secondClaim), "executor_busy");
    // The refused call must not have deleted the running call's slot.
    expect(harness.executor.inFlight).toBe(1);

    const result = await first;
    expect(result.exitCode).toBe(0);
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithHead("truncates output past the cap without SIGPIPE", async () => {
    const harness = setup({ configOverrides: { maxOutputBytes: 4_096 } });
    const claim = headClaim(harness, ["-c", "200000", "/dev/zero"], {
      // The Hub mints its 1 MiB default; the host ceiling must clamp it, not
      // refuse the grant (regression for the Phase 3 planning P0).
      maxOutputBytes: 1_048_576,
    });

    const result = await harness.execClaim(claim);

    expect(result.exitCode).toBe(0);
    expect(result.stdoutTruncated).toBe(true);
    // `stdoutBytes` is what the process produced; the retained prefix is 4 KiB.
    expect(result.stdoutBytes).toBe(200_000);
    expect(Buffer.byteLength(result.stdout, "utf8")).toBe(4_096);
    expect(result.stderrBytes).toBe(0);
    expect(result.outputSha256).toBe(outputSha256("\0".repeat(4_096), ""));
  });

  testWithHead("shares one output budget so the frame fits the 4 MiB response cap", async () => {
    // 1 MiB of NUL bytes on EACH stream — the worst-case JSON inflation
    // (every raw byte escapes to six chars). Pre-fix each stream kept the
    // full 1 MiB cap, so the frame blew past 4 MiB and the caller got
    // `too_large` AFTER the command had already run (F15). Writing both
    // streams at once needs a fixture (the seam), not a shell payload.
    const harness = setup({
      configOverrides: { maxOutputBytes: 1_048_576 },
      seams: {
        spawn: fixtureSpawn("head -c 1048576 /dev/zero; head -c 1048576 /dev/zero >&2"),
      },
    });
    const claim = headClaim(harness, ["-c", "1", "/dev/zero"], { maxOutputBytes: 1_048_576 });

    const result = await harness.execClaim(claim);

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
    const harness = setup();
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });

    await harness.execClaim(claim);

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
    // No profile field: the allow-all gate has nothing to name.
    expect("profile" in (entry ?? {})).toBe(false);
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

  testWithSleep("shutdown kills the running tree and is idempotent", async () => {
    const gate = spawnGate();
    const harness = setup({ seams: { spawn: gate.spawn } });
    const claim = sleepClaim(harness, ["30"]);

    const running = harness.execClaim(claim);
    await gate.spawned;
    await harness.executor.shutdown();

    const result = await running;
    expect(result.signal).toBe("SIGTERM");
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
const failingSystemdRun: ExecdSpawnFn = (argv, options) => {
  if (argv[0]?.endsWith("systemd-run")) throw new Error("systemd-run failed to start");
  return Bun.spawn(argv, options as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
};

describe("spawnProcess fallback on systemd-run failure", () => {
  testWithSystemdHost(
    "a root run refuses with scope_required instead of demoting to the PGID spawn",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      // The pre-claim `systemdScopeAvailable()` check passes (the host has
      // systemd-run), so the refusal can only come from the spawn failing —
      // the exact silent-fallback hole this pins.
      const harness = setup({
        configOverrides: { useSystemdScope: true, requireSystemdScopeForRoot: true },
        seams: { spawn: failingSystemdRun },
      });
      const claim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
        runAsUid: 0,
        runAsGid: 0,
      });

      const error = await expectRunnerError(harness.execClaim(claim), "exec_failed");
      expect(error.details).toMatchObject({ reason: "scope_required" });
    },
  );

  testWithSystemdHost("a non-root run still falls back to the PGID spawn", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup({
      configOverrides: { useSystemdScope: true },
      seams: { spawn: failingSystemdRun },
    });
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });

    const result = await harness.execClaim(claim);

    expect(result.exitCode).toBe(0);
    expect(result.stdout).toBe("hi\n");
  });
});

// --- systemd-run wrapper failure vs payload exit (0.10.7 T18) -------------------------

/**
 * The tests below need BOTH a root-owned claim binary AND a reachable
 * systemd branch (`systemdScopeAvailable`: the binary on the fixed PATH plus
 * the real-systemd directory), so they skip where either is missing.
 */
const testWithScopeHost = systemdHostReady && echoTarget !== null ? test : test.skip;

/**
 * A spawn seam that simulates the ASYNC wrapper failure: `systemd-run`
 * starts, then exits non-zero without the payload ever running (scope
 * creation rejected / unit failed to start). Every other argv spawns real.
 */
function wrapperExits(code: number): ExecdSpawnFn {
  return (argv, options) => {
    if (argv[0]?.endsWith("systemd-run")) {
      return Bun.spawn(
        ["/bin/sh", "-c", `exit ${code}`],
        options as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">,
      );
    }
    return Bun.spawn(argv, options as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
  };
}

describe("systemd-run wrapper failure vs payload exit (0.10.7 T18)", () => {
  testWithScopeHost(
    "a wrapper that fails before the payload ran fails closed for a root run (scope_required), never status ok",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      const harness = setup({
        configOverrides: { useSystemdScope: true, requireSystemdScopeForRoot: true },
        seams: {
          // The wrapper exits 1 without running the payload...
          spawn: wrapperExits(1),
          // ...and the unit query gives positive evidence: the scope unit
          // exists but its start job failed, so the payload never ran.
          queryScopeUnit: async () => ({ loadState: "loaded", activeState: "failed" }),
        },
      });
      const claim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
        runAsUid: 0,
        runAsGid: 0,
      });

      const error = await expectRunnerError(harness.execClaim(claim), "exec_failed");
      expect(error.details).toMatchObject({ reason: "scope_required" });
      expect(String(error.details?.unitName)).toStartWith("muzzle-exec-");

      // The truth bug is closed: NO audit line reports the wrapper's exit
      // code as a payload result with status "ok"; the refusal is audited
      // as an error instead.
      expect(harness.entries().some((entry) => entry.status === "ok")).toBe(false);
      const refused = harness.entries().find((entry) => entry.event === "refused");
      expect(refused?.status).toBe("error");
      expect(refused?.jti).toBe(claim.jti);

      // Unlike the pre-claim scope refusal, this failure lands AFTER
      // jti.claim (the wrapper started), so the grant is spent — the same
      // accepted tradeoff as the spawnProcess catch.
      await expectRunnerError(harness.execClaim(claim), "grant_replayed");
    },
  );

  testWithScopeHost(
    "a wrapper that fails before the payload ran fails closed for a non-root run too (honest exec_failed)",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      const harness = setup({
        configOverrides: { useSystemdScope: true },
        seams: {
          spawn: wrapperExits(1),
          queryScopeUnit: async () => ({ loadState: "loaded", activeState: "failed" }),
        },
      });
      const claim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
      });

      const error = await expectRunnerError(harness.execClaim(claim), "exec_failed");
      expect(error.details).toMatchObject({ reason: "scope_wrapper_failed" });
      expect(harness.entries().some((entry) => entry.status === "ok")).toBe(false);
    },
  );

  testWithScopeHost(
    "the payload's exit code is still reported truthfully when the wrapper succeeded",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      const harness = setup({
        configOverrides: { useSystemdScope: true },
        seams: {
          // The wrapper forwards the payload's exit 3 (verified: systemd-run
          // --scope propagates the payload's exit status).
          spawn: wrapperExits(3),
          // The unit shows the scope ran and finished — not a start failure.
          queryScopeUnit: async () => ({ loadState: "loaded", activeState: "inactive" }),
        },
      });
      const claim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
      });

      const result = await harness.execClaim(claim);

      expect(result.exitCode).toBe(3);
      const entry = harness.entries().find((item) => item.event === "exec");
      expect(entry?.status).toBe("ok");
      expect(entry?.exitCode).toBe(3);
    },
  );

  testWithScopeHost(
    "an inconclusive unit query (collected unit) keeps the wrapper's forwarded exit code",
    async () => {
      // Deviation pinned (0.10.7 T18): transient scope units are
      // garbage-collected at inactivation, so post-reap LoadState=not-found
      // is the common case for a genuinely-run payload too. Absence is not
      // evidence of wrapper failure — failing closed on it would
      // false-positive every fast non-zero payload exit — so the forwarded
      // code (truthful whenever the scope ran) stays the report.
      const target = requireTarget(echoTarget, "echo binary");
      const harness = setup({
        configOverrides: { useSystemdScope: true },
        seams: {
          spawn: wrapperExits(3),
          queryScopeUnit: async () => ({ loadState: "not-found", activeState: "inactive" }),
        },
      });
      const claim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
      });

      const result = await harness.execClaim(claim);

      expect(result.exitCode).toBe(3);
      expect(harness.entries().find((item) => item.event === "exec")?.status).toBe("ok");
    },
  );

  testWithScopeHost(
    "a zero wrapper exit never triggers the unit query (a wrapper failure never exits 0)",
    async () => {
      const target = requireTarget(echoTarget, "echo binary");
      let queries = 0;
      const harness = setup({
        configOverrides: { useSystemdScope: true },
        seams: {
          spawn: wrapperExits(0),
          queryScopeUnit: async () => {
            queries += 1;
            return null;
          },
        },
      });
      const claim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
      });

      const result = await harness.execClaim(claim);

      expect(result.exitCode).toBe(0);
      expect(queries).toBe(0);
    },
  );
});

// --- SIGKILL escalation --------------------------------------------------------------------

/**
 * The SIGKILL-escalation fixture: a harness whose spawn seam runs a
 * TERM-ignoring child that writes its pid file before sleeping.
 */
function trapTermHarness(): { harness: Harness; pidFile: string } {
  const dir = tempDir();
  const pidFile = join(dir, "child.pid");
  const harness = setup({ seams: { spawn: fixtureSpawn(trapTermScript(pidFile)) } });
  return { harness, pidFile };
}

/** Asserts the escalation ended the child: a SIGKILL result and a reaped pid. */
async function expectSigkillResult(result: ExecdExecResult, pidFile: string): Promise<void> {
  expect(result.signal).toBe("SIGKILL");
  const childPid = Number((await waitForFile(pidFile)).trim());
  expect(childPid).toBeGreaterThan(0);
  expect(processAlive(childPid)).toBe(false);
}

describe("SIGKILL escalation", () => {
  testWithSleep(
    "timeout escalates SIGTERM to SIGKILL and audits `timeout`",
    async () => {
      const { harness, pidFile } = trapTermHarness();
      const claim = sleepClaim(harness, ["60"], { timeoutMs: 1_000 });

      const started = Date.now();
      const result = await harness.execClaim(claim);
      const elapsed = Date.now() - started;

      expect(elapsed).toBeGreaterThanOrEqual(1_000 + KILL_GRACE_MS - 500);
      expect(elapsed).toBeLessThan(6_000);
      await expectSigkillResult(result, pidFile);
      const entry = harness.entries().find((item) => item.event === "timeout");
      expect(entry?.status).toBe("timeout");
      expect(entry?.jti).toBe(claim.jti);
    },
    10_000,
  );

  testWithSleep(
    "cancel escalates SIGTERM to SIGKILL against a TERM-ignoring child",
    async () => {
      const { harness, pidFile } = trapTermHarness();
      const claim = sleepClaim(harness, ["60"]);

      const started = Date.now();
      const running = harness.execClaim(claim);
      await waitForFile(pidFile);
      expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);

      const result = await running;
      const elapsed = Date.now() - started;
      expect(elapsed).toBeGreaterThanOrEqual(KILL_GRACE_MS - 500);
      expect(elapsed).toBeLessThan(6_000);
      await expectSigkillResult(result, pidFile);
      expect(harness.entries().some((entry) => entry.event === "cancelled")).toBe(true);
      expect(harness.executor.inFlight).toBe(0);
    },
    10_000,
  );

  testWithSleep(
    "shutdown escalates SIGTERM to SIGKILL against a TERM-ignoring child",
    async () => {
      const { harness, pidFile } = trapTermHarness();
      const claim = sleepClaim(harness, ["60"]);

      const started = Date.now();
      const running = harness.execClaim(claim);
      await waitForFile(pidFile);
      await harness.executor.shutdown();

      const result = await running;
      const elapsed = Date.now() - started;
      expect(elapsed).toBeGreaterThanOrEqual(KILL_GRACE_MS - 500);
      expect(elapsed).toBeLessThan(6_000);
      await expectSigkillResult(result, pidFile);
      expect(harness.executor.inFlight).toBe(0);
    },
    10_000,
  );
});

// --- global concurrency ceiling --------------------------------------------------------------

describe("Executor.exec concurrency ceilings", () => {
  testWithSleep(
    "the global maxConcurrentExecs refuses another uid while a slot is busy",
    async () => {
      // Per-uid allows 2, so the per-uid ceiling would admit a second uid; the
      // GLOBAL ceiling of 1 must be the one that refuses.
      const harness = setup({
        configOverrides: { maxConcurrentExecs: 1, maxConcurrentPerUid: 2 },
        host: { allowedUids: [CALLER_UID, CALLER_UID + 1] },
      });
      const firstClaim = sleepClaim(harness, ["5"]);
      const first = harness.execClaim(firstClaim);
      expect(harness.executor.inFlight).toBe(1);

      const otherCaller = { uid: CALLER_UID + 1, pid: process.pid };
      const secondClaim = sleepClaim(harness, ["1"], { callerUid: CALLER_UID + 1 });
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
    },
  );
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

  testWithNonRoot("refuses a user-owned parent directory (the mkdtemp case)", () => {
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

// --- the unified target-binary / working-directory verification (T15) ---------------------

function syncRefusal(fn: () => unknown): RunnerError {
  try {
    fn();
  } catch (error) {
    if (error instanceof RunnerError) return error;
    throw error;
  }
  throw new Error("expected the cwd verification to refuse");
}

describe("verifyWorkingDir / assertSafeCwdAncestors (the shared cwd verification)", () => {
  test("refuses a relative cwd and a dotdot cwd — the lexical rule the grant DTO enforces", () => {
    for (const cwd of ["relative/dir", "../escape", "/tmp/../etc", ".."]) {
      const error = syncRefusal(() =>
        verifyWorkingDir(cwd, CALLER_UID, { requireIdentity: false }),
      );
      expect(error.code).toBe("bad_request");
      expect(error.message).toBe("`cwd` must be an absolute path without `..` segments.");
      expect(error.details).toEqual({ reason: "cwd" });
    }
  });

  test("returns the canonical cwd of a clean directory and refuses a writable one", () => {
    const dir = realpathSync(tempDir());
    chmodSync(dir, 0o555);
    expect(verifyWorkingDir(dir, CALLER_UID, { requireIdentity: false })).toBe(dir);

    const writable = tempDir(); // mkdtemp is 0700, owned by the caller
    const error = syncRefusal(() =>
      verifyWorkingDir(writable, CALLER_UID, { requireIdentity: false }),
    );
    expect(error.message).toBe("`cwd` is writable by the caller.");
    expect(error.details).toEqual({ reason: "cwd" });
  });

  test("refuses a cwd that is not a directory with its own message", () => {
    const file = join(tempDir(), "file.txt");
    writeFileSync(file, "x");
    const error = syncRefusal(() => verifyWorkingDir(file, CALLER_UID, { requireIdentity: false }));
    expect(error.message).toBe("`cwd` is not a directory.");
  });

  test("the identity rule refuses a cwd that now resolves elsewhere (a swapped symlink)", () => {
    const base = tempDir();
    const real = join(base, "real");
    mkdirSync(real);
    chmodSync(real, 0o555);
    const link = join(base, "link");
    symlinkSync(real, link);
    // Without the identity rule the symlink would normalize silently...
    expect(verifyWorkingDir(link, CALLER_UID, { requireIdentity: false })).toBe(real);
    // ...with it (the exec path) the swap is refused.
    const error = syncRefusal(() => verifyWorkingDir(link, CALLER_UID, { requireIdentity: true }));
    expect(error.message).toBe("`cwd` now resolves elsewhere.");
    expect(error.details).toEqual({ reason: "cwd" });
  });

  test("assertSafeCwdAncestors refuses a symlink ancestor and accepts a clean chain", () => {
    const base = tempDir();
    const real = join(base, "real");
    mkdirSync(real);
    const link = join(base, "link");
    symlinkSync(real, link);

    const error = syncRefusal(() => assertSafeCwdAncestors(join(link, "sub"), {}));
    expect(error.code).toBe("bad_request");
    expect(error.details).toMatchObject({ reason: "cwd", directory: link });

    const clean = realpathSync(tempDir());
    chmodSync(clean, 0o555);
    expect(() => assertSafeCwdAncestors(clean, {})).not.toThrow();
  });
});

describe("verifyTargetBinary (the shared binary verification)", () => {
  testWithBinary("accepts a real fixed-PATH binary for any run identity", () => {
    const target = requireTarget(echoTarget, "echo binary");
    expect(() => verifyTargetBinary(target.execPath, 0, {})).not.toThrow();
    expect(() => verifyTargetBinary(target.execPath, CALLER_UID, {})).not.toThrow();
  });

  testWithSetuid(
    "respects runAsUid: a root run may execute a setuid binary, a non-root run may not",
    () => {
      const target = requireTarget(setuidTarget, "setuid binary");
      expect(statSync(target.execPath).mode & 0o6000).not.toBe(0);
      // The legitimate root use (mount/passwd/crontab run as root through the
      // gate) must not be refused...
      expect(() => verifyTargetBinary(target.execPath, 0, {})).not.toThrow();
      // ...while the non-root run refuses before anything is spent.
      const error = syncRefusal(() => verifyTargetBinary(target.execPath, CALLER_UID, {}));
      expect(error.code).toBe("binary_unsafe");
      expect(error.message).toBe("`execPath` carries a setuid/setgid bit.");
      expect(error.details).toEqual({ execPath: target.execPath });
    },
  );
});

describe("the prepare/exec verification parity (T15)", () => {
  testWithBinary("prepare refuses a relative or dotdot cwd like the grant DTO does", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();
    for (const cwd of ["relative/dir", "/tmp/../etc"]) {
      const error = await expectRunnerError(
        harness.executor.prepare({ command: target.command, cwd }, CALLER_UID),
        "bad_request",
      );
      expect(error.message).toBe("`cwd` must be an absolute path without `..` segments.");
      expect(error.details).toEqual({ reason: "cwd" });
    }
  });

  testWithSetuid(
    "prepare still pins a setuid binary (legitimate root use) — exec re-checks the run identity",
    async () => {
      const target = requireTarget(setuidTarget, "setuid binary");
      const harness = setup();
      // Prepare verifies under the Hub's root-run contract and must not refuse
      // the setuid binary — refusing here would break mount/passwd/crontab run
      // as root through the gate.
      const prepared = await harness.executor.prepare({ command: target.command }, CALLER_UID);
      expect(prepared.execPath).toBe(target.execPath);

      // Exec with a ROOT runAsUid passes the setuid rule (the spawn seam strips
      // the uid so the unprivileged test runner can carry the root claim).
      const rootHarness = setup({
        seams: {
          spawn: (_argv, options) =>
            Bun.spawn(["/bin/sh", "-c", "exit 0"], { ...options, uid: undefined, gid: undefined }),
        },
      });
      const rootClaim = grantPayload(rootHarness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
        argv: ["x"],
        runAsUid: 0,
        runAsGid: 0,
      });
      const result = await rootHarness.execClaim(rootClaim);
      expect(result.exitCode).toBe(0);

      // Exec with a NON-root runAsUid refuses the same binary (the existing
      // setuid test pins the refusal; this pins that prepare did not prevent the
      // grant from reaching that check).
      const nonRootClaim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
        argv: ["x"],
        runAsUid: RUN_AS.uid,
        runAsGid: RUN_AS.gid,
      });
      const error = await expectRunnerError(harness.execClaim(nonRootClaim), "binary_unsafe");
      expect(error.message).toBe("`execPath` carries a setuid/setgid bit.");
    },
  );

  testWithBinary("exec refuses a grant whose cwd is a symlink (the identity rule)", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const base = tempDir();
    const real = join(base, "real");
    mkdirSync(real);
    chmodSync(real, 0o555);
    const link = join(base, "link");
    symlinkSync(real, link);
    const harness = setup();
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      cwd: link,
    });
    const error = await expectRunnerError(harness.execClaim(claim), "bad_request");
    expect(error.message).toBe("`cwd` now resolves elsewhere.");
    expect(error.details).toEqual({ reason: "cwd" });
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

    expect(spawn.unitName).toBe("muzzle-exec-0f9c1e2a3b4c4d5e8f60718293a4b5c6");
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
    const dash = spawn.args.indexOf("--");
    expect(spawn.args.slice(dash + 1)).toEqual(["/usr/bin/uname", "-a"]);

    const custom = systemdScopeArgs(
      scopePayload(),
      {},
      {
        maxTasksPerExec: 4_096,
        maxMemoryBytesPerExec: 67_108_864,
      },
    );
    expect(custom.args).toContain("--property=TasksMax=4096");
    expect(custom.args).toContain("--property=MemoryMax=67108864");
  });
});

/** Parks the pipeline inside the sha256 window until released (deterministic races). */
interface DeferredHash {
  hashFile: (path: string) => Promise<string>;
  started: Promise<void>;
  release: (hash: string) => void;
}

function deferredHash(): DeferredHash {
  let markStarted: () => void = () => {};
  let releaseHash: (hash: string) => void = () => {};
  const started = new Promise<void>((resolve) => {
    markStarted = resolve;
  });
  const gate = new Promise<string>((resolve) => {
    releaseHash = resolve;
  });
  return {
    started,
    release: (hash: string) => releaseHash(hash),
    hashFile: () => {
      markStarted();
      return gate;
    },
  };
}

/** A spawn seam that counts invocations and otherwise spawns for real. */
function countingSpawn(counter: { calls: number }): ExecdSpawnFn {
  return (argv, options) => {
    counter.calls += 1;
    return Bun.spawn(argv, options as Bun.Spawn.SpawnOptions<"ignore", "pipe", "pipe">);
  };
}

/**
 * The shared fixture of the hashing-window race tests: a parked sha256, a
 * counting spawn seam and a correctly-hashed echo claim, so each test only
 * states the race it drives and the settlement it expects.
 */
function hashRaceSetup(
  options: {
    configOverrides?: Partial<ExecdRuntimeConfig>;
    seams?: ExecutorSeams;
    claimOverrides?: Partial<SudoGrantPayload>;
  } = {},
): {
  target: Target;
  hash: DeferredHash;
  spawn: { calls: number };
  harness: Harness;
  claim: SudoGrantPayload;
} {
  const target = requireTarget(echoTarget, "echo binary");
  const hash = deferredHash();
  const spawn = { calls: 0 };
  const harness = setup({
    configOverrides: options.configOverrides,
    seams: { hashFile: hash.hashFile, spawn: countingSpawn(spawn), ...options.seams },
  });
  const claim = grantPayload(harness.keys, {
    execPath: target.execPath,
    binarySha256: sha256Of(target.execPath),
    argv: ["hi"],
    ...options.claimOverrides,
  });
  return { target, hash, spawn, harness, claim };
}

describe("ExecAttempt lifecycle races", () => {
  testWithBinary(
    "cancel during sha256File settles without spending the jti or spawning",
    async () => {
      const { target, hash, spawn, harness, claim } = hashRaceSetup();

      const running = harness.execClaim(claim);
      await hash.started;
      expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);
      hash.release(sha256Of(target.execPath));

      const result = await running;
      expect(result.stdout).toBe("");
      expect(result.exitCode).toBeNull();
      expect(result.signal).toBe("SIGTERM");
      expect(spawn.calls).toBe(0);
      expect(harness.entries().some((entry) => entry.event === "cancelled")).toBe(true);
      expect(harness.executor.inFlight).toBe(0);

      const retry = await harness.execClaim(claim);
      expect(retry.stdout).toBe("hi\n");
      expect(spawn.calls).toBe(1);
    },
  );

  testWithBinary(
    "SIGTERM (shutdown) during hashing settles the attempt without spawning",
    async () => {
      const { target, hash, spawn, harness, claim } = hashRaceSetup();

      const running = harness.execClaim(claim);
      await hash.started;
      const shutdownStarted = Date.now();
      const shutdown = harness.executor.shutdown();
      hash.release(sha256Of(target.execPath));
      await shutdown;

      expect(Date.now() - shutdownStarted).toBeLessThan(2_000);
      const result = await running;
      expect(result.signal).toBe("SIGTERM");
      expect(result.stdout).toBe("");
      expect(spawn.calls).toBe(0);
      expect(harness.executor.inFlight).toBe(0);
      expect(harness.jti.claim(claim.jti, claim.exp, Date.now()).ok).toBe(true);
    },
  );

  testWithBinary("no root process is spawned after a cancel during hashing", async () => {
    const { target, hash, spawn, harness, claim } = hashRaceSetup({
      // Root claim past the scope gate: only the state machine stands between cancel and spawn.
      configOverrides: { requireSystemdScopeForRoot: false },
      claimOverrides: { runAsUid: 0, runAsGid: 0 },
    });

    const running = harness.execClaim(claim);
    await hash.started;
    expect(harness.executor.cancel(claim.jti, CALLER_UID)).toBe(true);
    hash.release(sha256Of(target.execPath));

    const result = await running;
    expect(result.signal).toBe("SIGTERM");
    expect(spawn.calls).toBe(0);
    expect(harness.jti.claim(claim.jti, claim.exp, Date.now()).ok).toBe(true);
  });

  testWithBinary("shutdown stays bounded when the hash never settles", async () => {
    const { target, hash, spawn, harness, claim } = hashRaceSetup({
      seams: { shutdownBoundMs: 300 },
    });

    const running = harness.execClaim(claim);
    void running.catch(() => {});
    await hash.started;

    const started = Date.now();
    await harness.executor.shutdown();
    const elapsed = Date.now() - started;

    expect(elapsed).toBeGreaterThanOrEqual(250);
    expect(elapsed).toBeLessThan(1_500);
    expect(spawn.calls).toBe(0);

    hash.release(sha256Of(target.execPath));
    const result = await running;
    expect(result.signal).toBe("SIGTERM");
    expect(spawn.calls).toBe(0);
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithBinary("a SIGHUP snapshot swap mid-flight never mixes generations", async () => {
    const { target, hash, harness, claim } = hashRaceSetup();
    const envelope = signGrant(claim, harness.keys.privateKey);

    const running = harness.executor.exec(envelope, CALLER);
    await hash.started;
    const rotated = makeKeys();
    harness.swap(createHostSnapshot(config(), harness.host, rotated.keys));
    hash.release(sha256Of(target.execPath));

    const result = await running;
    expect(result.stdout).toBe("hi\n");

    await expectRunnerError(harness.executor.exec(envelope, CALLER), "grant_invalid_signature");
    const rotatedClaim = grantPayload(rotated, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });
    const rotatedResult = await harness.executor.exec(
      signGrant(rotatedClaim, rotated.privateKey),
      CALLER,
    );
    expect(rotatedResult.stdout).toBe("hi\n");
  });

  testWithBinary("a prepare holds an admission slot like an exec (unified ceiling)", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const hash = deferredHash();
    const harness = setup({
      configOverrides: { maxConcurrentPerUid: 1 },
      seams: { hashFile: hash.hashFile },
    });

    const preparing = harness.executor.prepare({ command: target.command }, CALLER_UID);
    await hash.started;
    await expectRunnerError(
      harness.executor.prepare({ command: target.command }, CALLER_UID),
      "executor_busy",
    );
    hash.release(sha256Of(target.execPath));
    const prepared = await preparing;
    expect(prepared.execPath).toBe(target.execPath);
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithBinary("a prepare admitted while the registry is closing is refused", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const hash = deferredHash();
    const harness = setup({ seams: { hashFile: hash.hashFile } });
    const parked = harness.executor.prepare({ command: target.command }, CALLER_UID);
    await hash.started;
    const closing = harness.executor.shutdown();

    const error = await expectRunnerError(
      harness.executor.prepare({ command: target.command }, CALLER_UID),
      "executor_busy",
    );
    expect(error.message).toContain("shutting down");

    hash.release(sha256Of(target.execPath));
    const prepared = await parked;
    expect(prepared.execPath).toBe(target.execPath);
    await closing;
    expect(harness.executor.inFlight).toBe(0);
  });

  testWithBinary(
    "an exec admitted while the registry is closing is refused without spawning",
    async () => {
      const { target, hash, spawn, harness, claim: parkedClaim } = hashRaceSetup();
      const lateClaim = grantPayload(harness.keys, {
        execPath: target.execPath,
        binarySha256: sha256Of(target.execPath),
        argv: ["hi"],
      });

      const parked = harness.execClaim(parkedClaim);
      void parked.catch(() => {});
      await hash.started;
      const closing = harness.executor.shutdown();

      const error = await expectRunnerError(harness.execClaim(lateClaim), "executor_busy");
      expect(error.message).toContain("shutting down");
      expect(spawn.calls).toBe(0);
      expect(harness.jti.claim(lateClaim.jti, lateClaim.exp, Date.now()).ok).toBe(true);

      hash.release(sha256Of(target.execPath));
      const parkedResult = await parked;
      expect(parkedResult.signal).toBe("SIGTERM");
      await closing;
      expect(spawn.calls).toBe(0);
      expect(harness.executor.inFlight).toBe(0);
    },
  );

  testWithBinary("operations after the shutdown resolved are still refused", async () => {
    const target = requireTarget(echoTarget, "echo binary");
    const harness = setup();
    await harness.executor.shutdown();
    await expectRunnerError(
      harness.executor.prepare({ command: target.command }, CALLER_UID),
      "executor_busy",
    );
    const claim = grantPayload(harness.keys, {
      execPath: target.execPath,
      binarySha256: sha256Of(target.execPath),
      argv: ["hi"],
    });
    await expectRunnerError(harness.execClaim(claim), "executor_busy");
    expect(harness.jti.claim(claim.jti, claim.exp, Date.now()).ok).toBe(true);
    expect(harness.executor.inFlight).toBe(0);
  });
});
