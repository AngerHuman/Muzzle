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
import { connect, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type ExecdExecResult,
  type ExecdPrepareResult,
  encodeExecdOk,
  MAX_UDS_RESPONSE_BYTES,
} from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import * as fc from "fast-check";
import { createAuditSink } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig, type GrantKeySet } from "./config";
import { createHostSnapshot, type HostSnapshot } from "./host-snapshot";
import { FIXED_PATH } from "./invariants";
import { JtiStore } from "./jti-store";
import { type ExecdSpawnFn, Executor } from "./runner";
import { type ExecdExecutorPort, type ExecdServer, startExecdServer } from "./server";

/**
 * Property coverage for the T4 output budget and the response frame cap:
 * the shared retained budget stdout/stderr compete for (F15) and the
 * `too_large` substitution in the server's `send()`.
 *
 * Three seams, all real code:
 * 1. a pure frame-fit property over heavily-escaped strings inside the
 *    documented frame budget (the reserve/6x literals mirror the deterministic
 *    worst-case regression in `runner.test.ts`);
 * 2. the real `Executor.exec` driven through its spawn seam with generated
 *    output prefixes — the retained pool, truncation flags and the encoded
 *    frame size are asserted against what the runner actually produced;
 * 3. a real `startExecdServer` with a stub executor whose answer exceeds the
 *    cap, proving the over-limit response becomes a `too_large` error frame.
 *
 * The deterministic worst-case regression at `runner.test.ts` (shared budget,
 * 1 MiB of NULs per stream) stays untouched.
 */

const CALLER_UID = process.getuid?.() ?? 1000;
const CALLER = { uid: CALLER_UID, pid: process.pid };
const RUN_AS = { uid: process.getuid?.() ?? 0, gid: process.getgid?.() ?? 0 };
const IS_ROOT = CALLER_UID === 0;
const linux = process.platform === "linux";

/** The documented frame budget, as pinned by the deterministic regression. */
const FRAME_RESERVE_BYTES = 8 * 1024;
const MAX_JSON_BYTES_PER_RAW_BYTE = 6;
const FRAME_BUDGET = Math.floor(
  (MAX_UDS_RESPONSE_BYTES - FRAME_RESERVE_BYTES) / MAX_JSON_BYTES_PER_RAW_BYTE,
);

const dirs: string[] = [];
const executors: Executor[] = [];
const stores: JtiStore[] = [];
const servers: ExecdServer[] = [];
const sockets: Socket[] = [];

afterEach(async () => {
  for (const socket of sockets.splice(0)) socket.destroy();
  for (const server of servers.splice(0)) await server.close();
  for (const executor of executors.splice(0)) await executor.shutdown();
  for (const store of stores.splice(0)) store.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-runner-property-"));
  dirs.push(dir);
  return dir;
}

// ---------------------------------------------------------------------------
// Shared generators: heavily-escaped strings and byte-bounded scaling
// ---------------------------------------------------------------------------

/**
 * Single-code-point strings that stress JSON escaping: C0 controls (6x
 * inflation), the JSON metacharacters, DEL/C1, Latin-1, BMP separators and an
 * astral emoji (surrogate pair, 4 UTF-8 bytes). No lone surrogates, so every
 * generated string round-trips through UTF-8 byte-exactly.
 */
const ESCAPE_HEAVY_CHARS = [
  "\u0000",
  "\u0001",
  "\u0002",
  "\u0006",
  "\u000e",
  "\u001f",
  '"',
  "\\",
  "/",
  "\u007f",
  "\u0080",
  "\u009f",
  "é",
  "€",
  "\u2028",
  "\u2029",
  "a",
  "Z",
  "0",
  " ",
  "\u{1f600}",
] as const;

/** C0 controls without a short JSON escape: every byte inflates to exactly 6. */
const WORST_CASE_CHARS = [
  "\u0000",
  "\u0001",
  "\u0002",
  "\u0003",
  "\u0006",
  "\u000e",
  "\u001f",
] as const;

const arbEscapedString = fc
  .array(fc.constantFrom(...ESCAPE_HEAVY_CHARS), { minLength: 0, maxLength: 48 })
  .map((chars) => chars.join(""));

const arbWorstCaseString = fc
  .array(fc.constantFrom(...WORST_CASE_CHARS), { minLength: 1, maxLength: 64 })
  .map((chars) => chars.join(""));

/** Cuts a string at a code-point boundary so its UTF-8 size stays within `maxBytes`. */
function fitToBytes(text: string, maxBytes: number): string {
  let bytes = 0;
  let end = 0;
  for (const char of text) {
    const size = Buffer.byteLength(char, "utf8");
    if (bytes + size > maxBytes) break;
    bytes += size;
    end += char.length;
  }
  return text.slice(0, end);
}

/** Repeats `unit` and cuts it to exactly-at-most `targetBytes` of UTF-8. */
function scaledToBytes(unit: string, targetBytes: number): string {
  if (targetBytes <= 0 || unit.length === 0) return "";
  const unitBytes = Buffer.byteLength(unit, "utf8");
  return fitToBytes(unit.repeat(Math.ceil(targetBytes / unitBytes) + 1), targetBytes);
}

// ---------------------------------------------------------------------------
// 1. Pure frame-fit property
// ---------------------------------------------------------------------------

describe("property: frame cap for retained output inside the documented budget", () => {
  test("heavily-escaped prefixes within the shared frame budget always encode within MAX_UDS_RESPONSE_BYTES", () => {
    fc.assert(
      fc.property(
        arbEscapedString,
        arbEscapedString,
        fc.integer({ min: 0, max: FRAME_BUDGET }),
        fc.integer({ min: 0, max: FRAME_BUDGET }),
        (outUnit, errUnit, outTarget, errTarget) => {
          // The two streams compete for ONE pool: scale them so the combined
          // raw bytes stay inside the frame budget.
          const outBytes = outTarget % (FRAME_BUDGET + 1);
          const errBytes = errTarget % (FRAME_BUDGET + 1 - outBytes);
          const stdout = scaledToBytes(outUnit, outBytes);
          const stderr = scaledToBytes(errUnit, errBytes);
          const retained = Buffer.byteLength(stdout, "utf8") + Buffer.byteLength(stderr, "utf8");
          expect(retained).toBeLessThanOrEqual(FRAME_BUDGET);

          const result: ExecdExecResult = {
            // Worst-case bounded metadata the reserve must cover: a 128-char
            // jti (JTI_RE ceiling), a 128-char requestId (maxRequestIdLength)
            // and the 64-hex output digest.
            jti: "j".repeat(128),
            requestId: "r".repeat(128),
            exitCode: 0,
            signal: null,
            durationMs: 123456789,
            stdout,
            stderr,
            stdoutBytes: Buffer.byteLength(stdout, "utf8"),
            stderrBytes: Buffer.byteLength(stderr, "utf8"),
            stdoutTruncated: true,
            stderrTruncated: true,
            outputSha256: "ab".repeat(32),
          };
          const frame = encodeExecdOk(1, result);
          expect(Buffer.byteLength(frame, "utf8")).toBeLessThanOrEqual(MAX_UDS_RESPONSE_BYTES);
          // One compact NDJSON line with its trailing newline.
          expect(frame.endsWith("\n")).toBe(true);
          expect(frame.slice(0, -1).includes("\n")).toBe(false);
        },
      ),
      { numRuns: 200 },
    );
  });
});

// ---------------------------------------------------------------------------
// 2. The real Executor against generated output prefixes
// ---------------------------------------------------------------------------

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
// The grant DTO requires callerUid >= 1, so a root-run host cannot exercise
// the exec path with this harness; the deterministic suite owns that case.
const testWithExecutor = echoTarget === null || IS_ROOT ? test.skip : test;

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

/** The independent signing oracle, mirroring the documented signing input. */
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

function sha256Of(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

interface Harness {
  keys: TestKeys;
  executor: Executor;
  cwd: string;
  /** The fixture files the spawn seam cats into stdout/stderr for the next run. */
  setFixture: (stdoutBytes: Buffer, stderrBytes: Buffer) => void;
}

function setup(): Harness {
  const dir = tempDir();
  const keys = makeKeys();
  const cwd = realpathSync(tempDir());
  // Not writable by the caller and not group/world-writable: the runner
  // re-checks the cwd predicate before every spawn.
  chmodSync(cwd, 0o555);
  const config: ExecdRuntimeConfig = {
    ...EXECD_DEFAULTS,
    maxConcurrentPerUid: 1,
    maxTimeoutMs: 10_000,
    // High enough that the frame budget (not the per-stream cap) binds.
    maxOutputBytes: 1_048_576,
    useSystemdScope: false,
    requireSystemdScopeForRoot: false,
  };
  const host: HostState = {
    v: 1,
    hostId: "host_test",
    allowedUids: [CALLER_UID],
    allowedExclaves: ["ex_test"],
  };
  const jti = JtiStore.open(join(dir, "jti.db"));
  stores.push(jti);
  const snapshot: HostSnapshot = createHostSnapshot(config, host, keys.keys);

  const outPath = join(dir, "stdout.bin");
  const errPath = join(dir, "stderr.bin");
  writeFileSync(outPath, Buffer.alloc(0));
  writeFileSync(errPath, Buffer.alloc(0));
  // The spawn seam runs a shell *fixture* (the same seam pattern as
  // runner.test.ts): the claim still names a real root-owned binary, and the
  // runner's own budget/read/kill logic is what this suite exercises.
  const spawn: ExecdSpawnFn = (_argv, options) =>
    Bun.spawn(["/bin/sh", "-c", `cat '${outPath}'; cat '${errPath}' >&2`], options);
  const executor = new Executor(
    { snapshot: () => snapshot, jti, audit: createAuditSink(() => {}) },
    { spawn },
  );
  executors.push(executor);
  return {
    keys,
    executor,
    cwd,
    setFixture: (stdoutBytes, stderrBytes) => {
      writeFileSync(outPath, stdoutBytes);
      writeFileSync(errPath, stderrBytes);
    },
  };
}

function grantPayload(harness: Harness): SudoGrantPayload {
  const target = echoTarget;
  if (target === null) throw new Error("test requires a root-owned echo binary");
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    v: 1,
    kid: harness.keys.kid,
    alg: "ed25519",
    jti: randomUUID(),
    requestId: "sr_property",
    exclaveId: "ex_test",
    hostId: "host_test",
    callerUid: CALLER_UID,
    execPath: target.execPath,
    binarySha256: sha256Of(target.execPath),
    argv: ["hi"],
    cwd: harness.cwd,
    runAsUid: RUN_AS.uid,
    runAsGid: RUN_AS.gid,
    timeoutMs: 5_000,
    maxOutputBytes: 1_048_576,
    iat: nowSec - 1,
    exp: nowSec + 30,
  };
}

describe("property: the real Executor shares one retained budget across both streams", () => {
  testWithExecutor("output within the budget round-trips verbatim and the frame fits", async () => {
    const harness = setup();
    await fc.assert(
      fc.asyncProperty(arbEscapedString, arbEscapedString, async (outUnit, errUnit) => {
        // Small enough that the shared pool never binds: both streams must
        // come back byte-exact.
        const stdout = scaledToBytes(outUnit, 4096);
        const stderr = scaledToBytes(errUnit, 4096);
        harness.setFixture(Buffer.from(stdout, "utf8"), Buffer.from(stderr, "utf8"));

        const result = await harness.executor.exec(
          signGrant(grantPayload(harness), harness.keys.privateKey),
          CALLER,
        );

        expect(result.exitCode).toBe(0);
        expect(result.stdout).toBe(stdout);
        expect(result.stderr).toBe(stderr);
        expect(result.stdoutBytes).toBe(Buffer.byteLength(stdout, "utf8"));
        expect(result.stderrBytes).toBe(Buffer.byteLength(stderr, "utf8"));
        expect(result.stdoutTruncated).toBe(false);
        expect(result.stderrTruncated).toBe(false);
        expect(Buffer.byteLength(encodeExecdOk(1, result), "utf8")).toBeLessThanOrEqual(
          MAX_UDS_RESPONSE_BYTES,
        );
      }),
      { numRuns: 25 },
    );
  });

  testWithExecutor(
    "a flood on both streams spends exactly the shared frame budget and the frame fits",
    async () => {
      const harness = setup();
      await fc.assert(
        fc.asyncProperty(
          arbWorstCaseString,
          arbWorstCaseString,
          // The overshoot must exceed the widest code point (4 UTF-8 bytes) so
          // the boundary cut in scaledToBytes still leaves each stream strictly
          // past the pool — otherwise a stream could fit without truncating.
          fc.integer({ min: 8, max: 32768 }),
          fc.integer({ min: 8, max: 32768 }),
          async (outUnit, errUnit, outExtra, errExtra) => {
            // Each stream alone exceeds the pool, with worst-case 6x JSON
            // inflation (C0 controls without short escapes, one byte each).
            const outBytes = FRAME_BUDGET + outExtra;
            const errBytes = FRAME_BUDGET + errExtra;
            const stdout = scaledToBytes(outUnit, outBytes);
            const stderr = scaledToBytes(errUnit, errBytes);
            harness.setFixture(Buffer.from(stdout, "utf8"), Buffer.from(stderr, "utf8"));

            const result = await harness.executor.exec(
              signGrant(grantPayload(harness), harness.keys.privateKey),
              CALLER,
            );

            expect(result.exitCode).toBe(0);
            // What each stream produced is exact; what was retained is not.
            expect(result.stdoutBytes).toBe(Buffer.byteLength(stdout, "utf8"));
            expect(result.stderrBytes).toBe(Buffer.byteLength(stderr, "utf8"));
            expect(result.stdoutTruncated).toBe(true);
            expect(result.stderrTruncated).toBe(true);
            // The pool is SHARED: two streams each past the cap retain exactly
            // one frame budget between them, not one budget each (F15).
            const retained =
              Buffer.byteLength(result.stdout, "utf8") + Buffer.byteLength(result.stderr, "utf8");
            expect(retained).toBe(FRAME_BUDGET);
            // ... so the ok frame fits the response cap verbatim.
            expect(Buffer.byteLength(encodeExecdOk(1, result), "utf8")).toBeLessThanOrEqual(
              MAX_UDS_RESPONSE_BYTES,
            );
          },
        ),
        { numRuns: 8 },
      );
    },
  );
});

// ---------------------------------------------------------------------------
// 3. The real server substitutes too_large for an over-limit response
// ---------------------------------------------------------------------------

const PREPARE_RESULT: ExecdPrepareResult = {
  hostId: "host_test_0001",
  callerUid: 1000,
  command: "echo",
  execPath: "/bin/echo",
  binarySha256: "ab".repeat(32),
  argv: ["hi"],
  cwd: "/",
  maxTimeoutMs: 10_000,
  maxOutputBytes: 65_536,
};

class OversizeExecutor implements ExecdExecutorPort {
  /** The result the next exec answers with; set per fuzz run. */
  nextResult: ExecdExecResult | null = null;

  async prepare(): Promise<ExecdPrepareResult> {
    return PREPARE_RESULT;
  }

  async exec(): Promise<ExecdExecResult> {
    if (this.nextResult === null) throw new Error("no fixture result set");
    return this.nextResult;
  }

  cancel(): boolean {
    return false;
  }
}

function serverConfig(): ExecdRuntimeConfig {
  return {
    ...EXECD_DEFAULTS,
    maxConcurrentPerUid: 1,
    maxTimeoutMs: 10_000,
    maxOutputBytes: 65_536,
    useSystemdScope: false,
  };
}

async function startOversizeServer(executor: OversizeExecutor): Promise<string> {
  const dir = tempDir();
  const socketPath = join(dir, "exec.sock");
  const host: HostState = {
    v: 1,
    hostId: "host_test_0001",
    allowedUids: CALLER_UID >= 1 ? [CALLER_UID] : [1],
    allowedExclaves: ["ex_test"],
  };
  const server = await startExecdServer(
    {
      snapshot: () => createHostSnapshot(serverConfig(), host, { keys: [] }),
      executor,
      audit: createAuditSink(() => {}),
      socketPath,
    },
    { skipSocketOwnership: true },
  );
  servers.push(server);
  return socketPath;
}

function open(socketPath: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connect(socketPath);
    sockets.push(socket);
    socket.once("connect", () => resolve(socket));
    socket.once("error", reject);
  });
}

/** Sends one NDJSON request and resolves with the first response line. */
function request(socket: Socket, body: unknown): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const onData = (chunk: Buffer): void => {
      buffer += chunk.toString("utf8");
      const newline = buffer.indexOf("\n");
      if (newline === -1) return;
      socket.off("data", onData);
      resolve(JSON.parse(buffer.slice(0, newline)) as Record<string, unknown>);
    };
    socket.on("data", onData);
    socket.once("error", reject);
    socket.write(`${JSON.stringify(body)}\n`);
  });
}

describe("property: an over-limit response becomes a too_large error frame", () => {
  test("the real server send() substitution answers too_large for generated oversize results", async () => {
    if (!linux) return;
    const executor = new OversizeExecutor();
    const socketPath = await startOversizeServer(executor);

    await fc.assert(
      fc.asyncProperty(
        fc
          .array(fc.constantFrom(...ESCAPE_HEAVY_CHARS), { minLength: 1, maxLength: 48 })
          .map((chars) => chars.join("")),
        // The overshoot must exceed the widest code point (4 UTF-8 bytes) so
        // the boundary cut still leaves the encoded frame over the cap.
        fc.integer({ min: 8192, max: 16384 }),
        async (unit, extra) => {
          // An answer whose encoded ok frame necessarily exceeds the cap:
          // raw output past MAX_UDS_RESPONSE_BYTES before any escaping.
          const stdout = scaledToBytes(unit, MAX_UDS_RESPONSE_BYTES + extra);
          executor.nextResult = {
            jti: "jti-1",
            requestId: "sr_1",
            exitCode: 0,
            signal: null,
            durationMs: 1,
            stdout,
            stderr: "",
            stdoutBytes: Buffer.byteLength(stdout, "utf8"),
            stderrBytes: 0,
            stdoutTruncated: false,
            stderrTruncated: false,
            outputSha256: "cd".repeat(32),
          };
          // Honesty check: the fixture really is over the cap once encoded.
          expect(Buffer.byteLength(encodeExecdOk(7, executor.nextResult), "utf8")).toBeGreaterThan(
            MAX_UDS_RESPONSE_BYTES,
          );

          const socket = await open(socketPath);
          const frame = await request(socket, {
            id: 7,
            op: "exec",
            params: { grant: { payloadB64: "abc", sigB64: "def" } },
          });
          socket.destroy();

          // The server never writes the oversize ok frame; it substitutes the
          // too_large error with the echoed id (server.ts send()).
          expect(frame).toEqual({
            id: 7,
            ok: false,
            code: "too_large",
            message: "Response exceeds the 4 MiB cap.",
            retryable: false,
          });
        },
      ),
      { numRuns: 3 },
    );
  });
});
