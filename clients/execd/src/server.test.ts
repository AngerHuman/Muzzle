import { afterEach, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { connect, createServer, Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  EXECD_OPS,
  type ExecdExecResult,
  type ExecdPrepareResult,
  type ExecdRequest,
} from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import type { SudoGrantEnvelope } from "@muzzle/protocol/sudo";
import type { AuditEntry } from "./audit";
import { EXECD_DEFAULTS, type ExecdRuntimeConfig, type GrantKeySet } from "./config";
import { RunnerError } from "./errors";
import { createHostSnapshot, type HostSnapshot } from "./host-snapshot";
import { type ExecdExecutorPort, type ExecdServer, startExecdServer } from "./server";
import { EXECD_VERSION } from "./version";

/**
 * The UDS server is tested against a stub executor: peer credentials, frame
 * framing, routing and error mapping are this file's contract; the spawn
 * pipeline has its own suite in `runner.test.ts`. This file keeps the cases a
 * real executor cannot express (DTO refusal frames, fault injection, admission
 * caps, stale sockets, platform refusals); the happy-path op frames — probe,
 * prepare, exec, cancel and the typical error frames with exact bytes — are
 * pinned on the REAL client <-> real server <-> real Executor boundary in
 * `e2e/execd-golden.test.ts`, and the stub happy-path duplicates were removed
 * once that suite went green (F38/RC8).
 */

const linux = process.platform === "linux";
const uid = process.getuid?.() ?? -1;
const dirs: string[] = [];
const servers: ExecdServer[] = [];
const sockets: Socket[] = [];

afterEach(async () => {
  for (const socket of sockets.splice(0)) socket.destroy();
  for (const server of servers.splice(0)) await server.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempSocket(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-execd-server-"));
  dirs.push(dir);
  return join(dir, "exec.sock");
}

function config(overrides: Partial<ExecdRuntimeConfig> = {}): ExecdRuntimeConfig {
  return {
    ...EXECD_DEFAULTS,
    maxConcurrentPerUid: 1,
    maxTimeoutMs: 10_000,
    maxOutputBytes: 65_536,
    useSystemdScope: false,
    ...overrides,
  };
}

function keys(): GrantKeySet {
  return { keys: [] };
}

function hostState(overrides: Partial<HostState> = {}): HostState {
  return {
    v: 1,
    hostId: "host_test_0001",
    // The test uid is always admitted: every other case drives the uid gate
    // through an explicit override.
    allowedUids: uid >= 1 ? [uid] : [1],
    allowedExclaves: ["ex_test"],
    ...overrides,
  };
}

/** One frozen snapshot generation, the shape every server option now reads. */
function makeSnapshot(
  overrides: {
    config?: Partial<ExecdRuntimeConfig>;
    host?: Partial<HostState>;
    keys?: GrantKeySet;
  } = {},
): HostSnapshot {
  return createHostSnapshot(
    config(overrides.config),
    hostState(overrides.host),
    overrides.keys ?? keys(),
  );
}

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

const EXEC_RESULT: ExecdExecResult = {
  jti: "jti-1",
  requestId: "sr_1",
  exitCode: 0,
  signal: null,
  durationMs: 1,
  stdout: "hi\n",
  stderr: "",
  stdoutBytes: 3,
  stderrBytes: 0,
  stdoutTruncated: false,
  stderrTruncated: false,
  outputSha256: "cd".repeat(32),
};

interface StubState {
  prepareCalls: { request: unknown; callerUid: number }[];
  execCalls: { envelope: SudoGrantEnvelope; caller: { uid: number; pid?: number } }[];
  cancelCalls: { jti: string; callerUid: number }[];
}

class StubExecutor implements ExecdExecutorPort {
  readonly state: StubState = {
    prepareCalls: [],
    execCalls: [],
    cancelCalls: [],
  };

  async prepare(
    request: { command: string; args?: string[]; cwd?: string },
    callerUid: number,
  ): Promise<ExecdPrepareResult> {
    this.state.prepareCalls.push({ request, callerUid });
    if (request.command === "refused") {
      throw new RunnerError("binary_not_found", "`refused` is not on the fixed PATH.", {
        command: request.command,
      });
    }
    return PREPARE_RESULT;
  }

  async exec(
    envelope: SudoGrantEnvelope,
    caller: { uid: number; pid?: number },
  ): Promise<ExecdExecResult> {
    this.state.execCalls.push({ envelope, caller });
    if (envelope.payloadB64 === "replayed") {
      throw new RunnerError("grant_replayed", "grant already spent");
    }
    return EXEC_RESULT;
  }

  cancel(jti: string, callerUid: number): boolean {
    this.state.cancelCalls.push({ jti, callerUid });
    return jti === "jti-1" && callerUid === uid;
  }
}

async function start(): Promise<{
  server: ExecdServer;
  executor: StubExecutor;
  socketPath: string;
}> {
  const socketPath = tempSocket();
  const executor = new StubExecutor();
  const server = await startExecdServer(
    {
      snapshot: () => makeSnapshot(),
      executor,
      audit: { write: () => {} },
      socketPath,
    },
    {
      skipSocketOwnership: true,
    },
  );
  servers.push(server);
  return { server, executor, socketPath };
}

function open(socketPath: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connect(socketPath);
    sockets.push(socket);
    socket.once("connect", () => resolve(socket));
    socket.once("error", reject);
  });
}

/** Sends one NDJSON request and resolves with the first parsed response line. */
function request(
  socket: Socket,
  body: ExecdRequest | string,
): Promise<{ frame: Record<string, unknown>; raw: string }> {
  const line = typeof body === "string" ? body : `${JSON.stringify(body)}\n`;
  return new Promise((resolve, reject) => {
    let buffer = "";
    const onData = (chunk: Buffer): void => {
      buffer += chunk.toString("utf8");
      const newline = buffer.indexOf("\n");
      if (newline === -1) return;
      const raw = buffer.slice(0, newline);
      socket.off("data", onData);
      resolve({ frame: JSON.parse(raw), raw });
    };
    socket.on("data", onData);
    socket.once("error", reject);
    socket.write(line);
  });
}

describe("execd UDS server", () => {
  test("every shared EXECD_OPS member is dispatched (SSOT-07 exhaustive dispatch)", async () => {
    if (!linux) return;
    const { socketPath, executor } = await start();
    const socket = await open(socketPath);

    // One minimal valid request per shared operation. None may answer the
    // dispatch fallback ("Unknown operation") — a new EXECD_OPS member that
    // is not dispatched fails here (and fails to compile in server.ts).
    const requests: Array<{ op: (typeof EXECD_OPS)[number]; params: Record<string, unknown> }> = [
      { op: "probe", params: {} },
      { op: "prepare", params: { command: "echo" } },
      { op: "exec", params: { grant: { payloadB64: "", sigB64: "" } } },
      { op: "cancel", params: { jti: "jti-1" } },
    ];
    expect(requests.map((r) => r.op)).toEqual([...EXECD_OPS]);
    for (const [index, { op, params }] of requests.entries()) {
      const { frame } = await request(socket, { id: 500 + index, op, params });
      expect(frame.ok).toBe(true);
      expect(frame.code).toBeUndefined();
    }
    // Each handler actually ran.
    expect(executor.state.prepareCalls).toHaveLength(1);
    expect(executor.state.execCalls).toHaveLength(1);
    expect(executor.state.cancelCalls).toHaveLength(1);
  });

  test("exec grant gate keeps the exact pre-refactor refusal frames", async () => {
    if (!linux) return;
    const { socketPath, executor } = await start();
    const socket = await open(socketPath);

    for (const [index, grant] of [undefined, null, "x", 123, []].entries()) {
      const { frame } = await request(socket, {
        id: 100 + index,
        op: "exec",
        params: grant === undefined ? {} : { grant },
      });
      expect(frame).toEqual({
        id: 100 + index,
        ok: false,
        code: "bad_request",
        message: "`grant` must be an envelope object.",
        retryable: false,
      });
    }

    const carryCases: unknown[] = [
      {},
      { payloadB64: "abc" },
      { sigB64: "def" },
      { payloadB64: 123, sigB64: "def" },
      { payloadB64: "abc", sigB64: null },
    ];
    for (const [index, grant] of carryCases.entries()) {
      const { frame } = await request(socket, {
        id: 200 + index,
        op: "exec",
        params: { grant },
      });
      expect(frame).toEqual({
        id: 200 + index,
        ok: false,
        code: "bad_request",
        message: "`grant` must carry payloadB64 and sigB64.",
        retryable: false,
      });
    }
    expect(executor.state.execCalls).toHaveLength(0);
  });

  test("the grant DTO rejects unknown keys (SSOT P0 F02)", async () => {
    if (!linux) return;
    const { socketPath, executor } = await start();
    const socket = await open(socketPath);
    // Strict DTO validation rejects unknown keys; the executor never sees the call.
    const envelope = { payloadB64: "", sigB64: "", extra: "rejected" };
    const { frame } = await request(socket, { id: 300, op: "exec", params: { grant: envelope } });
    expect(frame).toMatchObject({ id: 300, ok: false, code: "bad_request" });
    expect(executor.state.execCalls).toHaveLength(0);
  });

  test("the grant DTO rebuilds the envelope from declared fields only", async () => {
    if (!linux) return;
    const { socketPath, executor } = await start();
    const socket = await open(socketPath);
    const envelope = { payloadB64: "", sigB64: "" };
    const { frame } = await request(socket, { id: 301, op: "exec", params: { grant: envelope } });
    expect(frame).toMatchObject({ id: 301, ok: true, result: EXEC_RESULT });
    expect(executor.state.execCalls).toHaveLength(1);
    expect(executor.state.execCalls[0]?.envelope).toEqual({ payloadB64: "", sigB64: "" });
  });

  test("prepare and cancel param DTOs refuse bad shapes before the executor", async () => {
    if (!linux) return;
    const { socketPath, executor } = await start();
    const socket = await open(socketPath);

    const badCommand = await request(socket, {
      id: 400,
      op: "prepare",
      params: { command: 123 },
    });
    expect(badCommand.frame).toEqual({
      id: 400,
      ok: false,
      code: "bad_request",
      message: "`command` must be a non-empty string.",
      retryable: false,
    });
    const badArgs = await request(socket, {
      id: 401,
      op: "prepare",
      params: { command: "echo", args: [123] },
    });
    expect(badArgs.frame).toEqual({
      id: 401,
      ok: false,
      code: "bad_request",
      message: "`args` must be an array of strings.",
      retryable: false,
    });
    for (const [index, params] of [{}, { jti: "" }].entries()) {
      const { frame } = await request(socket, { id: 410 + index, op: "cancel", params });
      expect(frame).toEqual({
        id: 410 + index,
        ok: false,
        code: "bad_request",
        message: "`jti` must be a non-empty string.",
        retryable: false,
      });
    }
    expect(executor.state.prepareCalls).toHaveLength(0);
    expect(executor.state.cancelCalls).toHaveLength(0);
  });

  test("cancel accepts the client reason string and rejects unknown keys", async () => {
    if (!linux) return;
    const { socketPath, executor } = await start();
    const socket = await open(socketPath);
    const withReason = await request(socket, {
      id: 61,
      op: "cancel",
      params: { jti: "jti-1", reason: "mcp_cancelled" },
    });
    expect(withReason.frame).toMatchObject({
      id: 61,
      ok: true,
      result: { cancelled: true },
    });
    expect(executor.state.cancelCalls[0]).toEqual({ jti: "jti-1", callerUid: uid });
    const unknown = await request(socket, {
      id: 62,
      op: "cancel",
      params: { jti: "jti-1", bogus: true },
    });
    expect(unknown.frame).toMatchObject({
      id: 62,
      ok: false,
      code: "bad_request",
      retryable: false,
    });
    expect(executor.state.cancelCalls).toHaveLength(1);
  });

  test("rejects malformed frames without dropping the connection", async () => {
    if (!linux) return;
    const { socketPath } = await start();
    const socket = await open(socketPath);

    const bad = await request(socket, "{\n");
    expect(bad.frame).toMatchObject({ ok: false, code: "bad_request", retryable: false });

    const unknownOp = await request(socket, {
      id: 8,
      op: "nope" as never,
      params: {},
    });
    expect(unknownOp.frame).toMatchObject({ id: 8, ok: false, code: "bad_request" });

    const badParams = await request(socket, '{"id":12,"op":"probe","params":[]}\n');
    expect(badParams.frame).toMatchObject({ id: 12, ok: false, code: "bad_request" });

    const probe = await request(socket, { id: 9, op: "probe", params: {} });
    expect(probe.frame).toMatchObject({ id: 9, ok: true });
  });

  test("refuses an oversized request line with a bad_request frame, then closes", async () => {
    if (!linux) return;
    const { server, socketPath } = await start();
    const socket = await open(socketPath);
    const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
    const response = request(socket, `${"x".repeat(70 * 1024)}\n`);
    // The frame must ARRIVE as parseable NDJSON before the close: a bare
    // `destroy()` after `write()` can drop it (the P1 this pins), leaving the
    // client with a bare close/ECONNRESET instead of the refusal.
    const { frame, raw } = await response;
    expect(raw.length).toBeGreaterThan(0);
    expect(frame).toMatchObject({
      id: 0,
      ok: false,
      code: "bad_request",
      retryable: false,
      message: expect.stringContaining("64 KiB"),
    });
    await closed;
    // The dead connection is detached when it failed, not left to linger in
    // `connections` behind a close event that already fired.
    for (let i = 0; i < 50 && server.connectionCount > 0; i += 1) await Bun.sleep(10);
    expect(server.connectionCount).toBe(0);
  });

  test("close() resolves while an oversize-failed connection cannot flush", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    // Two 1 MiB responses saturate the send buffer while the client reads
    // nothing, so the refusal frame's `end()` stalls mid-flush. Pre-fix the
    // oversize-failed connection was detached BEFORE the flush, so
    // `close()` — which only destroys the tracked connections — hung on
    // `net.close()` waiting for a socket nobody tracked (F13).
    const executor: ExecdExecutorPort = {
      prepare: async () => ({ ...PREPARE_RESULT, blob: "x".repeat(1024 * 1024) }),
      exec: async () => EXEC_RESULT,
      cancel: () => false,
    };
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot(),
        executor,
        audit: { write: () => {} },
        socketPath,
      },
      {
        skipSocketOwnership: true,
      },
    );
    servers.push(server);
    const socket = await open(socketPath);
    socket.on("error", () => {});
    socket.pause(); // never read: the queued flush can never complete
    const probe = (id: number): string =>
      `${JSON.stringify({ id, op: "prepare", params: { command: "echo" } })}\n`;
    socket.write(probe(1) + probe(2));
    await Bun.sleep(100);
    socket.write(`${"x".repeat(70 * 1024)}\n`);
    await Bun.sleep(100);

    const done = Symbol("done");
    const outcome = await Promise.race([
      server.close().then(() => done),
      Bun.sleep(3_000).then(() => "hung" as const),
    ]);
    expect(outcome).toBe(done);
    socket.destroy();
  });

  test("drops a connection whose uid is not in allowedUids", async () => {
    if (!linux || uid < 1) return;
    const socketPath = tempSocket();
    const refused: AuditEntry[] = [];
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot({ host: { allowedUids: [uid + 4242] } }),
        executor: new StubExecutor(),
        audit: { write: (entry: AuditEntry) => refused.push(entry) },
        socketPath,
      },
      {
        skipSocketOwnership: true,
      },
    );
    servers.push(server);
    const socket = await open(socketPath);
    socket.on("error", () => {});
    const closed = new Promise<void>((resolve) => socket.once("close", () => resolve()));
    socket.write(`${JSON.stringify({ id: 1, op: "probe", params: {} })}\n`);
    await closed;
    expect(socket.read()).toBeNull();
    // A refused peer was never tracked; there is no close event to detach it.
    expect(server.connectionCount).toBe(0);
    // The refusal names the caller whose credentials were already read
    // instead of reporting an anonymous refusal (F25).
    const entry = refused.find((item) => item.reason?.includes("not in allowedUids"));
    expect(entry?.callerUid).toBe(uid);
    expect(entry?.callerPid).toBe(process.pid);
  });

  test("close resolves with a live client attached and removes the socket", async () => {
    if (!linux) return;
    const { server, socketPath } = await start();
    await open(socketPath);
    expect(existsSync(socketPath)).toBe(true);
    expect(server.connectionCount).toBe(1);
    await server.close();
    expect(existsSync(socketPath)).toBe(false);
  });

  test("a disconnected client is forgotten", async () => {
    if (!linux) return;
    const { server, socketPath } = await start();
    const socket = await open(socketPath);
    await request(socket, { id: 20, op: "probe", params: {} });
    expect(server.connectionCount).toBe(1);
    socket.destroy();
    for (let i = 0; i < 50 && server.connectionCount > 0; i += 1) await Bun.sleep(10);
    expect(server.connectionCount).toBe(0);
  });

  test("starts over a stale socket left by a crash", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    // A SIGKILLed listener is the real crash shape: the socket file survives,
    // nobody answers on it. `server.close()` would unlink the path itself.
    const child = Bun.spawn(
      [
        process.execPath,
        "-e",
        `Bun.listen({ unix: process.argv[1], socket: { data() {}, open() {}, close() {} } });
         setInterval(() => {}, 1 << 30);`,
        socketPath,
      ],
      { stdin: "ignore", stdout: "ignore", stderr: "ignore" },
    );
    for (let i = 0; i < 100 && !existsSync(socketPath); i += 1) await Bun.sleep(10);
    expect(existsSync(socketPath)).toBe(true);
    child.kill("SIGKILL");
    await child.exited;

    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot(),
        executor: new StubExecutor(),
        audit: { write: () => {} },
        socketPath,
      },
      {
        skipSocketOwnership: true,
      },
    );
    servers.push(server);
    const socket = await open(socketPath);
    const { frame } = await request(socket, { id: 21, op: "probe", params: {} });
    expect(frame).toMatchObject({ id: 21, ok: true });
  });

  test("the stale-socket probe timer ends a connect that never answers", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    // A live socket file stands in for the crash-leftover path. The probe
    // seam hands back a socket that reports neither `connect` nor `error` —
    // the only shape on which the 2 s probe timer fires (a real backlog-full
    // connect refuses quickly on Linux, and a dead socket refuses too).
    // Pre-fix the timer called `probe.destroy()` without `resolve(false)`,
    // so `startExecdServer()` hung forever on it.
    const stale = createServer();
    await new Promise<void>((resolve) => stale.listen(socketPath, () => resolve()));

    const started = Date.now();
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot(),
        executor: new StubExecutor(),
        audit: { write: () => {} },
        socketPath,
      },
      {
        skipSocketOwnership: true,
        probeConnect: () => new Socket(),
      },
    );
    servers.push(server);
    const elapsed = Date.now() - started;
    // The 2 s probe timer must have fired and resolved: an answering probe
    // resolves with "another instance" far sooner, a dead one far sooner too.
    expect(elapsed).toBeGreaterThanOrEqual(1_500);
    expect(elapsed).toBeLessThan(8_000);

    // The stale path was unlinked and the fresh socket serves normally.
    const socket = await open(socketPath);
    const { frame } = await request(socket, { id: 22, op: "probe", params: {} });
    expect(frame).toMatchObject({ id: 22, ok: true });
    // Close the stale listener LAST: Bun's net server unlinks the socket path
    // on close, and by now the path belongs to the fresh server.
    await new Promise<void>((resolve) => stale.close(() => resolve()));
  });

  test("refuses to start when another instance is listening", async () => {
    if (!linux) return;
    const { socketPath } = await start();
    await expect(
      startExecdServer(
        {
          snapshot: () => makeSnapshot(),
          executor: new StubExecutor(),
          audit: { write: () => {} },
          socketPath,
        },
        {
          skipSocketOwnership: true,
        },
      ),
    ).rejects.toThrow("another instance");
  });

  test("refuses to start when the socket path is a regular file", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    // The non-crash shape of a stale path: something clobbered it with a file.
    writeFileSync(socketPath, "not a socket");
    await expect(
      startExecdServer(
        {
          snapshot: () => makeSnapshot(),
          executor: new StubExecutor(),
          audit: { write: () => {} },
          socketPath,
        },
        {
          skipSocketOwnership: true,
        },
      ),
    ).rejects.toThrow("exists and is not a socket");
    // The refusal happens before the bind: the file is left untouched.
    expect(existsSync(socketPath)).toBe(true);
  });

  test("refuses to start when the socket group does not exist", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    await expect(
      startExecdServer(
        {
          snapshot: () => makeSnapshot({ config: { socketGroup: "definitely-no-such-group" } }),
          executor: new StubExecutor(),
          audit: { write: () => {} },
          socketPath,
        },
        {
          skipSocketOwnership: false,
        },
      ),
    ).rejects.toThrow("cannot set socket ownership");
    // Fail-closed: the half-bound socket is removed, not served unreachable.
    expect(existsSync(socketPath)).toBe(false);
  });

  test("refuses to start without SO_PEERCRED", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    await expect(
      startExecdServer(
        {
          snapshot: () => makeSnapshot(),
          executor: new StubExecutor(),
          audit: { write: () => {} },
          socketPath,
        },
        {
          skipSocketOwnership: true,
          peerCredSupported: () => false,
        },
      ),
    ).rejects.toThrow("SO_PEERCRED is unavailable");
    // The check precedes the bind: no socket file was left behind.
    expect(existsSync(socketPath)).toBe(false);
  });

  test("caps admitted connections at config.maxConnections", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot({ config: { maxConnections: 1 } }),
        executor: new StubExecutor(),
        audit: { write: () => {} },
        socketPath,
      },
      {
        skipSocketOwnership: true,
      },
    );
    servers.push(server);

    const first = await open(socketPath);
    const second = await open(socketPath);
    // The second connect is accepted but NOT admitted while the one slot is
    // busy (F23): the server counts exactly one admitted connection, and the
    // admitted one still serves.
    for (let i = 0; i < 50 && server.connectionCount < 1; i += 1) await Bun.sleep(10);
    expect(server.connectionCount).toBe(1);
    const probe = await request(first, { id: 30, op: "probe", params: {} });
    expect(probe.frame).toMatchObject({ id: 30, ok: true });
    expect(server.connectionCount).toBe(1);
    second.destroy();
  });

  test("an over-cap connection is answered with executor_busy, not dropped (F23)", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot({ config: { maxConnections: 1 } }),
        executor: new StubExecutor(),
        audit: { write: () => {} },
        socketPath,
      },
      {
        skipSocketOwnership: true,
      },
    );
    servers.push(server);

    const holder = await open(socketPath);
    // Determinism: wait until the holder is attached and counted before the
    // second connect decides its own admission.
    for (let i = 0; i < 50 && server.connectionCount < 1; i += 1) await Bun.sleep(10);
    expect(server.connectionCount).toBe(1);

    const extra = await open(socketPath);
    // The old `net.maxConnections` answered this peer with a silent EPIPE
    // ("socket closed"); the admission cap answers it with a frame — a clear,
    // retryable verdict the client can show.
    const busy = await request(extra, { id: 7, op: "probe", params: {} });
    expect(busy.frame).toMatchObject({ id: 7, ok: false, code: "executor_busy", retryable: true });
    // The busy verdict took nothing and freed nothing: the admitted connection
    // still serves and the cap still counts exactly one.
    const probe = await request(holder, { id: 8, op: "probe", params: {} });
    expect(probe.frame).toMatchObject({ id: 8, ok: true });
    expect(server.connectionCount).toBe(1);
    extra.destroy();
  });

  test("0.10.4 T12: an over-cap connection is closed after its executor_busy verdict", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot({ config: { maxConnections: 1 } }),
        executor: new StubExecutor(),
        audit: { write: () => {} },
        socketPath,
      },
      { skipSocketOwnership: true },
    );
    servers.push(server);

    const holder = await open(socketPath);
    for (let i = 0; i < 50 && server.connectionCount < 1; i += 1) await Bun.sleep(10);
    expect(server.connectionCount).toBe(1);

    const extra = await open(socketPath);
    const busy = await request(extra, { id: 7, op: "probe", params: {} });
    expect(busy.frame).toMatchObject({ id: 7, ok: false, code: "executor_busy" });
    // The verdict flushed, then the server closed the connection — an
    // over-cap peer must not linger holding root's socket memory.
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("over-cap socket still open")), 2000);
      extra.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
    holder.destroy();
  });

  test("0.10.4 T12: the hard cap drops sockets beyond twice the admission cap", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    const auditLines: Array<{ reason?: string }> = [];
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot({ config: { maxConnections: 1 } }),
        executor: new StubExecutor(),
        audit: { write: (line) => auditLines.push(line) },
        socketPath,
      },
      { skipSocketOwnership: true },
    );
    servers.push(server);
    // maxConnections = 1 -> hardCap = 2 total tracked sockets.
    expect(server.hardCap).toBe(2);

    const holder = await open(socketPath);
    for (let i = 0; i < 50 && server.connectionCount < 1; i += 1) await Bun.sleep(10);
    const extra = await open(socketPath); // over-cap, tracked
    for (let i = 0; i < 50 && server.trackedCount < 2; i += 1) await Bun.sleep(10);
    expect(server.trackedCount).toBe(2);

    // The third socket arrives at the hard cap and is dropped without a frame.
    const third = await open(socketPath);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("hard-cap socket still open")), 2000);
      third.once("close", () => {
        clearTimeout(timer);
        resolve();
      });
    });
    expect(auditLines.some((line) => line.reason?.includes("hard connection cap"))).toBe(true);
    // The admitted holder still serves.
    const probe = await request(holder, { id: 9, op: "probe", params: {} });
    expect(probe.frame).toMatchObject({ id: 9, ok: true });
    holder.destroy();
    extra.destroy();
  });

  test("probe follows the swapped snapshot (F07)", async () => {
    if (!linux || uid < 1) return;
    const socketPath = tempSocket();
    let snap = makeSnapshot();
    const server = await startExecdServer(
      {
        snapshot: () => snap,
        executor: new StubExecutor(),
        audit: { write: () => {} },
        socketPath,
      },
      { skipSocketOwnership: true },
    );
    servers.push(server);
    const socket = await open(socketPath);

    const before = await request(socket, { id: 10, op: "probe", params: {} });
    expect((before.frame.result as { hostId: string }).hostId).toBe("host_test_0001");
    expect((before.frame.result as { pinnedGrantKids: string[] }).pinnedGrantKids).toEqual([]);

    snap = makeSnapshot({
      keys: {
        keys: [{ kid: "0123456789abcdef" } as GrantKeySet["keys"][number]],
      },
      host: { allowedUids: [uid, uid + 1], allowedExclaves: ["ex_test", "ex_2"] },
    });

    const after = await request(socket, { id: 11, op: "probe", params: {} });
    expect((after.frame.result as { hostId: string }).hostId).toBe("host_test_0001");
    expect((after.frame.result as { pinnedGrantKids: string[] }).pinnedGrantKids).toEqual([
      "0123456789abcdef",
    ]);
  });

  test("a uid added by a reload is admitted on the next connect", async () => {
    if (!linux || uid < 1) return;
    const socketPath = tempSocket();
    let snap = makeSnapshot({ host: { allowedUids: [uid + 4242] } });
    const server = await startExecdServer(
      {
        snapshot: () => snap,
        executor: new StubExecutor(),
        audit: { write: () => {} },
        socketPath,
      },
      { skipSocketOwnership: true },
    );
    servers.push(server);

    const denied = await open(socketPath);
    denied.on("error", () => {});
    const deniedClosed = new Promise<void>((resolve) => denied.once("close", () => resolve()));
    denied.write(`${JSON.stringify({ id: 1, op: "probe", params: {} })}\n`);
    await deniedClosed;
    expect(server.connectionCount).toBe(0);

    snap = makeSnapshot({ host: { allowedUids: [uid + 4242, uid] } });
    const admitted = await open(socketPath);
    const probe = await request(admitted, { id: 2, op: "probe", params: {} });
    expect(probe.frame).toMatchObject({ id: 2, ok: true, result: { version: EXECD_VERSION } });
    admitted.destroy();
  });

  test("an abort mid-request forgets the connection but lets the work settle", async () => {
    if (!linux) return;
    const socketPath = tempSocket();
    // Explicit gates prove the exec REALLY started before the abort and completed after.
    let markExecStarted: () => void = () => {};
    const execStarted = new Promise<void>((resolve) => {
      markExecStarted = resolve;
    });
    let finishExec: (result: ExecdExecResult) => void = () => {};
    const execGate = new Promise<ExecdExecResult>((resolve) => {
      finishExec = resolve;
    });
    let markExecSettled: () => void = () => {};
    const execSettled = new Promise<void>((resolve) => {
      markExecSettled = resolve;
    });
    let execCalls = 0;
    const executor: ExecdExecutorPort = {
      prepare: async () => PREPARE_RESULT,
      exec: () => {
        execCalls += 1;
        markExecStarted();
        return execGate.then((result) => {
          markExecSettled();
          return result;
        });
      },
      cancel: () => false,
    };
    const server = await startExecdServer(
      {
        snapshot: () => makeSnapshot(),
        executor,
        audit: { write: () => {} },
        socketPath,
      },
      { skipSocketOwnership: true },
    );
    servers.push(server);

    const socket = await open(socketPath);
    socket.on("error", () => {});
    socket.write(
      `${JSON.stringify({ id: 1, op: "exec", params: { grant: { payloadB64: "abc", sigB64: "def" } } })}\n`,
    );
    await execStarted;
    socket.destroy();

    for (let i = 0; i < 50 && server.connectionCount > 0; i += 1) await Bun.sleep(10);
    expect(server.connectionCount).toBe(0);

    finishExec(EXEC_RESULT);
    await execSettled;
    expect(execCalls).toBe(1);

    const fresh = await open(socketPath);
    const probe = await request(fresh, { id: 2, op: "probe", params: {} });
    expect(probe.frame).toMatchObject({ id: 2, ok: true });
    fresh.destroy();
    await server.close();
  });
});
