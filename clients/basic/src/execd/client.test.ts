import { afterEach, describe, expect, test } from "bun:test";
import { chmodSync, mkdtempSync, rmSync } from "node:fs";
import { createServer, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExecdExecResult, ExecdPrepareResult, ExecdProbeResult } from "@muzzle/protocol/execd";
import type { SudoGrantEnvelope } from "@muzzle/protocol/sudo";
import { createExecdClient, ExecdError, ExecdUnavailableError } from "./client";

/**
 * The UDS client is tested against a fake execd: a `node:net` server in a
 * temp dir that speaks the Phase 2 NDJSON contract by hand, so frame shape,
 * error mapping, timeouts and the abort/cancel side channel are this file's
 * contract. The real server lives in `clients/execd`.
 */

const PROBE_RESULT: ExecdProbeResult = {
  available: true,
  version: "2.0.0",
  os: "linux",
  arch: "x64",
  hostId: "host_test_0001",
  pinnedGrantKids: ["kid-1"],
  callerUid: 1000,
};

const PREPARE_RESULT: ExecdPrepareResult = {
  hostId: "host_test_0001",
  callerUid: 1000,
  command: "systemctl",
  execPath: "/usr/bin/systemctl",
  binarySha256: "ab".repeat(32),
  argv: ["restart", "--", "nginx.service"],
  cwd: "/",
  maxTimeoutMs: 30_000,
  maxOutputBytes: 262_144,
};

const EXEC_RESULT: ExecdExecResult = {
  jti: "jti-1",
  requestId: "sr_1",
  exitCode: 0,
  signal: null,
  durationMs: 142,
  stdout: "ok\n",
  stderr: "",
  stdoutBytes: 3,
  stderrBytes: 0,
  stdoutTruncated: false,
  stderrTruncated: false,
  outputSha256: "cd".repeat(32),
};

/** The grant payload carries only what `grantJti` needs: the `jti`. */
const GRANT: SudoGrantEnvelope = {
  payloadB64: Buffer.from(
    JSON.stringify({ v: 1, kid: "kid-1", jti: "jti-1", requestId: "sr_1" }),
  ).toString("base64url"),
  sigB64: Buffer.from("fake-signature").toString("base64url"),
};

interface FakeRequest {
  id: number;
  op: string;
  params: Record<string, unknown>;
  /** Which accepted connection the frame arrived on (0-based). */
  connection: number;
}

type LineHandler = (request: FakeRequest, socket: Socket) => void;

interface FakeExecd {
  socketPath: string;
  readonly requests: FakeRequest[];
  close(): Promise<void>;
}

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-execd-client-"));
  dirs.push(dir);
  return dir;
}

/** A `node:net` UDS server that records every frame and hands it to `onLine`. */
function startFakeExecd(onLine: LineHandler): Promise<FakeExecd> {
  return new Promise((resolve, reject) => {
    const socketPath = join(tempDir(), "exec.sock");
    const requests: FakeRequest[] = [];
    const sockets = new Set<Socket>();
    let connections = 0;

    const server = createServer((socket) => {
      const connection = connections++;
      sockets.add(socket);
      let buffer = "";
      socket.on("data", (chunk: Buffer) => {
        buffer += chunk.toString("utf8");
        let newline = buffer.indexOf("\n");
        while (newline !== -1) {
          const line = buffer.slice(0, newline);
          buffer = buffer.slice(newline + 1);
          newline = buffer.indexOf("\n");
          const parsed = JSON.parse(line) as Omit<FakeRequest, "connection">;
          const request: FakeRequest = { ...parsed, connection };
          requests.push(request);
          onLine(request, socket);
        }
      });
      socket.on("error", () => socket.destroy());
      socket.on("close", () => sockets.delete(socket));
    });

    server.on("error", reject);
    server.listen(socketPath, () => {
      resolve({
        socketPath,
        requests,
        close: () =>
          new Promise<void>((done) => {
            for (const open of sockets) open.destroy();
            server.close(() => done());
          }),
      });
    });
  });
}

function okFrame(id: number, result: unknown): string {
  return `${JSON.stringify({ id, ok: true, result })}\n`;
}

function errorFrame(
  id: number,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): string {
  const frame: Record<string, unknown> = {
    id,
    ok: false,
    code,
    message,
    // Mirrors `isRetryableExecdError`: only `executor_busy` is retryable.
    retryable: code === "executor_busy",
  };
  if (details !== undefined) frame.details = details;
  return `${JSON.stringify(frame)}\n`;
}

describe("createExecdClient", () => {
  test("probe returns the server result over a fresh connection", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(okFrame(request.id, PROBE_RESULT));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    expect(await client.probe()).toEqual(PROBE_RESULT);
    // Also pins the frame shape: ids start at 1 and probe carries no params.
    expect(execd.requests).toEqual([{ id: 1, op: "probe", params: {}, connection: 0 }]);
    await execd.close();
  });

  test("probe returns null without a server", async () => {
    const client = createExecdClient({ socketPath: join(tempDir(), "exec.sock") });
    expect(await client.probe()).toBeNull();
  });

  test("probe returns null when the server stays silent", async () => {
    const execd = await startFakeExecd(() => {});
    const client = createExecdClient({ socketPath: execd.socketPath, timeoutMs: 50 });
    expect(await client.probe()).toBeNull();
    await execd.close();
  });

  test.skipIf(process.getuid?.() === 0)(
    "probe returns null when the socket denies access",
    async () => {
      const execd = await startFakeExecd(() => {});
      chmodSync(execd.socketPath, 0o000);
      const client = createExecdClient({ socketPath: execd.socketPath });
      expect(await client.probe()).toBeNull();
      await execd.close();
    },
  );

  test("prepare sends exactly the defined params and returns the result", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(okFrame(request.id, PREPARE_RESULT));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    const result = await client.prepare({
      command: "systemctl",
      args: ["restart", "--", "nginx.service"],
      cwd: "/etc",
    });
    expect(result).toEqual(PREPARE_RESULT);

    // Undefined fields stay out of the frame; ids keep growing on one client.
    await client.prepare({ command: "true" });

    expect(execd.requests).toEqual([
      {
        id: 1,
        op: "prepare",
        params: {
          command: "systemctl",
          args: ["restart", "--", "nginx.service"],
          cwd: "/etc",
        },
        connection: 0,
      },
      { id: 2, op: "prepare", params: { command: "true" }, connection: 1 },
    ]);
    await execd.close();
  });

  test("exec returns the validated result", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(okFrame(request.id, EXEC_RESULT));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    const result = await client.exec(GRANT, 30_000);
    expect(result).toEqual(EXEC_RESULT);
    expect(execd.requests).toEqual([
      { id: 1, op: "exec", params: { grant: GRANT }, connection: 0 },
    ]);
    await execd.close();
  });

  test("an exec error frame becomes an ExecdError", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(
        errorFrame(request.id, "grant_replayed", "jti jti-1 was already used", { jti: "jti-1" }),
      );
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    let rejected: unknown;
    try {
      await client.exec(GRANT, 30_000);
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdError);
    const execdError = rejected as ExecdError;
    expect(execdError.code).toBe("grant_replayed");
    expect(execdError.retryable).toBe(false);
    expect(execdError.details).toEqual({ jti: "jti-1" });
    expect(execdError.message).toBe("muzzle: execd: grant_replayed: jti jti-1 was already used");
    await execd.close();
  });

  test("executor_busy stays retryable", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(errorFrame(request.id, "executor_busy", "all slots are taken"));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    let rejected: unknown;
    try {
      await client.exec(GRANT, 30_000);
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdError);
    expect((rejected as ExecdError).code).toBe("executor_busy");
    expect((rejected as ExecdError).retryable).toBe(true);
    expect((rejected as Error).message).toBe("muzzle: execd: executor_busy: all slots are taken");
    await execd.close();
  });

  test("prepare without a server throws ExecdUnavailableError", async () => {
    const socketPath = join(tempDir(), "exec.sock");
    const client = createExecdClient({ socketPath });

    let rejected: unknown;
    try {
      await client.prepare({ command: "true" });
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdUnavailableError);
    expect((rejected as Error).message).toBe(
      `muzzle: execd_unavailable: host executor is not reachable at ${socketPath}`,
    );
  });

  test("a silent executor answers `did not answer within Nms`", async () => {
    const execd = await startFakeExecd(() => {});
    const client = createExecdClient({ socketPath: execd.socketPath, timeoutMs: 50 });

    let rejected: unknown;
    try {
      await client.prepare({ command: "true" });
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdUnavailableError);
    expect((rejected as Error).message).toBe(
      "muzzle: execd_unavailable: host executor did not answer within 50ms",
    );
    await execd.close();
  });

  test("an abort before start rejects without touching the socket", async () => {
    const client = createExecdClient({ socketPath: join(tempDir(), "exec.sock") });
    const controller = new AbortController();
    controller.abort();

    let rejected: unknown;
    try {
      await client.exec(GRANT, 30_000, controller.signal);
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(Error);
    expect((rejected as Error).message).toBe("muzzle: execd: cancelled: aborted before start");

    rejected = undefined;
    try {
      await client.prepare({ command: "true" }, controller.signal);
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(Error);
    expect((rejected as Error).message).toBe("muzzle: execd: cancelled: aborted before start");
  });

  test("an abort during connect never sends the frame, so the jti stays unspent (F01)", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(okFrame(request.id, EXEC_RESULT));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });
    const controller = new AbortController();
    // The abort lands while `connect()` is still in flight: the request frame
    // has not gone out, so neither `exec` nor the cancel side channel may
    // ride the wire — the root command must not start after its own cancel.
    const pending = client.exec(GRANT, 30_000, controller.signal);
    controller.abort();

    let rejected: unknown;
    try {
      await pending;
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(Error);
    expect((rejected as Error).message).toBe("muzzle: execd: cancelled: no response after abort");
    // No exec frame, no cancel frame: the grant was never spent.
    expect(execd.requests).toEqual([]);
    await execd.close();
  });

  test("an abort sends cancel on a side connection and returns the late result", async () => {
    let resolveExecSeen: () => void = () => {};
    const execSeen = new Promise<void>((resolve) => {
      resolveExecSeen = resolve;
    });
    let respondToExec: ((result: unknown) => void) | undefined;

    // The exec answer waits for the cancel frame; only then does it land.
    const execd = await startFakeExecd((request, socket) => {
      if (request.op === "exec") {
        respondToExec = (result) => socket.write(okFrame(request.id, result));
        resolveExecSeen();
      } else if (request.op === "cancel") {
        socket.write(okFrame(request.id, { cancelled: true }));
        respondToExec?.(EXEC_RESULT);
      }
    });

    const client = createExecdClient({ socketPath: execd.socketPath });
    const controller = new AbortController();
    const pending = client.exec(GRANT, 30_000, controller.signal);

    await execSeen;
    controller.abort();
    const result = await pending;

    expect(result).toEqual(EXEC_RESULT);
    const cancel = execd.requests.find((request) => request.op === "cancel");
    // The jti comes out of the grant payload, the reason is the MCP cancel.
    expect(cancel?.params).toEqual({ jti: "jti-1", reason: "mcp_cancelled" });
    // A side connection: the exec connection was never torn down.
    expect(cancel?.connection).toBe(1);
    await execd.close();
  });

  test("an abort without an answer rejects after the grace", async () => {
    let resolveExecSeen: () => void = () => {};
    const execSeen = new Promise<void>((resolve) => {
      resolveExecSeen = resolve;
    });

    // The cancel is answered, but the exec run stays silent forever.
    const execd = await startFakeExecd((request, socket) => {
      if (request.op === "exec") {
        resolveExecSeen();
      } else if (request.op === "cancel") {
        socket.write(okFrame(request.id, { cancelled: true }));
      }
    });

    // A 50 ms grace keeps this test fast instead of waiting the 5 s default.
    const client = createExecdClient({ socketPath: execd.socketPath, abortGraceMs: 50 });
    const controller = new AbortController();
    const pending = client.exec(GRANT, 30_000, controller.signal);

    await execSeen;
    const startedAt = Date.now();
    controller.abort();

    let rejected: unknown;
    try {
      await pending;
    } catch (error) {
      rejected = error;
    }

    expect(rejected).toBeInstanceOf(Error);
    expect((rejected as Error).message).toBe("muzzle: execd: cancelled: no response after abort");
    // The 50 ms grace fired; the 5 s default did not.
    expect(Date.now() - startedAt).toBeLessThan(2_000);
    expect(
      execd.requests.some((request) => request.op === "cancel" && request.params.jti === "jti-1"),
    ).toBe(true);
    await execd.close();
  });

  test("an executor with a different protocol major reads as unavailable", async () => {
    // A v1 daemon is the real-world case: it answers a different contract, so
    // the posture reports "no executor" instead of half-trusting it.
    const execd = await startFakeExecd((request, socket) => {
      socket.write(okFrame(request.id, { ...PROBE_RESULT, version: "1.0.0" }));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });
    expect(await client.probe()).toBeNull();
    await execd.close();
  });

  test("a probe-visible version skew fails the next op with execd_protocol_mismatch (F17)", async () => {
    const execd = await startFakeExecd((request, socket) => {
      if (request.op === "probe") {
        socket.write(okFrame(request.id, { ...PROBE_RESULT, version: "3.1.0" }));
      } else {
        socket.write(okFrame(request.id, PREPARE_RESULT));
      }
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    // Posture: a different major reads as unavailable…
    expect(await client.probe()).toBeNull();

    // …but the op path now names the mismatch with both versions instead of
    // drifting into a bare malformed_response: a terminal `protocol_mismatch`
    // `ExecdError`, which the sudo tool reports as "upgrade the host".
    let rejected: unknown;
    try {
      await client.prepare({ command: "true" });
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdError);
    const mismatch = rejected as ExecdError;
    expect(mismatch.code).toBe("protocol_mismatch");
    expect(mismatch.retryable).toBe(false);
    expect(mismatch.details).toEqual({ daemonVersion: "3.1.0", clientVersion: "2.0.0" });
    expect(mismatch.message).toContain("daemon speaks 3.1.0");
    expect(mismatch.message).toContain("client requires 2.0.0");
    // The mismatch is caught before any op frame rides the wire.
    expect(execd.requests.every((request) => request.op === "probe")).toBe(true);
    await execd.close();
  });

  test("an unparseable probe version reads as unavailable, not compatible (F17)", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(okFrame(request.id, { ...PROBE_RESULT, version: "nightly" }));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });
    expect(await client.probe()).toBeNull();
    await execd.close();
  });

  test("a malformed frame rejects with malformed_response", async () => {
    const execd = await startFakeExecd((_request, socket) => {
      socket.write("not-json\n");
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    let rejected: unknown;
    try {
      await client.prepare({ command: "true" });
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdError);
    expect((rejected as ExecdError).code).toBe("internal_error");
    expect((rejected as ExecdError).retryable).toBe(false);
    expect((rejected as Error).message).toBe("muzzle: execd: malformed_response: invalid frame");
    await execd.close();
  });

  test("an unknown error code is malformed, never an unchecked ExecdErrorCode", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(errorFrame(request.id, "definitely_not_a_code", "x"));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    let rejected: unknown;
    try {
      await client.prepare({ command: "true" });
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdError);
    expect((rejected as ExecdError).code).toBe("internal_error");
    expect((rejected as Error).message).toBe("muzzle: execd: malformed_response: invalid frame");
    await execd.close();
  });

  test("frames with a foreign id are ignored", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(`${JSON.stringify({ id: 99, ok: true, result: "ignored" })}\n`);
      socket.write(okFrame(request.id, PROBE_RESULT));
    });
    const client = createExecdClient({ socketPath: execd.socketPath });
    expect(await client.probe()).toEqual(PROBE_RESULT);
    await execd.close();
  });

  test("an oversized response is rejected", async () => {
    const execd = await startFakeExecd((request, socket) => {
      socket.write(okFrame(request.id, { blob: "x".repeat(5 * 1024 * 1024) }));
      socket.end();
    });
    const client = createExecdClient({ socketPath: execd.socketPath });

    let rejected: unknown;
    try {
      await client.prepare({ command: "true" });
    } catch (error) {
      rejected = error;
    }
    expect(rejected).toBeInstanceOf(ExecdError);
    expect((rejected as ExecdError).code).toBe("internal_error");
    expect((rejected as Error).message).toBe(
      "muzzle: execd: malformed_response: response exceeds the 4 MiB cap",
    );
    await execd.close();
  });
});
