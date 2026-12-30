import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExclaveOutboundMessage } from "@muzzle/tunnel/exclave";
import type { Api, InjectResult } from "../api";
import { TcpApi } from "../api/tcp";
import type { Config } from "../config";
import type {
  ExclaveEvent,
  ExclaveLimits,
  ExclaveOpAnswer,
  ExclaveSession,
  ExclaveSessionState,
  ExclaveSessionStateChange,
} from "../exclave/session";
import { BrowserOpenTool } from "./browser";
import { InjectSecretTool } from "./inject";
import { CancelOperationTool, WaitForOperationTool } from "./operations";

/**
 * T21 tool-level cancellation: the AbortSignal from the tool execution
 * context (mcp.ts runToolCall) rides into the TcpApi calls, pre-aborted calls
 * fail closed with NO side effects (no op frame, no process spawned), and an
 * abort during `inject_secret`'s local spawn kills the child's whole process
 * group (SIGTERM, then SIGKILL after the grace period) and awaits the exit.
 */

const CONFIG: Config = {
  baseUrl: "http://muzzle.test",
  tcpPort: 8443,
  clientCert: "test-client-cert",
  clientKey: "test-client-key",
  serverCert: "test-server-cert",
  serverCerts: ["test-server-cert"],
  exclaveId: "ex_test",
  execdSocketPath: "/run/muzzle/exec.sock",
  execdVersionAllowed: "*",
  version: "0.2.0",
};

const OPERATION_ID = `op_${"0123456789abcdef".repeat(3)}`;

class FakeExclaveSession implements ExclaveSession {
  readonly sentMessages: ExclaveOutboundMessage[] = [];
  advertisedCapabilities: string[] = [];
  advertisedLimits: ExclaveLimits = { maxOpFrameBytes: 131_072, maxConcurrentOps: 4 };

  private readonly messageCallbacks: ((answer: ExclaveOpAnswer) => void)[] = [];

  state(): ExclaveSessionState {
    return "ready";
  }
  sessionId(): string | null {
    return "sess-fake";
  }
  isReady(): boolean {
    return true;
  }
  capabilities(): string[] {
    return this.advertisedCapabilities;
  }
  hasCapability(capability: string): boolean {
    return this.advertisedCapabilities.includes(capability);
  }
  limits(): ExclaveLimits {
    return this.advertisedLimits;
  }
  sudoEnabled(): boolean {
    return true;
  }
  send(message: ExclaveOutboundMessage, _encoded?: Uint8Array): boolean {
    this.sentMessages.push(message);
    return true;
  }
  onMessage(callback: (answer: ExclaveOpAnswer) => void): void {
    this.messageCallbacks.push(callback);
  }
  onEvent(_callback: (event: ExclaveEvent) => void): () => void {
    return () => {};
  }
  onStateChange(_callback: (change: ExclaveSessionStateChange) => void): void {}
  stop(): Promise<void> {
    return Promise.resolve();
  }
}

/** A fake Api over just the methods one tool needs (test seam). */
function fakeApi(overrides: Record<string, unknown>): Api {
  return overrides as unknown as Api;
}

/** Waits until `predicate` holds (poll loop with a deadline). */
async function waitFor(predicate: () => boolean, deadlineMs: number): Promise<void> {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await Bun.sleep(25);
  }
  throw new Error("waitFor timed out");
}

function fileExists(path: string): boolean {
  try {
    readFileSync(path);
    return true;
  } catch {
    return false;
  }
}

describe("tool abort signal (T21)", () => {
  test("inject_secret with a pre-aborted signal sends no op and spawns no process", async () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-cancel-"));
    const marker = join(dir, "spawned.marker");
    try {
      const session = new FakeExclaveSession();
      session.advertisedCapabilities = ["secrets.inject"];
      const api = new TcpApi(CONFIG, session);
      const tool = new InjectSecretTool(api);
      const controller = new AbortController();
      controller.abort();

      await expect(
        tool.execute(
          {
            key: "my-secret",
            env: { TOKEN: "value" },
            command: "sh",
            args: ["-c", `echo spawned > "${marker}"`],
          },
          controller.signal,
        ),
      ).rejects.toThrow("aborted");

      // Fail closed: no op frame left the client and no child was spawned.
      expect(session.sentMessages).toHaveLength(0);
      expect(fileExists(marker)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("wait_for_operation with a pre-aborted signal rejects before any wait op", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["operations.wait", "operations.get", "operations.claim"];
    const api = new TcpApi(CONFIG, session);
    const tool = new WaitForOperationTool(api);
    const controller = new AbortController();
    controller.abort();

    await expect(
      tool.execute({ operationId: OPERATION_ID, timeoutMs: 5_000 }, controller.signal),
    ).rejects.toThrow("aborted");
    expect(session.sentMessages).toHaveLength(0);
  });

  test("cancel_operation threads the signal into the api call", async () => {
    const seen: { operationId?: string; signal?: AbortSignal } = {};
    const api = fakeApi({
      async operationCancel(operationId: string, signal?: AbortSignal) {
        seen.operationId = operationId;
        seen.signal = signal;
        return { operationId, kind: "sudo.exec", status: "cancelled" };
      },
    });
    const tool = new CancelOperationTool(api);
    const controller = new AbortController();

    const result = (await tool.execute({ operationId: OPERATION_ID }, controller.signal)) as {
      status: string;
    };
    expect(result.status).toBe("cancelled");
    expect(seen.operationId).toBe(OPERATION_ID);
    expect(seen.signal).toBe(controller.signal);
  });

  test("cancel_operation with a pre-aborted signal sends no op frame", async () => {
    const session = new FakeExclaveSession();
    session.advertisedCapabilities = ["operations.cancel"];
    const api = new TcpApi(CONFIG, session);
    const tool = new CancelOperationTool(api);
    const controller = new AbortController();
    controller.abort();

    await expect(tool.execute({ operationId: OPERATION_ID }, controller.signal)).rejects.toThrow(
      "aborted",
    );
    expect(session.sentMessages).toHaveLength(0);
  });

  test("browser_open threads the signal into TcpApi.browserOpen", async () => {
    const seen: { signal?: AbortSignal } = {};
    const api = fakeApi({
      async browserOpen(_params?: unknown, signal?: AbortSignal) {
        seen.signal = signal;
        return { sessionId: "sess-abc-123" };
      },
    });
    const tool = new BrowserOpenTool(api);
    const controller = new AbortController();

    const result = (await tool.execute({}, controller.signal)) as { sessionId: string };
    expect(result.sessionId).toBe("sess-abc-123");
    expect(seen.signal).toBe(controller.signal);
  });

  test("an abort during inject_secret's spawn SIGTERMs the process group and awaits the exit", async () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-cancel-"));
    const pidFile = join(dir, "grandchild.pid");
    try {
      // The sync fast-path: the fake Api reveals the values immediately.
      const injectResult: InjectResult = {
        values: { value: "s3cr3t" },
        sensitiveFields: ["value"],
      };
      const api = fakeApi({
        async getForInject(): Promise<InjectResult> {
          return injectResult;
        },
      });
      const tool = new InjectSecretTool(api);
      const controller = new AbortController();

      // A child that ignores SIGTERM (the disposition is inherited by the
      // background grandchild across exec) — only the SIGKILL escalation
      // after the grace period can end it.
      const started = Date.now();
      const executing = tool.execute(
        {
          key: "my-secret",
          env: { TOKEN: "value" },
          command: "sh",
          args: ["-c", `trap "" TERM; sleep 30 & echo $! > "${pidFile}"; wait`],
        },
        controller.signal,
      );

      await waitFor(() => fileExists(pidFile), 5_000);
      const grandchildPid = Number(readFileSync(pidFile, "utf8").trim());
      controller.abort();

      await expect(executing).rejects.toThrow("aborted");
      const elapsed = Date.now() - started;

      // The run ended far below the 30 s sleep: the group was killed, and
      // the SIGKILL escalation (TERM is ignored) fired after the ~2 s grace.
      expect(elapsed).toBeLessThan(15_000);
      expect(elapsed).toBeGreaterThanOrEqual(1_500);

      // The whole process group is gone — the grandchild did not leak past
      // the cancellation (poll briefly: a reaped zombie can linger a tick).
      await waitFor(() => {
        try {
          process.kill(grandchildPid, 0);
          return false;
        } catch {
          return true;
        }
      }, 5_000);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 20_000);

  test("an abort during inject_secret's spawn kills a SIGTERM-responsive child immediately", async () => {
    const injectResult: InjectResult = {
      values: { value: "s3cr3t" },
      sensitiveFields: ["value"],
    };
    const api = fakeApi({
      async getForInject(): Promise<InjectResult> {
        return injectResult;
      },
    });
    const tool = new InjectSecretTool(api);
    const controller = new AbortController();

    const started = Date.now();
    const executing = tool.execute(
      {
        key: "my-secret",
        env: { TOKEN: "value" },
        command: "sleep",
        args: ["30"],
      },
      controller.signal,
    );

    // Let the spawn happen, then abort while the child runs.
    await Bun.sleep(300);
    controller.abort();

    await expect(executing).rejects.toThrow("aborted");
    // SIGTERM alone ended the run — well inside the 2 s SIGKILL grace.
    expect(Date.now() - started).toBeLessThan(2_000);
  }, 15_000);

  test("inject_secret with a pre-aborted signal never reaches the spawn (fake Api)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "muzzle-cancel-"));
    const marker = join(dir, "spawned.marker");
    try {
      let getCalls = 0;
      const api = fakeApi({
        async getForInject(): Promise<InjectResult> {
          getCalls += 1;
          return { values: { value: "s3cr3t" }, sensitiveFields: ["value"] };
        },
      });
      const tool = new InjectSecretTool(api);
      const controller = new AbortController();
      controller.abort();

      await expect(
        tool.execute(
          {
            key: "my-secret",
            env: { TOKEN: "value" },
            command: "sh",
            args: ["-c", `echo spawned > "${marker}"`],
          },
          controller.signal,
        ),
      ).rejects.toThrow("aborted");

      // The pre-spawn check fired: no child process was created.
      expect(fileExists(marker)).toBe(false);
      expect(getCalls).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
