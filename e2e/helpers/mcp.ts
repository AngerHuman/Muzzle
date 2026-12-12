import { drainStream, LineSplitter, OutputTail } from "./io";

const REQUEST_TIMEOUT_MS = 10_000;

interface PendingRequest {
  resolve(result: Record<string, unknown>): void;
  reject(error: Error): void;
  timer: ReturnType<typeof setTimeout>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Revision 2026-07-28 servers MUST stamp every successful result. */
function assertComplete(result: Record<string, unknown>): void {
  if (result.resultType !== "complete") {
    throw new Error(`expected resultType "complete" in result: ${JSON.stringify(result)}`);
  }
}

/** Modern list results are cacheable (SEP-2549): both fields are required. */
function assertCacheFields(result: Record<string, unknown>): void {
  const ttlMs = result.ttlMs;
  if (typeof ttlMs !== "number" || !Number.isInteger(ttlMs) || ttlMs < 0) {
    throw new Error(`expected ttlMs to be a non-negative integer: ${JSON.stringify(result)}`);
  }
  if (result.cacheScope !== "public" && result.cacheScope !== "private") {
    throw new Error(
      `expected cacheScope "public" or "private": ${JSON.stringify(result.cacheScope)}`,
    );
  }
}

function assertNoCacheFields(result: Record<string, unknown>): void {
  if ("ttlMs" in result || "cacheScope" in result) {
    throw new Error(`legacy result must not carry cache fields: ${JSON.stringify(result)}`);
  }
}

/**
 * Minimal MCP client over the compiled binary's stdio: newline-delimited JSON,
 * one in-flight request at a time, a 10 s deadline, and both pipes drained
 * concurrently from the moment of spawn (a full stderr pipe would otherwise
 * deadlock the child).
 *
 * The child env is deliberately minimal: PATH and HOME only. The gateway
 * token/URL are baked into the binary at build time, never passed at runtime.
 */
export class McpProcess {
  private readonly proc: Bun.Subprocess<"pipe", "pipe", "pipe">;
  private readonly stdoutTail = new OutputTail();
  private readonly stderrTail = new OutputTail();
  private readonly stdoutLines = new LineSplitter();
  private readonly stderrLines = new LineSplitter();
  private readonly capturedStderr: string[] = [];
  private readonly pending = new Map<number, PendingRequest>();
  private nextId = 1;
  private inFlight = 0;

  constructor(binaryPath: string, env: Record<string, string> = {}) {
    this.proc = Bun.spawn([binaryPath], {
      env: {
        PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
        HOME: process.env.HOME ?? "/tmp",
        ...env,
      },
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });

    void drainStream(this.proc.stdout, (text) => this.onStdout(text));
    void drainStream(this.proc.stderr, (text) => this.onStderr(text));
  }

  private onStdout(text: string): void {
    this.stdoutTail.push(text);
    for (const line of this.stdoutLines.push(text)) this.onLine(line);
  }

  private onStderr(text: string): void {
    this.stderrTail.push(text);
    for (const line of this.stderrLines.push(text)) this.capturedStderr.push(line);
  }

  private onLine(line: string): void {
    let message: unknown;
    try {
      message = JSON.parse(line);
    } catch {
      return; // stdout is the protocol channel; anything else is ignored
    }
    if (!isRecord(message) || typeof message.id !== "number") return;

    const pending = this.pending.get(message.id);
    if (!pending) return;
    this.pending.delete(message.id);
    clearTimeout(pending.timer);

    if (isRecord(message.error)) {
      const code = message.error.code;
      const text = message.error.message;
      pending.reject(new Error(`mcp error ${String(code)}: ${String(text ?? "unknown")}`));
      return;
    }

    pending.resolve(isRecord(message.result) ? message.result : {});
  }

  private send(payload: Record<string, unknown>): void {
    this.proc.stdin.write(`${JSON.stringify(payload)}\n`);
    void this.proc.stdin.flush();
  }

  private request(
    method: string,
    params: Record<string, unknown> = {},
    options: { concurrent?: boolean; onId?: (id: number) => void } = {},
  ): Promise<Record<string, unknown>> {
    if (this.inFlight > 0 && options.concurrent !== true) {
      return Promise.reject(new Error("e2e MCP client allows one in-flight request"));
    }
    this.inFlight += 1;

    const id = this.nextId;
    this.nextId += 1;
    options.onId?.(id);

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        this.inFlight -= 1;
        reject(new Error(`mcp request ${method} timed out after ${REQUEST_TIMEOUT_MS}ms`));
      }, REQUEST_TIMEOUT_MS);

      this.pending.set(id, {
        resolve: (result) => {
          this.inFlight -= 1;
          resolve(result);
        },
        reject: (error) => {
          this.inFlight -= 1;
          reject(error);
        },
        timer,
      });

      try {
        this.send({ jsonrpc: "2.0", id, method, params });
      } catch (error) {
        clearTimeout(timer);
        this.pending.delete(id);
        this.inFlight -= 1;
        reject(error instanceof Error ? error : new Error(String(error)));
      }
    });
  }

  async initialize(): Promise<void> {
    await this.request("initialize", {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "muzzle-e2e", version: "1.0.0" },
    });
    this.send({ jsonrpc: "2.0", method: "notifications/initialized" });
  }

  /**
   * Protocol 2026-07-28 handshake: `server/discover` replaces
   * `initialize` + `notifications/initialized`. Verifies the modern contract
   * (`resultType: "complete"`, supportedVersions) and returns the raw result.
   */
  async discover(): Promise<Record<string, unknown>> {
    const result = await this.request("server/discover", {
      _meta: {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { name: "muzzle-e2e", version: "1.0.0" },
        "io.modelcontextprotocol/clientCapabilities": {},
      },
    });
    assertComplete(result);
    const versions = result.supportedVersions;
    if (!Array.isArray(versions) || !versions.includes("2026-07-28")) {
      throw new Error(
        `server/discover supportedVersions missing 2026-07-28: ${JSON.stringify(result)}`,
      );
    }
    return result;
  }

  async toolsList(modern = false): Promise<Array<{ name: string }>> {
    const result = await this.request("tools/list");
    if (modern) {
      assertComplete(result);
      assertCacheFields(result);
    } else {
      assertNoCacheFields(result);
    }
    const tools = result.tools;
    if (!Array.isArray(tools)) throw new Error("tools/list returned no tools array");
    return tools as Array<{ name: string }>;
  }

  /** Calls a tool and returns its text content (the MCP `text` block). */
  async callTool(
    name: string,
    args: Record<string, unknown> = {},
    modern = false,
  ): Promise<string> {
    return this.callToolRequest(name, args, modern, {});
  }

  /** A tools/call that may overlap another in-flight request (A5 checks). */
  callToolConcurrent(
    name: string,
    args: Record<string, unknown> = {},
    modern = false,
  ): Promise<string> {
    return this.callToolRequest(name, args, modern, { concurrent: true });
  }

  /** Starts a tools/call and exposes its JSON-RPC id for cancellation tests. */
  startToolCall(
    name: string,
    args: Record<string, unknown> = {},
    modern = false,
  ): { id: number; result: Promise<string> } {
    let id = -1;
    const result = this.callToolRequest(name, args, modern, {
      concurrent: true,
      onId: (next) => {
        id = next;
      },
    });
    return {
      get id() {
        return id;
      },
      result,
    } as { id: number; result: Promise<string> };
  }

  /** `notifications/cancelled` for one in-flight tools/call. */
  cancelRequest(requestId: number, reason = "e2e_cancelled"): void {
    this.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId, reason } });
  }

  private callToolRequest(
    name: string,
    args: Record<string, unknown>,
    modern: boolean,
    options: { concurrent?: boolean; onId?: (id: number) => void },
  ): Promise<string> {
    return this.request("tools/call", { name, arguments: args }, options).then((result) => {
      if (modern) assertComplete(result);
      const content = result.content;
      if (!Array.isArray(content)) throw new Error(`tools/call ${name} returned no content`);
      const block = content.find(
        (item): item is { type: string; text: string } =>
          isRecord(item) && item.type === "text" && typeof item.text === "string",
      );
      if (!block) throw new Error(`tools/call ${name} returned no text block`);
      return block.text;
    });
  }

  /** `ping` that may overlap a running tools/call (A5 concurrency check). */
  pingConcurrent(modern = false): Promise<void> {
    return this.request("ping", {}, { concurrent: true }).then((result) => {
      if (modern) assertComplete(result);
    });
  }

  async ping(modern = false): Promise<void> {
    const result = await this.request("ping");
    if (modern) assertComplete(result);
  }

  alive(): boolean {
    return this.proc.exitCode === null;
  }

  pid(): number {
    return this.proc.pid;
  }

  stdout(): string {
    return this.stdoutTail.text();
  }

  stderr(): string {
    return this.stderrTail.text();
  }

  stderrLineCount(fragment: string): number {
    return this.capturedStderr.filter((line) => line.includes(fragment)).length;
  }

  async waitForStderr(fragment: string, timeoutMs = 5_000): Promise<void> {
    const started = Date.now();
    while (Date.now() - started < timeoutMs) {
      if (this.capturedStderr.some((line) => line.includes(fragment))) return;
      await Bun.sleep(10);
    }
    throw new Error(
      `Timed out waiting for stderr fragment "${fragment}". stderr:\n${this.stderr()}`,
    );
  }

  async waitForExit(timeoutMs: number): Promise<number | null> {
    const exited = await Promise.race([
      this.proc.exited.then(() => true),
      Bun.sleep(timeoutMs).then(() => false),
    ]);
    return exited ? this.proc.exitCode : null;
  }

  /** close stdin → SIGTERM → SIGKILL. */
  async stop(): Promise<void> {
    if (this.proc.exitCode !== null) return;

    try {
      await this.proc.stdin.end();
    } catch {
      // Already closed.
    }
    const closed = await Promise.race([
      this.proc.exited.then(() => true),
      Bun.sleep(500).then(() => false),
    ]);
    if (closed) return;

    try {
      this.proc.kill("SIGTERM");
    } catch {
      // Already gone.
    }
    const terminated = await Promise.race([
      this.proc.exited.then(() => true),
      Bun.sleep(2_000).then(() => false),
    ]);
    if (terminated) return;

    try {
      this.proc.kill("SIGKILL");
    } catch {
      // Already gone.
    }
    await this.proc.exited;
  }

  killNow(): void {
    try {
      this.proc.kill("SIGKILL");
    } catch {
      // Already gone.
    }
  }
}
