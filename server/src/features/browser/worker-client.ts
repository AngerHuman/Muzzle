/**
 * POC browser worker: Hub-side client of the worker control API.
 *
 * The control channel is a plain HTTP API on the worker's internal compose
 * network, authenticated with a per-worker shared secret (Bearer token). The
 * worker port is never published: only the Hub can reach it. Every payload
 * here is action-only — no raw CDP, no cookies, no evaluate.
 *
 * Secret values cross this channel ONLY inside fillSecret (the fields a fill
 * needs, never the whole secret) and never come back.
 */
import { isRecord } from "../../core/validation";

export class WorkerError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message);
    this.name = "WorkerError";
  }
}

export interface WorkerSessionOpen {
  sessionId: string;
  proxyUrl: string;
  ignoreHTTPSErrors?: boolean;
}

export interface WorkerNavigateResult {
  url: string;
  title: string;
}

export interface WorkerAct {
  action: "click" | "fill" | "type" | "press";
  ref?: string;
  text?: string;
  key?: string;
}

export interface WorkerFillSecret {
  username?: string;
  password?: string;
  ref?: string;
  field?: "username" | "password";
}

export interface WorkerScreenshot {
  imageBase64: string;
  mimeType: string;
}

export interface WorkerHealth {
  ok: boolean;
  sessions: number;
  version: string;
}

export class BrowserWorkerClient {
  constructor(
    private readonly baseUrl: string,
    private readonly token: string,
    private readonly timeoutMs = 60_000,
  ) {}

  private async call<T>(
    method: string,
    path: string,
    body?: unknown,
    timeoutMs = this.timeoutMs,
  ): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${this.token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: controller.signal,
      });
      const text = await response.text();
      let parsed: unknown;
      try {
        parsed = text === "" ? undefined : JSON.parse(text);
      } catch {
        // Non-JSON answer: treated through the status code below.
      }
      const record = isRecord(parsed) ? parsed : {};
      if (!response.ok) {
        const code = typeof record.error === "string" ? record.error : `http_${response.status}`;
        const message =
          typeof record.message === "string"
            ? record.message
            : `worker answered ${response.status}`;
        throw new WorkerError(message, response.status, code);
      }
      return parsed as T;
    } catch (error) {
      if (error instanceof WorkerError) throw error;
      const message = error instanceof Error ? error.message : String(error);
      throw new WorkerError(`worker unreachable: ${message}`, 0, "unreachable");
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Health probe with a short cap: a stopped worker can blackhole the
   * connection (no RST on an internal network), and the periodic health
   * timer must detect the loss quickly to mark sessions terminated.
   */
  health(): Promise<WorkerHealth> {
    return this.call<WorkerHealth>("GET", "/health", undefined, Math.min(this.timeoutMs, 5000));
  }

  openSession(input: WorkerSessionOpen): Promise<{ ok: boolean; sessionId: string }> {
    return this.call("POST", "/sessions", input);
  }

  navigate(sessionId: string, url: string): Promise<{ ok: boolean } & WorkerNavigateResult> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/navigate`, { url });
  }

  snapshot(sessionId: string): Promise<{ ok: boolean; snapshot: string }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/snapshot`, {});
  }

  act(sessionId: string, act: WorkerAct): Promise<{ ok: boolean }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/act`, act);
  }

  fillSecret(
    sessionId: string,
    fill: WorkerFillSecret,
  ): Promise<{ ok: boolean; filled: string[] }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/fill-secret`, fill);
  }

  screenshot(sessionId: string): Promise<{ ok: boolean } & WorkerScreenshot> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/screenshot`, {});
  }

  closeSession(sessionId: string): Promise<{ ok: boolean }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/close`, {});
  }
}
