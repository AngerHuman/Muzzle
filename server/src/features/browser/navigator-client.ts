/**
 * Navigator: Hub-side client of the navigator control API.
 *
 * The control channel is a plain HTTP API on the navigator's internal compose
 * network, authenticated with a per-navigator shared secret (Bearer token). The
 * navigator port is never published: only the Hub can reach it. Every payload
 * here is action-only — no raw CDP, no cookies, no evaluate.
 *
 * Secret values cross this channel ONLY inside fillSecret (the fields a fill
 * needs, never the whole secret) and never come back.
 */
import { isRecord } from "../../core/validation";

export class NavigatorError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly code: string,
  ) {
    super(message);
    this.name = "NavigatorError";
  }
}

export interface NavigatorSessionOpen {
  sessionId: string;
  proxyUrl: string;
  ignoreHTTPSErrors?: boolean;
}

export interface NavigatorNavigateResult {
  url: string;
  title: string;
}

export interface NavigatorAct {
  action: "click" | "fill" | "type" | "press";
  ref?: string;
  text?: string;
  key?: string;
}

export interface NavigatorFillSecret {
  username?: string;
  password?: string;
  ref?: string;
  field?: "username" | "password";
  /**
   * The host the Hub validated against the allowlist and the secret's
   * allowed_domains at fill time. The navigator re-checks the live page URL
   * against this host immediately before filling (TOCTOU protection).
   */
  expectedHost?: string;
}

export interface NavigatorScreenshot {
  imageBase64: string;
  mimeType: string;
}

export interface NavigatorHealth {
  ok: boolean;
  sessions: number;
  version: string;
}

export class NavigatorClient {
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
            : `navigator answered ${response.status}`;
        throw new NavigatorError(message, response.status, code);
      }
      return parsed as T;
    } catch (error) {
      if (error instanceof NavigatorError) throw error;
      const message = error instanceof Error ? error.message : String(error);
      throw new NavigatorError(`navigator unreachable: ${message}`, 0, "unreachable");
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Health probe with a short cap: a stopped navigator can blackhole the
   * connection (no RST on an internal network), and the periodic health
   * timer must detect the loss quickly to mark sessions terminated.
   */
  health(): Promise<NavigatorHealth> {
    return this.call<NavigatorHealth>("GET", "/health", undefined, Math.min(this.timeoutMs, 5000));
  }

  openSession(input: NavigatorSessionOpen): Promise<{ ok: boolean; sessionId: string }> {
    return this.call("POST", "/sessions", input);
  }

  navigate(sessionId: string, url: string): Promise<{ ok: boolean } & NavigatorNavigateResult> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/navigate`, { url });
  }

  snapshot(sessionId: string): Promise<{ ok: boolean; snapshot: string }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/snapshot`, {});
  }

  /**
   * The live page URL of a session. Used by the Hub to re-validate the host
   * policy at fill time (TOCTOU protection): the cached currentHost is NOT
   * trusted — the live URL is fetched fresh from the navigator.
   */
  getCurrentUrl(sessionId: string): Promise<{ ok: boolean; url: string }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/url`, {});
  }

  act(sessionId: string, act: NavigatorAct): Promise<{ ok: boolean }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/act`, act);
  }

  fillSecret(
    sessionId: string,
    fill: NavigatorFillSecret,
  ): Promise<{ ok: boolean; filled: string[] }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/fill-secret`, fill);
  }

  screenshot(sessionId: string): Promise<{ ok: boolean } & NavigatorScreenshot> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/screenshot`, {});
  }

  closeSession(sessionId: string): Promise<{ ok: boolean }> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/close`, {});
  }
}
