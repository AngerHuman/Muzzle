/**
 * Navigator: Hub-side client of the navigator control API.
 *
 * The control channel is an HTTP(S) API on the navigator's internal compose
 * network, authenticated with a per-navigator shared secret (Bearer token).
 * Production deployments use HTTPS with a CA-pinned cert
 * (MUZZLE_NAVIGATOR_CA_CERT); the navigator port is never published: only the
 * Hub can reach it. Every payload here is action-only — no raw CDP, no
 * cookies, no evaluate.
 *
 * openSession carries the session's egress registration (per-session token,
 * grant expiry, Hub boot id) — the navigator uses it to authenticate the
 * exclave's phase-1 READY requests on the egress ingress (:9444). Port
 * membership (443) and the SSRF/public-IP rule are enforced solely by the
 * exclave policy dialer at the far end of each tunnel stream. The token never
 * appears in logs or responses.
 *
 * Secret values cross this channel ONLY inside fillSecret (the fields a fill
 * needs, never the whole secret) and never come back.
 */
import {
  MEDIA_ARTIFACT_ID_RE,
  MEDIA_ARTIFACT_MIME_TYPES,
  MEDIA_MAX_VIDEO_ARTIFACT_BYTES,
  MEDIA_RANGE_HEADER_RE,
  MEDIA_SHA256_RE,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import {
  IsIn,
  IsInt,
  IsString,
  Matches,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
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
  exclaveId: string;
  /** Per-session 256-bit egress token (hex) from the grant. */
  token: string;
  grantExpiresAt: number;
  hubBootId: string;
  ignoreHTTPSErrors?: boolean;
  /**
   * Per-result size budget in bytes (ops frame cap minus envelope headroom)
   * the navigator enforces for snapshot/screenshot results.
   */
  maxResultBytes?: number;
  /**
   * Phase 1 opt-in: record the session with Playwright recordVideo (.webm).
   * The navigator finalizes the video on context close and returns its
   * descriptor in the close answer.
   */
  recordVideo?: boolean;
}

export interface NavigatorNavigateResult {
  url: string;
  title: string;
  /** Challenge/interstitial state of the final page (see the navigator). */
  challenge: NavigatorChallengeState;
}

/**
 * Challenge/interstitial recognition state, produced by the navigator's
 * in-page scan. `detected: true, kind: null` means UNVERIFIABLE (the scan
 * could not run) — fail-closed, never a false "clean".
 */
export interface NavigatorChallengeState {
  detected: boolean;
  kind: "cloudflare" | "anubis" | "generic" | null;
}

export interface NavigatorActResult {
  url: string;
  title: string | null;
  urlChanged: boolean;
}

export type NavigatorFillStatus = "filled" | "no_form" | "challenge";

export interface NavigatorFillSecretResult {
  filled: string[];
  status: NavigatorFillStatus;
  challenge?: NavigatorChallengeState;
}

export interface NavigatorAct {
  action: "click" | "fill" | "type" | "press" | "click_at";
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only; the navigator bounds-checks it against the live viewport). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
}

export interface NavigatorFillSecret {
  username?: string;
  password?: string;
  ref?: string;
  field?: "username" | "password";
  /**
   * The live page host the Hub validated at fill time (HTTPS, and the
   * secret's own `allowed_domains` policy in the Hub fill policy). REQUIRED:
   * the navigator re-checks the live page URL against this host immediately
   * before filling (TOCTOU protection). The navigator DTO rejects requests
   * without it.
   */
  expectedHost: string;
}

export interface NavigatorScreenshot {
  imageBase64: string;
  mimeType: string;
}

/**
 * The media artifact descriptor the navigator returns from
 * `POST /sessions/:id/screenshot-artifact` (Phase 0 binary streaming).
 * Metadata ONLY — never bytes/base64. DTO-validated at this boundary
 * (AGENTS.md): a malformed descriptor fails the op closed instead of
 * reaching the exclave.
 */
class MediaArtifactDescriptorDto extends Validator {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;

  @IsIn([...MEDIA_ARTIFACT_MIME_TYPES])
  @IsString()
  mimeType: string;

  // Per-artifact caps are per-MIME (2 MiB images, 20 MiB video/webm); the DTO
  // bounds by the largest per-artifact cap, the navigator store enforces per MIME.
  @Max(MEDIA_MAX_VIDEO_ARTIFACT_BYTES)
  @Min(1)
  @IsInt()
  byteLength: number;

  @Matches(MEDIA_SHA256_RE)
  @IsString()
  sha256: string;

  @Min(0)
  @IsInt()
  expiresAt: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export interface NavigatorScreenshotArtifact {
  ok: true;
  artifact: MediaArtifactDescriptor;
}

/** Session id path-segment shape (mirrors the navigator's SessionPathDto). */
const SESSION_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;

class SessionIdPathDto extends Validator {
  @Matches(SESSION_ID_RE)
  @IsString()
  sessionId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

class ArtifactIdPathDto extends Validator {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The Range header the Hub relays to the navigator control API — charset
 * shape only (the navigator classifies single/multi/satisfiable).
 */
class RelayRangeHeaderDto extends Validator {
  @Matches(MEDIA_RANGE_HEADER_RE, "Range must be a bytes range")
  @IsString()
  range: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

export interface NavigatorHealth {
  ok: boolean;
  sessions: number;
  version: string;
}

export interface NavigatorClientOptions {
  /** CA cert file path for the HTTPS control channel (self-signed). */
  caCertPath?: string;
  /**
   * Allow a plaintext HTTP or unpinned-HTTPS control channel. Default false:
   * the channel carries the bearer token and secret fill values, so it must
   * be HTTPS with a pinned CA unless explicitly opted into for local
   * development.
   */
  allowInsecure?: boolean;
}

export class NavigatorClient {
  private readonly tlsOptions: { ca?: Bun.BunFile } | undefined;
  private readonly allowInsecure: boolean;

  constructor(
    baseUrl: string,
    private readonly token: string,
    private readonly timeoutMs = 60_000,
    options: NavigatorClientOptions = {},
  ) {
    // Trailing slashes would produce double-slash paths on every call.
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.allowInsecure = options.allowInsecure === true;
    if (options.caCertPath !== undefined && options.caCertPath !== "") {
      this.tlsOptions = { ca: Bun.file(options.caCertPath) };
    }
  }

  private readonly baseUrl: string;

  private async call<T>(
    method: string,
    path: string,
    body?: unknown,
    timeoutMs = this.timeoutMs,
  ): Promise<T> {
    // Fail-closed transport policy, enforced at the single fetch choke
    // point: with insecure mode off, no authenticated request ever leaves
    // for a plaintext HTTP or unpinned-HTTPS navigator.
    if (!this.allowInsecure) {
      if (!this.baseUrl.startsWith("https://")) {
        throw new NavigatorError(
          "navigator control channel must use https:// (allowInsecure is for local development only)",
          0,
          "insecure_transport",
        );
      }
      if (this.tlsOptions === undefined) {
        throw new NavigatorError(
          "navigator control channel requires a pinned CA cert (caCertPath)",
          0,
          "insecure_transport",
        );
      }
    }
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
        ...(this.tlsOptions !== undefined ? { tls: this.tlsOptions } : {}),
      } as RequestInit);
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
      // Distinguish timeout from unreachable. An AbortError from our
      // own timeout controller means the navigator is alive but slow — the
      // session must NOT be marked terminated. A connection refused / DNS
      // failure / socket error means the navigator is genuinely unreachable.
      if (error instanceof Error && error.name === "AbortError") {
        throw new NavigatorError(`navigator request timed out after ${timeoutMs}ms`, 0, "timeout");
      }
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

  openSession(
    input: NavigatorSessionOpen,
    timeoutMs?: number,
  ): Promise<{ ok: boolean; sessionId: string }> {
    return this.call("POST", "/sessions", input, timeoutMs);
  }

  navigate(sessionId: string, url: string): Promise<{ ok: boolean } & NavigatorNavigateResult> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/navigate`, { url });
  }

  snapshot(
    sessionId: string,
  ): Promise<{ ok: boolean; snapshot: string; challenge: NavigatorChallengeState }> {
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

  act(sessionId: string, act: NavigatorAct): Promise<{ ok: boolean } & NavigatorActResult> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/act`, act);
  }

  fillSecret(
    sessionId: string,
    fill: NavigatorFillSecret,
  ): Promise<{ ok: boolean } & NavigatorFillSecretResult> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/fill-secret`, fill);
  }

  screenshot(sessionId: string): Promise<{ ok: boolean } & NavigatorScreenshot> {
    return this.call("POST", `/sessions/${encodeURIComponent(sessionId)}/screenshot`, {});
  }

  /**
   * Artifact-mode screenshot (Phase 0 binary streaming): the navigator
   * stores the capture in its session-scoped ArtifactStore and answers a
   * metadata-only descriptor; the exclave fetches the raw bytes over the
   * direct :9444 media path (the Hub never relays media bytes). The answer
   * is DTO-validated — a malformed descriptor fails closed.
   */
  async screenshotArtifact(sessionId: string): Promise<NavigatorScreenshotArtifact> {
    const raw = await this.call<unknown>(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/screenshot-artifact`,
      {},
    );
    const record = isRecord(raw) ? raw : {};
    const parsed = MediaArtifactDescriptorDto.validate(record.artifact);
    if (!parsed.ok) {
      throw new NavigatorError(
        "navigator answered a malformed artifact descriptor",
        502,
        "malformed_response",
      );
    }
    return { ok: true, artifact: parsed.value as MediaArtifactDescriptor };
  }

  /**
   * Close a session. Phase 1: the answer may carry a recording descriptor
   * (metadata only) when the session had recordVideo enabled — DTO-validated
   * here; a malformed descriptor fails closed.
   */
  async closeSession(
    sessionId: string,
  ): Promise<{ ok: boolean; recording?: MediaArtifactDescriptor }> {
    const raw = await this.call<unknown>(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/close`,
      {},
    );
    const record = isRecord(raw) ? raw : {};
    if (record.recording === undefined) {
      return { ok: true };
    }
    const parsed = MediaArtifactDescriptorDto.validate(record.recording);
    if (!parsed.ok) {
      throw new NavigatorError(
        "navigator answered a malformed recording descriptor",
        502,
        "malformed_response",
      );
    }
    return { ok: true, recording: parsed.value as MediaArtifactDescriptor };
  }

  /**
   * Phase 1 Web-UI relay primitive: stream one artifact download from the
   * navigator control API (`GET /sessions/:id/artifacts/:id`, Bearer
   * control-token auth, Hub-only) WITHOUT buffering the body — the raw
   * fetch Response is returned and the caller relays status/headers/body.
   * Optional single `Range` header (RFC 9110) is forwarded; the navigator
   * answers 200/206/416. Path segments are DTO-validated before they are ever
   * interpolated into the URL. Bounded by timeoutMs (AbortController).
   */
  async fetchArtifactStream(
    sessionId: string,
    artifactId: string,
    opts: { range?: string; timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<Response> {
    const parsedSession = SessionIdPathDto.validate({ sessionId });
    const parsedArtifact = ArtifactIdPathDto.validate({ artifactId });
    if (!parsedSession.ok || !parsedArtifact.ok) {
      throw new NavigatorError("malformed artifact path", 0, "bad_request");
    }
    if (opts.range !== undefined) {
      const parsedRange = RelayRangeHeaderDto.validate({ range: opts.range });
      if (!parsedRange.ok) {
        throw new NavigatorError("malformed Range header", 0, "bad_request");
      }
    }
    if (!this.allowInsecure) {
      if (!this.baseUrl.startsWith("https://")) {
        throw new NavigatorError(
          "navigator control channel must use https:// (allowInsecure is for local development only)",
          0,
          "insecure_transport",
        );
      }
      if (this.tlsOptions === undefined) {
        throw new NavigatorError(
          "navigator control channel requires a pinned CA cert (caCertPath)",
          0,
          "insecure_transport",
        );
      }
    }
    const timeoutMs = opts.timeoutMs ?? this.timeoutMs;
    const controller = new AbortController();
    let timedOut = false;
    // The whole-relay deadline stays ARMED until the response BODY stream
    // finishes or is cancelled — fetch resolves at headers, so clearing the
    // timer there would leave a stalled body unbounded. The timer abort is
    // the single deadline for headers + body.
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    timer.unref?.();
    // Forward a downstream (Web UI client) disconnect to the upstream fetch.
    const downstream = opts.signal;
    const onDownstreamAbort = (): void => {
      controller.abort();
    };
    if (downstream !== undefined) {
      if (downstream.aborted) controller.abort();
      else downstream.addEventListener("abort", onDownstreamAbort, { once: true });
    }
    const releaseDeadline = (): void => {
      clearTimeout(timer);
      if (downstream !== undefined) downstream.removeEventListener("abort", onDownstreamAbort);
    };
    let upstream: Response;
    try {
      upstream = await fetch(
        `${this.baseUrl}/sessions/${encodeURIComponent(sessionId)}/artifacts/${encodeURIComponent(artifactId)}`,
        {
          method: "GET",
          headers: {
            authorization: `Bearer ${this.token}`,
            ...(opts.range !== undefined ? { range: opts.range } : {}),
          },
          signal: controller.signal,
          ...(this.tlsOptions !== undefined ? { tls: this.tlsOptions } : {}),
        } as RequestInit,
      );
    } catch (error) {
      releaseDeadline();
      if (
        timedOut ||
        (error instanceof Error && error.name === "AbortError" && !downstream?.aborted)
      ) {
        throw new NavigatorError(`navigator request timed out after ${timeoutMs}ms`, 0, "timeout");
      }
      if (downstream?.aborted) {
        throw new NavigatorError("downstream client aborted the relay", 0, "aborted");
      }
      const message = error instanceof Error ? error.message : String(error);
      throw new NavigatorError(`navigator unreachable: ${message}`, 0, "unreachable");
    }
    // Wrap the body so the deadline is released exactly when the stream
    // settles: close (all bytes delivered), error, or downstream cancel.
    // Cancelling the wrapped stream cancels the upstream reader too.
    const body = upstream.body;
    if (body === null) {
      releaseDeadline();
      return upstream;
    }
    const reader = body.getReader();
    const wrapped = new ReadableStream<Uint8Array>({
      async pull(ctrl) {
        try {
          const { done, value } = await reader.read();
          if (done === true) {
            releaseDeadline();
            ctrl.close();
            return;
          }
          ctrl.enqueue(value);
        } catch (error) {
          releaseDeadline();
          ctrl.error(error);
        }
      },
      cancel(reason) {
        releaseDeadline();
        return reader.cancel(reason).catch(() => {});
      },
    });
    return new Response(wrapped, { status: upstream.status, headers: upstream.headers });
  }

  /**
   * Hub-startup stale-session revoke. Called once after this Hub process
   * mints its hubBootId; the navigator closes every session registered under
   * an older boot id (browser sessions + ingress registrations). Best-effort
   * by the caller — a navigator restart wipes its own registry anyway.
   */
  revokeStale(hubBootId: string): Promise<{ ok: boolean; revoked: number }> {
    return this.call("POST", "/admin/revoke-stale", { hubBootId });
  }
}
