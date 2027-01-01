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
 *
 * The wire contract (request/response shapes, validating DTO classes, type
 * guards) lives in navigator-dto.ts — extracted in ticket 8e4e5; this module
 * is the transport client and re-exports the contract's public shapes so the
 * existing import paths keep working unchanged.
 */

import type { BrowserProfileStatus, BrowserSnapshotMode } from "@muzzle/protocol/browser-dto";
import { LiveFrameDto, OperatorInputDto } from "@muzzle/protocol/browser-dto";
import { MediaArtifactDescriptorDto, MediaRangeHeaderDto } from "@muzzle/protocol/egress-dto";
import {
  type DownloadArtifactDescriptor,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import type { ValidatorClass } from "@muzzle/validator";
import { isRecord } from "../../core/validation";
import {
  ArtifactIdPathDto,
  LiveFrameHeadersDto,
  type NavigatorAct,
  NavigatorActAnswerDto,
  type NavigatorActResult,
  type NavigatorChallengeState,
  NavigatorCloseAnswerDto,
  NavigatorDeletedAnswerDto,
  NavigatorDownloadsAnswerDto,
  type NavigatorFillSecret,
  NavigatorFillSecretAnswerDto,
  type NavigatorFillSecretResult,
  type NavigatorHealth,
  NavigatorHealthDto,
  NavigatorLiveFrameKindDto,
  type NavigatorLiveFrameResult,
  NavigatorLiveFrameSuppressedDto,
  NavigatorLiveFrameUnchangedDto,
  NavigatorNavigateAnswerDto,
  type NavigatorNavigateResult,
  NavigatorOpenAnswerDto,
  NavigatorOperatorInputAnswerDto,
  NavigatorReloadAnswerDto,
  NavigatorRemovedAnswerDto,
  NavigatorRevokedAnswerDto,
  type NavigatorScreenshot,
  NavigatorScreenshotAnswerDto,
  type NavigatorScreenshotArtifact,
  type NavigatorSessionOpen,
  NavigatorSnapshotAnswerDto,
  NavigatorTakeoverStateAnswerDto,
  NavigatorUrlAnswerDto,
  SessionIdPathDto,
} from "./navigator-dto";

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

/**
 * The bound on one binary live-frame answer (HITP Phase 1 PR 4): a JPEG
 * frame is tens to low-hundreds of KiB; 8 MiB is generous headroom that still
 * fails closed on a garbage or malicious answer instead of buffering without
 * limit.
 */
const LIVE_FRAME_MAX_BYTES = 8 * 1024 * 1024;

// The navigator control-API wire contract (request/response shapes, DTO
// classes, type guards) lives in navigator-dto.ts; re-exported here so this
// module's existing import paths keep working unchanged (ticket 8e4e5).
export type {
  NavigatorAct,
  NavigatorActActionStatus,
  NavigatorActItem,
  NavigatorActResult,
  NavigatorChallengeState,
  NavigatorDragEndpointDto,
  NavigatorFillSecret,
  NavigatorFillSecretResult,
  NavigatorFillStatus,
  NavigatorHealth,
  NavigatorInlineScreenshot,
  NavigatorInlineScreenshotFields,
  NavigatorLiveFrameResult,
  NavigatorNavigateResult,
  NavigatorScreenshot,
  NavigatorScreenshotArtifact,
  NavigatorScreenshotOmittedReason,
  NavigatorSessionOpen,
} from "./navigator-dto";
export { isNavigatorChallengeState } from "./navigator-dto";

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

  /**
   * Fail-closed transport policy, enforced at every fetch choke point: with
   * insecure mode off, no authenticated request ever leaves for a plaintext
   * HTTP or unpinned-HTTPS navigator. One shared check for call() and
   * fetchArtifactStream() — the copies this replaces had drifted apart.
   */
  private assertTransportAllowed(): void {
    if (this.allowInsecure) return;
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

  private async call(
    method: string,
    path: string,
    body?: unknown,
    timeoutMs = this.timeoutMs,
    downstream?: AbortSignal,
  ): Promise<unknown> {
    this.assertTransportAllowed();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    // F05: a downstream abort (the Hub's enforced op deadline, threaded
    // through the browser ops) cancels the in-flight navigator request —
    // the same forwarding pattern fetchArtifactStream uses for a relay
    // client disconnect.
    const onDownstreamAbort = (): void => controller.abort();
    if (downstream !== undefined) {
      if (downstream.aborted) controller.abort();
      else downstream.addEventListener("abort", onDownstreamAbort, { once: true });
    }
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
      return parsed;
    } catch (error) {
      if (error instanceof NavigatorError) throw error;
      // A downstream (Hub op deadline) abort is its own outcome — not a
      // navigator timeout and not an unreachable navigator: the session
      // must NOT be marked terminated for it.
      if (downstream?.aborted === true) {
        throw new NavigatorError("the Hub op deadline aborted the navigator request", 0, "aborted");
      }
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
      if (downstream !== undefined) downstream.removeEventListener("abort", onDownstreamAbort);
    }
  }

  /**
   * F14: DTO-validated call. The successful answer must parse against the
   * response DTO (tolerant options — unknown keys are stripped for version
   * skew); a malformed known field fails closed with malformed_response
   * instead of reaching callers as an unchecked cast.
   */
  private async callDto<T>(
    dto: ValidatorClass<T>,
    method: string,
    path: string,
    body?: unknown,
    timeoutMs?: number,
    downstream?: AbortSignal,
  ): Promise<T> {
    const raw = await this.call(method, path, body, timeoutMs, downstream);
    const parsed = dto.validate<T>(isRecord(raw) ? raw : {});
    if (!parsed.ok) {
      throw new NavigatorError(
        "navigator answered a malformed response",
        502,
        "malformed_response",
      );
    }
    return parsed.value;
  }

  /**
   * Health probe with a short cap: a stopped navigator can blackhole the
   * connection (no RST on an internal network), and the periodic health
   * timer must detect the loss quickly to mark sessions terminated.
   * F06: the answer is DTO-validated and `ok === true` is REQUIRED — a 200
   * answer that is malformed or reports ok=false throws, so the Hub's
   * periodic probe can never accept a non-healthy navigator as healthy.
   */
  async health(): Promise<NavigatorHealth> {
    const answer = await this.callDto(
      NavigatorHealthDto,
      "GET",
      "/health",
      undefined,
      Math.min(this.timeoutMs, 5000),
    );
    if (answer.ok !== true) {
      throw new NavigatorError("navigator reported ok=false on /health", 502, "unhealthy");
    }
    return {
      ok: true,
      sessions: answer.sessions ?? 0,
      version: answer.version ?? "unknown",
    };
  }

  async openSession(
    input: NavigatorSessionOpen,
    timeoutMs?: number,
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean; sessionId: string; profileStatus?: BrowserProfileStatus }> {
    const answer = await this.callDto(
      NavigatorOpenAnswerDto,
      "POST",
      "/sessions",
      input,
      timeoutMs,
      opts.signal,
    );
    return answer.profileStatus !== undefined
      ? { ok: answer.ok, sessionId: answer.sessionId, profileStatus: answer.profileStatus }
      : { ok: answer.ok, sessionId: answer.sessionId };
  }

  async navigate(
    sessionId: string,
    url: string,
    options: {
      waitUntil?: "load" | "domcontentloaded";
      includeSnapshot?: boolean;
      snapshotMode?: BrowserSnapshotMode;
      includeScreenshot?: boolean;
      /** F05: Hub op-deadline cancellation signal (optional). */
      signal?: AbortSignal;
    } = {},
  ): Promise<{ ok: boolean } & NavigatorNavigateResult> {
    const raw = await this.call(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/navigate`,
      {
        url,
        ...(options.waitUntil !== undefined ? { waitUntil: options.waitUntil } : {}),
        ...(options.includeSnapshot !== undefined
          ? { includeSnapshot: options.includeSnapshot }
          : {}),
        ...(options.snapshotMode !== undefined ? { snapshotMode: options.snapshotMode } : {}),
        ...(options.includeScreenshot !== undefined
          ? { includeScreenshot: options.includeScreenshot }
          : {}),
      },
      undefined,
      options.signal,
    );
    const value = NavigatorNavigateAnswerDto.validateOrThrow(
      isRecord(raw) ? raw : {},
      () =>
        new NavigatorError(
          "navigator answered a malformed navigate answer",
          502,
          "malformed_response",
        ),
    );
    // The validated value carries every answer field (challenge included);
    // unknown keys were stripped by the tolerant DTO parse. An explicit
    // screenshotUnchanged: false passes through — runtime consumers check
    // === true, so false is equivalent to absent for them.
    return { ...value };
  }

  /**
   * 0.9.19: reload the session's CURRENT page (POST /sessions/:id/reload —
   * page.reload navigator-side, NOT a navigate to the current URL). No url
   * field rides the request; the answer is the same NavigateResult shape as
   * navigate() (the post-reload page state). The navigator refuses a
   * non-HTTPS current document with not_allowed BEFORE reloading; the Hub
   * re-checks the final URL after the call.
   */
  async reload(
    sessionId: string,
    options: {
      waitUntil?: "load" | "domcontentloaded";
      includeSnapshot?: boolean;
      snapshotMode?: BrowserSnapshotMode;
      includeScreenshot?: boolean;
      /** F05: Hub op-deadline cancellation signal (optional). */
      signal?: AbortSignal;
    } = {},
  ): Promise<{ ok: boolean } & NavigatorNavigateResult> {
    const raw = await this.call(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/reload`,
      {
        ...(options.waitUntil !== undefined ? { waitUntil: options.waitUntil } : {}),
        ...(options.includeSnapshot !== undefined
          ? { includeSnapshot: options.includeSnapshot }
          : {}),
        ...(options.snapshotMode !== undefined ? { snapshotMode: options.snapshotMode } : {}),
        ...(options.includeScreenshot !== undefined
          ? { includeScreenshot: options.includeScreenshot }
          : {}),
      },
      undefined,
      options.signal,
    );
    const value = NavigatorReloadAnswerDto.validateOrThrow(
      isRecord(raw) ? raw : {},
      () =>
        new NavigatorError(
          "navigator answered a malformed reload answer",
          502,
          "malformed_response",
        ),
    );
    return { ...value };
  }

  async snapshot(
    sessionId: string,
    options: {
      mode?: BrowserSnapshotMode;
      maxDepth?: number;
      /** F05: Hub op-deadline cancellation signal (optional). */
      signal?: AbortSignal;
    } = {},
  ): Promise<{
    ok: boolean;
    snapshot: string;
    challenge: NavigatorChallengeState;
    /** 0.9.21: the effective mode of the returned snapshot (audit telemetry). */
    modeEffective?: BrowserSnapshotMode;
  }> {
    // 0.9.2: optional compaction fields ride the request; {} remains the
    // backward-compatible "full" capture.
    const raw = await this.call(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/snapshot`,
      {
        ...(options.mode !== undefined ? { mode: options.mode } : {}),
        ...(options.maxDepth !== undefined ? { maxDepth: options.maxDepth } : {}),
      },
      undefined,
      options.signal,
    );
    const value = NavigatorSnapshotAnswerDto.validateOrThrow(
      isRecord(raw) ? raw : {},
      () =>
        new NavigatorError(
          "navigator answered a malformed snapshot answer",
          502,
          "malformed_response",
        ),
    );
    return { ...value };
  }

  /**
   * The live page URL of a session. Used by the Hub to re-validate the host
   * policy at fill time (TOCTOU protection): the cached currentHost is NOT
   * trusted — the live URL is fetched fresh from the navigator.
   */
  getCurrentUrl(
    sessionId: string,
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean; url: string }> {
    return this.callDto(
      NavigatorUrlAnswerDto,
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/url`,
      {},
      undefined,
      opts.signal,
    );
  }

  act(
    sessionId: string,
    act: NavigatorAct,
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean } & NavigatorActResult> {
    return this.callDto(
      NavigatorActAnswerDto,
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/act`,
      act,
      undefined,
      opts.signal,
    );
  }

  async fillSecret(
    sessionId: string,
    fill: NavigatorFillSecret,
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean } & NavigatorFillSecretResult> {
    const raw = await this.call(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/fill-secret`,
      fill,
      undefined,
      opts.signal,
    );
    // challenge is optional here (version skew); when present the nested
    // DTO validates it — a malformed challenge fails the same parse.
    const value = NavigatorFillSecretAnswerDto.validateOrThrow(
      isRecord(raw) ? raw : {},
      () =>
        new NavigatorError(
          "navigator answered a malformed fill-secret answer",
          502,
          "malformed_response",
        ),
    );
    return { ...value };
  }

  screenshot(
    sessionId: string,
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean } & NavigatorScreenshot> {
    return this.callDto(
      NavigatorScreenshotAnswerDto,
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/screenshot`,
      {},
      undefined,
      opts.signal,
    );
  }

  /**
   * Navigator file download support: list the session's completed download
   * descriptors (POST /sessions/:id/downloads, empty JSON body). Metadata
   * ONLY — never bytes; the exclave fetches the bytes over the direct :9444
   * media path. The answer is DTO-validated — a malformed descriptor fails
   * closed (malformed_response).
   */
  async downloads(
    sessionId: string,
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ downloads: DownloadArtifactDescriptor[] }> {
    const answer = await this.callDto(
      NavigatorDownloadsAnswerDto,
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/downloads`,
      {},
      undefined,
      opts.signal,
    );
    return { downloads: answer.downloads };
  }

  /**
   * Artifact-mode screenshot (Phase 0 binary streaming): the navigator
   * stores the capture in its session-scoped ArtifactStore and answers a
   * metadata-only descriptor; the exclave fetches the raw bytes over the
   * direct :9444 media path (the Hub never relays media bytes on the agent ops
   * path; the separate operator-authenticated admin relay streams them to the
   * Web UI). The answer is DTO-validated — a malformed descriptor fails closed.
   */
  async screenshotArtifact(
    sessionId: string,
    opts: { signal?: AbortSignal } = {},
  ): Promise<NavigatorScreenshotArtifact> {
    const raw = await this.call(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/screenshot-artifact`,
      {},
      undefined,
      opts.signal,
    );
    const record = isRecord(raw) ? raw : {};
    // Direct STRICT validation of record.artifact only (unknown keys
    // rejected) — the method-specific manual-path contract: the envelope
    // ok flag is not validated here and the answer normalizes to ok:true.
    const artifact = MediaArtifactDescriptorDto.validateOrThrow(
      record.artifact,
      () =>
        new NavigatorError(
          "navigator answered a malformed artifact descriptor",
          502,
          "malformed_response",
        ),
    );
    return { ok: true, artifact };
  }

  /**
   * Close a session. Phase 1: `opts.saveProfile` tells the navigator whether
   * to commit a profile-bound session's staging dir back to its saved profile
   * (true only for the agent's explicit browser.close; every forced path
   * passes false). The answer may carry a recording descriptor (metadata
   * only) and/or profileSaved — both DTO-validated here; a malformed descriptor
   * fails closed.
   */
  async closeSession(
    sessionId: string,
    opts: { saveProfile?: boolean; signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean; recording?: MediaArtifactDescriptor; profileSaved?: boolean }> {
    const raw = await this.call(
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/close`,
      opts.saveProfile !== undefined ? { saveProfile: opts.saveProfile } : {},
      undefined,
      opts.signal,
    );
    const record = isRecord(raw) ? raw : {};
    const answer = NavigatorCloseAnswerDto.validateOrThrow(
      record,
      () =>
        new NavigatorError(
          "navigator answered a malformed close answer",
          502,
          "malformed_response",
        ),
    );
    const profileSaved =
      answer.profileSaved !== undefined ? { profileSaved: answer.profileSaved } : {};
    if (record.recording === undefined) {
      return { ok: true, ...profileSaved };
    }
    // Direct STRICT validation of record.recording (unknown keys rejected)
    // with its own method-specific message — kept separate from the close
    // answer parse so the two failure modes stay distinguishable.
    const recording = MediaArtifactDescriptorDto.validateOrThrow(
      record.recording,
      () =>
        new NavigatorError(
          "navigator answered a malformed recording descriptor",
          502,
          "malformed_response",
        ),
    );
    return { ok: true, recording, ...profileSaved };
  }

  /**
   * HITP Phase 1 PR 2/3: set the session's takeover state
   * (POST /sessions/:id/takeover-state). `active: true` suppresses recording
   * fail-closed for the rest of the session (irreversible navigator-side);
   * `active: false` releases every held key/button (stuck-input release).
   * The answer is DTO-validated — a malformed answer fails closed.
   */
  setTakeoverState(
    sessionId: string,
    state: { active: boolean },
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean; active: boolean }> {
    SessionIdPathDto.validateOrThrow(
      { sessionId },
      () => new NavigatorError("malformed session id", 0, "bad_request"),
    );
    return this.callDto(
      NavigatorTakeoverStateAnswerDto,
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/takeover-state`,
      { active: state.active },
      undefined,
      opts.signal,
    );
  }

  /**
   * HITP Phase 1 PR 2/4: one operator live-view frame
   * (POST /sessions/:id/live-frame). Three answer shapes:
   * - a new frame: `200 image/jpeg` with the raw JPEG bytes and the
   *   `X-Frame-Sha256/Width/Height` metadata headers;
   * - `unchanged`: a JSON answer — the request's `lastSha256` matched the
   *   current frame, so the navigator returns metadata only (zero pixel
   *   bytes);
   * - `suppressed`: a JSON answer — the disclosure protection refused the
   *   capture; the reason only, never an error, never pixels.
   *
   * The request body is DTO-validated (the shared protocol LiveFrameDto) and
   * every answer shape is DTO-validated here — a malformed known field fails
   * closed (malformed_response) instead of reaching the relay as an
   * unchecked cast. The binary body is bounded (LIVE_FRAME_MAX_BYTES) WITHOUT
   * buffering an arbitrarily large answer first: the declared content-length
   * is prechecked and the body is then streamed through a running byte cap
   * that cancels the stream on exceed (readLiveFrameBody), all inside the
   * request deadline. Pixel bytes never appear in any log — this client logs
   * nothing.
   */
  async liveFrame(
    sessionId: string,
    request: { quality?: number; lastSha256?: string },
    opts: { signal?: AbortSignal; timeoutMs?: number } = {},
  ): Promise<NavigatorLiveFrameResult> {
    SessionIdPathDto.validateOrThrow(
      { sessionId },
      () => new NavigatorError("malformed session id", 0, "bad_request"),
    );
    const body = LiveFrameDto.validateOrThrow(
      request,
      () => new NavigatorError("malformed live-frame request", 0, "bad_request"),
    );
    this.assertTransportAllowed();
    const timeoutMs = opts.timeoutMs ?? this.timeoutMs;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const downstream = opts.signal;
    const onDownstreamAbort = (): void => controller.abort();
    if (downstream !== undefined) {
      if (downstream.aborted) controller.abort();
      else downstream.addEventListener("abort", onDownstreamAbort, { once: true });
    }
    try {
      const response = await fetch(
        `${this.baseUrl}/sessions/${encodeURIComponent(sessionId)}/live-frame`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${this.token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            ...(body.quality !== undefined ? { quality: body.quality } : {}),
            ...(body.lastSha256 !== undefined ? { lastSha256: body.lastSha256 } : {}),
          }),
          signal: controller.signal,
          ...(this.tlsOptions !== undefined ? { tls: this.tlsOptions } : {}),
        } as RequestInit,
      );
      if (!response.ok) {
        // The same structured-error extraction call() applies: the
        // navigator's error code rides the NavigatorError, the raw body never
        // propagates.
        const text = await response.text().catch(() => "");
        let record: Record<string, unknown> = {};
        try {
          const parsed: unknown = text === "" ? undefined : JSON.parse(text);
          if (isRecord(parsed)) record = parsed;
        } catch {
          // Non-JSON error body: the status code below carries the outcome.
        }
        const code = typeof record.error === "string" ? record.error : `http_${response.status}`;
        throw new NavigatorError(`navigator answered ${response.status}`, response.status, code);
      }
      const contentType = (response.headers.get("content-type") ?? "")
        .split(";")[0]
        ?.trim()
        .toLowerCase();
      if (contentType === "image/jpeg") {
        return await this.readLiveFrameBody(response);
      }
      // The JSON answers (unchanged / suppressed) — metadata only.
      const text = await response.text();
      let parsed: unknown;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new NavigatorError(
          "navigator answered a malformed live-frame answer",
          502,
          "malformed_response",
        );
      }
      const kind = NavigatorLiveFrameKindDto.validate(isRecord(parsed) ? parsed : {});
      if (!kind.ok) {
        throw new NavigatorError(
          "navigator answered a malformed live-frame answer",
          502,
          "malformed_response",
        );
      }
      if (kind.value.kind === "unchanged") {
        const answer = NavigatorLiveFrameUnchangedDto.validate(parsed);
        if (!answer.ok) {
          throw new NavigatorError(
            "navigator answered a malformed live-frame answer",
            502,
            "malformed_response",
          );
        }
        return {
          kind: "unchanged",
          sha256: answer.value.sha256,
          width: answer.value.width,
          height: answer.value.height,
        };
      }
      const answer = NavigatorLiveFrameSuppressedDto.validate(parsed);
      if (!answer.ok) {
        throw new NavigatorError(
          "navigator answered a malformed live-frame answer",
          502,
          "malformed_response",
        );
      }
      return { kind: "suppressed", reason: answer.value.reason };
    } catch (error) {
      // The same outcome mapping call() applies: a NavigatorError (structured
      // answer failure) propagates as-is; a downstream abort is its own
      // outcome, our own timeout is "timeout", anything else is
      // "unreachable" — the session must not be marked terminated for the
      // first two.
      if (error instanceof NavigatorError) throw error;
      if (downstream?.aborted === true) {
        throw new NavigatorError("the Hub op deadline aborted the navigator request", 0, "aborted");
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw new NavigatorError(`navigator request timed out after ${timeoutMs}ms`, 0, "timeout");
      }
      const message = error instanceof Error ? error.message : String(error);
      throw new NavigatorError(`navigator unreachable: ${message}`, 0, "unreachable");
    } finally {
      clearTimeout(timer);
      if (downstream !== undefined) downstream.removeEventListener("abort", onDownstreamAbort);
    }
  }

  /**
   * Reads one binary (image/jpeg) live-frame answer WITHOUT buffering an
   * arbitrarily large response first: the declared content-length is
   * prechecked, the X-Frame-* headers are DTO-validated before any pixel byte
   * is read, and the body is then streamed through a running byte cap that
   * cancels the stream the moment it is exceeded (a lying or missing
   * content-length cannot defeat the bound). The whole read stays inside the
   * caller's deadline (the abort signal covers the stream reads).
   */
  private async readLiveFrameBody(response: Response): Promise<NavigatorLiveFrameResult> {
    const declared = response.headers.get("content-length");
    if (declared !== null) {
      const declaredBytes = Number(declared);
      if (Number.isFinite(declaredBytes) && declaredBytes > LIVE_FRAME_MAX_BYTES) {
        await response.body?.cancel().catch(() => {});
        throw new NavigatorError(
          "navigator answered an oversized live frame",
          502,
          "malformed_response",
        );
      }
    }
    const headers = LiveFrameHeadersDto.validate({
      sha256: response.headers.get("x-frame-sha256") ?? undefined,
      width: response.headers.get("x-frame-width") ?? undefined,
      height: response.headers.get("x-frame-height") ?? undefined,
    });
    if (!headers.ok) {
      await response.body?.cancel().catch(() => {});
      throw new NavigatorError(
        "navigator answered a malformed live-frame header",
        502,
        "malformed_response",
      );
    }
    const body = response.body;
    if (body === null) {
      throw new NavigatorError("navigator answered an empty live frame", 502, "malformed_response");
    }
    const reader = body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      let done = false;
      while (!done) {
        const read = await reader.read();
        done = read.done === true;
        if (done) break;
        // Explicit undefined check: some lib typings do not discriminate the
        // read result on `done`, so the chunk is not narrowed by the branch.
        const chunk: Uint8Array | undefined = read.value;
        if (chunk === undefined) break;
        total += chunk.byteLength;
        if (total > LIVE_FRAME_MAX_BYTES) {
          await reader.cancel().catch(() => {});
          throw new NavigatorError(
            "navigator answered an oversized live frame",
            502,
            "malformed_response",
          );
        }
        chunks.push(chunk);
      }
    } finally {
      reader.releaseLock();
    }
    const jpeg = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      jpeg.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return {
      kind: "frame",
      jpeg,
      sha256: headers.value.sha256,
      width: headers.value.width,
      height: headers.value.height,
    };
  }

  /**
   * HITP Phase 1 PR 2/4: one raw low-level operator input
   * (POST /sessions/:id/operator-input) through the navigator's shared input
   * gate. The event is DTO-validated here (defense in depth behind the
   * relay's own validation) and the answer is DTO-validated; a refused
   * browser-chrome combo surfaces as a NavigatorError carrying the
   * navigator's structured code (shortcut_blocked), which the live relay
   * maps to a control error frame — the raw navigator text never propagates.
   */
  operatorInput(
    sessionId: string,
    event: OperatorInputDto,
    opts: { signal?: AbortSignal } = {},
  ): Promise<{ ok: boolean }> {
    SessionIdPathDto.validateOrThrow(
      { sessionId },
      () => new NavigatorError("malformed session id", 0, "bad_request"),
    );
    const body = OperatorInputDto.validateOrThrow(
      event,
      () => new NavigatorError("malformed operator input", 0, "bad_request"),
    );
    return this.callDto(
      NavigatorOperatorInputAnswerDto,
      "POST",
      `/sessions/${encodeURIComponent(sessionId)}/operator-input`,
      { ...body },
      undefined,
      opts.signal,
    );
  }

  /**
   * Phase 1: delete a saved profile's bytes on the navigator
   * (DELETE /profiles/:id). Best-effort by the caller — the Hub registry row
   * is already gone (fail-closed) and the startup gc sweep re-cleans orphans.
   */
  deleteProfile(profileId: string): Promise<{ ok: boolean; deleted: boolean }> {
    SessionIdPathDto.validateOrThrow(
      { sessionId: profileId },
      () => new NavigatorError("malformed profile id", 0, "bad_request"),
    );
    return this.callDto(
      NavigatorDeletedAnswerDto,
      "DELETE",
      `/profiles/${encodeURIComponent(profileId)}`,
    );
  }

  /**
   * Phase 1: Hub startup orphan GC (POST /admin/gc-profiles). The navigator
   * deletes every saved profile NOT in keepProfileIds and wipes all .staging
   * leftovers. Best-effort by the caller.
   */
  gcProfiles(keepProfileIds: readonly string[]): Promise<{ ok: boolean; removed: number }> {
    return this.callDto(NavigatorRemovedAnswerDto, "POST", "/admin/gc-profiles", {
      keepProfileIds: [...keepProfileIds],
    });
  }

  /**
   * Phase 1 admin-relay primitive: stream one artifact download from the
   * navigator control API (`GET /sessions/:id/artifacts/:id`, Bearer
   * control-token auth, Hub-only) WITHOUT buffering the body — the raw
   * fetch Response is returned and the caller relays status/headers/body.
   * No Web UI consumer is implemented yet: this is the secured backend
   * contract the operator-authenticated Hub relay route (routes.ts) exposes
   * for a future Phase 2 UI/API client.
   * Optional single `Range` header (RFC 9110) is forwarded; the navigator
   * answers 200/206/416. Path segments and the Range header are DTO-validated
   * (the shared @muzzle/protocol/egress-dto MediaRangeHeaderDto) before they
   * are ever interpolated into the URL or relayed. Bounded by timeoutMs
   * (AbortController).
   */
  async fetchArtifactStream(
    sessionId: string,
    artifactId: string,
    opts: { range?: string; timeoutMs?: number; signal?: AbortSignal } = {},
  ): Promise<Response> {
    SessionIdPathDto.validateOrThrow(
      { sessionId },
      () => new NavigatorError("malformed artifact path", 0, "bad_request"),
    );
    ArtifactIdPathDto.validateOrThrow(
      { artifactId },
      () => new NavigatorError("malformed artifact path", 0, "bad_request"),
    );
    if (opts.range !== undefined) {
      MediaRangeHeaderDto.validateOrThrow(
        { range: opts.range },
        () => new NavigatorError("malformed Range header", 0, "bad_request"),
      );
    }
    this.assertTransportAllowed();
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
    // Forward a downstream (relay client) disconnect to the upstream fetch.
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
    return this.callDto(NavigatorRevokedAnswerDto, "POST", "/admin/revoke-stale", { hubBootId });
  }
}
