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
  BROWSER_ACT_ACTIONS,
  type BrowserActAction,
  type BrowserAutoScreenshotMode,
  type BrowserSnapshotMode,
} from "@muzzle/protocol/browser-dto";
import {
  DownloadArtifactDescriptorDto,
  MediaArtifactDescriptorDto,
  MediaRangeHeaderDto,
} from "@muzzle/protocol/egress-dto";
import {
  type DownloadArtifactDescriptor,
  MEDIA_ARTIFACT_ID_RE,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { ID_SEGMENT_RE } from "@muzzle/protocol/wire-shapes";
import {
  IsArrayOf,
  IsBoolean,
  IsIn,
  IsInt,
  IsNullable,
  IsNumber,
  IsOptional,
  IsString,
  Matches,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Type,
  ValidateNested,
  Validator,
  type ValidatorClass,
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
  /**
   * Phase 1 persistent profile: the Hub-minted opaque profile id. The
   * navigator stages the saved profile and launches a persistent context;
   * the agent-facing profile NAME never leaves the Hub.
   */
  profileId?: string;
  /**
   * 0.9.3: per-session automatic inline-screenshot mode for navigate/act
   * ("off" / "on_change"). Only sent when non-default (version-skew safe
   * against an older navigator's STRICT open DTO).
   */
  autoScreenshot?: BrowserAutoScreenshotMode;
}

/**
 * 0.9.3: one bounded inline JPEG attached to a navigate/act answer.
 * `bytes` is the raw JPEG byte length (metadata only — the base64 itself
 * never reaches Hub logs or audit rows).
 */
export interface NavigatorInlineScreenshot {
  imageBase64: string;
  mimeType: "image/jpeg";
  bytes: number;
}

/** 0.9.3: the structured reasons an inline screenshot can be omitted. */
export type NavigatorScreenshotOmittedReason =
  | "too_large"
  | "sensitive_page"
  | "screenshot_blocked_sensitive"
  | "screenshot_unmaskable"
  | "screenshot_timeout"
  | "screenshot_failed";

/** 0.9.3: the inline-screenshot answer fields shared by navigate/act. */
export interface NavigatorInlineScreenshotFields {
  screenshot?: NavigatorInlineScreenshot;
  screenshotOmitted?: NavigatorScreenshotOmittedReason;
  screenshotUnchanged?: boolean;
}

export interface NavigatorNavigateResult extends NavigatorInlineScreenshotFields {
  url: string;
  title: string;
  /** Challenge/interstitial state of the final page (see the navigator). */
  challenge: NavigatorChallengeState;
  /**
   * Round-5 finding 9: the HTTP status of the main-frame response, when
   * available. A 4xx/5xx error page is a successful navigation (the page
   * rendered); the status lets the agent distinguish it from a normal page.
   */
  httpStatus?: number;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): the bounded post-navigation
   * snapshot, present only when requested and captured within budget.
   */
  snapshot?: string;
  /**
   * SpeedUp Phase 2 (includeSnapshot opt-in): structured omission reason
   * when the requested snapshot was skipped (never a navigation failure).
   */
  snapshotOmitted?: string;
  /**
   * Navigator file download support: when the navigation triggered a file
   * download, its metadata-only descriptor (never bytes). The exclave
   * fetches the bytes separately over the direct :9444 media path.
   */
  download?: DownloadArtifactDescriptor;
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

export interface NavigatorActResult extends NavigatorInlineScreenshotFields {
  url: string;
  title: string | null;
  urlChanged: boolean;
  /**
   * SpeedUp Phase 2 batch mode: per-action statuses of the executed items.
   * Absent in single-action mode (which keeps the throw-on-failure contract).
   */
  actions?: NavigatorActActionStatus[];
  /** SpeedUp Phase 2 batch mode: why the batch stopped early, when it did. */
  stoppedReason?: "error" | "dialog" | "popup";
  /** SpeedUp Phase 2 (includeSnapshot opt-in): the bounded post-op snapshot. */
  snapshot?: string;
  /** SpeedUp Phase 2 (includeSnapshot opt-in): structured omission reason. */
  snapshotOmitted?: string;
  /**
   * Navigator file download support: when the action triggered a file
   * download, its metadata-only descriptor (never bytes).
   */
  download?: DownloadArtifactDescriptor;
}

/** One executed item of a batched browser_act call (SpeedUp Phase 2). */
export interface NavigatorActActionStatus {
  action: BrowserActAction;
  ok: boolean;
  code?: string;
  message?: string;
}

/** One item of a batched browser_act actions[] array (SpeedUp Phase 2). */
export interface NavigatorActItem {
  action: BrowserActAction;
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only; the navigator bounds-checks it against the live viewport). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
}

export type NavigatorFillStatus = "filled" | "no_form" | "challenge";

export interface NavigatorFillSecretResult {
  filled: string[];
  status: NavigatorFillStatus;
  challenge?: NavigatorChallengeState;
}

export interface NavigatorAct {
  /**
   * The single action. Optional at the type level because a batched call
   * carries `actions` instead — the shared DTO (BrowserActInputDto) enforces
   * exactly-one-of on the wire.
   */
  action?: BrowserActAction;
  ref?: string;
  text?: string;
  key?: string;
  /** Viewport pixel x coordinate (click_at only; the navigator bounds-checks it against the live viewport). */
  x?: number;
  /** Viewport pixel y coordinate (click_at only). */
  y?: number;
  /**
   * SpeedUp Phase 2: batched actions — mutually exclusive with the
   * single-action fields; executed in order, fail-fast on the first
   * error/dialog/popup.
   */
  actions?: NavigatorActItem[];
  /** SpeedUp Phase 2: opt-in post-op snapshot in the result (default false). */
  includeSnapshot?: boolean;
  /**
   * 0.9.2: optional mode for the included snapshot ("full" default /
   * "compact" / "interactive"; companion-ruled at the DTO surfaces to
   * require includeSnapshot: true).
   */
  snapshotMode?: BrowserSnapshotMode;
  /** 0.9.3: opt-in inline screenshot in the result (default false). */
  includeScreenshot?: boolean;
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
 * Metadata ONLY — never bytes/base64. Validated with the SHARED DTO
 * (@muzzle/protocol/egress-dto, AGENTS.md): a malformed descriptor fails the
 * op closed instead of reaching the exclave.
 */
export interface NavigatorScreenshotArtifact {
  ok: true;
  artifact: MediaArtifactDescriptor;
}

/**
 * Session id path-segment shape — the shared @muzzle/protocol/wire-shapes
 * ID_SEGMENT_RE (the navigator's SessionPathDto imports the same constant).
 * Alnum-first: a leading dot would make "."/".." valid path segments.
 * Minted session ids (bs_<uuid>) start alphanumeric.
 */
const SESSION_ID_RE = ID_SEGMENT_RE;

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
 * The close answer's Phase 1 profile flag. Tolerant (default) options: a
 * newer navigator may add fields this client does not know; a malformed
 * profileSaved fails the parse closed.
 */
class NavigatorCloseAnswerDto extends Validator {
  @IsBoolean()
  @IsOptional()
  profileSaved?: boolean;
}

/**
 * F14: shared guard for the nested `challenge` object — the validator has no
 * nested-DTO decorator, so challenge-bearing answers check it after the
 * enclosing DTO parse. Fail-closed: anything outside the documented shape
 * (including `detected: true, kind: null` UNVERIFIABLE, which IS valid) is
 * rejected rather than cast.
 */
export function isNavigatorChallengeState(value: unknown): value is NavigatorChallengeState {
  if (!isRecord(value)) return false;
  if (typeof value.detected !== "boolean") return false;
  const kind = value.kind;
  return kind === null || kind === "cloudflare" || kind === "anubis" || kind === "generic";
}

/**
 * F14 response DTOs for the navigator control API. All use the DEFAULT
 * (tolerant) validate options: a newer navigator may add fields this client
 * does not know — they are stripped, not rejected, so version skew stays
 * compatible — while a malformed KNOWN field fails the parse closed
 * (malformed_response) instead of flowing on as an unchecked `as T` cast.
 */
class NavigatorHealthDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsNumber()
  @IsOptional()
  sessions?: number;

  @IsString()
  @IsOptional()
  version?: string;
}

class NavigatorOpenAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  sessionId: string;

  @IsIn(["created", "restored"])
  @IsOptional()
  profileStatus?: "created" | "restored";
}

/**
 * 0.9.3: the nested inline screenshot payload of a navigate/act answer.
 * Optional for version skew — an older navigator never sends it; when
 * present it must be well-formed. Tolerant (default) options like the
 * other answer DTOs.
 */
class NavigatorInlineScreenshotDto extends Validator {
  @IsString()
  imageBase64: string;

  @IsIn(["image/jpeg"])
  @IsString()
  mimeType: "image/jpeg";

  @Min(0)
  @IsInt()
  bytes: number;
}

/** The 0.9.3 screenshotOmitted reason vocabulary (shared wire shape). */
const NAVIGATOR_SCREENSHOT_OMITTED_REASONS = [
  "too_large",
  "sensitive_page",
  "screenshot_blocked_sensitive",
  "screenshot_unmaskable",
  "screenshot_timeout",
  "screenshot_failed",
] as const;

class NavigatorNavigateAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  url: string;

  @IsString()
  title: string;

  @IsNumber()
  @IsOptional()
  httpStatus?: number;

  // SpeedUp Phase 2 (includeSnapshot opt-in): optional for version skew — an
  // older navigator never sends these; when present they must be well-formed.
  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.3 inline screenshot: optional for version skew; mutually exclusive
  // with screenshotOmitted/screenshotUnchanged by the navigator's contract.
  @ValidateNested()
  @Type(() => NavigatorInlineScreenshotDto)
  @IsOptional()
  screenshot?: NavigatorInlineScreenshot;

  @IsIn(NAVIGATOR_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: NavigatorScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  /**
   * Navigator file download support: optional for version skew — an older
   * navigator never sends it; when present it must be a well-formed
   * descriptor (validated with the shared @muzzle/protocol/egress-dto DTO).
   * @IsOptional sits at the bottom so an absent field short-circuits before
   * the nested validation runs.
   */
  @ValidateNested()
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;
}

class NavigatorSnapshotAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  snapshot: string;
}

class NavigatorUrlAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  url: string;
}

/** One executed item of a batched act answer (SpeedUp Phase 2). */
class NavigatorActActionStatusDto extends Validator {
  @IsIn(BROWSER_ACT_ACTIONS)
  @IsString()
  action: BrowserActAction;

  @IsBoolean()
  ok: boolean;

  @IsString()
  @IsOptional()
  code?: string;

  @IsString()
  @IsOptional()
  message?: string;
}

class NavigatorActAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  url: string;

  @IsString()
  @IsNullable()
  title: string | null;

  @IsBoolean()
  urlChanged: boolean;

  // SpeedUp Phase 2 batch mode: optional for version skew (single-action
  // answers never carry these); when present they must be well-formed.
  @IsArrayOf(() => NavigatorActActionStatusDto)
  @IsOptional()
  actions?: NavigatorActActionStatus[];

  @IsIn(["error", "dialog", "popup"])
  @IsString()
  @IsOptional()
  stoppedReason?: "error" | "dialog" | "popup";

  @IsString()
  @IsOptional()
  snapshot?: string;

  @IsString()
  @IsOptional()
  snapshotOmitted?: string;

  // 0.9.3 inline screenshot: optional for version skew.
  @ValidateNested()
  @Type(() => NavigatorInlineScreenshotDto)
  @IsOptional()
  screenshot?: NavigatorInlineScreenshot;

  @IsIn(NAVIGATOR_SCREENSHOT_OMITTED_REASONS)
  @IsString()
  @IsOptional()
  screenshotOmitted?: NavigatorScreenshotOmittedReason;

  @IsBoolean()
  @IsOptional()
  screenshotUnchanged?: boolean;
  /**
   * Navigator file download support: optional for version skew; when
   * present it must be a well-formed descriptor (the shared
   * @muzzle/protocol/egress-dto DTO).
   */
  @ValidateNested()
  @Type(() => DownloadArtifactDescriptorDto)
  @IsOptional()
  download?: DownloadArtifactDescriptor;
}

class NavigatorFillSecretAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsArrayOf("string")
  filled: string[];

  @IsIn(["filled", "no_form", "challenge"])
  status: NavigatorFillStatus;
}

class NavigatorScreenshotAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsString()
  imageBase64: string;

  @IsString()
  mimeType: string;
}

class NavigatorDeletedAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsBoolean()
  deleted: boolean;
}

/**
 * Navigator file download support: the POST /sessions/:id/downloads answer —
 * the session's completed download descriptors (metadata only, chronological
 * order, oldest first). Each item is validated with the shared
 * @muzzle/protocol/egress-dto DownloadArtifactDescriptorDto.
 */
class NavigatorDownloadsAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsArrayOf(() => DownloadArtifactDescriptorDto)
  downloads: DownloadArtifactDescriptor[];
}

class NavigatorRemovedAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsNumber()
  removed: number;
}

class NavigatorRevokedAnswerDto extends Validator {
  @IsBoolean()
  ok: boolean;

  @IsNumber()
  revoked: number;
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
  ): Promise<{ ok: boolean; sessionId: string; profileStatus?: "created" | "restored" }> {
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
    const record = isRecord(raw) ? raw : {};
    const parsed = NavigatorNavigateAnswerDto.validate(record);
    const challenge = record.challenge;
    if (!parsed.ok || !isNavigatorChallengeState(challenge)) {
      throw new NavigatorError(
        "navigator answered a malformed navigate answer",
        502,
        "malformed_response",
      );
    }
    return {
      ok: parsed.value.ok,
      url: parsed.value.url,
      title: parsed.value.title,
      challenge,
      ...(parsed.value.httpStatus !== undefined ? { httpStatus: parsed.value.httpStatus } : {}),
      // SpeedUp Phase 2: opt-in includeSnapshot pass-through.
      ...(parsed.value.snapshot !== undefined ? { snapshot: parsed.value.snapshot } : {}),
      ...(parsed.value.snapshotOmitted !== undefined
        ? { snapshotOmitted: parsed.value.snapshotOmitted }
        : {}),
      // 0.9.3: opt-in inline screenshot pass-through.
      ...(parsed.value.screenshot !== undefined ? { screenshot: parsed.value.screenshot } : {}),
      ...(parsed.value.screenshotOmitted !== undefined
        ? { screenshotOmitted: parsed.value.screenshotOmitted }
        : {}),
      ...(parsed.value.screenshotUnchanged === true ? { screenshotUnchanged: true } : {}),
      // Navigator file download support: metadata-only descriptor pass-through.
      ...(parsed.value.download !== undefined ? { download: parsed.value.download } : {}),
    };
  }

  async snapshot(
    sessionId: string,
    options: {
      mode?: BrowserSnapshotMode;
      maxDepth?: number;
      /** F05: Hub op-deadline cancellation signal (optional). */
      signal?: AbortSignal;
    } = {},
  ): Promise<{ ok: boolean; snapshot: string; challenge: NavigatorChallengeState }> {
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
    const record = isRecord(raw) ? raw : {};
    const parsed = NavigatorSnapshotAnswerDto.validate(record);
    const challenge = record.challenge;
    if (!parsed.ok || !isNavigatorChallengeState(challenge)) {
      throw new NavigatorError(
        "navigator answered a malformed snapshot answer",
        502,
        "malformed_response",
      );
    }
    return { ok: parsed.value.ok, snapshot: parsed.value.snapshot, challenge };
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
    const record = isRecord(raw) ? raw : {};
    const parsed = NavigatorFillSecretAnswerDto.validate(record);
    if (!parsed.ok) {
      throw new NavigatorError(
        "navigator answered a malformed fill-secret answer",
        502,
        "malformed_response",
      );
    }
    // challenge is optional here; when present it must be well-formed.
    let challenge: NavigatorChallengeState | undefined;
    if (record.challenge !== undefined) {
      if (!isNavigatorChallengeState(record.challenge)) {
        throw new NavigatorError(
          "navigator answered a malformed fill-secret answer",
          502,
          "malformed_response",
        );
      }
      challenge = record.challenge;
    }
    return {
      ok: parsed.value.ok,
      filled: parsed.value.filled,
      status: parsed.value.status,
      ...(challenge !== undefined ? { challenge } : {}),
    };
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
    const parsed = MediaArtifactDescriptorDto.validate(record.artifact);
    if (!parsed.ok) {
      throw new NavigatorError(
        "navigator answered a malformed artifact descriptor",
        502,
        "malformed_response",
      );
    }
    return { ok: true, artifact: parsed.value };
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
    const answer = NavigatorCloseAnswerDto.validate(record);
    if (!answer.ok) {
      throw new NavigatorError(
        "navigator answered a malformed close answer",
        502,
        "malformed_response",
      );
    }
    const profileSaved =
      answer.value.profileSaved !== undefined ? { profileSaved: answer.value.profileSaved } : {};
    if (record.recording === undefined) {
      return { ok: true, ...profileSaved };
    }
    const parsed = MediaArtifactDescriptorDto.validate(record.recording);
    if (!parsed.ok) {
      throw new NavigatorError(
        "navigator answered a malformed recording descriptor",
        502,
        "malformed_response",
      );
    }
    return { ok: true, recording: parsed.value, ...profileSaved };
  }

  /**
   * Phase 1: delete a saved profile's bytes on the navigator
   * (DELETE /profiles/:id). Best-effort by the caller — the Hub registry row
   * is already gone (fail-closed) and the startup gc sweep re-cleans orphans.
   */
  deleteProfile(profileId: string): Promise<{ ok: boolean; deleted: boolean }> {
    const parsed = SessionIdPathDto.validate({ sessionId: profileId });
    if (!parsed.ok) {
      throw new NavigatorError("malformed profile id", 0, "bad_request");
    }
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
    const parsedSession = SessionIdPathDto.validate({ sessionId });
    const parsedArtifact = ArtifactIdPathDto.validate({ artifactId });
    if (!parsedSession.ok || !parsedArtifact.ok) {
      throw new NavigatorError("malformed artifact path", 0, "bad_request");
    }
    if (opts.range !== undefined) {
      const parsedRange = MediaRangeHeaderDto.validate({ range: opts.range });
      if (!parsedRange.ok) {
        throw new NavigatorError("malformed Range header", 0, "bad_request");
      }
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
