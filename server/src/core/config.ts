import { existsSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  BROWSER_AUTO_SCREENSHOT_MESSAGE,
  BROWSER_AUTO_SCREENSHOT_MODES,
  type BrowserAutoScreenshotMode,
} from "@muzzle/protocol/browser-dto";
import { INSECURE_KNOB_ALLOWANCE_ENV, insecureKnobRefusal } from "@muzzle/protocol/insecure-knobs";
import { opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";
import { SUDO_GRANT_ALGS, SUDO_REQUEST_LIMITS, type SudoGrantAlg } from "@muzzle/protocol/sudo";
import {
  DEFAULT_API_PORT,
  DEFAULT_BROWSER_MAX_SESSIONS,
  DEFAULT_EXCLAVE_TCP_PORT,
  DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
  DEFAULT_OPS_MAX_CONCURRENT,
  MAX_PORT,
  navigatorMemoryBytes,
} from "@muzzle/protocol/vocabulary";
import type { SelfSignedCertAlgorithm } from "@muzzle/protocol/x509";
import {
  CoerceNumber,
  Custom,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  Transform,
  Trim,
  Validator,
  type ValidatorClass,
} from "@muzzle/validator";
import { ERROR_MESSAGE_MAX_BYTES, OP_RESULT_MAX_BYTES } from "@muzzle/wire";
import { isValidIpOrCidr } from "./http/edge";
import { decodeMasterKeyText, type SecretKeyRing } from "./secret-crypto";
import { DEFAULT_CERT_ALG, DEFAULT_CERT_DAYS } from "./tls";

type PasswordSource = "env" | "demo" | "generated";

const CERT_ALGORITHMS: readonly SelfSignedCertAlgorithm[] = ["ed25519", "ml-dsa-65"];

export interface ServerConfig {
  port: number;
  /**
   * Bind host for the HTTP(S) listener. Default `127.0.0.1` (loopback): the
   * admin console must not be reachable from the network unless the operator
   * explicitly chooses a bind host (MUZZLE_HTTP_HOST, e.g. `0.0.0.0` inside
   * a container that publishes the port).
   */
  host: string;
  /**
   * Trusted reverse proxies as IP/CIDR entries (MUZZLE_TRUST_PROXY). Forwarded
   * headers (X-Forwarded-For/Proto/Host) are honored only when the socket peer
   * matches one of these entries; the default empty list trusts nothing.
   * `true`/`1`/`*` trusts every peer (explicit operator opt-in).
   */
  trustProxy: string[];
  username: string;
  password: string;
  passwordSource: PasswordSource;
  dbPath: string;
  artifactDir: string;
  buildScript: string;
  /**
   * GitHub `owner/repo` whose PUBLIC Releases carry the `execd-v*` tags and the
   * `muzzle-execd-<version>-linux-*` assets (execd distribution downloads them;
   * the Hub never builds execd locally anymore).
   */
  execdGithubRepo: string;
  /** GitHub REST API base (override for GitHub Enterprise / tests). */
  execdGithubApiBase: string;
  /**
   * TEMPORARY migration opt-in (0.10.8 T24a): accept UNSIGNED execd releases
   * (no `.sig` assets) when resolving and serving them. Default false — the
   * Hub fails closed on a missing/invalid release signature. Env
   * MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES. Set it only while migrating a
   * fleet to signed releases, together with the installer's
   * --allow-unsigned-execd; both are meant to be removed again.
   */
  execdAllowUnsignedReleases: boolean;
  buildMock: boolean;
  staticDir: string;
  corsOrigins: string[];
  heartbeatIntervalMs: number;
  sessionTimeoutMs: number;
  /** A live socket with no activity for this long is stale and may be displaced. */
  sessionStaleMs: number;
  /** Op messages allowed per exclave within `opsWindowMs` (sliding window). */
  opsLimit: number;
  /** Sliding window length for the op rate limit. */
  opsWindowMs: number;
  /**
   * The operator's ops frame budget. Clamped PER DIRECTION to the wire caps
   * (server/src/core/ops.ts clampOpRequestBytes/clampOpResultBytes): requests
   * (exclave -> Hub) to `OP_REQUEST_MAX_BYTES` (128 KiB), results (Hub ->
   * exclave) to `OP_RESULT_MAX_BYTES` (256 KiB). Defaults to the result cap so
   * a stock Hub hands the navigator the full 256 KiB result budget; lowering
   * the knob lowers both directions. The knob is floored at the
   * `ErrorMessage` wire cap (16 KiB, T20): a structured error answer must
   * always fit the advertised budget.
   */
  opsFrameBytes: number;
  /** In-flight ops advertised to and accepted from one connection. */
  opsMaxConcurrent: number;
  /** Dedicated TCP+TLS port for exclave channels (`muzzle-tcp-v2`); 0 = ephemeral. */
  exclaveTcpPort: number;
  /** Bind host for the exclave TCP listener. */
  exclaveTcpHost: string;
  /** Global cap on simultaneously open exclave TCP sockets (pre-auth DoS guard). */
  exclaveMaxConnections: number;
  /**
   * Per-IP cap on simultaneously open exclave TCP sockets. Default 128: every
   * exclave behind one NAT/proxy shares a single remoteAddress, so the cap
   * must cover a whole fleet on one egress IP; the global
   * `exclaveMaxConnections` (256) still bounds the listener. Raise only when
   * one egress IP legitimately holds more than 128 concurrent sessions.
   */
  exclaveMaxPerIp: number;
  /** Rotation gate window: an exclave not seen for this long counts as stale. */
  rotationWindowMs: number;
  /**
   * How long the identity a rebuild replaced stays accepted after the new one
   * is promoted (self-update, `docs/design/self-update.md`). This is the window
   * in which a host that fell back to its `.prev` binary can still connect.
   */
  updateCertGraceMs: number;
  /** Optional PEM certificate & private key for TLS (HTTP `https://`/`wss://` and the exclave TCP port). */
  tlsCertPath?: string;
  tlsKeyPath?: string;
  /** Algorithm of the generated self-signed server cert; ignored when tlsCertPath is set. Default `ml-dsa-65`. */
  tlsCertAlg: SelfSignedCertAlgorithm;
  /** Validity of the generated self-signed server certificate, in days. */
  tlsCertDays: number;
  /** Algorithm of the self-signed exclave client certificate. Default `ml-dsa-65`; `ed25519` = rollback. */
  exclaveCertAlg: SelfSignedCertAlgorithm;
  /**
   * Legacy identity embed opt-in (0.10.10 T24b): when true, builds mint a
   * self-signed client certificate server-side and embed cert+key into the
   * artifact (`MUZZLE_EMBED_CLIENT_CERT`/`MUZZLE_EMBED_CLIENT_KEY`), the
   * pre-0.10.10 behavior. Default false: artifacts carry no private key —
   * the binary enrolls at first run with its embedded enrollment token
   * (`MUZZLE_EMBED_ENROLL_TOKEN`) through `POST /api/exclaves/:id/enroll`
   * and stores the issued identity on the host. Set only while migrating a
   * fleet that cannot enroll yet; meant to be removed again.
   */
  exclaveLegacyEmbed: boolean;
  /**
   * Explicit HTTP-enrollment opt-in (0.10.11 hotfix): when true, built exclave
   * artifacts embed `MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1` and the binary may
   * enroll over a plain `http://` Hub baseUrl — the case of production
   * exclaves whose Hub is HTTP inside an ALREADY-ENCRYPTED private network
   * (Tailscale/WireGuard, e.g. `http://muzzle`), which the 0.10.10 https-only
   * enrollment scheme gate disconnected. Default false: enrollment stays
   * https-only (loopback http excepted), fail-closed.
   *
   * SECURITY WARNING: only enable this when the HTTP path is inside an
   * already-encrypted private network (Tailscale/WireGuard). Never expose
   * plaintext HTTP to the internet — the enrollment token and the CSR would
   * travel unencrypted. HTTPS remains the preferred default.
   *
   * Env: MUZZLE_ENROLL_ALLOW_HTTP — strict boolean DTO parse (explicit
   * keywords only; junk warns and fails closed to false).
   */
  enrollAllowHttp: boolean;
  seedFilePath?: string;
  seedDemo: boolean;
  /** Interval of the background health + presence sync timer for enabled sources. */
  sourceSyncMs: number;
  /** Default concurrent subprocesses per source. */
  sourceMaxConcurrent: number;
  /** Per-call timeout budget for external provider operations. */
  sourceTimeoutMs: number;
  /** Hard byte cap on stdout/stderr from a provider subprocess. */
  sourceOutputCapBytes: number;
  /** PEM private key signing sudo grants; absent → generated (or in-memory for `:memory:` DBs). */
  sudoSigningKeyPath?: string;
  /** PEM public key matching `sudoSigningKeyPath`; both halves must exist together. */
  sudoSigningPubPath?: string;
  /** Staged next private key for the two-step rotation; requires `sudoSigningPubNextPath` too. */
  sudoSigningKeyNextPath?: string;
  /** Staged next public key; serves `GET /api/sudo/signing-keys` while rotating. */
  sudoSigningPubNextPath?: string;
  /** Algorithm of the grant signature; `ed25519` by default. */
  sudoSigningAlg: SudoGrantAlg;
  /** Lifetime of a minted sudo grant, in seconds; clamped to `SUDO_REQUEST_LIMITS` bounds. */
  sudoGrantTtlSec: number;
  /** `timeoutMs` applied when a sudo request does not carry one; clamped like `SUDO_REQUEST_LIMITS`. */
  sudoDefaultTimeoutMs: number;
  // --- POC navigator (ticket bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm) ---
  /**
   * Base URL of the navigator control API (e.g. http://navigator:9300 or
   * https://navigator:9300). A configured URL IS the browser-runtime enable
   * signal (there is no separate master switch): absent URL ⇒ every
   * browser.* op fails closed; a present URL with missing mandatory pieces
   * (token, egress ingress endpoint + SPKI pins) fails Hub startup loudly.
   */
  navigatorUrl?: string;
  /** Shared secret authenticating the Hub -> navigator control channel. */
  navigatorToken?: string;
  /** CA cert file path for the HTTPS navigator control channel (self-signed). */
  navigatorCaCert?: string;
  /**
   * Dev-only opt-in to allow plaintext HTTP navigator URL without CA cert.
   * Default false. REFUSED at startup under NODE_ENV=production unless the
   * explicit dev/test harness allowance (MUZZLE_ALLOW_INSECURE_KNOBS=1) is
   * set — see @muzzle/protocol/insecure-knobs.
   */
  browserAllowInsecureNavigator: boolean;
  /**
   * Host the EXCLAVE dials for the navigator egress ingress (TLS :9444).
   * Delivered in the browser.open grant; must be resolvable by the exclave,
   * not by the Hub. Required when the feature is enabled.
   */
  browserEgressIngressHost?: string;
  /** Port of the navigator egress ingress. Default DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT (9444); env values must be integers in 1..65535 (junk/out-of-range falls back to the default). */
  browserEgressIngressPort: number;
  /**
   * Accepted RFC 7469 SPKI pins (`sha256/<base64>`) of the navigator ingress
   * TLS certificate — a list so rotation is zero-downtime (current+next pins
   * during the swap; see the rotation runbook in navigator/README.md).
   * Delivered in the grant; the exclave accepts a handshake when the
   * presented pin is any entry (the ingress must not be TLS-terminated at a
   * load balancer). Required (non-empty) when the feature is enabled.
   *
   * Env: `MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS` (comma-separated list).
   * Backwards-compatible alias: the singular
   * `MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN` (single pin) is still accepted
   * when the plural var is unset.
   */
  browserEgressIngressSpkiPins: string[];
  /** Lifetime of a browser egress grant (MVP ~1h; active revoke on close). */
  browserGrantTtlMs: number;
  /**
   * Deadline the Hub allows for the navigator openSession call at
   * browser.open. MUST exceed the navigator's browser launch timeout
   * (120 s) plus context setup — a shorter Hub wait abandons an open the
   * navigator still completes (orphan session). Default 150 s.
   *
   * F05: also capped BELOW the Hub-enforced browser.open op deadline
   * (`opHubDeadlineMs("browser.open")`, the SSOT matrix in
   * `@muzzle/protocol/op-deadlines`) minus a margin — a Hub openSession
   * wait at or above the op deadline would let the structured op_timeout
   * answer fire while the Hub's own open is still legitimately in flight.
   * Values above the cap are clamped with a startup warning.
   */
  browserOpenReadyTimeoutMs: number;
  /** Idle browser sessions are closed after this many milliseconds. */
  browserSessionIdleMs: number;
  /** Navigator health-check interval; failures mark the navigator's sessions terminated. */
  browserHealthMs: number;
  /**
   * Global cap on concurrent browser sessions across all exclaves. Default 3
   * (DEFAULT_BROWSER_MAX_SESSIONS): sized to fit the compose navigator
   * mem_limit (8 g) at the documented worst-case budget of 2 GB per
   * Camoucat+Firefox session plus 2 GB runtime headroom — see
   * navigatorMemoryBytes below. Operators raising this cap MUST raise the
   * navigator mem_limit accordingly (MUZZLE_NAVIGATOR_MEM_LIMIT, or the
   * computed navigatorMemoryBytes value) or the container OOM-kills every
   * session.
   */
  browserMaxSessions: number;
  /**
   * Derived navigator container memory budget in bytes, computed from
   * `browserMaxSessions` via the shared formula in
   * `@muzzle/protocol/vocabulary`: cap x 2 GB per session + 2 GB headroom.
   * Default cap 3 => 8 GB (matches the compose `mem_limit` default of 8g).
   * Operators raising `browserMaxSessions` MUST set the compose
   * `MUZZLE_NAVIGATOR_MEM_LIMIT` to at least this value.
   */
  navigatorMemoryBytes: number;
  /**
   * Per-exclave cap on concurrent browser sessions. Default 2: two browser
   * sessions per exclave. Hub policy or credential updates for an exclave
   * force-terminate its active sessions (see terminateForPolicyChange), so
   * the per-exclave cap keeps the invalidation surface bounded.
   */
  browserMaxSessionsPerExclave: number;
  /**
   * POC-only: pass ignoreHTTPSErrors to navigator contexts (self-signed test
   * targets). Default false — production targets must present valid TLS.
   * REFUSED at startup under NODE_ENV=production unless the explicit dev/test
   * harness allowance (MUZZLE_ALLOW_INSECURE_KNOBS=1) is set — see
   * @muzzle/protocol/insecure-knobs.
   */
  browserIgnoreHTTPSErrors: boolean;
  /**
   * 0.9.3 inline visual feedback: the default automatic inline-screenshot
   * mode for browser sessions ("off" default / "on_change"). Applied when
   * browser.open omits `autoScreenshot`; an explicit browser_open value
   * overrides it per session. Env: MUZZLE_BROWSER_AUTO_SCREENSHOT — an
   * invalid value fails Hub startup fast (fail-closed, unlike the
   * warn-and-fallback algorithm knobs).
   */
  browserAutoScreenshot: BrowserAutoScreenshotMode;
  /**
   * Cap on concurrent browser sessions with `recordVideo` enabled (Phase 1
   * .webm recordings; each recording is bounded by the navigator's 20 MiB
   * per-artifact video cap inside the 25 MiB per-session RAM quota, plus a
   * bounded tmpfs write during the session). Default 1; 0 disables recording
   * entirely (browser.open with recordVideo fails closed).
   */
  browserMaxRecordingSessions: number;
  /**
   * Phase 1 persistent profiles: max saved browser profiles per exclave.
   * Default 10. A browser.open naming an 11th distinct profile fails closed
   * with profile_quota_exceeded. Env: MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE.
   */
  browserMaxProfilesPerExclave: number;
  /**
   * Phase 1 persistent profiles: idle TTL for a saved profile, in
   * milliseconds. Default 30 days. last_used_at refreshes on every open;
   * the sweep deletes expired profiles (rows + navigator-side bytes) that
   * are not in use. Env: MUZZLE_BROWSER_PROFILE_TTL_DAYS.
   */
  browserProfileTtlMs: number;
  /**
   * 0.10.9 T23: the KEK ring for envelope encryption of `secret_values.data`
   * and `secret_sources.config_json` at rest (docs/design/secret-encryption-at-rest.md).
   * The key never lives in the database. `null` means no master key is
   * configured: existing plaintext rows keep working (the Hub warns loudly at
   * startup) and writes stay plaintext until a key is configured; a database
   * that already contains encrypted rows REFUSES to open without its key.
   *
   * Env: MUZZLE_MASTER_KEY (32 bytes as 64 hex chars or base64/base64url) or
   * MUZZLE_MASTER_KEY_FILE (path to a 0600 keyfile holding the same text
   * formats) for the current key; MUZZLE_MASTER_KEY_PREVIOUS /
   * MUZZLE_MASTER_KEY_PREVIOUS_FILE for the rotation window. An invalid key,
   * a group/world-readable keyfile, or both variants of one key set at once
   * fail startup fast — key material never warns-and-falls-back, and it is
   * never echoed into logs or error messages.
   */
  secretKeyRing: SecretKeyRing | null;
  /**
   * 0.10.9 T25: explicit opt-out for running the Hub as root (uid 0). Default
   * false. The container image drops to the non-root `bun` user in its
   * entrypoint, and a production Hub that still runs as uid 0 REFUSES to
   * start (root reads through every 0600/0700 mode the data layer enforces,
   * so the file-permission posture is meaningless under root). The knob
   * exists only for a disposable dev container that cannot drop privileges;
   * it is never valid in a production deployment.
   *
   * Env: MUZZLE_ALLOW_ROOT ("1"), DTO-parsed like the other "0"/"1" flags.
   */
  allowRoot: boolean;
}

export type ConfigOverrides = Partial<ServerConfig>;

const DEFAULT_BUILD_SCRIPT = fileURLToPath(
  new URL("../../../clients/basic/build.sh", import.meta.url),
);

/** Default GitHub repository whose public Releases publish `execd-v*` tags. */
const DEFAULT_EXECD_GITHUB_REPO = "AngerHuman/Muzzle";
const DEFAULT_EXECD_GITHUB_API_BASE = "https://api.github.com";

/**
 * `owner/repo` of the GitHub repository whose public Releases carry the
 * `execd-v*` tags (execd distribution). Blank reads as absent; anything else
 * that is not `owner/repo` falls back to the default with a loud warning.
 */
const GITHUB_REPO_RE =
  /^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?\/[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$/;

class GithubRepoDto extends Validator {
  @Matches(GITHUB_REPO_RE, "expected owner/repo")
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  repo?: string;
}

/** `https://host[:port][/api/v3]` API base (GHE carries a path); no trailing slash. */
const GITHUB_API_BASE_RE = /^https?:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:\/[A-Za-z0-9._~/-]+)?$/;

class GithubApiBaseDto extends Validator {
  @Matches(GITHUB_API_BASE_RE, "expected an https:// host[:port] API base")
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  base?: string;
}

/** Validated `owner/repo` for one candidate env value, or `""` when absent/invalid. */
function githubRepoEnv(envName: string, raw: string | undefined, fallback: string): string {
  const result = GithubRepoDto.validate({ repo: raw });
  if (result.ok) return result.value.repo ?? fallback;
  if (raw !== undefined && raw.trim() !== "") {
    console.warn(
      `[config] ${envName}: ${JSON.stringify(raw)} is not an owner/repo; ` +
        `falling back to "${fallback}".`,
    );
  }
  return fallback;
}

/** Validated API base for one candidate env value, or the fallback when absent/invalid. */
function githubApiBaseEnv(envName: string, raw: string | undefined, fallback: string): string {
  const result = GithubApiBaseDto.validate({ base: raw });
  if (result.ok) return result.value.base ?? fallback;
  if (raw !== undefined && raw.trim() !== "") {
    console.warn(
      `[config] ${envName}: ${JSON.stringify(raw)} is not an API base URL; ` +
        `falling back to "${fallback}".`,
    );
  }
  return fallback;
}

// --- env parsing DTOs (AGENTS.md: structured env input goes through
// @muzzle/validator, never handwritten Number()/regex checks) -------------------
//
// Decorator order is TC39 bottom-up: base/transform decorators sit BELOW the
// constraints, so IsString → Trim → IsBlankAsAbsent → CoerceNumber → IsInt →
// Min/Max. IsBlankAsAbsent runs before CoerceNumber, so a blank value is absent
// (caller fallback) and never coerces to 0.

/** Positive-integer env value; blank/junk reads as absent → caller fallback. */
class PositiveIntEnvDto extends Validator {
  @Min(1)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

/** Like PositiveIntEnvDto but allows 0 (ephemeral port, used by tests). */
class NonNegativeIntEnvDto extends Validator {
  @Min(0)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

/**
 * TCP port env value: an integer in 1..65535 (`MAX_PORT`). Out-of-range and
 * junk both read as absent → caller fallback, exactly like the other int
 * knobs; a port above 65535 is not a usable port, so it must never reach the
 * config (the dialer would fail at connect time, far from the misconfiguration).
 */
class PortEnvDto extends Validator {
  @Max(MAX_PORT)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

/**
 * Reads one integer env value through its DTO. A present but INVALID value
 * warns loudly (T15) — naming the variable, the raw text and the fallback —
 * instead of silently falling back: a misconfigured knob must not look like it
 * took effect. Blank reads as absent (the DTO omits it) and stays silent,
 * exactly like the warn-and-fallback algorithm knobs.
 */
function envInt(
  Dto: ValidatorClass<{ value?: number }>,
  raw: string | undefined,
  fallback: number,
  key: string,
): number {
  const result = Dto.validate<{ value?: number }>({ value: raw });
  if (result.ok && result.value.value !== undefined) return result.value.value;
  if (!result.ok && raw !== undefined && String(raw).trim() !== "") {
    console.warn(
      `[config] ${key}: ${JSON.stringify(raw)} is not a valid integer; falling back to ${fallback}.`,
    );
  }
  return fallback;
}

function positiveInt(raw: string | undefined, fallback: number, key: string): number {
  return envInt(PositiveIntEnvDto, raw, fallback, key);
}

/**
 * F05: cap for `browserOpenReadyTimeoutMs` — the Hub's own openSession wait
 * must stay below the Hub-enforced browser.open op deadline
 * (`opHubDeadlineMs`, the SSOT matrix) with a 10 s margin, or the op_timeout
 * answer would fire while the Hub's own open is still in flight.
 */
const BROWSER_OPEN_READY_TIMEOUT_CAP_MS = opHubDeadlineMs("browser.open") - 10_000;

/** Clamps the configured openSession wait to the F05 cap, warning on clamp. */
function clampBrowserOpenReadyTimeout(requested: number): number {
  if (requested <= BROWSER_OPEN_READY_TIMEOUT_CAP_MS) return requested;
  console.warn(
    `[muzzle-server] browserOpenReadyTimeoutMs=${requested} exceeds the F05 cap ` +
      `${BROWSER_OPEN_READY_TIMEOUT_CAP_MS}ms (the Hub-enforced browser.open op deadline ` +
      `${opHubDeadlineMs("browser.open")}ms minus a 10s margin); clamped`,
  );
  return BROWSER_OPEN_READY_TIMEOUT_CAP_MS;
}

/** Like positiveInt but allows 0 (ephemeral port, used by tests). */
function nonNegativeInt(raw: string | undefined, fallback: number, key: string): number {
  return envInt(NonNegativeIntEnvDto, raw, fallback, key);
}

/** TCP port env value (1..65535); junk and out-of-range read as absent → fallback. */
function portEnv(raw: string | undefined, fallback: number, key: string): number {
  return envInt(PortEnvDto, raw, fallback, key);
}

/**
 * TCP port env value that also allows the ephemeral 0 (tests bind port 0):
 * 0..65535. Out-of-range and junk read as absent → caller fallback, so a
 * misconfigured port never reaches the listener.
 */
class EphemeralPortEnvDto extends Validator {
  @Max(MAX_PORT)
  @Min(0)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

function ephemeralPortEnv(raw: string | undefined, fallback: number, key: string): number {
  return envInt(EphemeralPortEnvDto, raw, fallback, key);
}

/**
 * One compiled DTO per clamp window: an integer env value is clamped into
 * `min..max` (never rejected — a sudo knob cannot drift past a contract bound),
 * while junk reads as absent and takes the fallback.
 */
function clampedIntDto(min: number, max: number): ValidatorClass<{ value?: number }> {
  return class ClampedIntEnvDto extends Validator {
    @Transform((value: never) =>
      typeof value === "number" ? Math.min(Math.max(value, min), max) : value,
    )
    @IsInt()
    @CoerceNumber()
    @IsBlankAsAbsent()
    @Trim()
    @IsString()
    value?: number;
  };
}

const GRANT_TTL_ENV = clampedIntDto(
  SUDO_REQUEST_LIMITS.minGrantTtlSec,
  SUDO_REQUEST_LIMITS.maxGrantTtlSec,
);
const DEFAULT_TIMEOUT_ENV = clampedIntDto(
  SUDO_REQUEST_LIMITS.minTimeoutMs,
  SUDO_REQUEST_LIMITS.maxTimeoutMs,
);

/**
 * Reads an integer env var with a fallback for missing or unparseable values,
 * then clamps the result into the validator's `min..max` window.
 */
function clampedInt(
  raw: string | undefined,
  fallback: number,
  Dto: ValidatorClass<{ value?: number }>,
  key: string,
): number {
  return envInt(Dto, raw, fallback, key);
}

/**
 * Algorithm env DTO: absent/blank reads as absent, otherwise trim, lowercase,
 * then membership in the allowed list.
 */
function algEnvDto(algorithms: readonly string[]): ValidatorClass<{ value?: string }> {
  return class AlgEnvDto extends Validator {
    @IsIn(algorithms)
    @Transform((value: never) =>
      typeof value === "string" ? (value as string).toLowerCase() : value,
    )
    @IsBlankAsAbsent()
    @Trim()
    @IsString()
    @IsOptional()
    value?: string;
  };
}

const CERT_ALG_ENV = algEnvDto(CERT_ALGORITHMS);
const SUDO_ALG_ENV = algEnvDto(SUDO_GRANT_ALGS);

/**
 * Validated algorithm for one candidate env value, or the fallback. An unknown
 * non-blank value warns loudly (naming variable, raw value and fallback) — the
 * warning text is part of the operator contract.
 */
function algEnv(
  envName: string,
  raw: string | undefined,
  algorithms: readonly string[],
  fallback: string,
  Dto: ValidatorClass<{ value?: string }>,
  label: string,
): string {
  const result = Dto.validate<{ value?: string }>({ value: raw });
  // Absent/blank is a silent fallback (the DTO omits it); only a present but
  // unknown value reaches the checks and warns, naming variable, raw value and
  // fallback.
  if (result.ok) return result.value.value ?? fallback;
  console.warn(
    `[config] ${envName}: unknown ${label} ${JSON.stringify(raw)}; ` +
      `falling back to "${fallback}". Valid values: ${algorithms.join(", ")}.`,
  );
  return fallback;
}

/**
 * Reads a cert-algorithm env var; unknown values fall back to the default with
 * a loud one-shot `console.warn` naming variable, value and fallback.
 */
function certAlgEnv(
  envName: string,
  raw: string | undefined,
  fallback: SelfSignedCertAlgorithm,
): SelfSignedCertAlgorithm {
  return algEnv(
    envName,
    raw,
    CERT_ALGORITHMS,
    fallback,
    CERT_ALG_ENV,
    "certificate algorithm",
  ) as SelfSignedCertAlgorithm;
}

/** Reads the sudo grant-signature algorithm env var; junk falls back to ed25519 with a warning. */
function sudoAlgEnv(raw: string | undefined): SudoGrantAlg {
  return algEnv(
    "MUZZLE_SUDO_SIGNING_ALG",
    raw,
    SUDO_GRANT_ALGS,
    "ed25519",
    SUDO_ALG_ENV,
    "grant algorithm",
  ) as SudoGrantAlg;
}

/**
 * 0.9.3: MUZZLE_BROWSER_AUTO_SCREENSHOT env DTO — absent/blank reads as
 * absent (the "off" default), otherwise trim then membership in the shared
 * autoScreenshot vocabulary. Decorator order is TC39 bottom-up.
 */
class BrowserAutoScreenshotEnvDto extends Validator {
  @IsIn(BROWSER_AUTO_SCREENSHOT_MODES, BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @IsBlankAsAbsent()
  @Trim()
  @IsString(BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @IsOptional()
  value?: BrowserAutoScreenshotMode;
}

/**
 * Reads the default automatic inline-screenshot mode. Unlike the
 * warn-and-fallback algorithm knobs, an invalid non-blank value FAILS HUB
 * STARTUP FAST (fail-closed): a misconfigured visual-feedback default must
 * never silently degrade to a mode the operator did not choose.
 */
function browserAutoScreenshotEnv(raw: string | undefined): BrowserAutoScreenshotMode {
  const result = BrowserAutoScreenshotEnvDto.validate<{ value?: BrowserAutoScreenshotMode }>({
    value: raw,
  });
  if (result.ok) return result.value.value ?? "off";
  throw new Error(
    `[config] MUZZLE_BROWSER_AUTO_SCREENSHOT: ${BROWSER_AUTO_SCREENSHOT_MESSAGE}; got ${JSON.stringify(raw)}`,
  );
}

/**
 * `raw?.trim()` through a DTO: undefined stays undefined, anything else is the
 * trimmed string (a whitespace-only value trims to `""`, exactly like the
 * handwritten `?.trim()` it replaces).
 */
class TrimmedStringEnvDto extends Validator {
  @Trim()
  @IsString()
  value?: string;
}

function trimmedEnv(raw: string | undefined): string | undefined {
  const result = TrimmedStringEnvDto.validate({ value: raw });
  return result.ok ? result.value.value : undefined;
}

/**
 * CSV env list (ingress SPKI pins). A CSV split is a documented
 * domain exception (same class as the CORS origin list): it is not a
 * field-shape validation. Entries are trimmed; blanks dropped.
 */
function csvEnv(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

/**
 * Accepted ingress SPKI pins: the plural env var takes a comma-separated
 * list; the singular var is a backwards-compatible single-pin alias used only
 * when the plural is unset. Format validation (sha256/ prefix) happens at
 * startup in app.ts, which fails loudly on malformed pins.
 */
function spkiPinsEnv(plural: string | undefined, singular: string | undefined): string[] {
  if (plural !== undefined && plural.trim() !== "") return csvEnv(plural);
  const single = trimmedEnv(singular);
  // A whitespace-only value trims to "" — that must read as ABSENT (no pins),
  // never as a one-entry list holding an empty string ([""], which app.ts
  // would then reject as a malformed pin at startup with a confusing message).
  return single === undefined || single === "" ? [] : [single];
}

// --- documented domain exceptions (AGENTS.md): not DTO shapes ----------------
// boolEnv is a truthy-set parser, renamedEnv is a deprecation fallback chain,
// resolvePassword is credential resolution with side conditions, and the CORS
// list is a CSV split — none of them is a field-shape validation.

function boolEnv(raw: string | undefined): boolean {
  if (!raw) return false;
  const lower = raw.toLowerCase();
  return raw === "1" || lower === "true" || lower === "yes";
}

/** One MUZZLE_TRUST_PROXY CSV entry: a bare IP or a CIDR prefix. */
class TrustProxyEntryDto extends Validator {
  @Custom((value: never) =>
    isValidIpOrCidr(value as string) ? true : "expected an IP or CIDR prefix (e.g. 10.0.0.0/8)",
  )
  @Trim()
  @IsString()
  value?: string;
}

/**
 * Reads MUZZLE_TRUST_PROXY. Documented domain exception (AGENTS.md): the
 * keyword set ("off"/"true"/"*") is a truthy-set parser like boolEnv, and the
 * CSV split is the same class as the CORS origin list — neither is a
 * field-shape validation. Each entry itself goes through the DTO above; a
 * malformed entry FAILS STARTUP (fail-closed, loud) instead of silently
 * trusting nothing or everything.
 */
function trustProxyEnv(raw: string | undefined): string[] {
  const trimmed = raw?.trim() ?? "";
  if (trimmed === "") return [];
  if (trimmed === "*" || boolEnv(trimmed)) return ["0.0.0.0/0", "::/0"];
  if (/^(off|false|0|no)$/i.test(trimmed)) return [];
  const entries = trimmed
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
  for (const entry of entries) {
    const result = TrustProxyEntryDto.validate({ value: entry });
    if (!result.ok) {
      throw new Error(
        `[config] MUZZLE_TRUST_PROXY: ${JSON.stringify(entry)} is not an IP or CIDR prefix; ` +
          "refusing to start (fix the entry or set MUZZLE_TRUST_PROXY=off).",
      );
    }
  }
  return entries;
}

/** A "0"/"1" flag env value (DTO-parsed); blank/absent/junk reads as unset. */
class FlagEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsString()
  @IsOptional()
  value?: string;
}

/** DTO-parsed "0"/"1" flag (used for the insecure-knob harness allowance). */
function flagEnv(raw: string | undefined): boolean {
  const result = FlagEnvDto.validate({ value: raw });
  return result.ok && result.value.value === "1";
}

/**
 * Strict boolean env DTO (0.10.11): only the explicit keywords parse — blank
 * reads as absent, anything else is junk the caller warns about and fails
 * closed on. Unlike the boolEnv truthy-set exception, a security opt-in must
 * not let a typo or a stray value read as enabled. Decorator order is TC39
 * bottom-up, mirroring algEnvDto.
 */
class StrictBooleanEnvDto extends Validator {
  @IsIn(["1", "true", "yes", "0", "false", "no"], "expected a boolean (1/0, true/false, yes/no)")
  @Transform((value: never) =>
    typeof value === "string" ? (value as string).toLowerCase() : value,
  )
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  @IsOptional()
  value?: string;
}

const STRICT_BOOLEAN_TRUTHY = new Set(["1", "true", "yes"]);

/**
 * Strict boolean env read (0.10.11): the explicit truthy keywords enable,
 * everything else — absent, blank, an explicit falsy keyword, junk — reads as
 * false. Junk warns loudly, naming the variable and the raw value. Fail-closed
 * by construction: a misconfigured security opt-in can never silently enable.
 */
function strictBooleanEnv(raw: string | undefined, key: string): boolean {
  const result = StrictBooleanEnvDto.validate<{ value?: string }>({ value: raw });
  if (result.ok) {
    const value = result.value.value;
    return value !== undefined && STRICT_BOOLEAN_TRUTHY.has(value);
  }
  if (raw !== undefined && raw.trim() !== "") {
    console.warn(
      `[config] ${key}: ${JSON.stringify(raw)} is not a boolean; failing closed (false).`,
    );
  }
  return false;
}

/** Whether the given env reads as production (`NODE_ENV=production`). */
export function isProductionEnv(env: Record<string, string | undefined>): boolean {
  return (env.NODE_ENV ?? "development") === "production";
}

// --- 0.10.9 T25: uid-0 startup gate -------------------------------------------
//
// The Hub's whole data-permission posture (0700 directories, 0600 files — see
// core/db.ts) is owner-only, so it protects nothing while the process runs as
// root: uid 0 reads through every mode bit. The container image therefore
// drops to the non-root `bun` user in its entrypoint (server/docker-
// entrypoint.sh), and the gate below refuses a production Hub that still
// runs as uid 0 — before any listener binds. Dev/test modes never refuse (a
// root-run test container keeps working); they get the loud warning instead.
// The policy matrix mirrors @muzzle/protocol/insecure-knobs:
//
// | runtime mode                           | uid 0, no opt-out | uid 0 + MUZZLE_ALLOW_ROOT=1 |
// |----------------------------------------|-------------------|-----------------------------|
// | local dev (NODE_ENV unset/development) | warned             | warned                      |
// | unit tests (NODE_ENV=test)             | warned             | warned                      |
// | production (NODE_ENV=production)       | REFUSED at startup  | warned (explicit opt-out)  |

export interface RootRuntimeGateInput {
  /**
   * Effective uid of the Hub process; null on platforms without
   * `process.getuid` (Windows) — the gate cannot fire there.
   */
  uid: number | null;
  /** Whether the runtime is production (NODE_ENV=production). */
  production: boolean;
  /** Whether the explicit MUZZLE_ALLOW_ROOT opt-out is set. */
  allowRoot: boolean;
}

/**
 * The startup-blocking refusal when the Hub runs as root in production
 * without the explicit opt-out, else null. Fail-closed: only the explicit
 * MUZZLE_ALLOW_ROOT=1 opt-out lifts the production refusal, and it is meant
 * for a disposable dev container only — never a production deployment.
 */
export function rootRuntimeRefusal(input: RootRuntimeGateInput): string | null {
  if (input.uid !== 0 || !input.production || input.allowRoot) return null;
  return (
    "[muzzle-server] refusing to start as root (uid 0) with NODE_ENV=production: " +
    "root reads through every 0600/0700 permission the data layer enforces, so the " +
    "database, artifacts and key material are exposed to any local user. Run the Hub " +
    "as a non-root user (the Docker image drops to the `bun` user in its entrypoint; " +
    "see docs/ops/docker-deployment.md). For a disposable dev container only, set " +
    "MUZZLE_ALLOW_ROOT=1 to opt out."
  );
}

/**
 * The loud warning for a uid-0 run outside the refusal case (dev/test modes,
 * or production with the explicit MUZZLE_ALLOW_ROOT opt-out), else null.
 */
export function rootRuntimeWarning(input: RootRuntimeGateInput): string | null {
  if (input.uid !== 0) return null;
  // The refusal message already covers the production-without-opt-out case.
  if (input.production && !input.allowRoot) return null;
  return (
    "[muzzle-server] WARNING: the Hub is running as root (uid 0). Root reads through " +
    "every 0600/0700 permission the data layer enforces, so the database, artifacts " +
    "and key material are exposed to any local user. Run as a non-root user (the " +
    "Docker image drops to the `bun` user in its entrypoint; see " +
    "docs/ops/docker-deployment.md)."
  );
}

/**
 * Reads the current env name, falling back to the pre-exclave one for a
 * deprecation window. The fallback warns instead of failing so an upgraded
 * deployment keeps its port/host, but operators are told to rename the variable.
 */
function renamedEnv(
  env: Record<string, string | undefined>,
  current: string,
  legacy: string,
): string | undefined {
  const currentValue = env[current];
  if (currentValue !== undefined && currentValue.trim() !== "") return currentValue;
  const legacyValue = env[legacy];
  if (legacyValue === undefined || legacyValue.trim() === "") return undefined;
  console.warn(`[config] ${legacy} is deprecated; use ${current} instead.`);
  return legacyValue;
}

function generatePassword(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  return Buffer.from(bytes).toString("base64url");
}

function resolvePassword(
  env: Record<string, string | undefined>,
  overrides: ConfigOverrides,
): { password: string; passwordSource: PasswordSource } {
  if (overrides.password !== undefined) {
    return {
      password: overrides.password,
      passwordSource: overrides.passwordSource ?? "env",
    };
  }

  const configured = env.MUZZLE_WEB_PASSWORD?.trim() || env.MUZZLE_SERVER_PASSWORD?.trim();
  if (configured) return { password: configured, passwordSource: "env" };

  // The well-known demo password is an EXPLICIT opt-in only
  // (MUZZLE_ALLOW_DEMO_PASSWORD, non-production): a silent known credential
  // on a developer laptop or shared network is an open admin console. Without
  // the opt-in a random password is generated and printed once on an
  // interactive terminal (see the startup banner in index.ts).
  if (!isProductionEnv(env) && boolEnv(env.MUZZLE_ALLOW_DEMO_PASSWORD)) {
    return { password: "muzzle", passwordSource: "demo" };
  }

  return { password: generatePassword(), passwordSource: "generated" };
}

// --- 0.10.9 T23: master key (KEK) env parsing -------------------------------------
//
// Key material fails startup fast on any misconfiguration (unlike the
// warn-and-fallback knobs above): a key that silently did not take effect
// would leave secrets unencrypted while the operator believes otherwise.
// The raw key text is NEVER echoed into warnings or error messages.

/** The failure message for a malformed master key (contains no key material). */
const MASTER_KEY_MESSAGE = "expected a 32-byte key as 64 hex characters or base64/base64url";

/**
 * Master-key env DTO: blank reads as absent, otherwise trim, decode the text
 * format (hex / base64 / base64url — the codec is decodeMasterKeyText, a
 * documented byte-format exception) and assert the decoded key is exactly 32
 * bytes. Decorator order is TC39 bottom-up: IsString → Trim →
 * IsBlankAsAbsent → Transform (text → bytes) → Custom (length check).
 */
class MasterKeyEnvDto extends Validator {
  @Custom((value) => {
    const key = value as unknown;
    return key instanceof Uint8Array && key.byteLength === 32 ? true : MASTER_KEY_MESSAGE;
  })
  @Transform((value) =>
    typeof (value as unknown) === "string"
      ? decodeMasterKeyText(value as string)
      : (value as unknown),
  )
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: Uint8Array;
}

/**
 * Validates one master-key text through the DTO. Fail-closed: an invalid key
 * throws (naming the variable, never the key material) instead of reading as
 * "no key configured".
 */
function validateMasterKey(envName: string, raw: string): Uint8Array {
  const result = MasterKeyEnvDto.validate<{ value?: Uint8Array }>({ value: raw });
  const key = result.ok ? result.value.value : undefined;
  if (key instanceof Uint8Array) return key;
  const issue = result.ok ? MASTER_KEY_MESSAGE : (result.issues[0]?.message ?? MASTER_KEY_MESSAGE);
  throw new Error(`[config] ${envName}: ${issue}; refusing to start.`);
}

/**
 * Reads a master key from a keyfile (MUZZLE_MASTER_KEY_FILE and friends). The
 * file must exist, must not be group/world-accessible (0600, like the database
 * itself — a readable keyfile defeats the encryption), and must hold the key
 * as text in one of the accepted formats (surrounding whitespace is trimmed,
 * so a trailing newline is fine).
 */
function readMasterKeyFile(envName: string, path: string): Uint8Array {
  if (!existsSync(path)) {
    throw new Error(`[config] ${envName}: key file ${path} does not exist; refusing to start.`);
  }
  const mode = statSync(path).mode & 0o777;
  if ((mode & 0o077) !== 0) {
    throw new Error(
      `[config] ${envName}: key file ${path} is group/world-accessible (mode 0${mode.toString(8)}); ` +
        `it holds the master key and must be 0600. Run: chmod 600 ${path} — then restart.`,
    );
  }
  return validateMasterKey(envName, readFileSync(path, "utf8"));
}

/**
 * Resolves one key slot (current or previous) from its env var / keyfile pair.
 * Both set at once is an ambiguous misconfiguration and fails startup.
 */
function masterKeySlotEnv(
  env: Record<string, string | undefined>,
  envName: string,
  fileEnvName: string,
): Uint8Array | undefined {
  const rawValue = trimmedEnv(env[envName]);
  const rawFile = trimmedEnv(env[fileEnvName]);
  if (rawValue && rawFile) {
    throw new Error(
      `[config] ${envName} and ${fileEnvName} are both set; configure exactly one ` +
        `master key source; refusing to start.`,
    );
  }
  if (rawValue) return validateMasterKey(envName, rawValue);
  if (rawFile) return readMasterKeyFile(fileEnvName, rawFile);
  return undefined;
}

/**
 * The KEK ring for envelope encryption at rest (0.10.9 T23). A previous key
 * without a current key is meaningless (nothing would encrypt under it) and
 * fails startup; with both set, the startup migration re-encrypts rows that
 * only the previous key opens (the rotation procedure — see
 * docs/design/secret-encryption-at-rest.md).
 */
function masterKeyRingEnv(env: Record<string, string | undefined>): SecretKeyRing | null {
  const current = masterKeySlotEnv(env, "MUZZLE_MASTER_KEY", "MUZZLE_MASTER_KEY_FILE");
  const previous = masterKeySlotEnv(
    env,
    "MUZZLE_MASTER_KEY_PREVIOUS",
    "MUZZLE_MASTER_KEY_PREVIOUS_FILE",
  );
  if (previous !== undefined && current === undefined) {
    throw new Error(
      "[config] MUZZLE_MASTER_KEY_PREVIOUS is set but no current master key " +
        "(MUZZLE_MASTER_KEY / MUZZLE_MASTER_KEY_FILE) is configured; refusing to start.",
    );
  }
  if (current === undefined) return null;
  return previous === undefined ? { current } : { current, previous };
}

export function loadConfig(
  overrides: ConfigOverrides = {},
  env: Record<string, string | undefined> = process.env,
): ServerConfig {
  const exclaveCertAlg =
    overrides.exclaveCertAlg ??
    certAlgEnv("MUZZLE_EXCLAVE_CERT_ALG", env.MUZZLE_EXCLAVE_CERT_ALG, DEFAULT_CERT_ALG);
  const { password, passwordSource } = resolvePassword(env, overrides);
  const isProd = isProductionEnv(env);
  // Resolved insecure-knob values, hoisted so the production gate below can
  // see them — the gate runs on the RESOLVED value (override or env).
  const browserAllowInsecureNavigator =
    overrides.browserAllowInsecureNavigator ?? boolEnv(env.MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR);
  const browserIgnoreHTTPSErrors =
    overrides.browserIgnoreHTTPSErrors ?? boolEnv(env.MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS);
  // Production gate for the test-only/insecure browser knobs (shared policy:
  // @muzzle/protocol/insecure-knobs). NODE_ENV=production + an enabled knob
  // + no explicit dev/test harness allowance fails Hub startup loudly,
  // before any listener binds. Dev/test modes never refuse.
  const insecureKnobAllowance = flagEnv(env[INSECURE_KNOB_ALLOWANCE_ENV]);
  const knobRefusals = [
    insecureKnobRefusal({
      knob: "MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR",
      enabled: browserAllowInsecureNavigator,
      production: isProd,
      allowance: insecureKnobAllowance,
    }),
    insecureKnobRefusal({
      knob: "MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS",
      enabled: browserIgnoreHTTPSErrors,
      production: isProd,
      allowance: insecureKnobAllowance,
    }),
  ].filter((refusal): refusal is string => refusal !== null);
  if (knobRefusals.length > 0) {
    throw new Error(knobRefusals.join("; "));
  }
  const corsRaw =
    env.MUZZLE_CORS_ORIGIN ?? (isProd ? "" : "http://localhost:3000,http://localhost:5173");
  const heartbeatIntervalMs =
    overrides.heartbeatIntervalMs ??
    positiveInt(env.MUZZLE_SESSION_HEARTBEAT_MS, 30_000, "MUZZLE_SESSION_HEARTBEAT_MS");
  // A session timeout at or below one heartbeat would reap a live peer
  // between pings (and the tunnel kernel rejects deadWindowMs <= heartbeatMs),
  // so the env value is floored at heartbeat + 1 ms — the same rule the stale
  // window below applies. An explicit override still wins verbatim, like every
  // other override.
  const sessionTimeoutMs =
    overrides.sessionTimeoutMs ??
    Math.max(
      positiveInt(env.MUZZLE_SESSION_TIMEOUT_MS, 90_000, "MUZZLE_SESSION_TIMEOUT_MS"),
      heartbeatIntervalMs + 1,
    );
  // A stale window shorter than one heartbeat would let a live peer be displaced
  // between pings, so the floor is heartbeat + 1 ms.
  const sessionStaleMs =
    overrides.sessionStaleMs ??
    Math.max(
      positiveInt(env.MUZZLE_SESSION_STALE_MS, heartbeatIntervalMs * 2, "MUZZLE_SESSION_STALE_MS"),
      heartbeatIntervalMs + 1,
    );
  // F28: compute the global browser session cap once so the derived navigator
  // memory budget (navigatorMemoryBytes) always agrees with it.
  const browserMaxSessions =
    overrides.browserMaxSessions ??
    positiveInt(
      env.MUZZLE_BROWSER_MAX_SESSIONS,
      DEFAULT_BROWSER_MAX_SESSIONS,
      "MUZZLE_BROWSER_MAX_SESSIONS",
    );

  // 0.10.11: the explicit HTTP-enrollment opt-in, hoisted so the security
  // warning below can see the RESOLVED value (override or env) — the same
  // pattern the insecure-knob production gate uses.
  const enrollAllowHttp =
    overrides.enrollAllowHttp ??
    strictBooleanEnv(env.MUZZLE_ENROLL_ALLOW_HTTP, "MUZZLE_ENROLL_ALLOW_HTTP");
  if (enrollAllowHttp) {
    console.warn(
      "[muzzle-server] WARNING: MUZZLE_ENROLL_ALLOW_HTTP is enabled — built exclave " +
        "artifacts embed MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1 and may enroll over plain HTTP. " +
        "Only safe inside an already-encrypted private network (Tailscale/WireGuard); " +
        "never expose plaintext HTTP to the internet. HTTPS remains the preferred default.",
    );
  }

  return {
    port: overrides.port ?? portEnv(env.API_PORT, DEFAULT_API_PORT, "API_PORT"),
    host: overrides.host ?? (trimmedEnv(env.MUZZLE_HTTP_HOST) || "127.0.0.1"),
    trustProxy: overrides.trustProxy ?? trustProxyEnv(env.MUZZLE_TRUST_PROXY),
    username: overrides.username ?? (trimmedEnv(env.MUZZLE_WEB_USERNAME) || "operator"),
    password,
    passwordSource,
    dbPath: overrides.dbPath ?? (trimmedEnv(env.MUZZLE_DB_PATH) || "./data/muzzle.db"),
    artifactDir:
      overrides.artifactDir ?? (trimmedEnv(env.MUZZLE_ARTIFACT_DIR) || "./data/artifacts"),
    buildScript:
      overrides.buildScript ?? (trimmedEnv(env.MUZZLE_BUILD_SCRIPT) || DEFAULT_BUILD_SCRIPT),
    execdGithubRepo:
      overrides.execdGithubRepo ??
      githubRepoEnv(
        "MUZZLE_EXECD_GITHUB_REPO",
        env.MUZZLE_EXECD_GITHUB_REPO,
        DEFAULT_EXECD_GITHUB_REPO,
      ),
    execdGithubApiBase:
      overrides.execdGithubApiBase ??
      githubApiBaseEnv(
        "MUZZLE_EXECD_GITHUB_API_BASE",
        env.MUZZLE_EXECD_GITHUB_API_BASE,
        DEFAULT_EXECD_GITHUB_API_BASE,
      ),
    // Truthy-set parser (boolEnv) — the documented domain exception above
    // covers it; default OFF, so unsigned releases fail closed.
    execdAllowUnsignedReleases:
      overrides.execdAllowUnsignedReleases ?? boolEnv(env.MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES),
    buildMock: overrides.buildMock ?? boolEnv(env.MUZZLE_BUILD_MOCK),
    staticDir: overrides.staticDir ?? (trimmedEnv(env.MUZZLE_STATIC_DIR) || "web/dist"),
    corsOrigins:
      overrides.corsOrigins ??
      corsRaw
        .split(",")
        .map((origin) => origin.trim())
        .filter(Boolean),
    heartbeatIntervalMs,
    sessionTimeoutMs,
    sessionStaleMs,
    opsLimit: overrides.opsLimit ?? positiveInt(env.MUZZLE_OPS_LIMIT, 20, "MUZZLE_OPS_LIMIT"),
    opsWindowMs:
      overrides.opsWindowMs ??
      positiveInt(env.MUZZLE_OPS_WINDOW_MS, 10_000, "MUZZLE_OPS_WINDOW_MS"),
    opsFrameBytes:
      // T20 lower bound: never below the ErrorMessage wire cap, so a
      // structured error answer always fits the operator's frame budget.
      Math.max(
        overrides.opsFrameBytes ??
          positiveInt(env.MUZZLE_OPS_FRAME_BYTES, OP_RESULT_MAX_BYTES, "MUZZLE_OPS_FRAME_BYTES"),
        ERROR_MESSAGE_MAX_BYTES,
      ),
    opsMaxConcurrent:
      overrides.opsMaxConcurrent ??
      positiveInt(
        env.MUZZLE_OPS_MAX_CONCURRENT,
        DEFAULT_OPS_MAX_CONCURRENT,
        "MUZZLE_OPS_MAX_CONCURRENT",
      ),
    exclaveTcpPort:
      overrides.exclaveTcpPort ??
      ephemeralPortEnv(
        renamedEnv(env, "MUZZLE_EXCLAVE_TCP_PORT", "MUZZLE_ENCLAVE_TCP_PORT"),
        DEFAULT_EXCLAVE_TCP_PORT,
        // Name the variable that actually carried the value, so the
        // invalid-value warning points at the right knob (renamedEnv already
        // warned about the deprecated name when the legacy one was used).
        env.MUZZLE_EXCLAVE_TCP_PORT?.trim() ? "MUZZLE_EXCLAVE_TCP_PORT" : "MUZZLE_ENCLAVE_TCP_PORT",
      ),
    exclaveTcpHost:
      overrides.exclaveTcpHost ??
      (trimmedEnv(renamedEnv(env, "MUZZLE_EXCLAVE_TCP_HOST", "MUZZLE_ENCLAVE_TCP_HOST")) ||
        "0.0.0.0"),
    exclaveMaxConnections:
      overrides.exclaveMaxConnections ??
      positiveInt(env.MUZZLE_EXCLAVE_MAX_CONNECTIONS, 256, "MUZZLE_EXCLAVE_MAX_CONNECTIONS"),
    exclaveMaxPerIp:
      overrides.exclaveMaxPerIp ??
      positiveInt(env.MUZZLE_EXCLAVE_MAX_PER_IP, 128, "MUZZLE_EXCLAVE_MAX_PER_IP"),
    rotationWindowMs:
      overrides.rotationWindowMs ??
      positiveInt(env.MUZZLE_ROTATION_WINDOW_MS, 86_400_000, "MUZZLE_ROTATION_WINDOW_MS"),
    updateCertGraceMs:
      overrides.updateCertGraceMs ??
      positiveInt(env.MUZZLE_UPDATE_CERT_GRACE_MS, 7 * 86_400_000, "MUZZLE_UPDATE_CERT_GRACE_MS"),
    tlsCertPath: overrides.tlsCertPath ?? trimmedEnv(env.MUZZLE_TLS_CERT_PATH),
    tlsKeyPath: overrides.tlsKeyPath ?? trimmedEnv(env.MUZZLE_TLS_KEY_PATH),
    tlsCertAlg:
      overrides.tlsCertAlg ??
      certAlgEnv("MUZZLE_TLS_CERT_ALG", env.MUZZLE_TLS_CERT_ALG, DEFAULT_CERT_ALG),
    tlsCertDays:
      overrides.tlsCertDays ??
      positiveInt(env.MUZZLE_TLS_CERT_DAYS, DEFAULT_CERT_DAYS, "MUZZLE_TLS_CERT_DAYS"),
    exclaveCertAlg,
    exclaveLegacyEmbed: overrides.exclaveLegacyEmbed ?? boolEnv(env.MUZZLE_EXCLAVE_LEGACY_EMBED),
    enrollAllowHttp,
    seedFilePath: overrides.seedFilePath ?? env.VAULT_SEED_FILE_PATH,
    seedDemo: overrides.seedDemo ?? boolEnv(env.MUZZLE_SEED_DEMO),
    sourceSyncMs:
      overrides.sourceSyncMs ??
      positiveInt(env.MUZZLE_SOURCE_SYNC_MS, 60_000, "MUZZLE_SOURCE_SYNC_MS"),
    sourceMaxConcurrent:
      overrides.sourceMaxConcurrent ??
      positiveInt(env.MUZZLE_SOURCE_MAX_CONCURRENT, 4, "MUZZLE_SOURCE_MAX_CONCURRENT"),
    sourceTimeoutMs:
      overrides.sourceTimeoutMs ??
      positiveInt(env.MUZZLE_SOURCE_TIMEOUT_MS, 15_000, "MUZZLE_SOURCE_TIMEOUT_MS"),
    sourceOutputCapBytes:
      overrides.sourceOutputCapBytes ??
      positiveInt(env.MUZZLE_SOURCE_OUTPUT_CAP, 4_194_304, "MUZZLE_SOURCE_OUTPUT_CAP"),
    // `|| undefined`: a whitespace-only env value trims to `""`, which must
    // read as "not set" (the Boolean() pairing checks treat `""` as set).
    sudoSigningKeyPath:
      overrides.sudoSigningKeyPath ?? (trimmedEnv(env.MUZZLE_SUDO_SIGNING_KEY_PATH) || undefined),
    sudoSigningPubPath:
      overrides.sudoSigningPubPath ?? (trimmedEnv(env.MUZZLE_SUDO_SIGNING_PUB_PATH) || undefined),
    sudoSigningKeyNextPath:
      overrides.sudoSigningKeyNextPath ??
      (trimmedEnv(env.MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH) || undefined),
    sudoSigningPubNextPath:
      overrides.sudoSigningPubNextPath ??
      (trimmedEnv(env.MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH) || undefined),
    sudoSigningAlg: overrides.sudoSigningAlg ?? sudoAlgEnv(env.MUZZLE_SUDO_SIGNING_ALG),
    sudoGrantTtlSec:
      overrides.sudoGrantTtlSec ??
      clampedInt(
        env.MUZZLE_SUDO_GRANT_TTL_SEC,
        SUDO_REQUEST_LIMITS.maxGrantTtlSec,
        GRANT_TTL_ENV,
        "MUZZLE_SUDO_GRANT_TTL_SEC",
      ),
    sudoDefaultTimeoutMs:
      overrides.sudoDefaultTimeoutMs ??
      clampedInt(
        env.MUZZLE_SUDO_DEFAULT_TIMEOUT_MS,
        60_000,
        DEFAULT_TIMEOUT_ENV,
        "MUZZLE_SUDO_DEFAULT_TIMEOUT_MS",
      ),
    // POC navigator. A configured MUZZLE_NAVIGATOR_URL is itself the enable
    // signal (no separate master switch); absent URL ⇒ browser disabled,
    // fail-closed. A present URL with missing mandatory pieces fails Hub
    // startup loudly in app.ts.
    navigatorUrl: overrides.navigatorUrl ?? trimmedEnv(env.MUZZLE_NAVIGATOR_URL),
    navigatorToken: overrides.navigatorToken ?? trimmedEnv(env.MUZZLE_NAVIGATOR_TOKEN),
    navigatorCaCert: overrides.navigatorCaCert ?? trimmedEnv(env.MUZZLE_NAVIGATOR_CA_CERT),
    browserAllowInsecureNavigator,
    browserEgressIngressHost:
      overrides.browserEgressIngressHost ?? trimmedEnv(env.MUZZLE_BROWSER_EGRESS_INGRESS_HOST),
    browserEgressIngressPort:
      overrides.browserEgressIngressPort ??
      portEnv(
        env.MUZZLE_BROWSER_EGRESS_INGRESS_PORT,
        DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT,
        "MUZZLE_BROWSER_EGRESS_INGRESS_PORT",
      ),
    browserEgressIngressSpkiPins:
      overrides.browserEgressIngressSpkiPins ??
      // Accepted-pin list for zero-downtime ingress cert rotation. The
      // plural var takes a comma-separated list; the singular var is kept as
      // a backwards-compatible single-pin alias when the plural is unset.
      spkiPinsEnv(
        env.MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS,
        env.MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN,
      ),
    browserGrantTtlMs:
      overrides.browserGrantTtlMs ??
      positiveInt(env.MUZZLE_BROWSER_GRANT_TTL_MS, 3_600_000, "MUZZLE_BROWSER_GRANT_TTL_MS"),
    browserOpenReadyTimeoutMs: clampBrowserOpenReadyTimeout(
      overrides.browserOpenReadyTimeoutMs ??
        // Must stay above the navigator launch timeout (120 s) + setup and
        // below the F05 cap — see the field doc. 150 s default.
        positiveInt(
          env.MUZZLE_BROWSER_OPEN_READY_TIMEOUT_MS,
          150_000,
          "MUZZLE_BROWSER_OPEN_READY_TIMEOUT_MS",
        ),
    ),
    browserSessionIdleMs:
      overrides.browserSessionIdleMs ??
      positiveInt(env.MUZZLE_BROWSER_SESSION_IDLE_MS, 600_000, "MUZZLE_BROWSER_SESSION_IDLE_MS"),
    browserHealthMs:
      overrides.browserHealthMs ??
      positiveInt(env.MUZZLE_BROWSER_HEALTH_MS, 15_000, "MUZZLE_BROWSER_HEALTH_MS"),
    browserMaxSessions,
    navigatorMemoryBytes: navigatorMemoryBytes(browserMaxSessions),
    browserMaxSessionsPerExclave:
      overrides.browserMaxSessionsPerExclave ??
      positiveInt(
        env.MUZZLE_BROWSER_MAX_SESSIONS_PER_EXCLAVE,
        2,
        "MUZZLE_BROWSER_MAX_SESSIONS_PER_EXCLAVE",
      ),
    browserIgnoreHTTPSErrors,
    browserAutoScreenshot:
      overrides.browserAutoScreenshot ??
      browserAutoScreenshotEnv(env.MUZZLE_BROWSER_AUTO_SCREENSHOT),
    browserMaxRecordingSessions:
      overrides.browserMaxRecordingSessions ??
      nonNegativeInt(
        env.MUZZLE_BROWSER_MAX_RECORDING_SESSIONS,
        1,
        "MUZZLE_BROWSER_MAX_RECORDING_SESSIONS",
      ),
    browserMaxProfilesPerExclave:
      overrides.browserMaxProfilesPerExclave ??
      positiveInt(
        env.MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE,
        10,
        "MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE",
      ),
    browserProfileTtlMs:
      overrides.browserProfileTtlMs ??
      // Env is in DAYS (operator-facing); the config carries milliseconds.
      positiveInt(env.MUZZLE_BROWSER_PROFILE_TTL_DAYS, 30, "MUZZLE_BROWSER_PROFILE_TTL_DAYS") *
        86_400_000,
    // 0.10.9 T23: an explicit override wins verbatim, like every other knob.
    secretKeyRing:
      overrides.secretKeyRing !== undefined ? overrides.secretKeyRing : masterKeyRingEnv(env),
    // 0.10.9 T25: the uid-0 opt-out. "0"/"1" flag DTO (flagEnv); absent, blank
    // or junk reads as unset — the gate fails closed, never open.
    allowRoot: overrides.allowRoot ?? flagEnv(env.MUZZLE_ALLOW_ROOT),
  };
}
