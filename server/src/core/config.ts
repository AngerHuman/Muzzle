import { existsSync, readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import * as browserDto from "@muzzle/protocol/browser-dto";
import * as protocolEnv from "@muzzle/protocol/env";
import { INSECURE_KNOB_ALLOWANCE_ENV, insecureKnobRefusal } from "@muzzle/protocol/insecure-knobs";
import { opHubDeadlineMs } from "@muzzle/protocol/op-deadlines";
import { SUDO_GRANT_ALGS, SUDO_REQUEST_LIMITS, type SudoGrantAlg } from "@muzzle/protocol/sudo";
import * as vocabulary from "@muzzle/protocol/vocabulary";
import type { SelfSignedCertAlgorithm } from "@muzzle/protocol/x509";
import * as V from "@muzzle/validator";
import { ERROR_MESSAGE_MAX_BYTES as ERROR_MAX, OP_RESULT_MAX_BYTES as OP_MAX } from "@muzzle/wire";
import { isValidIpOrCidr } from "./http/edge";
import { decodeMasterKeyText, type SecretKeyRing } from "./secret-crypto";
import { DEFAULT_CERT_ALG, DEFAULT_CERT_DAYS } from "./tls";

type Env = Record<string, string | undefined>;
type Dto<T> = V.ValidatorClass<{ value?: T }>;
type Warn = (raw: unknown) => string;
type PasswordSource = "env" | "demo" | "generated";
type ResolvedPassword = { password: string; passwordSource: PasswordSource };

export interface ServerConfig {
  port: number;
  host: string;
  trustProxy: string[];
  username: string;
  password: string;
  passwordSource: PasswordSource;
  dbPath: string;
  artifactDir: string;
  buildScript: string;
  execdGithubRepo: string;
  execdGithubApiBase: string;
  execdAllowUnsignedReleases: boolean;
  buildMock: boolean;
  staticDir: string;
  corsOrigins: string[];
  heartbeatIntervalMs: number;
  sessionTimeoutMs: number;
  sessionStaleMs: number;
  opsLimit: number;
  opsWindowMs: number;
  opsFrameBytes: number;
  opsMaxConcurrent: number;
  exclaveTcpPort: number;
  exclaveTcpHost: string;
  exclaveMaxConnections: number;
  exclaveMaxPerIp: number;
  rotationWindowMs: number;
  updateCertGraceMs: number;
  tlsCertPath?: string;
  tlsKeyPath?: string;
  tlsCertAlg: SelfSignedCertAlgorithm;
  tlsCertDays: number;
  exclaveCertAlg: SelfSignedCertAlgorithm;
  exclaveLegacyEmbed: boolean;
  enrollAllowHttp: boolean;
  seedFilePath?: string;
  seedDemo: boolean;
  sourceSyncMs: number;
  sourceMaxConcurrent: number;
  sourceTimeoutMs: number;
  sourceOutputCapBytes: number;
  sudoSigningKeyPath?: string;
  sudoSigningPubPath?: string;
  sudoSigningKeyNextPath?: string;
  sudoSigningPubNextPath?: string;
  sudoSigningAlg: SudoGrantAlg;
  sudoGrantTtlSec: number;
  sudoDefaultTimeoutMs: number;
  navigatorUrl?: string;
  navigatorToken?: string;
  navigatorCaCert?: string;
  browserAllowInsecureNavigator: boolean;
  browserEgressIngressHost?: string;
  browserEgressIngressPort: number;
  browserEgressIngressSpkiPins: string[];
  browserGrantTtlMs: number;
  browserOpenReadyTimeoutMs: number;
  browserSessionIdleMs: number;
  browserHealthMs: number;
  browserMaxSessions: number;
  navigatorMemoryBytes: number;
  browserMaxSessionsPerExclave: number;
  browserIgnoreHTTPSErrors: boolean;
  browserAutoScreenshot: browserDto.BrowserAutoScreenshotMode;
  browserMaxRecordingSessions: number;
  browserMaxProfilesPerExclave: number;
  browserProfileTtlMs: number;
  secretKeyRing: SecretKeyRing | null;
  allowRoot: boolean;
}

export type ConfigOverrides = Partial<ServerConfig>;

const BUILD_SCRIPT_URL = new URL("../../../clients/basic/build.sh", import.meta.url);
const DEFAULT_BUILD_SCRIPT = fileURLToPath(BUILD_SCRIPT_URL);
const EXECD_REPO = "AngerHuman/Muzzle";
const EXECD_API_BASE = "https://api.github.com";
const GITHUB_REPO_RE =
  /^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?\/[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$/;
const GITHUB_API_BASE_RE = /^https?:\/\/[A-Za-z0-9.-]+(?::\d+)?(?:\/[A-Za-z0-9._~/-]+)?$/;
const CERT_ALGORITHMS: readonly SelfSignedCertAlgorithm[] = ["ed25519", "ml-dsa-65"];
const MASTER_KEY_MESSAGE = "expected a 32-byte key as 64 hex characters or base64/base64url";
const TRUST_PROXY_ENTRY_MESSAGE = "expected an IP or CIDR prefix (e.g. 10.0.0.0/8)";
const ENROLL_HTTP_WARNING =
  "[muzzle-server] WARNING: MUZZLE_ENROLL_ALLOW_HTTP is enabled — built exclave artifacts embed MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1 and may enroll over plain HTTP. Only safe inside an already-encrypted private network (Tailscale/WireGuard); never expose plaintext HTTP to the internet. HTTPS remains the preferred default.";
const OPEN_READY_CAP_MS = opHubDeadlineMs("browser.open") - 10_000;
const { minGrantTtlSec, maxGrantTtlSec, minTimeoutMs, maxTimeoutMs } = SUDO_REQUEST_LIMITS;

/** Bounded-integer env DTO: blank reads as absent; junk and out-of-range are invalid. */
function intEnvDto(min: number, max = Number.MAX_SAFE_INTEGER): Dto<number> {
  return class IntEnvDto extends V.Validator {
    @V.Max(max)
    @V.Min(min)
    @V.IsInt()
    @V.CoerceNumber()
    @V.IsBlankAsAbsent()
    @V.Trim()
    @V.IsString()
    value?: number;
  };
}

/** Algorithm env DTO: absent/blank reads as absent, otherwise trim, lowercase, membership. */
function algEnvDto<T extends string>(algorithms: readonly T[]): Dto<T> {
  return class AlgEnvDto extends V.Validator {
    @V.IsIn(algorithms)
    @V.Transform((value) => (value as string).toLowerCase())
    @V.IsBlankAsAbsent()
    @V.Trim()
    @V.IsString()
    @V.IsOptional()
    value?: T;
  };
}

/** Regex-matched string env DTO (owner/repo, API base): blank reads as absent. */
function matchedEnvDto(pattern: RegExp, message: string): Dto<string> {
  return class MatchedEnvDto extends V.Validator {
    @V.Matches(pattern, message)
    @V.IsBlankAsAbsent()
    @V.Trim()
    @V.IsString()
    value?: string;
  };
}

class BrowserAutoScreenshotEnvDto extends V.Validator {
  @V.IsIn(browserDto.BROWSER_AUTO_SCREENSHOT_MODES, browserDto.BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @V.IsBlankAsAbsent()
  @V.Trim()
  @V.IsString(browserDto.BROWSER_AUTO_SCREENSHOT_MESSAGE)
  @V.IsOptional()
  value?: browserDto.BrowserAutoScreenshotMode;
}

class TrimmedStringEnvDto extends V.Validator {
  @V.Trim()
  @V.IsString()
  value?: string;
}

class TrustProxyEntryDto extends V.Validator {
  @V.Custom((value) => isValidIpOrCidr(value as string) || TRUST_PROXY_ENTRY_MESSAGE)
  @V.Trim()
  @V.IsString()
  value?: string;
}

class MasterKeyEnvDto extends V.Validator {
  @V.Custom((value) => (value as Uint8Array | null)?.byteLength === 32 || MASTER_KEY_MESSAGE)
  @V.Transform((value) => (typeof value === "string" ? decodeMasterKeyText(value) : value))
  @V.IsBlankAsAbsent()
  @V.Trim()
  @V.IsString()
  value?: Uint8Array;
}

const POS_INT_ENV = intEnvDto(1);
const NON_NEG_INT_ENV = intEnvDto(0);
const EPHEMERAL_PORT_ENV = intEnvDto(0, vocabulary.MAX_PORT);
const WIDE_INT_ENV = intEnvDto(Number.MIN_SAFE_INTEGER);
const CERT_ALG_ENV = algEnvDto(CERT_ALGORITHMS);
const SUDO_ALG_ENV = algEnvDto(SUDO_GRANT_ALGS);
const REPO_ENV = matchedEnvDto(GITHUB_REPO_RE, "expected owner/repo");
const API_BASE_ENV = matchedEnvDto(GITHUB_API_BASE_RE, "expected an https:// host[:port] API base");

/** Warning builders: the operator-facing text is part of the config contract. */
const intWarning = (key: string, raw: unknown, fallback: number) =>
  `[config] ${key}: ${JSON.stringify(raw)} is not a valid integer; falling back to ${fallback}.`;
const certAlgWarning = (name: string, raw: unknown) =>
  `[config] ${name}: unknown certificate algorithm ${JSON.stringify(raw)}; falling back to "${DEFAULT_CERT_ALG}". Valid values: ${CERT_ALGORITHMS.join(", ")}.`;
const sudoAlgWarning = (raw: unknown) =>
  `[config] MUZZLE_SUDO_SIGNING_ALG: unknown grant algorithm ${JSON.stringify(raw)}; falling back to "ed25519". Valid values: ${SUDO_GRANT_ALGS.join(", ")}.`;
const githubRepoWarning = (raw: unknown) =>
  `[config] MUZZLE_EXECD_GITHUB_REPO: ${JSON.stringify(raw)} is not an owner/repo; falling back to "${EXECD_REPO}".`;
const apiBaseWarning = (raw: unknown) =>
  `[config] MUZZLE_EXECD_GITHUB_API_BASE: ${JSON.stringify(raw)} is not an API base URL; falling back to "${EXECD_API_BASE}".`;
const boolWarning = (key: string, junk: string) =>
  `[config] ${key}: ${JSON.stringify(junk)} is not a boolean; failing closed (false).`;

/**
 * Core env read: the parsed value when present and valid, else the fallback —
 * warning only on present-but-invalid non-blank input, so a misconfigured knob
 * never looks like it took effect. Blank and absent read as absent, silently.
 */
function envOr<T>(Dto: Dto<T>, raw: string | undefined, fallback: T, warn: Warn): T {
  const result = Dto.validate<{ value?: T }>({ value: raw });
  if (result.ok) return result.value.value ?? fallback;
  if (raw !== undefined && String(raw).trim() !== "") console.warn(warn(raw));
  return fallback;
}

function envInt(Dto: Dto<number>, raw: string | undefined, fallback: number, key: string): number {
  return envOr(Dto, raw, fallback, (raw2) => intWarning(key, raw2, fallback));
}

const nonNegInt = (env: Env, name: string, fallback: number) =>
  envInt(NON_NEG_INT_ENV, env[name], fallback, name);
const portInt = (env: Env, name: string, fallback: number) =>
  envInt(protocolEnv.PortEnvDto, env[name], fallback, name);
const certAlg = (env: Env, name: string) =>
  envOr(CERT_ALG_ENV, env[name], DEFAULT_CERT_ALG, certAlgWarning.bind(null, name));
const sudoAlg = (env: Env) =>
  envOr(SUDO_ALG_ENV, env.MUZZLE_SUDO_SIGNING_ALG, "ed25519", sudoAlgWarning);
const githubRepo = (env: Env) =>
  envOr(REPO_ENV, env.MUZZLE_EXECD_GITHUB_REPO, EXECD_REPO, githubRepoWarning);
const githubApiBase = (env: Env) =>
  envOr(API_BASE_ENV, env.MUZZLE_EXECD_GITHUB_API_BASE, EXECD_API_BASE, apiBaseWarning);

function trimmed(raw: string | undefined): string | undefined {
  const result = TrimmedStringEnvDto.validate({ value: raw });
  return result.ok ? result.value.value : undefined;
}

/** Fail-closed: an invalid non-blank value throws instead of degrading silently. */
function autoScreenshotEnv(raw: string | undefined): browserDto.BrowserAutoScreenshotMode {
  const result = BrowserAutoScreenshotEnvDto.validate({ value: raw });
  if (result.ok) return result.value.value ?? "off";
  throw new Error(
    `[config] MUZZLE_BROWSER_AUTO_SCREENSHOT: ${browserDto.BROWSER_AUTO_SCREENSHOT_MESSAGE}; got ${JSON.stringify(raw)}`,
  );
}

/** Documented exception (AGENTS.md): a CSV split, not a field-shape validation. */
function csvEnv(raw: string | undefined): string[] {
  const entries = (raw ?? "").split(",");
  return entries.map((entry) => entry.trim()).filter(Boolean);
}

function spkiPinsEnv(env: Env): string[] {
  const plural = env.MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PINS;
  if (plural?.trim()) return csvEnv(plural);
  const single = trimmed(env.MUZZLE_BROWSER_EGRESS_INGRESS_SPKI_PIN);
  return single ? [single] : [];
}

/** Documented exception (AGENTS.md): truthy-set parser, not a field-shape validation. */
function boolEnv(raw: string | undefined): boolean {
  if (!raw) return false;
  const lower = raw.toLowerCase();
  return raw === "1" || lower === "true" || lower === "yes";
}

/** Documented exception (AGENTS.md): keyword set + CSV split; entries go through the DTO. */
function trustProxyEnv(raw: string | undefined): string[] {
  const value = raw?.trim() ?? "";
  if (value === "*" || boolEnv(value)) return ["0.0.0.0/0", "::/0"];
  if (/^(off|false|0|no)$/i.test(value)) return [];
  return csvEnv(value).map((entry) => {
    if (!TrustProxyEntryDto.validate({ value: entry }).ok) {
      throw new Error(
        `[config] MUZZLE_TRUST_PROXY: ${JSON.stringify(entry)} is not an IP or CIDR prefix; refusing to start (fix the entry or set MUZZLE_TRUST_PROXY=off).`,
      );
    }
    return entry;
  });
}

function strictBooleanEnv(env: Env, name: string): boolean {
  const { value, junk } = protocolEnv.parseStrictBooleanEnv(env[name]);
  if (junk !== null) console.warn(boolWarning(name, junk));
  return value;
}

export function isProductionEnv(env: Record<string, string | undefined>): boolean {
  return protocolEnv.isProductionNodeEnv(env.NODE_ENV);
}

/** Documented exception (AGENTS.md): deprecation fallback chain, not a field shape. */
function renamedEnv(env: Env, current: string, legacy: string): string | undefined {
  const value = env[current];
  if (value !== undefined && value.trim() !== "") return value;
  const legacyValue = env[legacy];
  if (legacyValue === undefined || legacyValue.trim() === "") return undefined;
  console.warn(`[config] ${legacy} is deprecated; use ${current} instead.`);
  return legacyValue;
}

const GRANT_TTL_NAME = "MUZZLE_SUDO_GRANT_TTL_SEC";
const TIMEOUT_NAME = "MUZZLE_SUDO_DEFAULT_TIMEOUT_MS";
const sudoGrantTtlEnv = (env: Env) => {
  const value = envInt(WIDE_INT_ENV, env[GRANT_TTL_NAME], maxGrantTtlSec, GRANT_TTL_NAME);
  return Math.min(Math.max(value, minGrantTtlSec), maxGrantTtlSec);
};
const sudoDefaultTimeoutEnv = (env: Env) => {
  const value = envInt(WIDE_INT_ENV, env[TIMEOUT_NAME], 60_000, TIMEOUT_NAME);
  return Math.min(Math.max(value, minTimeoutMs), maxTimeoutMs);
};

export interface RootRuntimeGateInput {
  uid: number | null;
  production: boolean;
  allowRoot: boolean;
}

export function rootRuntimeRefusal(input: RootRuntimeGateInput): string | null {
  if (input.uid !== 0 || !input.production || input.allowRoot) return null;
  return "[muzzle-server] refusing to start as root (uid 0) with NODE_ENV=production: root reads through every 0600/0700 permission the data layer enforces, so the database, artifacts and key material are exposed to any local user. Run the Hub as a non-root user (the Docker image drops to the `bun` user in its entrypoint; see docs/ops/docker-deployment.md). For a disposable dev container only, set MUZZLE_ALLOW_ROOT=1 to opt out.";
}

export function rootRuntimeWarning(input: RootRuntimeGateInput): string | null {
  if (input.uid !== 0) return null;
  if (input.production && !input.allowRoot) return null;
  return "[muzzle-server] WARNING: the Hub is running as root (uid 0). Root reads through every 0600/0700 permission the data layer enforces, so the database, artifacts and key material are exposed to any local user. Run as a non-root user (the Docker image drops to the `bun` user in its entrypoint; see docs/ops/docker-deployment.md).";
}

function generatePassword(): string {
  return Buffer.from(crypto.getRandomValues(new Uint8Array(18))).toString("base64url");
}

/** Documented exception (AGENTS.md): credential resolution with side conditions. */
function resolvePassword(env: Env, o: ConfigOverrides): ResolvedPassword {
  if (o.password !== undefined)
    return { password: o.password, passwordSource: o.passwordSource ?? "env" };
  const configured = env.MUZZLE_WEB_PASSWORD?.trim() || env.MUZZLE_SERVER_PASSWORD?.trim();
  if (configured) return { password: configured, passwordSource: "env" };
  const demo = !isProductionEnv(env) && boolEnv(env.MUZZLE_ALLOW_DEMO_PASSWORD);
  if (demo) return { password: "muzzle", passwordSource: "demo" };
  return { password: generatePassword(), passwordSource: "generated" };
}

function validateMasterKey(envName: string, raw: string): Uint8Array {
  const result = MasterKeyEnvDto.validate<{ value?: Uint8Array }>({ value: raw });
  if (result.ok && result.value.value instanceof Uint8Array) return result.value.value;
  const issue = result.ok ? MASTER_KEY_MESSAGE : (result.issues[0]?.message ?? MASTER_KEY_MESSAGE);
  throw new Error(`[config] ${envName}: ${issue}; refusing to start.`);
}

const keyFileMissing = (envName: string, path: string) =>
  `[config] ${envName}: key file ${path} does not exist; refusing to start.`;
const keyFileMode = (envName: string, path: string, mode: number) =>
  `[config] ${envName}: key file ${path} is group/world-accessible (mode 0${mode.toString(8)}); it holds the master key and must be 0600. Run: chmod 600 ${path} — then restart.`;

function readMasterKeyFile(envName: string, path: string): Uint8Array {
  if (!existsSync(path)) throw new Error(keyFileMissing(envName, path));
  const mode = statSync(path).mode & 0o777;
  if ((mode & 0o077) !== 0) throw new Error(keyFileMode(envName, path, mode));
  return validateMasterKey(envName, readFileSync(path, "utf8"));
}

const bothKeysSet = (envName: string, fileEnvName: string) =>
  `[config] ${envName} and ${fileEnvName} are both set; configure exactly one master key source; refusing to start.`;

function masterKeySlotEnv(env: Env, name: string, file: string): Uint8Array | undefined {
  const rawValue = trimmed(env[name]);
  const rawFile = trimmed(env[file]);
  if (rawValue && rawFile) throw new Error(bothKeysSet(name, file));
  if (rawValue) return validateMasterKey(name, rawValue);
  return rawFile ? readMasterKeyFile(file, rawFile) : undefined;
}

const previousWithoutCurrent =
  "[config] MUZZLE_MASTER_KEY_PREVIOUS is set but no current master key (MUZZLE_MASTER_KEY / MUZZLE_MASTER_KEY_FILE) is configured; refusing to start.";

function masterKeyRingEnv(env: Env): SecretKeyRing | null {
  const slot = (name: string, file: string) => masterKeySlotEnv(env, name, file);
  const current = slot("MUZZLE_MASTER_KEY", "MUZZLE_MASTER_KEY_FILE");
  const previous = slot("MUZZLE_MASTER_KEY_PREVIOUS", "MUZZLE_MASTER_KEY_PREVIOUS_FILE");
  if (previous !== undefined && current === undefined) throw new Error(previousWithoutCurrent);
  if (current === undefined) return null;
  return previous === undefined ? { current } : { current, previous };
}

/** F05: the Hub openSession wait stays below the browser.open op deadline minus a 10 s margin. */
function clampOpenReady(requested: number): number {
  if (requested <= OPEN_READY_CAP_MS) return requested;
  console.warn(
    `[muzzle-server] browserOpenReadyTimeoutMs=${requested} exceeds the F05 cap ${OPEN_READY_CAP_MS}ms (the Hub-enforced browser.open op deadline ${opHubDeadlineMs("browser.open")}ms minus a 10s margin); clamped`,
  );
  return OPEN_READY_CAP_MS;
}

export function loadConfig(
  overrides: ConfigOverrides = {},
  env: Record<string, string | undefined> = process.env,
): ServerConfig {
  const o = overrides;
  const isProd = isProductionEnv(env);
  const p = (name: string, fallback: number) => envInt(POS_INT_ENV, env[name], fallback, name);
  const t = (name: string) => trimmed(env[name]);
  const tu = (name: string) => t(name) || undefined;
  const b = (name: string) => boolEnv(env[name]);
  const exclaveCertAlg = o.exclaveCertAlg ?? certAlg(env, "MUZZLE_EXCLAVE_CERT_ALG");
  const { password, passwordSource } = resolvePassword(env, o);
  const browserAllowInsecureNavigator =
    o.browserAllowInsecureNavigator ?? b("MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR");
  const browserIgnoreHTTPSErrors =
    o.browserIgnoreHTTPSErrors ?? b("MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS");
  const allowance = protocolEnv.parseFlagEnv(env[INSECURE_KNOB_ALLOWANCE_ENV]);
  const knob = (name: string, enabled: boolean) =>
    insecureKnobRefusal({ knob: name, enabled, production: isProd, allowance });
  const refusals = [
    knob("MUZZLE_BROWSER_ALLOW_INSECURE_NAVIGATOR", browserAllowInsecureNavigator),
    knob("MUZZLE_BROWSER_IGNORE_HTTPS_ERRORS", browserIgnoreHTTPSErrors),
  ].filter((refusal): refusal is string => refusal !== null);
  if (refusals.length > 0) throw new Error(refusals.join("; "));
  const corsRaw =
    env.MUZZLE_CORS_ORIGIN ?? (isProd ? "" : "http://localhost:3000,http://localhost:5173");
  const heartbeatIntervalMs = o.heartbeatIntervalMs ?? p("MUZZLE_SESSION_HEARTBEAT_MS", 30_000);
  const heartbeatFloor = heartbeatIntervalMs + 1;
  const sessionTimeoutMs =
    o.sessionTimeoutMs ?? Math.max(p("MUZZLE_SESSION_TIMEOUT_MS", 90_000), heartbeatFloor);
  const sessionStaleMs =
    o.sessionStaleMs ??
    Math.max(p("MUZZLE_SESSION_STALE_MS", heartbeatIntervalMs * 2), heartbeatFloor);
  const browserMaxSessions =
    o.browserMaxSessions ??
    p("MUZZLE_BROWSER_MAX_SESSIONS", vocabulary.DEFAULT_BROWSER_MAX_SESSIONS);
  const enrollAllowHttp = o.enrollAllowHttp ?? strictBooleanEnv(env, "MUZZLE_ENROLL_ALLOW_HTTP");
  if (enrollAllowHttp) console.warn(ENROLL_HTTP_WARNING);
  const renamed = (current: string, legacy: string) => renamedEnv(env, current, legacy);
  const EXCLAVE_PORT = "MUZZLE_EXCLAVE_TCP_PORT";
  const ENCLAVE_PORT = "MUZZLE_ENCLAVE_TCP_PORT";
  const portKey = env[EXCLAVE_PORT]?.trim() ? EXCLAVE_PORT : ENCLAVE_PORT;
  const tcpPortRaw = () => renamed(EXCLAVE_PORT, ENCLAVE_PORT);
  const tcpPort = () =>
    envInt(EPHEMERAL_PORT_ENV, tcpPortRaw(), vocabulary.DEFAULT_EXCLAVE_TCP_PORT, portKey);
  const tcpHost = () =>
    trimmed(renamed("MUZZLE_EXCLAVE_TCP_HOST", "MUZZLE_ENCLAVE_TCP_HOST")) || "0.0.0.0";
  const EGRESS_PORT_NAME = "MUZZLE_BROWSER_EGRESS_INGRESS_PORT";
  const egressPort = () =>
    portInt(env, EGRESS_PORT_NAME, vocabulary.DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT);
  return {
    port: o.port ?? portInt(env, "API_PORT", vocabulary.DEFAULT_API_PORT),
    host: o.host ?? (t("MUZZLE_HTTP_HOST") || "127.0.0.1"),
    trustProxy: o.trustProxy ?? trustProxyEnv(env.MUZZLE_TRUST_PROXY),
    username: o.username ?? (t("MUZZLE_WEB_USERNAME") || "operator"),
    password,
    passwordSource,
    dbPath: o.dbPath ?? (t("MUZZLE_DB_PATH") || "./data/muzzle.db"),
    artifactDir: o.artifactDir ?? (t("MUZZLE_ARTIFACT_DIR") || "./data/artifacts"),
    buildScript: o.buildScript ?? (t("MUZZLE_BUILD_SCRIPT") || DEFAULT_BUILD_SCRIPT),
    execdGithubRepo: o.execdGithubRepo ?? githubRepo(env),
    execdGithubApiBase: o.execdGithubApiBase ?? githubApiBase(env),
    execdAllowUnsignedReleases:
      o.execdAllowUnsignedReleases ?? b("MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES"),
    buildMock: o.buildMock ?? b("MUZZLE_BUILD_MOCK"),
    staticDir: o.staticDir ?? (t("MUZZLE_STATIC_DIR") || "web/dist"),
    corsOrigins: o.corsOrigins ?? csvEnv(corsRaw),
    heartbeatIntervalMs,
    sessionTimeoutMs,
    sessionStaleMs,
    opsLimit: o.opsLimit ?? p("MUZZLE_OPS_LIMIT", 20),
    opsWindowMs: o.opsWindowMs ?? p("MUZZLE_OPS_WINDOW_MS", 10_000),
    opsFrameBytes: Math.max(o.opsFrameBytes ?? p("MUZZLE_OPS_FRAME_BYTES", OP_MAX), ERROR_MAX),
    opsMaxConcurrent:
      o.opsMaxConcurrent ?? p("MUZZLE_OPS_MAX_CONCURRENT", vocabulary.DEFAULT_OPS_MAX_CONCURRENT),
    exclaveTcpPort: o.exclaveTcpPort ?? tcpPort(),
    exclaveTcpHost: o.exclaveTcpHost ?? tcpHost(),
    exclaveMaxConnections: o.exclaveMaxConnections ?? p("MUZZLE_EXCLAVE_MAX_CONNECTIONS", 256),
    exclaveMaxPerIp: o.exclaveMaxPerIp ?? p("MUZZLE_EXCLAVE_MAX_PER_IP", 128),
    rotationWindowMs: o.rotationWindowMs ?? p("MUZZLE_ROTATION_WINDOW_MS", 86_400_000),
    updateCertGraceMs: o.updateCertGraceMs ?? p("MUZZLE_UPDATE_CERT_GRACE_MS", 7 * 86_400_000),
    tlsCertPath: o.tlsCertPath ?? t("MUZZLE_TLS_CERT_PATH"),
    tlsKeyPath: o.tlsKeyPath ?? t("MUZZLE_TLS_KEY_PATH"),
    tlsCertAlg: o.tlsCertAlg ?? certAlg(env, "MUZZLE_TLS_CERT_ALG"),
    tlsCertDays: o.tlsCertDays ?? p("MUZZLE_TLS_CERT_DAYS", DEFAULT_CERT_DAYS),
    exclaveCertAlg,
    exclaveLegacyEmbed: o.exclaveLegacyEmbed ?? b("MUZZLE_EXCLAVE_LEGACY_EMBED"),
    enrollAllowHttp,
    seedFilePath: o.seedFilePath ?? env.VAULT_SEED_FILE_PATH,
    seedDemo: o.seedDemo ?? b("MUZZLE_SEED_DEMO"),
    sourceSyncMs: o.sourceSyncMs ?? p("MUZZLE_SOURCE_SYNC_MS", 60_000),
    sourceMaxConcurrent: o.sourceMaxConcurrent ?? p("MUZZLE_SOURCE_MAX_CONCURRENT", 4),
    sourceTimeoutMs: o.sourceTimeoutMs ?? p("MUZZLE_SOURCE_TIMEOUT_MS", 15_000),
    sourceOutputCapBytes: o.sourceOutputCapBytes ?? p("MUZZLE_SOURCE_OUTPUT_CAP", 4_194_304),
    sudoSigningKeyPath: o.sudoSigningKeyPath ?? tu("MUZZLE_SUDO_SIGNING_KEY_PATH"),
    sudoSigningPubPath: o.sudoSigningPubPath ?? tu("MUZZLE_SUDO_SIGNING_PUB_PATH"),
    sudoSigningKeyNextPath: o.sudoSigningKeyNextPath ?? tu("MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH"),
    sudoSigningPubNextPath: o.sudoSigningPubNextPath ?? tu("MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH"),
    sudoSigningAlg: o.sudoSigningAlg ?? sudoAlg(env),
    sudoGrantTtlSec: o.sudoGrantTtlSec ?? sudoGrantTtlEnv(env),
    sudoDefaultTimeoutMs: o.sudoDefaultTimeoutMs ?? sudoDefaultTimeoutEnv(env),
    navigatorUrl: o.navigatorUrl ?? t("MUZZLE_NAVIGATOR_URL"),
    navigatorToken: o.navigatorToken ?? t("MUZZLE_NAVIGATOR_TOKEN"),
    navigatorCaCert: o.navigatorCaCert ?? t("MUZZLE_NAVIGATOR_CA_CERT"),
    browserAllowInsecureNavigator,
    browserEgressIngressHost: o.browserEgressIngressHost ?? t("MUZZLE_BROWSER_EGRESS_INGRESS_HOST"),
    browserEgressIngressPort: o.browserEgressIngressPort ?? egressPort(),
    browserEgressIngressSpkiPins: o.browserEgressIngressSpkiPins ?? spkiPinsEnv(env),
    browserGrantTtlMs: o.browserGrantTtlMs ?? p("MUZZLE_BROWSER_GRANT_TTL_MS", 3_600_000),
    browserOpenReadyTimeoutMs: clampOpenReady(
      o.browserOpenReadyTimeoutMs ?? p("MUZZLE_BROWSER_OPEN_READY_TIMEOUT_MS", 150_000),
    ),
    browserSessionIdleMs: o.browserSessionIdleMs ?? p("MUZZLE_BROWSER_SESSION_IDLE_MS", 600_000),
    browserHealthMs: o.browserHealthMs ?? p("MUZZLE_BROWSER_HEALTH_MS", 15_000),
    browserMaxSessions,
    navigatorMemoryBytes: vocabulary.navigatorMemoryBytes(browserMaxSessions),
    browserMaxSessionsPerExclave:
      o.browserMaxSessionsPerExclave ?? p("MUZZLE_BROWSER_MAX_SESSIONS_PER_EXCLAVE", 2),
    browserIgnoreHTTPSErrors,
    browserAutoScreenshot:
      o.browserAutoScreenshot ?? autoScreenshotEnv(env.MUZZLE_BROWSER_AUTO_SCREENSHOT),
    browserMaxRecordingSessions:
      o.browserMaxRecordingSessions ?? nonNegInt(env, "MUZZLE_BROWSER_MAX_RECORDING_SESSIONS", 1),
    browserMaxProfilesPerExclave:
      o.browserMaxProfilesPerExclave ?? p("MUZZLE_BROWSER_MAX_PROFILES_PER_EXCLAVE", 10),
    browserProfileTtlMs:
      o.browserProfileTtlMs ?? p("MUZZLE_BROWSER_PROFILE_TTL_DAYS", 30) * 86_400_000,
    secretKeyRing: o.secretKeyRing !== undefined ? o.secretKeyRing : masterKeyRingEnv(env),
    allowRoot: o.allowRoot ?? protocolEnv.parseFlagEnv(env.MUZZLE_ALLOW_ROOT),
  };
}
