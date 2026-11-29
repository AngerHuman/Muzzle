import { fileURLToPath } from "node:url";

type PasswordSource = "env" | "demo" | "generated";

export interface ServerConfig {
  port: number;
  username: string;
  password: string;
  passwordSource: PasswordSource;
  dbPath: string;
  artifactDir: string;
  buildScript: string;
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
  /** Raw frame cap for exclave messages; larger frames get `bad_request`. */
  opsFrameBytes: number;
  /** In-flight ops advertised to and accepted from one connection. */
  opsMaxConcurrent: number;
  /** Dedicated TCP+TLS port for exclave channels (`muzzle-tcp-v1`); 0 = ephemeral. */
  exclaveTcpPort: number;
  /** Bind host for the exclave TCP listener. */
  exclaveTcpHost: string;
  /** Optional PEM certificate & private key for TLS (HTTP `https://`/`wss://` and the exclave TCP port). */
  tlsCertPath?: string;
  tlsKeyPath?: string;
  seedFilePath?: string;
  seedDemo: boolean;
  /** External secret sources (behind one switch; off by default). */
  sourcesEnabled: boolean;
  /** Interval of the background health + presence sync timer for enabled sources. */
  sourceSyncMs: number;
  /** Default concurrent subprocesses per source. */
  sourceMaxConcurrent: number;
  /** Per-call timeout budget for external provider operations. */
  sourceTimeoutMs: number;
  /** Hard byte cap on stdout/stderr from a provider subprocess. */
  sourceOutputCapBytes: number;
}

export type ConfigOverrides = Partial<ServerConfig>;

const DEFAULT_BUILD_SCRIPT = fileURLToPath(
  new URL("../../../clients/basic/build.sh", import.meta.url),
);

function positiveInt(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const value = Number(raw);
  return Number.isInteger(value) && value > 0 ? value : fallback;
}

/** Like positiveInt but allows 0 (ephemeral port, used by tests). */
function nonNegativeInt(raw: string | undefined, fallback: number): number {
  if (raw === undefined || raw.trim() === "") return fallback;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 0 ? value : fallback;
}

function boolEnv(raw: string | undefined): boolean {
  if (!raw) return false;
  return raw === "1" || raw.toLowerCase() === "true" || raw.toLowerCase() === "yes";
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

  if ((env.NODE_ENV ?? "development") !== "production") {
    return { password: "muzzle", passwordSource: "demo" };
  }

  return { password: generatePassword(), passwordSource: "generated" };
}

export function loadConfig(
  overrides: ConfigOverrides = {},
  env: Record<string, string | undefined> = process.env,
): ServerConfig {
  const { password, passwordSource } = resolvePassword(env, overrides);
  const isProd = (env.NODE_ENV ?? "development") === "production";
  const corsRaw =
    env.MUZZLE_CORS_ORIGIN ?? (isProd ? "" : "http://localhost:3000,http://localhost:5173");
  const heartbeatIntervalMs =
    overrides.heartbeatIntervalMs ?? positiveInt(env.MUZZLE_SESSION_HEARTBEAT_MS, 30_000);
  const sessionTimeoutMs =
    overrides.sessionTimeoutMs ?? positiveInt(env.MUZZLE_SESSION_TIMEOUT_MS, 90_000);
  // A stale window shorter than one heartbeat would let a live peer be displaced
  // between pings, so the floor is heartbeat + 1 ms.
  const sessionStaleMs =
    overrides.sessionStaleMs ??
    Math.max(
      positiveInt(env.MUZZLE_SESSION_STALE_MS, heartbeatIntervalMs * 2),
      heartbeatIntervalMs + 1,
    );

  return {
    port: overrides.port ?? positiveInt(env.API_PORT, 8081),
    username: overrides.username ?? (env.MUZZLE_WEB_USERNAME?.trim() || "operator"),
    password,
    passwordSource,
    dbPath: overrides.dbPath ?? (env.MUZZLE_DB_PATH?.trim() || "./data/muzzle.db"),
    artifactDir: overrides.artifactDir ?? (env.MUZZLE_ARTIFACT_DIR?.trim() || "./data/artifacts"),
    buildScript: overrides.buildScript ?? (env.MUZZLE_BUILD_SCRIPT?.trim() || DEFAULT_BUILD_SCRIPT),
    buildMock: overrides.buildMock ?? boolEnv(env.MUZZLE_BUILD_MOCK),
    staticDir: overrides.staticDir ?? (env.MUZZLE_STATIC_DIR?.trim() || "web/dist"),
    corsOrigins:
      overrides.corsOrigins ??
      corsRaw
        .split(",")
        .map((origin) => origin.trim())
        .filter(Boolean),
    heartbeatIntervalMs,
    sessionTimeoutMs,
    sessionStaleMs,
    opsLimit: overrides.opsLimit ?? positiveInt(env.MUZZLE_OPS_LIMIT, 20),
    opsWindowMs: overrides.opsWindowMs ?? positiveInt(env.MUZZLE_OPS_WINDOW_MS, 10_000),
    opsFrameBytes: overrides.opsFrameBytes ?? positiveInt(env.MUZZLE_OPS_FRAME_BYTES, 131_072),
    opsMaxConcurrent: overrides.opsMaxConcurrent ?? positiveInt(env.MUZZLE_OPS_MAX_CONCURRENT, 4),
    exclaveTcpPort:
      overrides.exclaveTcpPort ??
      nonNegativeInt(renamedEnv(env, "MUZZLE_EXCLAVE_TCP_PORT", "MUZZLE_ENCLAVE_TCP_PORT"), 8443),
    exclaveTcpHost:
      overrides.exclaveTcpHost ??
      (renamedEnv(env, "MUZZLE_EXCLAVE_TCP_HOST", "MUZZLE_ENCLAVE_TCP_HOST")?.trim() || "0.0.0.0"),
    tlsCertPath: overrides.tlsCertPath ?? env.MUZZLE_TLS_CERT_PATH?.trim(),
    tlsKeyPath: overrides.tlsKeyPath ?? env.MUZZLE_TLS_KEY_PATH?.trim(),
    seedFilePath: overrides.seedFilePath ?? env.VAULT_SEED_FILE_PATH,
    seedDemo: overrides.seedDemo ?? boolEnv(env.MUZZLE_SEED_DEMO),
    sourcesEnabled: overrides.sourcesEnabled ?? boolEnv(env.MUZZLE_SOURCES),
    sourceSyncMs: overrides.sourceSyncMs ?? positiveInt(env.MUZZLE_SOURCE_SYNC_MS, 60_000),
    sourceMaxConcurrent:
      overrides.sourceMaxConcurrent ?? positiveInt(env.MUZZLE_SOURCE_MAX_CONCURRENT, 4),
    sourceTimeoutMs: overrides.sourceTimeoutMs ?? positiveInt(env.MUZZLE_SOURCE_TIMEOUT_MS, 15_000),
    sourceOutputCapBytes:
      overrides.sourceOutputCapBytes ?? positiveInt(env.MUZZLE_SOURCE_OUTPUT_CAP, 4_194_304),
  };
}
