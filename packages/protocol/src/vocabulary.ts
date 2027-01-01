/**
 * The wire vocabulary: enums, bounds, regexes and defaults shared by the
 * server, the web console, the exclave client and the e2e harness. Every
 * surface imports from here, so a bound or a value list cannot drift
 * silently between the producer and its consumers.
 */

// --- enums -------------------------------------------------------------------

export const BUILD_TARGETS = [
  "bun-linux-x64",
  "bun-linux-arm64",
  "bun-darwin-arm64",
  "bun-darwin-x64",
  "bun-windows-x64",
] as const;
export type BuildTarget = (typeof BUILD_TARGETS)[number];

export const SECRET_TYPES = ["text", "login", "card", "note", "custom"] as const;
export type SecretType = (typeof SECRET_TYPES)[number];

/** Bitwarden UriMatchType strategies for login entries (0=default … 5=never). */
export const URI_MATCHES = ["default", "host", "startsWith", "exact", "regex", "never"] as const;
export type UriMatch = (typeof URI_MATCHES)[number];

/** The freshness modes a source's `refresh` can request. */
export const REFRESH_MODES = ["cache", "op"] as const;
export type RefreshMode = (typeof REFRESH_MODES)[number];

/**
 * The server-side freshness union: `local` is the payload in SQLite, not a
 * source mode, so the ops/REST vocabulary is the strict subset.
 */
export type FreshnessMode = RefreshMode | "local";

/** Ops-log row statuses. */
export const OP_STATUSES = ["ok", "err"] as const;
export type OpLogStatus = (typeof OP_STATUSES)[number];

/**
 * T21 (0.10.6): the WELCOME/READY capability token advertising OP_CANCEL
 * support. A client sends OP_CANCEL only when the Hub advertised this
 * token, so mixed 0.10.x fleets never send the frame to a Hub that cannot
 * handle it — and the optional-range type byte (0x81) means an unaware peer
 * would skip it anyway instead of killing the tunnel (it would still spend
 * the unknown-frame budget, which is why the gate matters).
 */
export const OP_CANCEL_CAPABILITY = "op_cancel.v1";

/**
 * The ops an exclave can invoke. One list because three surfaces read it:
 * the gateway's capability descriptor, the ops log and the console's method
 * filter — they had already drifted apart once.
 */
export const OPS_METHOD_NAMES = [
  "secrets.list",
  "secrets.get",
  "secrets.inject",
  "sudo.request",
  // 0.10.0 PR 2: `sudo.status` is retired — the operation lifecycle is read
  // through operations.get/wait/claim/cancel.
  "sudo.report",
  // The installer's one-shot token mint: rides the ephemeral pre-HELLO path
  // of the exclave TCP listener (no session slot), authenticated by the mTLS
  // client certificate alone — see docs/design/sudo-gate.md.
  "sudo.execdDownloadToken",
  // Self-update: the per-exclave artifact the Hub built for this very exclave
  // (`docs/design/self-update.md`). Both ride the existing mTLS ops plane, so
  // the client certificate — not a token in the payload — names the exclave.
  "update.check",
  "update.fetch",
  // Navigator (ticket bafyreidgqeofsc7w2jhe5ttbykb4xfzcrhpkdqfbcyy6mikb6hm5usqbpm):
  // action-only browser control through the same mTLS ops plane. The Hub owns
  // the session, the egress policy and the secret resolution; the navigator only
  // ever receives the fields a fill needs. Absent from a Hub that has the
  // browser feature disabled — the handler then answers browser_disabled.
  "browser.open",
  "browser.navigate",
  // 0.9.19: reload the CURRENT document (page.reload) without re-validating a
  // URL as new user input — a separate op, not a navigate flag.
  "browser.reload",
  "browser.snapshot",
  "browser.act",
  "browser.fill_secret",
  "browser.screenshot",
  // File downloads: lists the session's recent download descriptors (the
  // bounded per-session ring buffer) so the agent can query downloads that
  // fired asynchronously after browser.act returned.
  "browser.downloads",
  "browser.close",
  // Phase 1 persistent profiles: the catalog must list every method the
  // browser ops handler dispatches (server features/browser/ops.ts
  // BROWSER_METHODS) — the console's ops-log method filter reads THIS list,
  // so a method missing here would render its log rows with a blank method
  // (SSOT F13). A contract test (server/test/browser-method-catalog.test.ts)
  // pins the two catalogs together.
  "browser.profiles.list",
  "browser.profile.delete",
  // HITP Phase 1 PR 3: the agent-facing operator-takeover request. Hub-local
  // (no navigator I/O): creates a waiting_human browser.takeover operation
  // the agent waits on through the operations plane. Gated on the
  // operations.v1 capability; exempt from the takeover_active gate.
  "browser.request_takeover",
  // 0.10.0 PR 1: the unified async-operations plane. The Hub owns the
  // operation lifecycle; MCP tools wait for and cancel operations through
  // these methods. The `operations.v1` capability token
  // (`@muzzle/protocol/operations` OPERATIONS_CAPABILITY) rides Hello/Welcome
  // capabilities next to these method names — it is a capability, not a
  // method, so it never appears in this list.
  "operations.get",
  "operations.wait",
  "operations.claim",
  "operations.cancel",
] as const;
export type OpsMethodName = (typeof OPS_METHOD_NAMES)[number];

// --- the secret field dictionary ----------------------------------------------

export interface SecretFieldSpec {
  name: string;
  /** The server requires a non-empty value on create. */
  required: boolean;
  /** Masked in list responses; upstream rows carry `FIELD_PRESENT`/`FIELD_EMPTY`. */
  sensitive: boolean;
}

/**
 * The per-type field vocabulary in stable order — the single source of truth
 * for `secrets.list` metadata, response masking and the console's create
 * form. A new field is added here once; the server derives its name and
 * sensitive lists, the web derives its form fields.
 */
export const SECRET_FIELDS_BY_TYPE: Record<SecretType, readonly SecretFieldSpec[]> = {
  text: [{ name: "value", required: true, sensitive: true }],
  note: [{ name: "value", required: true, sensitive: true }],
  // A bound item whose provider type is not in this vocabulary: its readable
  // fields come from the binding's presence map, never from a local list.
  custom: [],
  login: [
    { name: "username", required: false, sensitive: false },
    { name: "password", required: true, sensitive: true },
    { name: "totp", required: false, sensitive: true },
    { name: "uris", required: false, sensitive: false },
  ],
  card: [
    { name: "cardholderName", required: false, sensitive: false },
    { name: "brand", required: false, sensitive: false },
    { name: "number", required: true, sensitive: true },
    { name: "expMonth", required: false, sensitive: false },
    { name: "expYear", required: false, sensitive: false },
    { name: "code", required: false, sensitive: true },
  ],
};

function byType(
  transform: (specs: readonly SecretFieldSpec[]) => readonly string[],
): Record<SecretType, readonly string[]> {
  const out = {} as Record<SecretType, readonly string[]>;
  for (const type of SECRET_TYPES) out[type] = transform(SECRET_FIELDS_BY_TYPE[type]);
  return out;
}

/** Per-type field names, in stable order — the `secrets.list` metadata view. */
export const SECRET_FIELD_NAMES_BY_TYPE: Record<SecretType, readonly string[]> = byType((specs) =>
  specs.map((field) => field.name),
);

/** Per-type masked field names — the response-masking view. */
export const SENSITIVE_FIELD_NAMES_BY_TYPE: Record<SecretType, readonly string[]> = byType(
  (specs) => specs.filter((field) => field.sensitive).map((field) => field.name),
);

/** Every field name any type may carry — the closed vocabulary. */
export const ALL_SECRET_FIELD_NAMES: ReadonlySet<string> = new Set(
  SECRET_TYPES.flatMap((type) => SECRET_FIELDS_BY_TYPE[type].map((field) => field.name)),
);

// --- modes ---------------------------------------------------------------------

/**
 * The three access modes of a secret. `browser` (0.10.0 PR 3, renamed from
 * the never-enforced `rest` placeholder) is the Hub-side browser-fill mode:
 * the Hub resolves the value and types it into the navigator itself, so the
 * value never crosses to the exclave. Its domain policy is `allowed_domains`;
 * `allowed_bins` does not apply to it.
 */
export interface SecretModes {
  plain: boolean;
  inject: boolean;
  browser: boolean;
}

/**
 * SQL-style 0/1 flags → modes projection: the ONE mapping every read model
 * used to hand-build (`{ plain: row.plain === 1, … }` copies in the secrets
 * and sources services). Any flag that is not exactly 1 reads as false.
 */
export function secretModesFromFlags(plain: number, inject: number, browser: number): SecretModes {
  return { plain: plain === 1, inject: inject === 1, browser: browser === 1 };
}

/**
 * The `modes` defaults a create payload receives (0.10.8 T22): ALL OFF.
 * Fail-closed — a new secret is unreachable through every access mode until
 * an admin explicitly enables one. Existing rows keep their stored flags.
 */
export const DEFAULT_SECRET_MODES: SecretModes = { plain: false, inject: false, browser: false };

// --- per-exclave access scope (0.10.8 T22) ------------------------------------------------

/**
 * The per-exclave access scope of a secret. `all` allows every exclave (the
 * legacy-grandfathered value the migration stamps on pre-existing rows),
 * `granted` allows only the exclaves holding a row in the Hub's
 * `secret_exclave_grants` table, `none` denies every exclave. Enforcement is
 * fail-closed: an unknown or unreadable scope value denies.
 */
export const SECRET_EXCLAVE_SCOPES = ["all", "granted", "none"] as const;
export type SecretExclaveScope = (typeof SECRET_EXCLAVE_SCOPES)[number];

/** The scope a NEW secret receives: deny-all until an admin grants access. */
export const DEFAULT_SECRET_EXCLAVE_SCOPE: SecretExclaveScope = "none";

/**
 * Modes a newly imported source item receives. Mirrors the pre-import bind
 * default: inject only, plain and browser stay opt-in per source or per secret.
 */
export const DEFAULT_SOURCE_MODES: SecretModes = { plain: false, inject: true, browser: false };

// --- key and field names ---------------------------------------------------------

export const MAX_KEY_LENGTH = 128;
export const KEY_RE = new RegExp(`^[A-Za-z0-9_.-]{1,${MAX_KEY_LENGTH}}$`);

export const FIELD_MAX_LENGTH = 64;
export const FIELD_RE = new RegExp(`^[A-Za-z0-9_.-]{1,${FIELD_MAX_LENGTH}}$`);

// --- the product version --------------------------------------------------------

/**
 * The one product SemVer shape: `MAJOR.MINOR.PATCH` with an optional
 * pre-release and build metadata, no `v` prefix and no leading zeros. The
 * repository-root `version.txt` holds exactly one such line, `/api/health`
 * serves it, an exclave binary embeds it and attests it, and the Hub compares
 * the attested copy against its own for the outdated badge. One pattern for
 * every one of those readers, so the producer and the consumers cannot drift.
 */
export const PRODUCT_VERSION_RE =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Longest product version any surface accepts; a SemVer never needs more. */
export const MAX_PRODUCT_VERSION_LENGTH = 64;

/**
 * Orders two canonical decimal strings (no leading zeros) of ARBITRARY length
 * without precision loss (0.10.4 T8): by digit count, then lexicographically.
 * `Number()` would silently round above MAX_SAFE_INTEGER and misorder two
 * distinct huge components; this never does. Leading zeros are stripped
 * first so non-canonical inputs (a pre-release identifier like "01") still
 * compare by numeric value.
 */
export function compareNumericStrings(a: string, b: string): number {
  const left = a.replace(/^0+(?=\d)/, "");
  const right = b.replace(/^0+(?=\d)/, "");
  if (left.length !== right.length) return left.length < right.length ? -1 : 1;
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

interface SemverParts {
  /** Decimal digits as written — never through `Number` (0.10.4 T8). */
  core: [string, string, string];
  pre: string[];
}

/**
 * Parses the SemVer parts this product emits. `null` for anything else, so a
 * hand-edited version (an exclave's own report, a manifest) never crashes a
 * comparator: an unparseable version simply makes the ordering unknown.
 */
function parseProductVersion(value: string): SemverParts | null {
  if (!PRODUCT_VERSION_RE.test(value)) return null;

  // Build metadata (`+sha`) never takes part in precedence, and the
  // pre-release is everything between the first `-` and the `+`.
  const withoutBuild = value.split("+")[0] ?? "";
  const dash = withoutBuild.indexOf("-");
  const core = dash === -1 ? withoutBuild : withoutBuild.slice(0, dash);
  const pre = dash === -1 ? [] : withoutBuild.slice(dash + 1).split(".");
  const [major = "0", minor = "0", patch = "0"] = core.split(".");
  return { core: [major, minor, patch], pre };
}

/**
 * Orders two product SemVer strings: negative when `a` precedes `b`, positive
 * when it follows, `0` when equal, and `null` when either is not a product
 * SemVer. Build metadata is ignored, and a pre-release ranks below its release
 * (`0.2.0-rc.1 < 0.2.0`), per SemVer 2.0.0 §11.
 *
 * Shared so the Hub's soft "outdated" badge and an exclave's refuse-downgrade
 * check read the same ordering; `null` is the answer both act on differently:
 * the Hub shows nothing, the exclave refuses to install what it cannot order.
 */
export function compareProductVersions(a: string, b: string): number | null {
  const left = parseProductVersion(a);
  const right = parseProductVersion(b);
  if (!left || !right) return null;

  for (let index = 0; index < 3; index += 1) {
    const order = compareNumericStrings(left.core[index] ?? "0", right.core[index] ?? "0");
    if (order !== 0) return order;
  }

  // A release outranks any pre-release of the same core version.
  if (left.pre.length === 0 && right.pre.length === 0) return 0;
  if (left.pre.length === 0) return 1;
  if (right.pre.length === 0) return -1;

  const length = Math.max(left.pre.length, right.pre.length);
  for (let index = 0; index < length; index += 1) {
    const leftPart = left.pre[index];
    const rightPart = right.pre[index];
    if (leftPart === undefined) return -1;
    if (rightPart === undefined) return 1;
    if (leftPart === rightPart) continue;
    const leftNumeric = /^\d+$/.test(leftPart);
    const rightNumeric = /^\d+$/.test(rightPart);
    // Numeric identifiers always rank below alphanumeric ones.
    if (leftNumeric && rightNumeric) {
      const order = compareNumericStrings(leftPart, rightPart);
      // Numerically equal but string-different (e.g. "01" vs "1"): keep
      // comparing the next prerelease identifiers instead of returning 0.
      if (order !== 0) return order;
      continue;
    }
    if (leftNumeric) return -1;
    if (rightNumeric) return 1;
    return leftPart < rightPart ? -1 : 1;
  }
  return 0;
}

// --- injected environment variable policy ---------------------------------------

/**
 * The syntax a `secrets.inject` environment variable name must satisfy: a
 * shell-safe identifier, at most 256 chars total. Syntax alone is not enough —
 * see the denylist below. Source-config `env` field values use the same
 * alphabet with a deliberately tighter cap — see SOURCE_ENV_NAME_RE below; the
 * two caps govern different surfaces and must not be merged.
 */
export const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,255}$/;

// --- source-config env names ------------------------------------------------------

/**
 * Longest env name a source-config `env` field accepts, in chars total.
 * Deliberately tighter than the 256-char `ENV_VAR_RE` cap for `secrets.inject`
 * names: a source-config env name is stored in the source's bounded config
 * column and echoed back through the console's maxLength rendering, so the
 * stricter cap is the storage contract, not an oversight. The alphabet matches
 * ENV_VAR_RE either way; the two rules govern different surfaces (stored
 * provider config vs. per-op inject mapping) and must not be merged into one
 * cap.
 */
export const SOURCE_ENV_NAME_MAX_LENGTH = 128;

/**
 * The syntax a source-config `env` field value must satisfy — the shared rule
 * the server's config-schema validation and the web console's submit
 * validation both read, so the two surfaces cannot drift. Values are stored
 * verbatim (never trimmed), so the pattern is tested against the raw value.
 */
export const SOURCE_ENV_NAME_RE = new RegExp(
  `^[A-Za-z_][A-Za-z0-9_]{0,${SOURCE_ENV_NAME_MAX_LENGTH - 1}}$`,
);

/**
 * Prefixes a child's dynamic loader reads before `main` runs: a secret written
 * into one of these is turned into loaded code rather than passed to the
 * command. Matched on the exact prefix, so `MY_LD_VAR` stays legal.
 */
export const DENIED_INJECT_ENV_PREFIXES: readonly string[] = ["LD_", "DYLD_"];

/**
 * Names a child's runtime, shell or TLS stack gives a meaning of its own
 * (loader options, interpreter paths, shell startup, the certificate store,
 * proxy routing), plus the names that would mutate a record prototype
 * (`__proto__`, `constructor`, `prototype` — `__proto__` passes `ENV_VAR_RE`).
 * Injecting a secret into one of these changes how the child behaves instead
 * of handing it a value, so they are refused outright.
 */
export const DENIED_INJECT_ENV_NAMES: ReadonlySet<string> = new Set([
  "NODE_OPTIONS",
  "NODE_PATH",
  "PYTHONPATH",
  "PYTHONSTARTUP",
  "PERL5OPT",
  "PERL5LIB",
  "RUBYOPT",
  "RUBYLIB",
  "BASH_ENV",
  "ENV",
  "IFS",
  "PATH",
  "HOME",
  "SHELL",
  "PWD",
  "OLDPWD",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "CURL_CA_BUNDLE",
  "HTTPS_PROXY",
  "HTTP_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "__proto__",
  "constructor",
  "prototype",
]);

/** The denylist half of the policy: a prefix or name the child's runtime owns. */
export function isDeniedInjectEnvVar(name: string): boolean {
  return (
    DENIED_INJECT_ENV_NAMES.has(name) ||
    DENIED_INJECT_ENV_PREFIXES.some((prefix) => name.startsWith(prefix))
  );
}

/** The whole policy: well-formed and not reserved. */
export function isAllowedInjectEnvVar(name: string): boolean {
  return ENV_VAR_RE.test(name) && !isDeniedInjectEnvVar(name);
}

/**
 * Max entries of the `env: Record<envVar, field>` map on `secrets.inject` /
 * `inject_secret`: one secret key, up to 16 env names mapped to its fields in
 * a single atomic op.
 */
export const MAX_INJECT_ENV_FIELDS = 16;

// --- source names and limits -------------------------------------------------------

export const SOURCE_NAME_MIN_LENGTH = 1;
export const SOURCE_NAME_MAX_LENGTH = 32;
export const SOURCE_NAME_RE = new RegExp(
  `^[a-z0-9][a-z0-9-]{${SOURCE_NAME_MIN_LENGTH - 1},${SOURCE_NAME_MAX_LENGTH - 1}}$`,
);

export const EXCLAVE_NAME_MIN_LENGTH = 2;
export const EXCLAVE_NAME_MAX_LENGTH = 32;
export const EXCLAVE_NAME_RE = new RegExp(
  `^[a-zA-Z0-9][a-zA-Z0-9_-]{${EXCLAVE_NAME_MIN_LENGTH - 1},${EXCLAVE_NAME_MAX_LENGTH - 1}}$`,
);

export const MAX_URL_BYTES = 2048;
export const MIN_CONCURRENT = 1;
export const MAX_CONCURRENT = 32;
export const DEFAULT_MAX_CONCURRENT = 4;
export const MIN_REFRESH_TTL_MS = 1_000;
export const MAX_REFRESH_TTL_MS = 24 * 60 * 60 * 1_000;
export const MAX_PORT = 65_535;

// --- secret payload caps ---------------------------------------------------------------

export const MAX_FIELD_BYTES = 64 * 1024;
export const MAX_DATA_BYTES = 256 * 1024;
/** Cap for the non-secret `note` annotation (host, URL, a short remark). */
export const MAX_NOTE_BYTES = 4 * 1024;
export const MAX_URIS = 16;
export const MAX_URI_BYTES = 2048;
export const MAX_SCOPE_ITEMS = 32;
export const MAX_SCOPE_LENGTH = 255;
/** Cap for the per-exclave grant list of one secret (0.10.8 T22). */
export const MAX_SECRET_EXCLAVE_GRANTS = 256;

// --- ops frame limits ----------------------------------------------------------------------

/** The 2^31-1 integer window both op ids and paging offsets live in. */
export const MAX_INT31 = 2 ** 31 - 1;
/**
 * Largest op id on the ops plane. The kernel-level wire package
 * (`@muzzle/wire` messages/constants) declares the same value for its u31
 * fields — that package must stay dependency-free, so it cannot import this
 * one; a contract test (server/test/wire-constants-contract.test.ts) pins the
 * two owners to the same value instead.
 */
export const MAX_OP_ID = MAX_INT31;
/**
 * Largest delay any setTimeout-style timer may schedule (0.10.13 DRY-18):
 * Node/Bun clamp larger values to 1 ms with a TimeoutOverflowWarning, so
 * every re-arm/backoff loop in the product bounds its delay by this constant
 * instead of mirroring the 2^31-1 literal. The kernel-level wire package
 * (`@muzzle/wire` messages/constants) declares the same value for its own
 * consumers — that package must stay dependency-free, so it cannot import
 * this one; the contract test (server/test/wire-constants-contract.test.ts)
 * pins the two owners to the same value instead.
 */
export const MAX_TIMER_DELAY_MS = MAX_INT31;
/** Default concurrent ops the Hub admits per exclave session (`welcome.limits.maxInflight`). */
export const DEFAULT_OPS_MAX_CONCURRENT = 4;
/** The `secrets.list` entry cap: 1..512. */
export const MAX_LIST_ENTRIES = 512;
export const MAX_COMMAND_LENGTH = 1024;
export const MAX_ARGS = 128;

/** The default exclave mTLS TCP port (server and embedded client agree). */
export const DEFAULT_EXCLAVE_TCP_PORT = 8443;

// --- local default port set (F28: one SSOT for server, web, scripts, compose, e2e) -------------

/** Default Hub HTTP API port (server `port`, compose `MUZZLE_HTTP_PORT`, Vite `MUZZLE_URL`). */
export const DEFAULT_API_PORT = 8081;
/** Default navigator egress ingress port, in-container (TLS :9444 the exclave dials). */
export const DEFAULT_NAVIGATOR_EGRESS_INGRESS_PORT = 9444;

// --- navigator profile-store quota defaults (0.10.13 SSOT-11) -----------------------------------

/**
 * Default ProfileStore quotas — ONE owner for the values that
 * `navigator/src/profile-store.ts` (constructor defaults), `navigator/src/main.ts`
 * (env-var fallbacks) and `docker-compose.yml` (the `NAVIGATOR_*` env defaults)
 * used to mirror independently. `scripts/generate-compose.ts` renders the
 * compose defaults from this table (templates in `deploy/`;
 * `bun run check:compose` fails when a checked-in file drifts), and
 * `scripts/deployment-defaults.test.ts` pins the remaining shell/TS literals.
 * `stagingTtlMs` is milliseconds; the compose env carries SECONDS (value / 1000).
 */
export const DEFAULT_PROFILE_STORE_QUOTAS = {
  profileBytes: 512 * 1024 * 1024,
  profileInodes: 65536,
  storeBytes: 8 * 1024 * 1024 * 1024,
  storeInodes: 1048576,
  stagingTtlMs: 3600 * 1000,
};

// --- e2e port overlay set (F28: browser e2e suite publishes on these host ports) -----------------

/** E2E override: Hub HTTP API published host port. */
export const E2E_API_PORT = 18081;
/** E2E override: exclave TCP published host port. */
export const E2E_EXCLAVE_TCP_PORT = 18443;
/** E2E override: navigator egress ingress published host port (in-container stays 9444). */
export const E2E_NAVIGATOR_INGRESS_PUBLISHED_PORT = 19444;

// --- navigator (Camoucat+Firefox) memory contract (F28) -------------------------------------------

/**
 * Worst-case memory one Camoucat+Firefox browser session may consume.
 * The compose navigator `mem_limit` is derived from this: see
 * `navigatorMemoryBytes` below. 2 GB worst case (1-1.5 GB typical).
 */
export const BROWSER_SESSION_MEMORY_BYTES = 2 * 1024 * 1024 * 1024;
/**
 * Runtime headroom added on top of the per-session budget when sizing the
 * navigator `mem_limit` (supervisor, Playwright, Xvfb, tmpfs pressure).
 */
export const BROWSER_RUNTIME_HEADROOM_BYTES = 2 * 1024 * 1024 * 1024;
/** Default global cap on concurrent browser sessions (`MUZZLE_BROWSER_MAX_SESSIONS`). */
export const DEFAULT_BROWSER_MAX_SESSIONS = 3;
/** Navigator `/dev/shm` size: Firefox's default 64m causes tab crashes. */
export const BROWSER_SHM_SIZE_BYTES = 1024 * 1024 * 1024;
/** Navigator PID cap: bounds process count (Firefox spawns many; fork-bomb guard). */
export const BROWSER_PIDS_LIMIT = 512;

/**
 * Derives the navigator container `mem_limit` (in bytes) from the global
 * browser session cap using the documented formula:
 *   worst-case 2 GB per session x cap + 2 GB runtime headroom.
 * Default cap 3 => 8 GB; cap 4 => 10 GB. Operators raising
 * `MUZZLE_BROWSER_MAX_SESSIONS` MUST raise the compose `mem_limit`
 * accordingly (or set `MUZZLE_NAVIGATOR_MEM_LIMIT` explicitly) or the
 * kernel OOM-kills the navigator and every session at once.
 */
export function navigatorMemoryBytes(maxSessions: number): number {
  return maxSessions * BROWSER_SESSION_MEMORY_BYTES + BROWSER_RUNTIME_HEADROOM_BYTES;
}

// --- Hub container limits (0.10.9 T25) -----------------------------------------
//
// The Hub is a Bun server, far lighter than the browser: no per-session
// formula is needed. The defaults below are sized from the measured worst
// case of the heaviest Hub workload — concurrent exclave artifact builds
// (BuildQueue limit 2; one cross-target `bun build --compile` peaks at
// ~350 MB RSS) plus the server baseline — with headroom on top.

/**
 * Hub container `mem_limit` (and `memswap_limit`): bounds the Hub's memory so
 * a runaway build or a memory leak cannot exhaust the host. Default 2 GiB:
 * two concurrent cross-target compiles (~350 MB each) + server baseline +
 * headroom. Override with MUZZLE_HUB_MEM_LIMIT; if you raise the build
 * concurrency or expect many large concurrent builds, raise it too — the
 * kernel OOM-kills the Hub when the limit is hit.
 */
export const HUB_MEM_LIMIT_BYTES = 2 * 1024 * 1024 * 1024;
/**
 * Hub container PID cap: bounds process count (the server plus build and
 * provider subprocesses; fork-bomb guard). Default 256 — the Hub never
 * approaches it (a build is one `sh` + one `bun` process). Override with
 * MUZZLE_HUB_PIDS_LIMIT.
 */
export const HUB_PIDS_LIMIT = 256;

/**
 * Formats a byte count as a Docker memory string (e.g. `6g`, `512m`).
 * Uses the largest exact unit (g, then m, then k) so the compose file stays
 * readable; non-exact values fall back to plain bytes.
 */
export function formatDockerMemory(bytes: number): string {
  if (bytes <= 0) return "0";
  const gib = 1024 * 1024 * 1024;
  const mib = 1024 * 1024;
  const kib = 1024;
  if (bytes % gib === 0) return `${bytes / gib}g`;
  if (bytes % mib === 0) return `${bytes / mib}m`;
  if (bytes % kib === 0) return `${bytes / kib}k`;
  return String(bytes);
}

// --- presence markers ----------------------------------------------------------------------------

/** A field is present upstream; the value itself never crosses the wire. */
export const FIELD_PRESENT = "<REDACTED>";
/** A field is absent or empty upstream. */
export const FIELD_EMPTY = "EMPTY";
export const FIELD_MARKERS: readonly string[] = [FIELD_PRESENT, FIELD_EMPTY];
/** The presence marker a `secrets.list` entry carries per string field. */
export type FieldMarker = typeof FIELD_PRESENT | typeof FIELD_EMPTY;
