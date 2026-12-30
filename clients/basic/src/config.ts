import { TRAFFIC_TAG_CAPABILITY_PREFIX, TRAFFIC_TAG_VALUES } from "@muzzle/protocol/admin";
import {
  DEFAULT_EXECD_SOCKET_PATH,
  DEFAULT_EXECD_VERSION_ALLOWED,
  EXECD_VERSION_RANGE_RE,
} from "@muzzle/protocol/execd";
import { DEFAULT_EXCLAVE_TCP_PORT, MAX_PORT } from "@muzzle/protocol/vocabulary";
import { parseServerCertPins } from "@muzzle/protocol/x509";
import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  Transform,
  Trim,
  ValidateBy,
  type ValidationArguments,
  Validator,
  type ValidatorClass,
} from "@muzzle/validator";
import { embeddedVersion, normalizeVersion, UNKNOWN_VERSION } from "./version";

/**
 * Exclave binary configuration. In production every value is embedded at
 * build time via `MUZZLE_EMBED_*` (see clients/basic/build.sh); the plain
 * env names remain as a fallback for local development and tests.
 */
export interface Config {
  baseUrl: string;
  /**
   * The exclave id this binary was built for (`MUZZLE_EMBED_EXCLAVE_ID`).
   *
   * Not needed to serve MCP calls — the mTLS certificate carries the identity —
   * but `sudo ./muzzle-mcp --sudo-gate` needs it to name itself in
   * `host.json`'s `allowedExclaves` and to resolve its user-owned runtime dir
   * `~/.local/share/muzzle/<exclaveId>/` (sudo-gate/paths.ts).
   * Empty when the binary was built without it; the installer refuses rather
   * than guessing.
   */
  exclaveId: string;
  /** Exclave mTLS TCP port (muzzle-tcp-v2). */
  tcpPort: number;
  /**
   * Legacy embedded mTLS identity (pre-0.10.10 provisioning): the self-signed
   * client certificate (PEM), embedded at build time (`MUZZLE_EMBED_CLIENT_CERT`).
   * OPTIONAL since 0.10.10: enrollment-era binaries carry no private key and
   * enroll their own keypair at first run (see `channel/enroll.ts`), so both
   * `clientCert` and `clientKey` may be absent — exactly one present is a
   * config error. When present, this identity wins over any stored or
   * enrolled one.
   */
  clientCert?: string;
  /** Private key (PEM) matching `clientCert`; same legacy-embed semantics. */
  clientKey?: string;
  /**
   * 0.10.10 enrollment credential (`MUZZLE_EMBED_ENROLL_TOKEN`): the Bearer
   * token the binary presents to `POST /api/exclaves/:id/enroll` to get a
   * client certificate for its own freshly generated keypair at first run.
   * A secret — never logged. Absent on legacy-embed builds; required only
   * when no embedded or stored identity exists.
   */
  enrollToken?: string;
  /**
   * 0.10.11 explicit opt-in allowing CSR enrollment over plain HTTP
   * (`MUZZLE_EMBED_ENROLL_ALLOW_HTTP=1` embedded at build time, or the runtime
   * env `MUZZLE_ENROLL_ALLOW_HTTP`). Absent/false is the fail-closed default:
   * the enrollment scheme gate stays https-only (loopback http excepted).
   * Only for HTTP inside an already-encrypted private network
   * (Tailscale/WireGuard) — never plaintext internet. Optional in the
   * interface so hand-built configs keep the strict default.
   */
  enrollAllowHttp?: boolean;
  /** Primary server TLS certificate (PEM), pinned as a trust anchor. */
  serverCert: string;
  /** All trusted server certs (PEM); any fingerprint256 match is accepted (rotation: [current, next]). */
  serverCerts: string[];
  /** Unix socket of the host root executor; the agent never runs commands itself. */
  execdSocketPath: string;
  /**
   * The range of `muzzle-execd` versions this exclave accepts (`*` by default;
   * `^MAJOR.MINOR.PATCH` or an exact SemVer — see `@muzzle/protocol/execd`).
   * Reported in the posture as `execdVersionAllowed`; the Hub blocks the sudo
   * gate when the host's executor version falls outside it. Embedded at build
   * time (`MUZZLE_EMBED_EXECD_VERSION_ALLOWED`); the plain env name is the
   * local-dev/test fallback.
   */
  execdVersionAllowed: string;
  /**
   * The product version this binary was built with (`MUZZLE_EMBED_VERSION`,
   * embedded by the Hub that compiled it); `unknown` when the build carried
   * none. Reported by `--version`, advertised in ATTEST and in the MCP
   * `serverInfo`.
   */
  version: string;
}

export interface ConfigInput {
  baseUrl?: string;
  exclaveId?: string;
  tcpPort?: number;
  clientCert?: string;
  clientKey?: string;
  enrollToken?: string;
  enrollAllowHttp?: boolean;
  serverCert?: string;
  serverCerts?: string[];
  execdSocketPath?: string;
  execdVersionAllowed?: string;
  version?: string;
}

/**
 * One candidate `execdVersionAllowed`, validated through `@muzzle/validator`
 * against the shared range syntax (`*`, `^X.Y.Z`, exact SemVer) — never a
 * hand-rolled check. Blank reads as absent; an invalid value is dropped to the
 * default `*` with a loud warning, because a hand-edited build variable must
 * not keep the binary from starting.
 */
class ExecdVersionAllowedDto extends Validator {
  @Matches(EXECD_VERSION_RANGE_RE, 'expected "*", "^X.Y.Z" or an exact SemVer')
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

/** Validated range for one candidate, or the `*` default when absent/invalid. */
export function normalizeExecdVersionAllowed(raw: string | undefined): string {
  const result = ExecdVersionAllowedDto.validate({ value: raw });
  if (!result.ok) {
    if (raw !== undefined && raw.trim() !== "") {
      console.warn(
        `[muzzle-exclave] execdVersionAllowed ${JSON.stringify(raw)} is not "*", "^X.Y.Z" ` +
          `or an exact SemVer; falling back to "${DEFAULT_EXECD_VERSION_ALLOWED}".`,
      );
    }
    return DEFAULT_EXECD_VERSION_ALLOWED;
  }
  return result.value.value ?? DEFAULT_EXECD_VERSION_ALLOWED;
}

/**
 * `MUZZLE_TRAFFIC_TAG` (0.9.13): an optional closed-whitelist tag marking this
 * binary's traffic as harness/regression/latency/soak/e2e/test, so the Hub can
 * filter it out of product metrics through `ops_log.traffic_tag`. Blank or
 * absent reads as untagged (a real agent); an unknown value is ignored —
 * never emitted — so a typo cannot smuggle arbitrary text onto the wire.
 * Unlike the `MUZZLE_EMBED_*` build variables this is a plain runtime env
 * read: a harness sets it at launch, not at build time.
 */
class TrafficTagEnvDto extends Validator {
  @IsIn(TRAFFIC_TAG_VALUES, {
    message: (args) => `is not a whitelisted traffic tag (${JSON.stringify(args.value)})`,
  })
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

/**
 * The HELLO capability token for the env's traffic tag (`traffic_tag:<value>`),
 * or null when `MUZZLE_TRAFFIC_TAG` is absent, blank or not whitelisted. The
 * token rides the same HELLO capabilities list as `browser_direct_media_v1`;
 * older Hubs ignore the unknown token and older clients omit it — both directions
 * stay wire-compatible with no protocol version bump.
 */
export function trafficTagCapabilityFromEnv(env: NodeJS.ProcessEnv = process.env): string | null {
  const result = TrafficTagEnvDto.validate({ value: env.MUZZLE_TRAFFIC_TAG });
  const tag = result.ok ? result.value.value : undefined;
  return tag === undefined ? null : `${TRAFFIC_TAG_CAPABILITY_PREFIX}${tag}`;
}

// --- config DTOs (AGENTS.md: env/build-var parsing goes through
// @muzzle/validator, never handwritten typeof/trim/Number.is* checks) ----------
//
// The `process.env.MUZZLE_EMBED_*` reads in `getConfig` stay LITERAL member
// expressions on purpose: `bun build --compile --env="MUZZLE_EMBED_*"` only
// inlines those. The assembled candidate is what goes through the DTO.

const BASE_URL_MESSAGE = "BASE_URL is required";
const SERVER_CERT_MESSAGE = "SERVER_CERT is required";
const LEGACY_MTLS_MESSAGE =
  "Incomplete legacy mTLS credentials: CLIENT_CERT and CLIENT_KEY must be set together";
const ENROLL_TOKEN_MESSAGE = "ENROLL_TOKEN must be a string";

/** `BASE_URL`: present and non-empty (no trim — a padded URL is kept verbatim). */
class BaseUrlDto extends Validator {
  @IsNotEmpty(BASE_URL_MESSAGE)
  @IsString(BASE_URL_MESSAGE)
  baseUrl: string;
}

/**
 * Exclave TCP port: `Number()` coercion quirks and all, then an integer in
 * 1..65535 (the shared protocol MAX_PORT) — a port above 65535 is not a
 * usable port and must never reach the dialer.
 */
class TcpPortDto extends Validator {
  @Max(MAX_PORT)
  @Min(1)
  @IsInt()
  @CoerceNumber()
  value: number;
}

/** `undefined`, `null` or `""` mean "not set" — the same rule `@IsBlankAsAbsent` applies. */
function isPresent(value: unknown): boolean {
  return value !== undefined && value !== null && value !== "";
}

/**
 * The legacy mTLS identity pair and the server pin. Since 0.10.10 the client
 * cert/key are OPTIONAL (enrollment-era binaries carry no private key): both
 * non-empty or both absent is valid, exactly one present is not. The pair
 * rule is a cross-field check, so it rides `@ValidateBy` on `clientKey`
 * (declared closest to the field, so it runs BEFORE `@IsBlankAsAbsent` can
 * stop the chain on a blank value) and reads the raw sibling from
 * `args.object`. `serverCert` stays REQUIRED — the pin is the trust anchor
 * every identity mode needs.
 */
class LegacyIdentityDto extends Validator {
  @IsString(LEGACY_MTLS_MESSAGE)
  @IsBlankAsAbsent()
  @ValidateBy({
    name: "legacyIdentityPair",
    validator: (value: unknown, args: ValidationArguments) =>
      isPresent((args.object as Record<string, unknown>).clientCert) === isPresent(value),
    defaultMessage: LEGACY_MTLS_MESSAGE,
  })
  clientKey?: string;

  @IsString(LEGACY_MTLS_MESSAGE)
  @IsBlankAsAbsent()
  clientCert?: string;

  @IsNotEmpty(SERVER_CERT_MESSAGE)
  @IsString(SERVER_CERT_MESSAGE)
  serverCert: string;
}

/** The 0.10.10 enrollment token: an optional string, blank reads as absent. */
class EnrollTokenDto extends Validator {
  @IsString(ENROLL_TOKEN_MESSAGE)
  @IsBlankAsAbsent()
  value?: string;
}

/**
 * Strict boolean DTO for the 0.10.11 HTTP-enrollment opt-in: only the explicit
 * keywords parse — blank reads as absent, anything else is junk the caller
 * warns about and fails closed on. A security opt-in must not let a typo read
 * as enabled. Decorator order is TC39 bottom-up (constraint on top, base
 * decorators below), mirroring the server's StrictBooleanEnvDto.
 */
class EnrollAllowHttpDto extends Validator {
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

/**
 * Strict boolean parse of the HTTP-enrollment opt-in (0.10.11): the explicit
 * truthy keywords (`1`/`true`/`yes`, any case, trimmed) enable it; absent,
 * blank, an explicit falsy keyword or junk read as false — junk warns loudly.
 * Fail-closed by construction: a misconfigured flag can never silently enable
 * plaintext enrollment.
 */
export function parseEnrollAllowHttp(raw: string | undefined): boolean {
  const result = EnrollAllowHttpDto.validate<{ value?: string }>({ value: raw });
  if (result.ok) {
    const value = result.value.value;
    return value === "1" || value === "true" || value === "yes";
  }
  if (raw !== undefined && raw.trim() !== "") {
    console.warn(
      `[muzzle-exclave] HTTP-enrollment opt-in ${JSON.stringify(raw)} is not a boolean; ` +
        "failing closed (plain-HTTP enrollment stays refused).",
    );
  }
  return false;
}

/** Trimmed optional string: blank reads as absent, so the caller applies the default. */
class TrimmedStringDto extends Validator {
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

/** Validated trimmed string for one candidate, or `undefined` when absent/blank. */
function trimmedOrUndefined(
  Dto: ValidatorClass<{ value?: string }>,
  raw: string | undefined,
): string | undefined {
  const result = Dto.validate<{ value?: string }>({ value: raw });
  return result.ok ? result.value.value : undefined;
}

/** Throws the DTO's first issue as a plain Error (the messages are the contract). */
function throwFirstIssue(result: { ok: boolean; issues: { message: string }[] }): never {
  throw new Error(result.issues[0]?.message ?? "Invalid input.");
}

/** Result of reading the multi-pin env var: a usable list, or why it is unusable. */
export interface ServerCertsEnvResult {
  certs?: string[];
  problem?: string;
}

/**
 * Inspects the multi-pin env var (`MUZZLE_EMBED_SERVER_CERTS` / `SERVER_CERTS`,
 * JSON array of PEMs). An unusable value is reported, not swallowed — the
 * single-pin fallback is what later turns a rotation into a mass 4402. The shared
 * parser also has to parse every entry: a PEM that is not a certificate would
 * otherwise throw only when the session starts.
 */
export function inspectServerCertsEnv(raw: string | undefined): ServerCertsEnvResult {
  return parseServerCertPins(raw);
}

export function getConfig(input: ConfigInput = {}): Config {
  // Literal `process.env.MUZZLE_EMBED_*` member reads: build.sh inlines them
  // via `--env="MUZZLE_EMBED_*"`, so they must stay as written (see version.ts).
  const baseUrlResult = BaseUrlDto.validate({
    baseUrl: input.baseUrl ?? process.env.MUZZLE_EMBED_BASE_URL ?? process.env.BASE_URL,
  });
  if (!baseUrlResult.ok) throwFirstIssue(baseUrlResult);
  const baseUrl = baseUrlResult.value.baseUrl;

  const tcpPortResult = TcpPortDto.validate({
    value:
      input.tcpPort ??
      process.env.MUZZLE_EMBED_EXCLAVE_TCP_PORT ??
      process.env.EXCLAVE_TCP_PORT ??
      String(DEFAULT_EXCLAVE_TCP_PORT),
  });
  const tcpPort = tcpPortResult.ok ? tcpPortResult.value.value : DEFAULT_EXCLAVE_TCP_PORT;

  const clientCert =
    input.clientCert ?? process.env.MUZZLE_EMBED_CLIENT_CERT ?? process.env.CLIENT_CERT;
  const clientKey =
    input.clientKey ?? process.env.MUZZLE_EMBED_CLIENT_KEY ?? process.env.CLIENT_KEY;
  // 0.10.10: the enrollment credential. Same literal-member-expression rule
  // as the other embedded values — build.sh inlines `MUZZLE_EMBED_*` via
  // `--env="MUZZLE_EMBED_*"`, so the reads must stay literal.
  const enrollToken =
    input.enrollToken ??
    process.env.MUZZLE_EMBED_ENROLL_TOKEN ??
    process.env.MUZZLE_ENROLL_TOKEN ??
    process.env.ENROLL_TOKEN;
  const pinsEnv = inspectServerCertsEnv(
    process.env.MUZZLE_EMBED_SERVER_CERTS ?? process.env.SERVER_CERTS,
  );
  if (pinsEnv.problem) {
    console.warn(
      `[muzzle-exclave] MUZZLE_EMBED_SERVER_CERTS/SERVER_CERTS ${pinsEnv.problem}; ` +
        `trusting only MUZZLE_EMBED_SERVER_CERT. During a certificate rotation this ` +
        `binary rejects the other certificate with 4402.`,
    );
  }
  const serverCertsInput = input.serverCerts ?? pinsEnv.certs;
  const serverCert =
    input.serverCert ??
    process.env.MUZZLE_EMBED_SERVER_CERT ??
    process.env.SERVER_CERT ??
    serverCertsInput?.[0];

  const identityResult = LegacyIdentityDto.validate({ clientCert, clientKey, serverCert });
  if (!identityResult.ok) throwFirstIssue(identityResult);
  // serverCert is narrowed to a non-empty string; clientCert/clientKey stay
  // optional (both present, or both absent since 0.10.10).
  const creds = identityResult.value;

  const enrollTokenResult = EnrollTokenDto.validate({ value: enrollToken });
  if (!enrollTokenResult.ok) throwFirstIssue(enrollTokenResult);
  const validatedEnrollToken = enrollTokenResult.value.value;

  // 0.10.11: the explicit HTTP-enrollment opt-in. Same literal-member-expression
  // rule as the other embedded values — build.sh inlines `MUZZLE_EMBED_*` via
  // `--env="MUZZLE_EMBED_*"`, so the reads must stay literal. Either the
  // embedded build flag or the runtime env enables it; anything else fails
  // closed (false).
  const enrollAllowHttp =
    input.enrollAllowHttp ??
    (parseEnrollAllowHttp(process.env.MUZZLE_EMBED_ENROLL_ALLOW_HTTP) ||
      parseEnrollAllowHttp(process.env.MUZZLE_ENROLL_ALLOW_HTTP));

  // With both set, the single pin stays authoritative as `serverCert` and is always trusted too.
  const serverCerts =
    serverCertsInput === undefined
      ? [creds.serverCert]
      : serverCertsInput.includes(creds.serverCert)
        ? serverCertsInput
        : [creds.serverCert, ...serverCertsInput];

  // An explicit input wins; the env value is trimmed and an empty-after-trim
  // env reads as unset, so a stray `MUZZLE_EXECD_SOCKET=""` cannot point the
  // client at an empty path.
  const execdSocketPath =
    input.execdSocketPath ??
    trimmedOrUndefined(TrimmedStringDto, process.env.MUZZLE_EXECD_SOCKET) ??
    DEFAULT_EXECD_SOCKET_PATH;

  // Same literal-member-expression rule as the other embedded values: build.sh
  // inlines `MUZZLE_EMBED_*` via `--env="MUZZLE_EMBED_*"`, so the reads must
  // stay literal `process.env.…` expressions.
  const execdVersionAllowed =
    input.execdVersionAllowed ??
    normalizeExecdVersionAllowed(
      process.env.MUZZLE_EMBED_EXECD_VERSION_ALLOWED ?? process.env.MUZZLE_EXECD_VERSION_ALLOWED,
    );

  // Trimmed like the socket path: an empty-after-trim build variable reads as
  // "not embedded" instead of pointing at `~/.local/share/muzzle//`.
  const exclaveId =
    trimmedOrUndefined(
      TrimmedStringDto,
      input.exclaveId ?? process.env.MUZZLE_EMBED_EXCLAVE_ID ?? process.env.EXCLAVE_ID ?? "",
    ) ?? "";

  // A binary built without `MUZZLE_EMBED_VERSION` (a local build, a test)
  // reports `unknown` rather than an empty string on the wire. An explicit
  // input is normalized the same way — a trimmed product SemVer or nothing, so
  // a bogus value cannot reach the wire. Both env reads are literal member
  // expressions on purpose: `bun build --compile --env=MUZZLE_EMBED_*` only
  // inlines those (see `version.ts`).
  const version =
    (input.version === undefined
      ? embeddedVersion({
          MUZZLE_EMBED_VERSION: process.env.MUZZLE_EMBED_VERSION,
          MUZZLE_VERSION: process.env.MUZZLE_VERSION,
        })
      : normalizeVersion(input.version)) || UNKNOWN_VERSION;

  return {
    baseUrl,
    exclaveId,
    tcpPort,
    clientCert: creds.clientCert,
    clientKey: creds.clientKey,
    enrollToken: validatedEnrollToken,
    enrollAllowHttp,
    serverCert: creds.serverCert,
    serverCerts,
    execdSocketPath,
    execdVersionAllowed,
    version,
  };
}
