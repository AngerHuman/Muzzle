import { ProductVersionDto } from "@muzzle/protocol/version-dto";

/**
 * The product version this exclave binary carries.
 *
 * A compiled binary has no repository next to it, so it cannot read the root
 * `version.txt` at runtime (the Hub can, and does). The Hub embeds its own
 * version at build time instead: `server/src/features/exclaves/build.ts` puts it
 * in the build environment as `MUZZLE_EMBED_VERSION`, and `build.sh` inlines
 * every `MUZZLE_EMBED_*` variable into the artifact. The plain env name
 * (`MUZZLE_VERSION`, the image's own ARG/ENV) stays as a fallback for a local
 * `./clients/basic/build.sh` run and for tests.
 */

/** Version reported when a binary was built without one embedded. */
export const UNKNOWN_VERSION = "unknown";

/**
 * Trimmed product SemVer for one candidate, or `""` when it is absent or not
 * one. Validated by the SHARED `ProductVersionDto`
 * (`@muzzle/protocol/version-dto`, 0.10.13 DRY-05) — the same rule the Hub
 * applies to its own `version.txt`, length cap included: a blank value trims
 * to "" and fails the pattern, which reads here as "not set" so a stray empty
 * `MUZZLE_EMBED_VERSION` falls through to the next source instead of blanking
 * the version. An invalid value is dropped the same way — a hand-edited build
 * variable must not keep the binary from starting.
 */
export function normalizeVersion(value: string | undefined): string {
  const result = ProductVersionDto.validate({ version: value });
  return result.ok ? result.value.version : "";
}

/**
 * The literal `process.env` reads are load-bearing: `bun build --compile
 * --env=MUZZLE_EMBED_*` rewrites literal member expressions only, so reading
 * the env through a helper (`readEnv(process.env)`) would embed nothing at all
 * and every binary would report `unknown`. Tests pass their own object to
 * {@link embeddedVersion} instead.
 */
const BUILD_ENV: Record<string, string | undefined> = {
  MUZZLE_EMBED_VERSION: process.env.MUZZLE_EMBED_VERSION,
  MUZZLE_VERSION: process.env.MUZZLE_VERSION,
};

/**
 * Reads the build-embedded version; empty when the build carried none. The
 * Hub-embedded name wins, the plain env name is the local-build fallback.
 */
export function embeddedVersion(env: Record<string, string | undefined> = BUILD_ENV): string {
  return normalizeVersion(env.MUZZLE_EMBED_VERSION) || normalizeVersion(env.MUZZLE_VERSION);
}

/** The version this binary was built with (may be empty; see {@link BUILD_VERSION}). */
export const EMBEDDED_VERSION = embeddedVersion();

/**
 * What ATTEST `binaryVersion`, the MCP `serverInfo.version` and `--version`
 * report: the embedded product version, or `unknown` for a binary built without
 * one rather than an empty string on the wire.
 */
export const BUILD_VERSION = EMBEDDED_VERSION || UNKNOWN_VERSION;

/** True for the early `muzzle-mcp --version` invocation (handled before config). */
export function isVersionInvocation(argv: readonly string[]): boolean {
  return argv.includes("--version");
}
