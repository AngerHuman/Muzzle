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
 * Reads the build-embedded version; empty when the build carried none. Trimmed
 * like every other `MUZZLE_EMBED_*` value, so a stray empty string reads as
 * "not embedded" and falls through to the plain env name.
 */
export function embeddedVersion(env: Record<string, string | undefined> = BUILD_ENV): string {
  const embedded = (env.MUZZLE_EMBED_VERSION ?? "").trim();
  return embedded.length > 0 ? embedded : (env.MUZZLE_VERSION ?? "").trim();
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
