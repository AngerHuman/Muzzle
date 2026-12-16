import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_RE } from "@muzzle/protocol/vocabulary";
import { IsBlankAsAbsent, IsString, Matches, MaxLength, Trim } from "@muzzle/validator";
import { compileDto } from "./validation";

/**
 * The Muzzle product version: one SemVer for the Hub, the web console and every
 * exclave binary this Hub builds (see `docs/versioning.md`).
 *
 * `version.txt` at the repository root is the single source of truth. The Hub
 * runs from source under Bun, so it reads the file at startup; a compiled
 * exclave binary cannot (there is no repository next to it), so the same value
 * is embedded into the artifact at build time — `features/exclaves/build.ts`
 * forwards it as `MUZZLE_EMBED_VERSION`.
 */

/** The shared product SemVer shape (`@muzzle/protocol/vocabulary`), re-exported for callers. */
export { PRODUCT_VERSION_RE };

/** One message for everything that is not one product version line. */
const SEMVER_MESSAGE = "expected a SemVer like 0.2.0";

/** One trimmed `version.txt` line: the only version this product admits. */
class ProductVersionDto {
  @Matches(PRODUCT_VERSION_RE, SEMVER_MESSAGE)
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH, SEMVER_MESSAGE)
  @Trim()
  @IsString(SEMVER_MESSAGE)
  version: string;

  static readonly validator = compileDto(ProductVersionDto);
}

/**
 * A commit reference as the image carries it (`MUZZLE_COMMIT`: a short sha or a
 * tag, `unknown` when the build passed none). A value with anything else in it
 * is not a commit and reads as "not set".
 */
const COMMIT_RE = /^[0-9A-Za-z._-]+$/;
const COMMIT_MAX_LENGTH = 64;

/** Blank reads as absent, so `MUZZLE_COMMIT="  "` falls back instead of reporting spaces. */
class BuildCommitDto {
  @Matches(COMMIT_RE)
  @MaxLength(COMMIT_MAX_LENGTH)
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  commit?: string;

  static readonly validator = compileDto(BuildCommitDto);
}

/** Absolute path of the repository-root `version.txt`, resolved from this module. */
export const PRODUCT_VERSION_FILE = fileURLToPath(new URL("../../../version.txt", import.meta.url));

/** Validates one `version.txt` line; `source` only names the file in the error. */
export function parseProductVersion(raw: string, source = "version.txt"): string {
  const result = ProductVersionDto.validator.validate({ version: raw });
  if (!result.ok) {
    throw new Error(
      `${source}: ${result.issues[0]?.message ?? SEMVER_MESSAGE}, got ${JSON.stringify(raw)}`,
    );
  }
  return result.value.version;
}

/** Reads and validates a `version.txt`; throws rather than serve a bogus version. */
export function readProductVersion(path = PRODUCT_VERSION_FILE): string {
  return parseProductVersion(readFileSync(path, "utf8"), path);
}

/** The Hub's own version, read once at startup. */
export const PRODUCT_VERSION = readProductVersion();

/**
 * Commit the running image was built from (`MUZZLE_COMMIT`, set as a Docker
 * build arg). `dev` when the server runs from a working tree.
 */
export function buildCommit(env: Record<string, string | undefined> = process.env): string {
  const result = BuildCommitDto.validator.validate({ commit: env.MUZZLE_COMMIT });
  return result.ok ? (result.value.commit ?? "dev") : "dev";
}

interface SemverParts {
  core: [number, number, number];
  pre: string[];
}

/**
 * Parses the SemVer parts this product emits. `null` for anything else, so an
 * exclave that reported a hand-edited version cannot crash the Hub.
 */
function parseSemver(value: string): SemverParts | null {
  const result = ProductVersionDto.validator.validate({ version: value });
  if (!result.ok) return null;
  const version = result.value.version;

  // Build metadata (`+sha`) never takes part in precedence, and the
  // pre-release is everything between the first `-` and the `+`.
  const withoutBuild = version.split("+")[0] ?? "";
  const dash = withoutBuild.indexOf("-");
  const core = dash === -1 ? withoutBuild : withoutBuild.slice(0, dash);
  const pre = dash === -1 ? [] : withoutBuild.slice(dash + 1).split(".");
  const [major = "0", minor = "0", patch = "0"] = core.split(".");
  return { core: [Number(major), Number(minor), Number(patch)], pre };
}

/**
 * Orders two SemVer strings: negative when `a` precedes `b`, positive when it
 * follows, `0` when equal. Build metadata is ignored, and a pre-release ranks
 * below its release (`0.2.0-rc.1 < 0.2.0`), per SemVer 2.0.0 §11.
 */
export function compareSemver(a: string, b: string): number | null {
  const left = parseSemver(a);
  const right = parseSemver(b);
  if (!left || !right) return null;

  for (let index = 0; index < 3; index += 1) {
    const diff = (left.core[index] ?? 0) - (right.core[index] ?? 0);
    if (diff !== 0) return diff < 0 ? -1 : 1;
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
    if (leftNumeric && rightNumeric) return Number(leftPart) < Number(rightPart) ? -1 : 1;
    if (leftNumeric) return -1;
    if (rightNumeric) return 1;
    return leftPart < rightPart ? -1 : 1;
  }
  return 0;
}

/**
 * Whether an exclave binary is older than the Hub that is running it. The
 * comparison is deliberately soft: `null` (never attested), a non-SemVer value
 * and an equal-or-newer version all read as "not outdated", so a mismatch never
 * fails a handshake and never raises a badge on a value this Hub cannot judge.
 */
export function isBinaryVersionOutdated(
  binaryVersion: string | null | undefined,
  hubVersion: string = PRODUCT_VERSION,
): boolean {
  if (!binaryVersion) return false;
  const order = compareSemver(binaryVersion, hubVersion);
  return order !== null && order < 0;
}
