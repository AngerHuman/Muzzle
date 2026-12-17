import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { EXECD_VERSION_RE } from "@muzzle/protocol/execd";
import { compile, IsBlankAsAbsent, IsString, Matches, Trim } from "@muzzle/validator";

/**
 * The execd's OWN SemVer — independent of the Muzzle product version and of any
 * wire protocol constant. `clients/execd/version.txt` holds exactly one
 * `X.Y.Z` line; `build.sh` exports it as `MUZZLE_EXECD_VERSION` and passes
 * `--env="MUZZLE_EXECD_VERSION"`, so `bun build --compile` inlines the literal
 * `process.env.MUZZLE_EXECD_VERSION` read below into the binary. `muzzle-execd
 * --version` prints exactly this string (one line), `probe.version` advertises
 * it, and `sudo-gate` compares installed/reported versions against it.
 *
 * Running from source (`bun src/index.ts`, tests) has no embedded value, so
 * the sibling `version.txt` is read as the fallback; a compiled binary always
 * carries the embedded one, so the file read never runs there.
 */

/** Version reported when neither the embedded value nor the file is available. */
export const UNKNOWN_EXECD_VERSION = "unknown";

/** One candidate execd version, validated like any other version in Muzzle. */
class ExecdVersionDto {
  @Matches(EXECD_VERSION_RE, "expected an execd SemVer like 2.1.0")
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;

  static readonly validator = compile(ExecdVersionDto, { abortEarly: true });
}

/** Trimmed execd SemVer for one candidate, or `""` when it is absent or not one. */
export function normalizeExecdVersion(value: string | undefined): string {
  const result = ExecdVersionDto.validator.validate({ value });
  return result.ok ? (result.value.value ?? "") : "";
}

/**
 * The literal `process.env` read is load-bearing: `bun build --compile
 * --env=MUZZLE_EXECD_VERSION` rewrites literal member expressions only, so
 * reading the env through a helper would embed nothing and every binary would
 * report the file fallback (or `unknown`). Tests pass their own object.
 */
const BUILD_ENV: Record<string, string | undefined> = {
  MUZZLE_EXECD_VERSION: process.env.MUZZLE_EXECD_VERSION,
};

/** The `version.txt` next to this package, read when no value was embedded. */
const VERSION_FILE = fileURLToPath(new URL("../version.txt", import.meta.url));

function devVersionFromFile(): string {
  try {
    return normalizeExecdVersion(readFileSync(VERSION_FILE, "utf8"));
  } catch {
    // A compiled binary has no repository next to it; build.sh always embeds
    // the value there, so this branch is source/dev only.
    return "";
  }
}

/** The version this binary was built with; `unknown` when neither source had one. */
export const EXECD_VERSION =
  normalizeExecdVersion(BUILD_ENV.MUZZLE_EXECD_VERSION) ||
  devVersionFromFile() ||
  UNKNOWN_EXECD_VERSION;
