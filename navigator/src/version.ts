/**
 * The navigator's product version — the SAME `version.txt` owner the Hub
 * reads (docs/versioning.md), not a hardcoded literal (SSOT F14/F25: the
 * health endpoint used to answer a frozen "0.1.0").
 *
 * The module resolves `version.txt` relative to itself, which lands on the
 * repository root in a working tree and on `/app/version.txt` in the
 * navigator image (the Dockerfile COPYs the root file there), so one file
 * serves both. Like the Hub, the navigator throws at startup rather than
 * serve a bogus version.
 */

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_RE } from "@muzzle/protocol/vocabulary";
import { IsString, Matches, MaxLength, Trim, Validator } from "@muzzle/validator";

/** One message for everything that is not one product version line. */
const SEMVER_MESSAGE = "expected a SemVer like 0.2.0";

/** One trimmed `version.txt` line: the only version this product admits. */
class ProductVersionDto extends Validator {
  @Matches(PRODUCT_VERSION_RE, SEMVER_MESSAGE)
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH, SEMVER_MESSAGE)
  @Trim()
  @IsString(SEMVER_MESSAGE)
  version: string;
}

/** Absolute path of the product `version.txt`, resolved from this module. */
export const PRODUCT_VERSION_FILE = fileURLToPath(new URL("../../version.txt", import.meta.url));

/** The navigator's own version, read once at startup (the shared owner). */
export const NAVIGATOR_VERSION = (() => {
  const raw = readFileSync(PRODUCT_VERSION_FILE, "utf8");
  const result = ProductVersionDto.validate({ version: raw });
  if (!result.ok) {
    throw new Error(
      `${PRODUCT_VERSION_FILE}: ${result.issues[0]?.message ?? SEMVER_MESSAGE}, got ${JSON.stringify(raw)}`,
    );
  }
  return result.value.version;
})();
