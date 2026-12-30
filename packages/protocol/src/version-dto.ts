/**
 * The shared product-version DTO and `version.txt` line parser (0.10.13
 * DRY-05): ONE owner for the SemVer rule that the Hub
 * (server/src/core/version.ts), the navigator (navigator/src/version.ts) and
 * the exclave client (clients/basic/src/version.ts) used to redeclare
 * independently — three decorator stacks that could drift apart.
 *
 * The pattern and the length cap come from `@muzzle/protocol/vocabulary`;
 * this module owns the decorator stack and the refusal text, so every surface
 * accepts exactly the same version lines. The client additionally reads a
 * blank value as "not set" (its build-env fallback chain) — that is a caller
 * concern, not a different rule: a blank trims to "" and fails the pattern,
 * which the client maps to its absent case.
 *
 * Runtime-pure (no node:/bun: imports), like the rest of `@muzzle/protocol`.
 */

import { IsString, Matches, MaxLength, Trim, Validator } from "@muzzle/validator";
import { MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_RE } from "./vocabulary";

/** The one refusal text for anything that is not one product version line. */
export const PRODUCT_VERSION_MESSAGE = "expected a SemVer like 0.2.0";

/** One trimmed `version.txt` line: the only version this product admits. */
export class ProductVersionDto extends Validator {
  @Matches(PRODUCT_VERSION_RE, PRODUCT_VERSION_MESSAGE)
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_MESSAGE)
  @Trim()
  @IsString(PRODUCT_VERSION_MESSAGE)
  version: string;
}

/**
 * Validates one raw `version.txt` line; `source` only names the file in the
 * error. Throws rather than let a surface serve a bogus version.
 */
export function parseProductVersionLine(raw: string, source = "version.txt"): string {
  const result = ProductVersionDto.validate({ version: raw });
  if (!result.ok) {
    throw new Error(`${source}: ${PRODUCT_VERSION_MESSAGE}, got ${JSON.stringify(raw)}`);
  }
  return result.value.version;
}
