/**
 * Validates the two `update.*` answers (`docs/design/self-update.md`).
 *
 * The Hub is trusted — the tunnel is mutually authenticated — but a version, a
 * digest and a size are exactly the values an update decision is made on, so
 * they are checked against the shared bounds before they can reach the staging
 * code. A malformed answer is a failed update, never a partial install.
 */

import {
  MAX_UPDATE_ARTIFACT_BYTES,
  SHA256_HEX_RE,
  type UpdateChunk,
  type UpdateManifest,
} from "@muzzle/protocol/update";
import { MAX_PRODUCT_VERSION_LENGTH, PRODUCT_VERSION_RE } from "@muzzle/protocol/vocabulary";
import {
  type CompileOptions,
  IsBoolean,
  IsInt,
  IsNullable,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  Type,
  ValidateNested,
  Validator,
} from "@muzzle/validator";

class ManifestDto extends Validator {
  @Matches(PRODUCT_VERSION_RE, { message: "is not a product SemVer" })
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH)
  @IsString()
  version: string;

  @Matches(SHA256_HEX_RE, { message: "is not a sha256 hex digest" })
  @IsString()
  sha256: string;

  @Max(MAX_UPDATE_ARTIFACT_BYTES, { message: "exceeds the artifact size cap" })
  @Min(1, { message: "must be a positive byte count" })
  @IsInt()
  sizeBytes: number;

  @IsBoolean()
  allowDowngrade: boolean;
}

/** `update.check` answer: a manifest, or an explicit `null` (nothing offered).
 *
 * The `manifest` key itself is REQUIRED: an answer that omits it is malformed,
 * not "nothing offered" — a Hub that cannot name its own answer fails closed
 * (0.10.5 T2). Validating the raw answer (not a re-built `{ manifest }`
 * object) is what makes an absent key fail: `undefined` reaches
 * `@ValidateNested` and is refused.
 */
class CheckAnswerDto extends Validator {
  @ValidateNested({ message: "must be an object or null" })
  @Type(() => ManifestDto)
  @IsNullable()
  manifest: ManifestDto | null;
}

class ChunkDto extends Validator {
  @Max(MAX_UPDATE_ARTIFACT_BYTES)
  @Min(0)
  @IsInt()
  offset: number;

  @IsString()
  dataBase64: string;

  @IsBoolean()
  eof: boolean;

  @Max(MAX_UPDATE_ARTIFACT_BYTES)
  @Min(1)
  @IsInt()
  sizeBytes: number;
}

/** The manifest in `answer`, or `null` when the Hub offers nothing. */
export function parseUpdateManifest(answer: Record<string, unknown>): UpdateManifest | null {
  const envelope = CheckAnswerDto.validate(answer);
  if (!envelope.ok) {
    throw new Error(
      `muzzle: update.check returned a malformed manifest (${envelope.issues[0]?.message ?? "invalid"})`,
    );
  }
  const manifest = envelope.value.manifest;
  if (manifest === null) return null;
  return {
    version: manifest.version,
    sha256: manifest.sha256,
    sizeBytes: manifest.sizeBytes,
    allowDowngrade: manifest.allowDowngrade,
  };
}

/**
 * Decodes one chunk. The answer is checked for internal consistency too: the
 * offset must be the one asked for, the payload must not decode past the
 * declared size, and `eof` may only be true at the end. A Hub that lies here is
 * a failed update, not a short read.
 */
export function parseUpdateChunk(
  answer: Record<string, unknown>,
  expected: { offset: number; length: number },
): UpdateChunk {
  const parsed = ChunkDto.validate(answer);
  if (!parsed.ok) {
    throw new Error(
      `muzzle: update.fetch returned a malformed chunk (${parsed.issues[0]?.message ?? "invalid"})`,
    );
  }
  const chunk = parsed.value;
  if (chunk.offset !== expected.offset) {
    throw new Error(
      `muzzle: update.fetch answered offset ${chunk.offset}, asked ${expected.offset}`,
    );
  }
  const bytes = decodeBase64(chunk.dataBase64);
  if (bytes === null) throw new Error("muzzle: update.fetch returned undecodable data");
  if (bytes.byteLength > expected.length) {
    throw new Error("muzzle: update.fetch returned more bytes than asked for");
  }
  if (chunk.eof && chunk.offset + bytes.byteLength !== chunk.sizeBytes) {
    throw new Error("muzzle: update.fetch claimed eof before the end of the artifact");
  }
  return {
    offset: chunk.offset,
    dataBase64: chunk.dataBase64,
    eof: chunk.eof,
    sizeBytes: chunk.sizeBytes,
  };
}

/** Strict base64 decode: `null` for anything that is not valid base64. */
export function decodeBase64(value: string): Uint8Array | null {
  try {
    // `atob` rejects unknown characters, so a truncated or padded-wrong payload
    // cannot silently become fewer bytes than the Hub meant to send.
    const binary = atob(value);
    const out = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) out[index] = binary.charCodeAt(index);
    return out;
  } catch {
    return null;
  }
}

/** Optional pass-through used by tests and by the posture builder. */
export type { UpdateChunk, UpdateManifest };

/** The on-disk pin for a staged update (`staged.json`): version + sha256. */
export interface StagedMarker {
  version: string;
  sha256: string;
}

/** The staged marker's shape; a broken marker fails closed (reads as `null`). */
class StagedMarkerDto extends Validator {
  // Strict: a marker with unknown keys is tampered with, not merely noisy.
  static override readonly validateOptions: CompileOptions = {
    abortEarly: true,
    unknownKeys: "reject",
  };

  @Matches(PRODUCT_VERSION_RE, { message: "is not a product SemVer" })
  @MaxLength(MAX_PRODUCT_VERSION_LENGTH)
  @IsString()
  version: string;

  @Matches(SHA256_HEX_RE, { message: "is not a sha256 hex digest" })
  @IsString()
  sha256: string;
}

/**
 * Parses a staged marker file. Anything that is not exactly `{ version,
 * sha256 }` with a product SemVer and a sha256 hex digest reads as `null`:
 * recovery and the activation swap treat a broken marker as "no trustworthy
 * staged update" and refuse to act on it (fail closed, 0.10.5 T2).
 */
export function parseStagedMarker(contents: string): StagedMarker | null {
  let raw: unknown;
  try {
    raw = JSON.parse(contents);
  } catch {
    return null;
  }
  const parsed = StagedMarkerDto.validate(raw);
  if (!parsed.ok) return null;
  return { version: parsed.value.version, sha256: parsed.value.sha256 };
}
