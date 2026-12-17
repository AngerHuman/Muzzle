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
  compile,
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
} from "@muzzle/validator";

class ManifestDto {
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

  static readonly validator = compile(ManifestDto, { abortEarly: true });
}

/** `update.check` answer: a manifest, or an explicit `null` (nothing offered). */
class CheckAnswerDto {
  @ValidateNested({ message: "must be an object or null" })
  @Type(() => ManifestDto)
  @IsNullable()
  manifest: ManifestDto | null;

  static readonly validator = compile(CheckAnswerDto, { abortEarly: true });
}

class ChunkDto {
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

  static readonly validator = compile(ChunkDto, { abortEarly: true });
}

/** The manifest in `answer`, or `null` when the Hub offers nothing. */
export function parseUpdateManifest(answer: Record<string, unknown>): UpdateManifest | null {
  const envelope = CheckAnswerDto.validator.validate({ manifest: answer.manifest ?? null });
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
  const parsed = ChunkDto.validator.validate(answer);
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
