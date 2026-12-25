/**
 * DTOs for the egress/media wire shapes shared by the Hub, the navigator
 * client and the exclave client.
 *
 * This module is deliberately SEPARATE from ./egress-policy: that module stays
 * pure and dependency-free (low-level wire constants both sides must agree
 * on), while the DTOs here are structured-input validation and therefore go
 * through @muzzle/validator (AGENTS.md) — the same split @muzzle/wire uses.
 *
 * Every consumer that today duplicate-declares one of these shapes imports
 * the DTO from here instead, so the wire contract cannot drift between the
 * Hub, the navigator client and the exclave client.
 */
import {
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  MaxLength,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import {
  DOWNLOAD_FILENAME_MAX_LENGTH,
  DOWNLOAD_FILENAME_RE,
  type DownloadArtifactDescriptor,
  MEDIA_ARTIFACT_ID_RE,
  MEDIA_ARTIFACT_MIME_TYPES,
  MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES,
  MEDIA_MAX_VIDEO_ARTIFACT_BYTES,
  MEDIA_RANGE_HEADER_RE,
  MEDIA_SHA256_RE,
  type MediaArtifactDescriptor,
} from "./egress-policy";

/**
 * The media artifact descriptor (metadata ONLY — never bytes or base64) the
 * navigator stores and returns, the Hub passes through in op results and
 * audit rows, and the exclave client validates before dialing the direct
 * :9444 media path.
 *
 * STRICT options: unknown keys are rejected, not stripped — a descriptor
 * carrying fields this version does not know is a malformed answer, never a
 * silently-partial one. The per-MIME byte cap (2 MiB images, 20 MiB
 * video/webm) is NOT fully expressed here: the DTO bounds byteLength by the
 * largest per-artifact cap and each consumer enforces its own per-MIME cap as
 * domain logic on top (the navigator store, the exclave fetch).
 */
export class MediaArtifactDescriptorDto extends Validator implements MediaArtifactDescriptor {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;

  @IsIn([...MEDIA_ARTIFACT_MIME_TYPES])
  @IsString()
  mimeType: string;

  @Max(MEDIA_MAX_VIDEO_ARTIFACT_BYTES)
  @Min(1)
  @IsInt()
  byteLength: number;

  @Matches(MEDIA_SHA256_RE)
  @IsString()
  sha256: string;

  @Min(0)
  @IsInt()
  expiresAt: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/**
 * The browser file download descriptor (metadata ONLY — never bytes): the
 * shape navigate/act return under `download`, the `browser.downloads` op
 * lists, and the exclave client validates before fetching bytes over the
 * direct :9444 media path (sha256-verified) and writing them to a local
 * destination.
 *
 * STRICT options: unknown keys are rejected. `filename` must already be
 * sanitized (DOWNLOAD_FILENAME_RE — basename only, no separators/controls/
 * quotes/leading dots, 128 char cap); producers run
 * sanitizeDownloadFilename() before storing. byteLength is bounded by the
 * download cap (20 MiB); each consumer still enforces its own per-MIME cap
 * as domain logic on top, exactly like MediaArtifactDescriptorDto.
 */
export class DownloadArtifactDescriptorDto extends Validator implements DownloadArtifactDescriptor {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;

  @MaxLength(DOWNLOAD_FILENAME_MAX_LENGTH)
  @Matches(DOWNLOAD_FILENAME_RE)
  @IsString()
  filename: string;

  @IsIn([...MEDIA_ARTIFACT_MIME_TYPES])
  @IsString()
  mimeType: string;

  @Max(MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES)
  @Min(1)
  @IsInt()
  byteLength: number;

  @Matches(MEDIA_SHA256_RE)
  @IsString()
  sha256: string;

  @Min(0)
  @IsInt()
  expiresAt: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** Length cap of the optional Range header (RFC 9110) on a media download. */
export const MEDIA_RANGE_HEADER_MAX_LENGTH = 128;

/**
 * The optional Range header of a media artifact download (RFC 9110), shared
 * by every surface that reads or relays one: the navigator's ingress media
 * path, the navigator's control-API artifact route, the Hub's admin relay
 * route and the Hub's navigator client. Charset-level shape only — the
 * single/multi/satisfiable classification is the shared resolveMediaRange()
 * domain logic in ./egress-policy.
 *
 * One cap everywhere (MEDIA_RANGE_HEADER_MAX_LENGTH): the copies this DTO
 * replaces disagreed on the length bound, which let an over-long header pass
 * one surface and fail another. STRICT options: unknown keys are rejected.
 * @IsOptional sits at the bottom so an absent header short-circuits before
 * @IsString sees it; a duplicated header (node:http string[]) fails @IsString.
 */
export class MediaRangeHeaderDto extends Validator {
  @MaxLength(MEDIA_RANGE_HEADER_MAX_LENGTH, "Range must be a bytes range")
  @Matches(MEDIA_RANGE_HEADER_RE, "Range must be a bytes range")
  @IsString()
  @IsOptional()
  range?: string;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}
