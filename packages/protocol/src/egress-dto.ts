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
  ArrayMinSize,
  Custom,
  IsArrayOf,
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
  type EgressGrant,
  isEgressAllowedPorts,
  isIngressHost,
  MEDIA_ARTIFACT_ID_RE,
  MEDIA_ARTIFACT_MIME_TYPES,
  MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES,
  MEDIA_MAX_VIDEO_ARTIFACT_BYTES,
  MEDIA_RANGE_HEADER_RE,
  MEDIA_SHA256_RE,
  type MediaArtifactDescriptor,
} from "./egress-policy";
import { ID_SEGMENT_RE, SHA256_HEX_RE, SPKI_PIN_RE, UUID_RE } from "./wire-shapes";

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

// ---------------------------------------------------------------------------
// The browser.open egress grant — ONE shared validation owner (SSOT F04)
//
// Every grant boundary validates with these DTOs instead of declaring a
// local copy: the exclave client's internal browser.open result
// (clients/basic TcpApi), the e2e exclave agent's grant file and the
// navigator's control-API open body (which carries only the identity
// fields — the navigator IS the ingress, so no ingressHost/port/pins/
// allowedPorts ride its open body). EgressGrant remains the single
// interface; the DTOs below are its only parsers.
// ---------------------------------------------------------------------------

/** Every pin must be a well-formed `sha256/<base64>` string (array shape owned by @IsArrayOf). */
function grantPinsWellFormed(value: unknown): boolean | string {
  if (!Array.isArray(value)) return true;
  for (const pin of value) {
    if (typeof pin !== "string" || !SPKI_PIN_RE.test(pin)) {
      return "ingressSpkiPins items must be sha256/<base64> pins";
    }
  }
  return true;
}

/**
 * Every allowed port must be a member of the shared EGRESS_ALLOWED_PORTS
 * (HTTPS-only) — the SSOT F03 invariant. The array/item-type shape is owned
 * by @IsArrayOf below; this predicate enforces the protocol-level subset so
 * a grant carrying [80], [443, 80] or [] fails the open CLOSED at the
 * boundary instead of widening the dialer past HTTPS.
 */
function grantPortsAreEgressSubset(value: unknown): boolean | string {
  if (!Array.isArray(value)) return true; // array shape owned by @IsArrayOf
  return isEgressAllowedPorts(value)
    ? true
    : "allowedPorts must be a non-empty subset of EGRESS_ALLOWED_PORTS (HTTPS: [443])";
}

/** ingressHost must satisfy the shared isIngressHost predicate (DNS / IPv4 / bare IPv6). */
function grantIngressHostWellFormed(value: unknown): boolean | string {
  if (typeof value !== "string") return true; // type owned by @IsString
  return isIngressHost(value)
    ? true
    : "ingressHost must be a DNS hostname, an IPv4 literal or a bare IPv6 literal (no brackets)";
}

/**
 * The grant identity fields every grant/open boundary shares — the single
 * owner of the sessionId/exclaveId/token/grantExpiresAt/hubBootId shapes.
 * Base of EgressGrantDto (the full grant) and of the navigator's
 * OpenSessionDto (the control-API open body). Wire shapes are the shared
 * @muzzle/protocol/wire-shapes constants; decorator order is TC39
 * bottom-up (@IsString sits below the @Matches it must precede).
 */
export class EgressGrantIdentityDto extends Validator {
  @Matches(ID_SEGMENT_RE)
  @IsString()
  sessionId: string;

  @Matches(ID_SEGMENT_RE)
  @IsString()
  exclaveId: string;

  @Matches(SHA256_HEX_RE)
  @IsString()
  token: string;

  @Min(0)
  @IsInt()
  grantExpiresAt: number;

  @Matches(UUID_RE)
  @IsString()
  hubBootId: string;
}

/**
 * The full per-session egress grant (the EgressGrant interface) — the ONE
 * shared parser for every boundary that consumes a complete grant.
 *
 * STRICT options: unknown keys are rejected, not stripped — a grant
 * carrying fields this version does not know is a malformed issuer answer,
 * never a silently-partial one. Version-skew tolerance lives at the OUTER
 * op-result level, never inside the grant. A grant that fails here fails
 * the open CLOSED — the agent never receives a sessionId whose egress path
 * cannot be dialed.
 */
export class EgressGrantDto extends EgressGrantIdentityDto implements EgressGrant {
  @Custom(grantIngressHostWellFormed)
  @IsString()
  ingressHost: string;

  @Max(65_535)
  @Min(1)
  @IsInt()
  ingressPort: number;

  @Custom(grantPinsWellFormed)
  @ArrayMinSize(1)
  @IsArrayOf("string")
  ingressSpkiPins: string[];

  @Custom(grantPortsAreEgressSubset)
  @IsArrayOf("number")
  allowedPorts: number[];

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}
