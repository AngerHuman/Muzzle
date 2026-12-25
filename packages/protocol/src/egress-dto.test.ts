/**
 * Unit tests for the shared egress/media DTOs
 * (packages/protocol/src/egress-dto.ts). MediaRangeHeaderDto is the ONE Range
 * header contract every surface uses (navigator ingress media path, navigator
 * control-API artifact route, Hub admin relay route, Hub navigator client) —
 * these tests pin the length cap, the charset shape, the array rejection and
 * the optional behavior that the replaced local copies disagreed on.
 */
import { describe, expect, test } from "bun:test";
import {
  DownloadArtifactDescriptorDto,
  MEDIA_RANGE_HEADER_MAX_LENGTH,
  MediaRangeHeaderDto,
} from "./egress-dto";
import { DOWNLOAD_FILENAME_MAX_LENGTH, MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES } from "./egress-policy";

describe("MediaRangeHeaderDto", () => {
  test("accepts an absent Range header (optional)", () => {
    expect(MediaRangeHeaderDto.validate({}).ok).toBe(true);
    expect(MediaRangeHeaderDto.validate({ range: undefined }).ok).toBe(true);
  });

  test("accepts well-formed bytes ranges", () => {
    for (const range of ["bytes=0-1", "bytes=4-9", "bytes=12-", "bytes=-4", "bytes=0-1,3-4"]) {
      const r = MediaRangeHeaderDto.validate({ range });
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.value.range).toBe(range);
    }
  });

  test("accepts RFC 9110 optional whitespace around multi-range commas", () => {
    // A37: "bytes=0-10, 20-30" is an RFC-valid multi-range — the DTO must
    // pass it so resolveMediaRange answers 416 instead of the route
    // answering 400 for a malformed header.
    for (const range of [
      "bytes=0-10, 20-30",
      "bytes=0-10 ,20-30",
      "bytes=0-10 , 20-30",
      "bytes=0-10,\t20-30",
    ]) {
      const r = MediaRangeHeaderDto.validate({ range });
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.value.range).toBe(range);
    }
    // Whitespace anywhere else stays invalid.
    for (const range of ["bytes=0 - 1", "bytes= 0-1", "bytes=0-1 "]) {
      expect(MediaRangeHeaderDto.validate({ range }).ok).toBe(false);
    }
  });

  test("rejects non-bytes and malformed ranges with the shared message", () => {
    for (const range of ["items=0-1", "bytes=abc", "bytes=", "Bytes=0-1", "bytes=0 - 1"]) {
      const r = MediaRangeHeaderDto.validate({ range });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe("Range must be a bytes range");
    }
  });

  test("charset-valid but semantically invalid ranges pass the DTO (resolveMediaRange classifies them)", () => {
    // The DTO is charset-shape only; "bytes=1-2-3" matches the shared
    // MEDIA_RANGE_HEADER_RE charset and the shared resolveMediaRange() domain
    // logic answers syntax/416.
    expect(MediaRangeHeaderDto.validate({ range: "bytes=1-2-3" }).ok).toBe(true);
    expect(MediaRangeHeaderDto.validate({ range: "bytes=5-2" }).ok).toBe(true);
  });

  test("rejects a Range header over the shared length cap", () => {
    const atCap = `bytes=${"0".repeat(MEDIA_RANGE_HEADER_MAX_LENGTH - "bytes=".length - 2)}-1`;
    expect(atCap.length).toBe(MEDIA_RANGE_HEADER_MAX_LENGTH);
    expect(MediaRangeHeaderDto.validate({ range: atCap }).ok).toBe(true);
    const overCap = `${atCap}0`;
    expect(overCap.length).toBe(MEDIA_RANGE_HEADER_MAX_LENGTH + 1);
    const r = MediaRangeHeaderDto.validate({ range: overCap });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe("Range must be a bytes range");
  });

  test("rejects a duplicated Range header (node:http string[])", () => {
    const r = MediaRangeHeaderDto.validate({ range: ["bytes=0-1", "bytes=2-3"] });
    expect(r.ok).toBe(false);
  });

  test("rejects non-string Range values", () => {
    for (const range of [42, null, true, { bytes: "0-1" }]) {
      expect(MediaRangeHeaderDto.validate({ range }).ok).toBe(false);
    }
  });

  test("rejects unknown keys (STRICT)", () => {
    const r = MediaRangeHeaderDto.validate({ range: "bytes=0-1", extra: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.code).toBe("unknownKey");
  });
});

describe("DownloadArtifactDescriptorDto", () => {
  const valid = {
    artifactId: "0123456789abcdef0123456789abcdef",
    filename: "report.pdf",
    mimeType: "application/octet-stream",
    byteLength: 1024,
    sha256: "a".repeat(64),
    expiresAt: 1_700_000_000_000,
  };

  test("accepts a well-formed download descriptor", () => {
    const r = DownloadArtifactDescriptorDto.validate(valid);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.filename).toBe("report.pdf");
  });

  test("rejects an unsanitized filename (traversal, controls, quotes, leading dot)", () => {
    for (const filename of [
      "../etc/passwd",
      "a/b.txt",
      "a\\b.txt",
      'evil";.txt',
      ".hidden",
      "with\u0000nul.txt",
      "",
      "x".repeat(DOWNLOAD_FILENAME_MAX_LENGTH + 1),
    ]) {
      expect(DownloadArtifactDescriptorDto.validate({ ...valid, filename }).ok).toBe(false);
    }
  });

  test("rejects an over-cap byteLength and a malformed sha256/artifactId", () => {
    expect(
      DownloadArtifactDescriptorDto.validate({
        ...valid,
        byteLength: MEDIA_MAX_DOWNLOAD_ARTIFACT_BYTES + 1,
      }).ok,
    ).toBe(false);
    expect(DownloadArtifactDescriptorDto.validate({ ...valid, byteLength: 0 }).ok).toBe(false);
    expect(DownloadArtifactDescriptorDto.validate({ ...valid, sha256: "xyz" }).ok).toBe(false);
    expect(DownloadArtifactDescriptorDto.validate({ ...valid, artifactId: "short" }).ok).toBe(
      false,
    );
  });

  test("rejects unknown keys (STRICT)", () => {
    const r = DownloadArtifactDescriptorDto.validate({ ...valid, extra: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.code).toBe("unknownKey");
  });
});
