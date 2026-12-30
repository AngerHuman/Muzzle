/**
 * Media artifact download over the direct ingress path: a header-only
 * `GET /media/artifacts/:id` (optionally with one RFC 9110 Range header)
 * over a fresh pinned-TLS connection with the session grant — the same
 * dial/SPKI pin semantics as the READY pool.
 *
 * This module lives INSIDE clients/basic/src/egress on purpose: the tree is
 * deployed self-contained (the browser-e2e image copies only this directory,
 * see e2e/browser/Dockerfile), so nothing here may import from outside it —
 * enforced by scripts/check-boundaries.test.ts ("egress tree is
 * self-contained").
 *
 * Exported standalone so the e2e driver and tests can fetch without a
 * running pool; the EgressManager facade wraps these with its own dial
 * seam and fatal-verdict handling.
 */
import { createHash, randomUUID } from "node:crypto";
import http from "node:http";
import type tls from "node:tls";
import { MediaArtifactDescriptorDto } from "@muzzle/protocol/egress-dto";
import {
  EGRESS_HEADER_ERROR,
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  type EgressGrant,
  formatConnectAuthority,
  formatMediaRangeHeader,
  type MediaArtifactDescriptor,
  mediaArtifactPath,
  mediaMaxArtifactBytes,
  resolveMediaRange,
} from "@muzzle/protocol/egress-policy";
import {
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Validator,
} from "@muzzle/validator";
import { DIAL_TIMEOUT_MS, defaultDialIngress } from "./phase1-dialer";

/**
 * Deadline for one header-only media artifact download (GET
 * /media/artifacts/:id) — the payload is bounded by the per-MIME artifact cap
 * (2 MiB images, 20 MiB video/webm) over the pinned TLS stream, so this only
 * bounds a wedged ingress.
 */
export const ARTIFACT_FETCH_TIMEOUT_MS = 30_000;

/**
 * Structured failure of one artifact download. The message never carries
 * the grant token, the artifact bytes or the URL — only the wire code and
 * HTTP status (plus sizes where they are metadata, not content).
 */
export class FetchArtifactError extends Error {
  constructor(
    readonly code: string,
    readonly httpStatus: number,
    message?: string,
  ) {
    super(message ?? `artifact fetch failed: ${code}`);
    this.name = "FetchArtifactError";
  }
}

export interface FetchArtifactOptions {
  /**
   * Hard cap on the downloaded bytes. Default: the per-MIME artifact cap
   * (2 MiB images, 20 MiB video/webm — mediaMaxArtifactBytes).
   */
  maxBytes?: number;
  /** Whole-request deadline ms. Default ARTIFACT_FETCH_TIMEOUT_MS. */
  timeoutMs?: number;
  /** Test seam: override the ingress dial (default: pinned TLS connect). */
  dialIngress?: (grant: EgressGrant) => Promise<tls.TLSSocket>;
  /**
   * T21: caller cancellation. An already-aborted signal fails before any
   * dial; an abort while the dial or the request is in flight destroys the
   * socket and rejects with a structured "aborted" FetchArtifactError (never
   * a fatal session verdict, so the pool stays up).
   */
  signal?: AbortSignal;
}

/**
 * One client-side Range request (RFC 9110 single range, Phase 1):
 * `{start, end?}` → `bytes=start-end`/`bytes=start-`, or `{suffix}` →
 * `bytes=-suffix`. Validated by ArtifactRangeSpecDto; the satisfiability
 * against the descriptor's byteLength is resolved with the shared
 * resolveMediaRange before dialing.
 */
export interface ArtifactRangeSpec {
  start?: number;
  end?: number;
  suffix?: number;
}

/** DTO for the structured range spec (AGENTS.md: Validator, not handwritten checks). */
class ArtifactRangeSpecDto extends Validator {
  @Min(0)
  @IsInt()
  @IsOptional()
  start?: number;

  @Min(0)
  @IsInt()
  @IsOptional()
  end?: number;

  @Min(1)
  @IsInt()
  @IsOptional()
  suffix?: number;

  static override readonly validateOptions = STRICT_VALIDATE_OPTIONS;
}

/** Content-Range response header shape (wire input — DTO-validated before parsing). */
const CONTENT_RANGE_RE = /^bytes (\d+)-(\d+)\/(\d+)$/;

class ContentRangeHeaderDto extends Validator {
  @Matches(CONTENT_RANGE_RE)
  @IsString()
  value: string;
}

/** The result of one range fetch: the slice plus the range it covers. */
export interface FetchArtifactRangeResult {
  data: Buffer;
  /** Inclusive start of the returned slice within the artifact. */
  start: number;
  /** Inclusive end of the returned slice within the artifact. */
  end: number;
  /** Total artifact length (the Content-Range total). */
  total: number;
}

/**
 * Validate the descriptor shape before any dial (shared by the whole-artifact
 * and range fetches) with the shared STRICT DTO (AGENTS.md): artifactId/
 * sha256/mimeType shapes, byteLength integer in range, expiresAt. Returns the
 * DTO-parsed descriptor. Throws a structured FetchArtifactError; never dials
 * on a malformed/hostile descriptor. The error message carries only the
 * failing rule CODE — never the raw field values, so a hostile descriptor
 * cannot echo its content into logs.
 */
function validateArtifactDescriptor(artifact: MediaArtifactDescriptor): MediaArtifactDescriptor {
  const parsed = MediaArtifactDescriptorDto.validate(artifact);
  if (!parsed.ok) {
    throw new FetchArtifactError(
      "bad_descriptor",
      0,
      `artifact descriptor is malformed (${parsed.issues[0]?.code ?? "shape"})`,
    );
  }
  return parsed.value;
}

/**
 * Resolve a range spec against the artifact length: DTO-validates the spec,
 * then the shared resolveMediaRange classifies/clamps it. Returns the
 * inclusive [start, end] to expect, or throws (unsatisfiable → 416 locally,
 * never dialed; malformed → bad_descriptor).
 */
function resolveRangeSpec(
  spec: ArtifactRangeSpec,
  totalBytes: number,
): { start: number; end: number } {
  const parsed = ArtifactRangeSpecDto.validate(spec);
  if (!parsed.ok) {
    throw new FetchArtifactError("bad_descriptor", 0, "malformed range spec");
  }
  const { start, end, suffix } = parsed.value;
  // Cross-field shape rules (domain logic on the DTO-validated fields):
  // suffix is exclusive with start/end; end requires start; at least one
  // field must be present.
  if (suffix !== undefined && (start !== undefined || end !== undefined)) {
    throw new FetchArtifactError("bad_descriptor", 0, "range spec mixes suffix with start/end");
  }
  if (start === undefined && (end !== undefined || suffix === undefined)) {
    throw new FetchArtifactError("bad_descriptor", 0, "range spec needs start or suffix");
  }
  if (end !== undefined && start === undefined) {
    throw new FetchArtifactError("bad_descriptor", 0, "range end requires start");
  }
  const resolution = resolveMediaRange(formatMediaRangeHeader(parsed.value), totalBytes);
  if (resolution.kind !== "range") {
    throw new FetchArtifactError(
      resolution.kind === "unsatisfiable" ? "range_not_satisfiable" : "bad_descriptor",
      resolution.kind === "unsatisfiable" ? 416 : 0,
      `range spec is ${resolution.kind} for a ${totalBytes}-byte artifact`,
    );
  }
  return { start: resolution.start, end: resolution.end };
}

/**
 * T21: races the ingress dial against the caller's AbortSignal. An abort
 * before the dial resolves rejects with an "aborted" FetchArtifactError and
 * destroys the late socket when it eventually arrives, so a cancelled fetch
 * never leaks a connection. (The pre-aborted case never reaches this — the
 * caller fails before dialing.)
 */
async function dialAbortable(
  dialing: Promise<tls.TLSSocket>,
  signal: AbortSignal | undefined,
): Promise<tls.TLSSocket> {
  if (signal === undefined) return dialing;
  return new Promise<tls.TLSSocket>((resolve, reject) => {
    const onAbort = (): void => {
      // The dial still completes in the background: destroy its socket so
      // the aborted fetch leaves no connection behind.
      void dialing.then(
        (sock) => sock.destroy(),
        () => {},
      );
      reject(new FetchArtifactError("aborted", 0, "artifact fetch aborted"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    dialing.then(
      (sock) => {
        signal.removeEventListener("abort", onAbort);
        resolve(sock);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(error instanceof Error ? error : new Error(String(error)));
      },
    );
    // Close the window between the caller's pre-check and the listener.
    if (signal.aborted) onAbort();
  });
}

/**
 * Core artifact download over one fresh pinned-TLS media connection:
 * header-only `GET /media/artifacts/:id` (+ optional single Range header),
 * with the same grant headers as the READY pool. Without a range spec the
 * answer must be 200 with the whole artifact (sha256-verified). With a range
 * spec the answer must be 206 whose Content-Range/Content-Length exactly
 * match the locally resolved range — a partial range CANNOT verify the
 * whole-artifact sha256, so the sha is only checked when the range covers the
 * whole artifact (or when the server ignored the Range and answered 200,
 * in which case the whole body is verified and sliced locally).
 */
async function fetchArtifactRequest(
  grant: EgressGrant,
  artifact: MediaArtifactDescriptor,
  opts: FetchArtifactOptions,
  rangeSpec?: ArtifactRangeSpec,
): Promise<FetchArtifactRangeResult> {
  // Fail closed BEFORE dialing: the artifactId rides into the request path
  // and the sha256 is a comparison value — both must be well-formed, else a
  // malformed/hostile descriptor is never dialed (review fix). The shared
  // DTO shape comes first; the per-MIME cap stays domain logic on top of it
  // (the DTO bounds by the largest per-artifact cap, the fetch enforces the
  // per-MIME cap).
  const descriptor = validateArtifactDescriptor(artifact);
  const maxBytes = opts.maxBytes ?? mediaMaxArtifactBytes(descriptor.mimeType);
  if (descriptor.byteLength > maxBytes) {
    throw new FetchArtifactError(
      "oversize",
      0,
      `artifact declares ${descriptor.byteLength} bytes, over the ${maxBytes}-byte cap`,
    );
  }
  // Resolve (and locally bound-check) the range before dialing.
  const expected =
    rangeSpec === undefined ? null : resolveRangeSpec(rangeSpec, descriptor.byteLength);
  if (Date.now() >= grant.grantExpiresAt) {
    throw new FetchArtifactError("grant_expired", 410);
  }
  // T21: an already-aborted signal fails BEFORE any dial — no connection is
  // ever opened for a cancelled fetch.
  if (opts.signal?.aborted === true) {
    throw new FetchArtifactError("aborted", 0, "artifact fetch aborted");
  }
  const dial = opts.dialIngress ?? ((g: EgressGrant) => defaultDialIngress(g, DIAL_TIMEOUT_MS));
  // The media GET is Connection: close — the dialed socket is single-use.
  const sock = await dialAbortable(dial(grant), opts.signal);
  try {
    return await new Promise<FetchArtifactRangeResult>((resolve, reject) => {
      let settled = false;
      // T21: the caller-signal abort listener (registered below, once `req`
      // exists); every settle path removes it.
      const signal = opts.signal;
      const onAbort = (): void => {
        req.destroy(new Error("artifact fetch aborted"));
      };
      const cleanup = (): void => {
        signal?.removeEventListener("abort", onAbort);
      };
      const fail = (err: FetchArtifactError): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        cleanup();
        reject(err);
      };
      const succeed = (value: FetchArtifactRangeResult): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        cleanup();
        resolve(value);
      };
      /** Maps a socket-level failure to the structured error the caller sees. */
      const transportFailure = (status: number, err?: unknown): FetchArtifactError => {
        if (signal?.aborted === true) {
          return new FetchArtifactError("aborted", 0, "artifact fetch aborted");
        }
        return new FetchArtifactError(
          "transport",
          status,
          err instanceof Error ? `artifact fetch transport failed: ${err.message}` : undefined,
        );
      };
      const rangeHeader = rangeSpec === undefined ? undefined : formatMediaRangeHeader(rangeSpec);
      // Bun note (same as phase 1): createConnection is honored only with NO
      // agent option; the unique fake host keeps the global agent key unique
      // and the real ingress authority rides in the explicit Host header.
      const req = http.request({
        method: "GET",
        path: mediaArtifactPath(descriptor.artifactId),
        host: `media-${randomUUID()}`,
        port: 1,
        headers: {
          Host: formatConnectAuthority(grant.ingressHost, grant.ingressPort),
          Authorization: `Bearer ${grant.token}`,
          [EGRESS_HEADER_SESSION_ID]: grant.sessionId,
          [EGRESS_HEADER_EXCLAVE_ID]: grant.exclaveId,
          [EGRESS_HEADER_HUB_BOOT_ID]: grant.hubBootId,
          [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(grant.grantExpiresAt),
          ...(rangeHeader !== undefined ? { Range: rangeHeader } : {}),
          Connection: "close",
        },
        createConnection: () => sock,
      });
      const timer = setTimeout(() => {
        req.destroy(new Error("artifact fetch timed out"));
      }, opts.timeoutMs ?? ARTIFACT_FETCH_TIMEOUT_MS);
      timer.unref?.();
      req.on("response", (res) => {
        const status = res.statusCode ?? 0;
        const codeHeader = res.headers[EGRESS_HEADER_ERROR];
        const errorCode = typeof codeHeader === "string" ? codeHeader : `http_${status}`;
        if (status === 206) {
          // Partial content: only valid in answer to a range request.
          if (expected === null) {
            res.resume();
            fail(new FetchArtifactError("bad_response", status));
            return;
          }
          const contentRange = res.headers["content-range"];
          const parsedRange =
            typeof contentRange === "string"
              ? ContentRangeHeaderDto.validate({ value: contentRange })
              : null;
          if (parsedRange === null || !parsedRange.ok) {
            res.resume();
            fail(new FetchArtifactError("bad_content_range", status));
            return;
          }
          const m = CONTENT_RANGE_RE.exec(parsedRange.value.value);
          const rStart = m !== null ? Number(m[1]) : -1;
          const rEnd = m !== null ? Number(m[2]) : -1;
          const rTotal = m !== null ? Number(m[3]) : -1;
          if (
            rTotal !== descriptor.byteLength ||
            rStart !== expected.start ||
            rEnd !== expected.end
          ) {
            res.resume();
            fail(new FetchArtifactError("bad_content_range", status));
            return;
          }
          const contentLength = res.headers["content-length"];
          const sliceLen = expected.end - expected.start + 1;
          if (contentLength !== String(sliceLen)) {
            res.resume();
            fail(new FetchArtifactError("bad_content_length", status));
            return;
          }
          const contentType = res.headers["content-type"];
          if (contentType !== descriptor.mimeType) {
            res.resume();
            fail(new FetchArtifactError("bad_mime", status));
            return;
          }
          const chunks: Buffer[] = [];
          let total = 0;
          res.on("data", (chunk: Buffer) => {
            if (settled) return;
            total += chunk.length;
            if (total > sliceLen) {
              fail(
                new FetchArtifactError(
                  "oversize",
                  status,
                  `range body exceeded the ${sliceLen}-byte range length`,
                ),
              );
              req.destroy();
              return;
            }
            chunks.push(chunk);
          });
          res.on("end", () => {
            if (settled) return;
            const body = Buffer.concat(chunks);
            if (body.length !== sliceLen) {
              fail(new FetchArtifactError("bad_length", status));
              return;
            }
            // A partial range cannot verify the whole-artifact sha256 — the
            // sha is checked only when the range covers the entire artifact.
            if (expected.start === 0 && expected.end === descriptor.byteLength - 1) {
              const sha256 = createHash("sha256").update(body).digest("hex");
              if (sha256 !== descriptor.sha256) {
                fail(new FetchArtifactError("sha_mismatch", status));
                return;
              }
            }
            succeed({
              data: body,
              start: expected.start,
              end: expected.end,
              total: descriptor.byteLength,
            });
          });
          res.on("error", () => {
            fail(transportFailure(status));
          });
          return;
        }
        if (status !== 200) {
          res.resume();
          fail(new FetchArtifactError(errorCode, status));
          return;
        }
        // 200: whole artifact (either no range was sent, or the server ignored
        // the Range header — in both cases the full body is sha256-verified and
        // a requested range is sliced locally).
        const contentLength = res.headers["content-length"];
        if (contentLength !== String(descriptor.byteLength)) {
          res.resume();
          fail(new FetchArtifactError("bad_content_length", status));
          return;
        }
        const contentType = res.headers["content-type"];
        if (contentType !== descriptor.mimeType) {
          res.resume();
          fail(new FetchArtifactError("bad_mime", status));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          if (settled) return;
          total += chunk.length;
          if (total > maxBytes) {
            // Settle FIRST (req.destroy() emits 'error' synchronously, which
            // would otherwise win the race with the transport error).
            fail(
              new FetchArtifactError("oversize", status, `body exceeded the ${maxBytes}-byte cap`),
            );
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (settled) return;
          const body = Buffer.concat(chunks);
          if (body.length !== descriptor.byteLength) {
            fail(new FetchArtifactError("bad_length", status));
            return;
          }
          const sha256 = createHash("sha256").update(body).digest("hex");
          if (sha256 !== descriptor.sha256) {
            fail(new FetchArtifactError("sha_mismatch", status));
            return;
          }
          if (expected !== null) {
            succeed({
              data: body.subarray(expected.start, expected.end + 1),
              start: expected.start,
              end: expected.end,
              total: descriptor.byteLength,
            });
            return;
          }
          succeed({
            data: body,
            start: 0,
            end: descriptor.byteLength - 1,
            total: descriptor.byteLength,
          });
        });
        res.on("error", () => {
          fail(transportFailure(status));
        });
      });
      req.on("error", (err) => {
        fail(transportFailure(0, err));
      });
      // T21: caller cancellation — an abort destroys the in-flight request;
      // the error handlers above map it to the structured "aborted" failure.
      if (signal !== undefined) {
        signal.addEventListener("abort", onAbort, { once: true });
        // Close the window between the dial and the listener.
        if (signal.aborted) onAbort();
      }
      req.end();
    });
  } finally {
    // Single-use media socket: always destroy after the round-trip (the
    // server also answers Connection: close).
    sock.destroy();
  }
}

/**
 * Download one media artifact from the navigator ingress (:9444) with the
 * session grant — the SAME per-stream TLS + SPKI pin + grant headers as the
 * READY pool (defaultDialIngress), then a header-only
 * `GET /media/artifacts/:id`. Validates the status (200), Content-Length and
 * Content-Type against the descriptor, enforces maxBytes while streaming the
 * body, and verifies the sha256 of the received bytes. Returns the raw bytes.
 *
 * Failures are structured FetchArtifactErrors (code + HTTP status) and never
 * leak the grant token or the bytes. Exported standalone so the e2e driver
 * and tests can fetch without a running pool.
 */
export async function fetchArtifactBytes(
  grant: EgressGrant,
  artifact: MediaArtifactDescriptor,
  opts: FetchArtifactOptions = {},
): Promise<Buffer> {
  const result = await fetchArtifactRequest(grant, artifact, opts);
  return result.data;
}

/**
 * Download ONE single range of a media artifact (Phase 1, RFC 9110): sends
 * `Range: bytes=...` on the same header-only grant-authenticated media GET and
 * expects a 206 whose Content-Range/Content-Length exactly match the resolved
 * range. A 200 answer (server ignored the Range) is sha256-verified as the whole
 * artifact and sliced locally. A partial range cannot verify the
 * whole-artifact sha256 — it is only checked when the range covers the whole
 * artifact. Bounds are validated locally against the descriptor BEFORE dialing
 * (unsatisfiable → range_not_satisfiable without any dial).
 */
export async function fetchArtifactRangeBytes(
  grant: EgressGrant,
  artifact: MediaArtifactDescriptor,
  range: ArtifactRangeSpec,
  opts: FetchArtifactOptions = {},
): Promise<FetchArtifactRangeResult> {
  return fetchArtifactRequest(grant, artifact, opts, range);
}
