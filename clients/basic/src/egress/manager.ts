/**
 * Exclave egress manager: maintains the per-session READY pool of outbound
 * TLS connections to the navigator ingress and serves CONNECT requests
 * through the policy dialer.
 *
 * Transport: standard HTTP/1.1 over TLS (node:http parsing/serialization
 * on both sides — no handwritten framing). One outbound TLS connection per
 * browser TCP stream, initiated by this (exclave) host — NAT-friendly:
 * nothing inbound is ever required. Each connection authenticates with the
 * Hub grant (per-session token compared timing-safe inside TLS, grant
 * expiry, Hub boot id) AND pins the ingress certificate's SPKI against the
 * grant's accepted-pin list (current+next during rotation; chain validation
 * is deliberately off — the pin list IS the server identity, same pattern as
 * the muzzle-tcp-v2 dialer).
 *
 * Two phases per connection:
 * - Phase 1: POST /egress/ready with Connection: Upgrade +
 *   Upgrade: muzzle-egress-connect and the grant headers, sent over the
 *   pinned TLS socket via node:http's client (createConnection — see the Bun
 *   note in navigator/src/egress-ingress.ts: the agent option must be
 *   OMITTED or Bun ignores the hook). 101 Switching Protocols parks the
 *   connection in the pool; an error status with X-Muzzle-Error rejects it.
 * - Phase 2: a standard node:http server attached to the SAME TLSSocket
 *   parses the navigator's CONNECT <authority>; the policy dialer
 *   re-checks the port, resolves ALL A/AAAA answers, denies any
 *   non-public answer, dials only the validated IPs under ONE shared
 *   deadline, answers 200 Connection Established (or an error status with
 *   X-Muzzle-Error) and pipes raw bytes with native TCP backpressure and
 *   half-close. Coalesced bytes after the 101/CONNECT/200 headers ride in
 *   node:http's head buffers and are preserved exactly.
 *
 * Pool bookkeeping (a connection is counted in exactly one bucket from dial
 * start to close, so refill can never overshoot):
 * - "pending":   dial in flight or phase-1 request sent, 101 not yet received
 * - "available": 101 received, waiting for CONNECT
 * - "stream":    claimed by a CONNECT (busy piping; not part of the pool)
 * A connection claimed by a CONNECT stops being available immediately — its
 * replacement is dialed after a small debounce, not when the stream ends.
 *
 * The canonical connection state lives in EgressPoolRegistry
 * (./pool-registry.ts): ONE iterable entry per connection from dial start to
 * close, and the pool counters are DERIVED by iterating those entries. The
 * old hand-mutated availableCount/pendingCount plus a socket Set and a
 * non-iterable WeakMap could drift from the real connection set and could
 * not enumerate pending dials at all.
 *
 * Failure semantics:
 * - network loss (dial failure, dropped connection) → exponential backoff
 *   refill (500ms → cap 5s, with jitter) — bounded reconnect storm;
 * - 429 pool_full → NONfatal: the excess socket is closed and the refill
 *   backs off (the navigator's READY cap is transient state, not an auth
 *   failure);
 * - any other phase-1 error status (auth, boot_id_mismatch, revoked,
 *   grant_expired, bad_request) or an ingress SPKI pin mismatch → FATAL:
 *   the pool stops without infinite retries. The Hub issues a fresh grant
 *   on the next browser.open;
 * - grant expiry (grantExpiresAt) → FATAL locally, without waiting for the
 *   navigator: no new dial or stream is started at/after the expiry and an
 *   armed timer stops the pool when the expiry arrives (same teardown path
 *   as stop()). The navigator also rejects late phase-1 READies, but the
 *   exclave fails closed on its own copy of the grant.
 *
 * Liveness note (Bun/Node with allowHalfOpen): a peer FIN/RST surfaces as
 * 'end', not 'close' — every loss path listens to both.
 */
import { createHash, randomUUID, X509Certificate } from "node:crypto";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { MediaArtifactDescriptorDto } from "@muzzle/protocol/egress-dto";
import {
  EGRESS_CONNECT_ERROR_STATUS,
  EGRESS_HEADER_ERROR,
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  EGRESS_READY_PATH,
  EGRESS_READY_POOL_CAP,
  EGRESS_UPGRADE_TOKEN,
  type EgressGrant,
  formatConnectAuthority,
  formatMediaRangeHeader,
  type MediaArtifactDescriptor,
  mediaArtifactPath,
  mediaMaxArtifactBytes,
  parseConnectAuthority,
  resolveMediaRange,
} from "@muzzle/protocol/egress-policy";
import { INSECURE_KNOB_ALLOWANCE_ENV, insecureKnobRefusal } from "@muzzle/protocol/insecure-knobs";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import {
  CoerceNumber,
  IsBlankAsAbsent,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  Matches,
  Max,
  Min,
  STRICT_VALIDATE_OPTIONS,
  Trim,
  Validator,
} from "@muzzle/validator";
import { checkHostPort, dialTarget, type PolicyDialerOptions, PolicyError } from "./policy-dialer";
import { type EgressPoolEntry, EgressPoolRegistry } from "./pool-registry";
import { messageOf } from "./utils";

export const DEFAULT_POOL_SIZE = 4;
export const MIN_POOL_SIZE = 1;
/**
 * Hard cap on the configured pool size — the shared EGRESS_READY_POOL_CAP
 * (@muzzle/protocol/egress-policy), the same constant the navigator's
 * MAX_READY_PER_SESSION derives from: a larger client pool would hit 429
 * pool_full on every excess phase-1 request. pool_full itself is treated as
 * nonfatal (backoff retry) so a transient navigator-side full pool cannot
 * kill live egress.
 */
export const MAX_POOL_SIZE = EGRESS_READY_POOL_CAP;
/** Target dial timeout (bounds a blackholed address; one shared deadline). */
export const DIAL_TIMEOUT_MS = 10_000;
/** Default deadline for the first READY after browser.open (fail-closed). */
export const READY_TIMEOUT_MS = 30_000;
/** Debounce before refilling a connection claimed by a CONNECT. */
export const REFILL_DEBOUNCE_MS = 50;
/** Reconnect backoff: 500ms doubling to a 5s cap, plus jitter. */
export const RECONNECT_BASE_MS = 500;
export const RECONNECT_CAP_MS = 5_000;
/** TCP keepalive probe interval for pool connections. */
export const KEEPALIVE_MS = 30_000;
/** Phase-1 request deadline (headers + 101 response). */
export const PHASE1_REQUEST_TIMEOUT_MS = 10_000;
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
  const dial = opts.dialIngress ?? ((g: EgressGrant) => defaultDialIngress(g, DIAL_TIMEOUT_MS));
  // The media GET is Connection: close — the dialed socket is single-use.
  const sock = await dial(grant);
  try {
    return await new Promise<FetchArtifactRangeResult>((resolve, reject) => {
      let settled = false;
      const fail = (err: FetchArtifactError): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err);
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
            settled = true;
            clearTimeout(timer);
            const body = Buffer.concat(chunks);
            if (body.length !== sliceLen) {
              reject(new FetchArtifactError("bad_length", status));
              return;
            }
            // A partial range cannot verify the whole-artifact sha256 — the
            // sha is checked only when the range covers the entire artifact.
            if (expected.start === 0 && expected.end === descriptor.byteLength - 1) {
              const sha256 = createHash("sha256").update(body).digest("hex");
              if (sha256 !== descriptor.sha256) {
                reject(new FetchArtifactError("sha_mismatch", status));
                return;
              }
            }
            resolve({
              data: body,
              start: expected.start,
              end: expected.end,
              total: descriptor.byteLength,
            });
          });
          res.on("error", () => {
            fail(new FetchArtifactError("transport", status));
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
          settled = true;
          clearTimeout(timer);
          const body = Buffer.concat(chunks);
          if (body.length !== descriptor.byteLength) {
            reject(new FetchArtifactError("bad_length", status));
            return;
          }
          const sha256 = createHash("sha256").update(body).digest("hex");
          if (sha256 !== descriptor.sha256) {
            reject(new FetchArtifactError("sha_mismatch", status));
            return;
          }
          if (expected !== null) {
            resolve({
              data: body.subarray(expected.start, expected.end + 1),
              start: expected.start,
              end: expected.end,
              total: descriptor.byteLength,
            });
            return;
          }
          resolve({
            data: body,
            start: 0,
            end: descriptor.byteLength - 1,
            total: descriptor.byteLength,
          });
        });
        res.on("error", () => {
          fail(new FetchArtifactError("transport", status));
        });
      });
      req.on("error", (err) => {
        fail(
          new FetchArtifactError(
            "transport",
            0,
            err instanceof Error ? `artifact fetch transport failed: ${err.message}` : undefined,
          ),
        );
      });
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
/** Phase-2 request-head cap: a CONNECT line + Host header are tiny. */
export const PHASE2_MAX_HEADER_SIZE = 8192;
/**
 * setTimeout clamps delays above 2^31-1 ms (~24.8 days); the grant-expiry
 * timer never schedules past this and re-checks the remaining TTL instead.
 */
const MAX_TIMER_MS = 2_147_483_647;

/** Standard reason phrase for a status code (http.STATUS_CODES). */
export function reasonPhrase(status: number): string {
  return http.STATUS_CODES[status] ?? "Unknown Status";
}

/** Fatal dial error: the ingress presented the wrong SPKI pin. */
class PinMismatchError extends Error {
  constructor() {
    super("ingress SPKI pin mismatch");
    this.name = "PinMismatchError";
  }
}

export interface EgressManagerOptions {
  grant: EgressGrant;
  /** Target number of AVAILABLE (READY) connections. Default 4. */
  poolSize?: number;
  /** Target dial timeout ms. Default 10s. */
  dialTimeoutMs?: number;
  /** Test-only: skip the public-IP rule. Default false. */
  allowPrivateTargets?: boolean;
  /**
   * Test-only: skip the EGRESS_ALLOWED_PORTS subset check in the policy
   * dialer. Default false. Passed through to PolicyDialerOptions.
   */
  allowNonEgressPorts?: boolean;
  /** Injected resolver returning ALL A/AAAA answers (tests). */
  resolveAll?: (host: string) => Promise<string[]>;
  /** Structured log sink; event names + ids only, never tokens. */
  log?: (fields: Record<string, unknown>) => void;
  /** Test seam: override the ingress dial (default: pinned TLS connect). */
  dialIngress?: (grant: EgressGrant) => Promise<tls.TLSSocket>;
  /** Called once when the manager stops (TcpApi evicts the manager). */
  onStop?: (reason: string) => void;
}

/**
 * Default ingress dial: TLS with the grant's SPKI pin as the identity.
 * Exported for tests. `timeoutMs` bounds the whole connect + TLS handshake:
 * a blackholed ingress must not hang the pool's pending count forever.
 */
export async function defaultDialIngress(
  grant: EgressGrant,
  timeoutMs: number = DIAL_TIMEOUT_MS,
): Promise<tls.TLSSocket> {
  // net.connect first: allowHalfOpen is a net option, not part of
  // tls.ConnectionOptions — then wrap the raw socket in TLS.
  const rawSock = net.connect({
    host: grant.ingressHost,
    port: grant.ingressPort,
    allowHalfOpen: true,
  });
  const sock = tls.connect({
    socket: rawSock,
    // Chain/hostname validation is deliberately off: the SPKI pin checked
    // immediately below is the server identity (same pattern as the
    // muzzle-tcp-v2 dialer's pinning mode).
    rejectUnauthorized: false,
    ...(net.isIP(grant.ingressHost) === 0 ? { servername: grant.ingressHost } : {}),
  });
  sock.setKeepAlive(true, KEEPALIVE_MS);
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new Error(`ingress dial timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    sock.once("secureConnect", () => {
      clearTimeout(timer);
      resolve();
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      sock.destroy();
      reject(err);
    });
  });
  const detailed = sock.getPeerCertificate(true);
  const certRaw = detailed?.raw;
  let pinOk = false;
  if (certRaw !== undefined && certRaw !== null && certRaw.length > 0) {
    try {
      // The grant carries an accepted-pin LIST (current+next during
      // rotation); the handshake is accepted when the presented certificate's
      // pin is any entry. Chain validation stays off — the pin list IS the
      // server identity.
      pinOk = grant.ingressSpkiPins.includes(spkiPinOfCertificate(new X509Certificate(certRaw)));
    } catch {
      pinOk = false;
    }
  }
  if (!pinOk) {
    sock.destroy();
    throw new PinMismatchError();
  }
  return sock;
}

export class EgressManager {
  private readonly grant: EgressGrant;
  private readonly poolSize: number;
  private readonly dialTimeoutMs: number;
  private readonly dialerOpts: PolicyDialerOptions;
  private readonly log: (fields: Record<string, unknown>) => void;
  private readonly dialIngress: (grant: EgressGrant) => Promise<tls.TLSSocket>;
  private readonly onStop: ((reason: string) => void) | undefined;
  private stopped = false;
  private consecutiveFailures = 0;
  private everReady = false;
  /** Canonical iterable pool state; every pool counter is derived from it. */
  private readonly registry = new EgressPoolRegistry();
  private readonly targets = new Set<net.Socket>();
  private readonly readyWaiters = new Set<(ready: boolean) => void>();
  private refillTimer: ReturnType<typeof setTimeout> | null = null;
  /** Grant-expiry timer (see armExpiryTimer); cleared in stop(). */
  private expiryTimer: ReturnType<typeof setTimeout> | null = null;
  /** Phase-2 CONNECT parser, shared by every pooled connection. */
  private readonly phase2Server: http.Server;

  constructor(opts: EgressManagerOptions) {
    this.grant = opts.grant;
    this.poolSize = opts.poolSize ?? DEFAULT_POOL_SIZE;
    this.dialTimeoutMs = opts.dialTimeoutMs ?? DIAL_TIMEOUT_MS;
    this.dialerOpts = {
      allowedPorts: opts.grant.allowedPorts,
      ...(opts.allowPrivateTargets !== undefined
        ? { allowPrivateTargets: opts.allowPrivateTargets }
        : {}),
      ...(opts.allowNonEgressPorts !== undefined
        ? { allowNonEgressPorts: opts.allowNonEgressPorts }
        : {}),
      dialTimeoutMs: this.dialTimeoutMs,
      ...(opts.resolveAll !== undefined ? { resolveAll: opts.resolveAll } : {}),
    };
    this.log = opts.log ?? (() => {});
    this.dialIngress =
      opts.dialIngress ?? ((grant: EgressGrant) => defaultDialIngress(grant, this.dialTimeoutMs));
    this.onStop = opts.onStop;
    // Phase-2 parser: attached to each upgraded TLSSocket via
    // emit('connection'). No header/request timeouts — a parked connection
    // waits indefinitely for the navigator's CONNECT (TCP keepalive handles
    // dead peers); the navigator bounds its own claim wait. The request head
    // is capped at 8 KiB (a CONNECT line + Host header are a few hundred
    // bytes at most) so an oversized head is rejected instead of parsed.
    this.phase2Server = http.createServer({ maxHeaderSize: PHASE2_MAX_HEADER_SIZE });
    this.phase2Server.headersTimeout = 0;
    this.phase2Server.requestTimeout = 0;
    this.phase2Server.on("connect", (req, socket, head) => {
      this.onConnect(req, socket as tls.TLSSocket, head);
    });
    // Phase 2 speaks CONNECT only: any other HTTP request on an upgraded
    // socket is refused with 405 + Connection: close and the socket is then
    // destroyed — it must neither hang nor be served as a tunnel.
    this.phase2Server.on("request", (req, res) => {
      this.log({
        event: "egress.manager.phase2_non_connect",
        sessionId: this.grant.sessionId,
        method: req.method ?? "?",
      });
      res.writeHead(405, {
        Allow: "CONNECT",
        "Content-Length": "0",
        Connection: "close",
      });
      res.end(() => {
        res.socket?.destroy();
      });
    });
    this.phase2Server.on("clientError", (err, socket) => {
      this.log({
        event: "egress.manager.client_error",
        sessionId: this.grant.sessionId,
        error: err.message,
      });
      // Malformed or oversized (over maxHeaderSize) phase-2 heads get a
      // proper status before the socket is destroyed: 431 for a header
      // overflow, 400 for any other parse error. A socket that is no longer
      // writable cannot be answered — just destroy it.
      if (!socket.writable) {
        socket.destroy();
        return;
      }
      const status = (err as NodeJS.ErrnoException).code === "HPE_HEADER_OVERFLOW" ? 431 : 400;
      socket.end(
        `HTTP/1.1 ${status} ${reasonPhrase(status)}\r\n` +
          "Connection: close\r\nContent-Length: 0\r\n\r\n",
        () => socket.destroy(),
      );
      const fallback = setTimeout(() => socket.destroy(), 500);
      fallback.unref?.();
    });
    // Fail-closed grant expiry: arm the local expiry timer. This never stops
    // the manager synchronously inside the constructor — onStop evicts the
    // manager from TcpApi's registry, which registers it only after
    // construction returns (see armExpiryTimer).
    this.armExpiryTimer();
  }

  /** Begin filling the pool. Idempotent. */
  start(): void {
    this.maybeRefill();
  }

  /** Current number of READY (available) connections. */
  get readyCount(): number {
    return this.registry.availableCount;
  }

  /** Whether any connection ever reached READY. */
  get isReady(): boolean {
    return this.everReady;
  }

  get isStopped(): boolean {
    return this.stopped;
  }

  /**
   * Fail-closed open gate: resolves true once the first connection reaches
   * READY (101), false on timeout or stop. browserOpen waits on this before
   * returning {sessionId} to the agent.
   */
  waitReady(timeoutMs: number): Promise<boolean> {
    if (this.stopped) return Promise.resolve(false);
    if (this.everReady) return Promise.resolve(true);
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const finish = (ready: boolean): void => {
        if (settled) return;
        settled = true;
        this.readyWaiters.delete(finish);
        clearTimeout(timer);
        resolve(ready);
      };
      const timer = setTimeout(() => finish(false), timeoutMs);
      timer.unref?.();
      this.readyWaiters.add(finish);
    });
  }

  /**
   * Download one media artifact (a screenshot or a recordVideo .webm) from the
   * navigator ingress over a fresh per-stream TLS connection with the session
   * grant — the same dial/SPKI pin/ready semantics as the pool. Validates
   * status, Content-Length, MIME and sha256 against the descriptor and
   * enforces maxBytes (default: the per-MIME cap — 2 MiB images, 20 MiB
   * video/webm). Returns the raw bytes; failures are structured
   * FetchArtifactErrors that never leak the token or the bytes. A fatal
   * session verdict on the wire (auth / revoked / grant_expired /
   * boot_id_mismatch) stops the pool, exactly like a phase-1 rejection.
   */
  async fetchArtifact(
    artifact: MediaArtifactDescriptor,
    opts: { maxBytes?: number; timeoutMs?: number } = {},
  ): Promise<Buffer> {
    if (this.stopped) {
      throw new FetchArtifactError("stopped", 0, "egress manager is stopped");
    }
    try {
      return await fetchArtifactBytes(this.grant, artifact, {
        ...opts,
        dialIngress: this.dialIngress,
      });
    } catch (err) {
      this.noteFetchFailure(err);
      throw err;
    }
  }

  /**
   * Download ONE single range of a media artifact (Phase 1, RFC 9110) over a
   * fresh per-stream TLS connection with the session grant — the same
   * dial/SPKI pin semantics as fetchArtifact. Expects a 206 whose
   * Content-Range/Content-Length match the resolved range (a 200 answer is
   * sha256-verified whole and sliced locally). A partial range cannot verify
   * the whole-artifact sha256; bounds are validated locally before dialing.
   * Fatal session verdicts stop the pool, exactly like fetchArtifact.
   */
  async fetchArtifactRange(
    artifact: MediaArtifactDescriptor,
    range: ArtifactRangeSpec,
    opts: { maxBytes?: number; timeoutMs?: number } = {},
  ): Promise<FetchArtifactRangeResult> {
    if (this.stopped) {
      throw new FetchArtifactError("stopped", 0, "egress manager is stopped");
    }
    try {
      return await fetchArtifactRangeBytes(this.grant, artifact, range, {
        ...opts,
        dialIngress: this.dialIngress,
      });
    } catch (err) {
      this.noteFetchFailure(err);
      throw err;
    }
  }

  /** Shared fatal-verdict handling for artifact fetches (whole or range). */
  private noteFetchFailure(err: unknown): void {
    if (err instanceof PinMismatchError) {
      // Wrong server identity — fatal, never retry (matches openConnection).
      this.stop("pin_mismatch");
      return;
    }
    if (
      err instanceof FetchArtifactError &&
      (err.code === "auth" ||
        err.code === "revoked" ||
        err.code === "grant_expired" ||
        err.code === "boot_id_mismatch")
    ) {
      // The session verdict is fatal for the whole tunnel — same semantics
      // as a phase-1 rejection.
      this.stop(`media_${err.code}`);
    }
  }

  /**
   * Stop the pool: destroy every connection and target socket, cancel
   * refills, answer waitReady waiters false. Idempotent. Called on
   * browser.close, session terminal/closed, exit and self-update.
   */
  stop(reason = "stopped"): void {
    if (this.stopped) return;
    this.stopped = true;
    if (this.refillTimer !== null) {
      clearTimeout(this.refillTimer);
      this.refillTimer = null;
    }
    if (this.expiryTimer !== null) {
      clearTimeout(this.expiryTimer);
      this.expiryTimer = null;
    }
    // Every teardown step is guarded: stop() runs from timer and event
    // callbacks (grant expiry, phase-1 responses, browser.close), and a
    // throwing destroy/close/callback must not escape into those contexts
    // as an uncaught exception that kills the stdio process.
    this.registry.clearAndDestroyAll((error) => {
      this.log({
        event: "egress.manager.stop_socket_error",
        sessionId: this.grant.sessionId,
        error: messageOf(error),
      });
    });
    for (const target of [...this.targets]) {
      try {
        target.destroy();
      } catch (error) {
        this.log({
          event: "egress.manager.stop_socket_error",
          sessionId: this.grant.sessionId,
          error: messageOf(error),
        });
      }
    }
    this.targets.clear();
    for (const waiter of [...this.readyWaiters]) {
      try {
        waiter(false);
      } catch {
        // A waiter callback that throws must not abort the teardown.
      }
    }
    this.readyWaiters.clear();
    try {
      this.phase2Server.close();
    } catch (error) {
      this.log({
        event: "egress.manager.stop_server_error",
        sessionId: this.grant.sessionId,
        error: messageOf(error),
      });
    }
    this.log({
      event: "egress.manager.stopped",
      sessionId: this.grant.sessionId,
      reason,
    });
    try {
      this.onStop?.(reason);
    } catch (error) {
      this.log({
        event: "egress.manager.stop_callback_error",
        sessionId: this.grant.sessionId,
        error: messageOf(error),
      });
    }
  }

  // -------------------------------------------------------------------------
  // Pool maintenance
  // -------------------------------------------------------------------------

  private maybeRefill(): void {
    if (this.stopped) return;
    if (this.grantExpired()) {
      // Fail closed locally: never start a new dial at/after the grant
      // expiry, even in the window before the expiry timer's stop() lands.
      this.stop("grant_expired");
      return;
    }
    while (this.registry.availableCount + this.registry.pendingCount < this.poolSize) {
      const entry = this.registry.addPending();
      // Fire-and-forget WITH a caught rejection: openConnection awaits the
      // dial and then runs http.request setup synchronously in a microtask;
      // a throw there (Bun's node:http compat is the least battle-tested
      // surface) would otherwise reject into the void and kill the process.
      void this.openConnection(entry).catch((error) => {
        this.log({
          event: "egress.manager.open_connection_error",
          sessionId: this.grant.sessionId,
          error: messageOf(error),
        });
        if (entry.phase === "pending") {
          this.registry.remove(entry);
          // A throw after the dial resolved leaves an attached socket that
          // is no longer counted; destroy it here so it cannot escape the
          // stop() teardown (the old conns set used to sweep it up).
          try {
            entry.socket?.destroy();
          } catch {
            // Best-effort: the socket is already broken.
          }
        }
        this.noteFailure();
      });
    }
  }

  private backoffMs(): number {
    const base = Math.min(RECONNECT_BASE_MS * 2 ** this.consecutiveFailures, RECONNECT_CAP_MS);
    // Jitter avoids a reconnect storm synchronized across exclave hosts.
    return base + Math.floor(Math.random() * 250);
  }

  private scheduleRefill(delayMs?: number): void {
    if (this.stopped || this.refillTimer !== null) return;
    this.refillTimer = setTimeout(() => {
      this.refillTimer = null;
      this.maybeRefill();
    }, delayMs ?? this.backoffMs());
    this.refillTimer.unref?.();
  }

  /** Local fail-closed gate: no new dials or streams at/after the grant expiry. */
  private grantExpired(): boolean {
    return Date.now() >= this.grant.grantExpiresAt;
  }

  /**
   * Arm the grant-expiry timer: when grantExpiresAt arrives the manager
   * stops through the same teardown path as stop(). setTimeout clamps
   * delays above 2^31-1 ms, so the timer never schedules more than
   * MAX_TIMER_MS ahead and re-checks the remaining TTL each time it fires.
   * An already-expired grant gets a 0 ms delay so the stop still runs
   * asynchronously — never synchronously inside the constructor, because
   * onStop evicts the manager from TcpApi's registry, which registers it
   * only after construction returns.
   */
  private armExpiryTimer(): void {
    if (this.stopped) return;
    const remainingMs = this.grant.grantExpiresAt - Date.now();
    const delayMs = Math.min(Math.max(remainingMs, 0), MAX_TIMER_MS);
    this.expiryTimer = setTimeout(() => {
      this.expiryTimer = null;
      if (this.grantExpired()) {
        this.stop("grant_expired");
        return;
      }
      // Long-TTL grant: the clamped timer fired early — re-arm for the
      // remaining TTL.
      this.armExpiryTimer();
    }, delayMs);
    this.expiryTimer.unref?.();
  }

  private noteReady(entry: EgressPoolEntry): void {
    if (this.stopped) return;
    // pending -> available (a no-op unless the entry is still pending).
    this.registry.markAvailable(entry);
    this.consecutiveFailures = 0;
    if (!this.everReady) {
      this.everReady = true;
      this.log({
        event: "egress.manager.ready",
        sessionId: this.grant.sessionId,
        poolSize: this.poolSize,
      });
    }
    for (const waiter of [...this.readyWaiters]) waiter(true);
    this.readyWaiters.clear();
  }

  private noteFailure(): void {
    if (this.stopped) return;
    this.consecutiveFailures += 1;
    this.scheduleRefill();
  }

  private async openConnection(entry: EgressPoolEntry): Promise<void> {
    let sock: tls.TLSSocket;
    try {
      sock = await this.dialIngress(this.grant);
    } catch (err) {
      if (entry.phase === "pending") {
        this.registry.remove(entry);
      }
      if (err instanceof PinMismatchError) {
        // Wrong server identity — fatal, never retry.
        this.log({
          event: "egress.manager.pin_mismatch",
          sessionId: this.grant.sessionId,
        });
        this.stop("pin_mismatch");
        return;
      }
      this.log({
        event: "egress.manager.dial_failed",
        sessionId: this.grant.sessionId,
        error: err instanceof Error ? err.message : String(err),
      });
      this.noteFailure();
      return;
    }
    // A dial that completes after stop() must not resurrect a connection.
    if (this.stopped) {
      sock.destroy();
      if (entry.phase === "pending") {
        this.registry.remove(entry);
      }
      return;
    }
    this.registry.attachSocket(entry, sock);

    let lost = false;
    const onLoss = (): void => {
      if (lost) return;
      lost = true;
      const phase = entry.phase;
      // remove() reports whether the entry was still tracked: an entry
      // already dropped (dial failure, stop() teardown, the openConnection
      // catch) must not schedule a second backoff refill.
      const tracked = this.registry.remove(entry);
      if (tracked && (phase === "pending" || phase === "available")) {
        this.noteFailure();
      }
      // "stream": the replacement was already dialed at CONNECT claim time.
    };
    // allowHalfOpen: a peer FIN/RST surfaces as 'end', not 'close'.
    sock.once("close", onLoss);
    sock.once("end", onLoss);
    sock.once("error", onLoss);

    // Phase 1: POST /egress/ready with Upgrade over the pinned TLS socket.
    // Bun note: createConnection is honored only with NO agent option; the
    // unique fake host keeps the global agent key unique and the real
    // ingress authority rides in the explicit Host header.
    const authority = formatConnectAuthority(this.grant.ingressHost, this.grant.ingressPort);
    const req = http.request({
      method: "POST",
      path: EGRESS_READY_PATH,
      host: `ready-${randomUUID()}`,
      port: 1,
      headers: {
        Host: authority,
        Connection: "Upgrade",
        Upgrade: EGRESS_UPGRADE_TOKEN,
        Authorization: `Bearer ${this.grant.token}`,
        [EGRESS_HEADER_SESSION_ID]: this.grant.sessionId,
        [EGRESS_HEADER_EXCLAVE_ID]: this.grant.exclaveId,
        [EGRESS_HEADER_HUB_BOOT_ID]: this.grant.hubBootId,
        [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(this.grant.grantExpiresAt),
      },
      createConnection: () => sock,
    });
    const phase1Timer = setTimeout(() => {
      req.destroy(new Error("phase-1 request timed out"));
    }, PHASE1_REQUEST_TIMEOUT_MS);
    phase1Timer.unref?.();

    req.on("upgrade", (_res, _socket, head) => {
      clearTimeout(phase1Timer);
      if (this.stopped) {
        sock.destroy();
        return;
      }
      // 101 Switching Protocols: park in the pool and attach the phase-2
      // CONNECT parser to the SAME TLSSocket. Coalesced bytes after the 101
      // headers (head) are pushed back before the parser attaches.
      if (head.length > 0) sock.unshift(head);
      this.noteReady(entry);
      // A listener that throws inside emit() would propagate out of this
      // event handler as an uncaught exception — guard it.
      try {
        this.phase2Server.emit("connection", sock);
      } catch (error) {
        this.log({
          event: "egress.manager.phase2_emit_error",
          sessionId: this.grant.sessionId,
          error: messageOf(error),
        });
        sock.destroy();
        return;
      }
      this.log({
        event: "egress.conn.ready",
        sessionId: this.grant.sessionId,
        pool: this.registry.availableCount,
      });
    });
    req.on("response", (res) => {
      clearTimeout(phase1Timer);
      const status = res.statusCode ?? 0;
      const codeHeader = res.headers[EGRESS_HEADER_ERROR];
      const code = typeof codeHeader === "string" ? codeHeader : `http_${status}`;
      this.log({
        event: "egress.manager.ready_rejected",
        sessionId: this.grant.sessionId,
        code,
        status,
      });
      res.resume();
      sock.destroy();
      if (status === 429 || code === "pool_full") {
        // NONFATAL: the navigator's READY pool is full (cap mismatch or
        // stale navigator-side connections). The close handler (onLoss)
        // drops the registry entry and schedules a backoff refill.
        return;
      }
      // Auth/session/revoke/boot-id/grant errors are fatal: stop the pool
      // without infinite retries. The Hub mints a fresh grant on the next
      // browser.open.
      this.stop(`ready_${code}`);
    });
    req.on("error", (err) => {
      clearTimeout(phase1Timer);
      if (this.stopped) return;
      this.log({
        event: "egress.manager.phase1_failed",
        sessionId: this.grant.sessionId,
        error: err instanceof Error ? err.message : String(err),
      });
      sock.destroy();
      // onLoss (close) drops the registry entry + schedules the backoff refill.
    });
    req.end();
  }

  // -------------------------------------------------------------------------
  // Phase 2: CONNECT serving
  // -------------------------------------------------------------------------

  private onConnect(req: http.IncomingMessage, sock: tls.TLSSocket, head: Buffer): void {
    const entry = this.registry.findBySocket(sock);
    if (entry === undefined || this.stopped) {
      sock.destroy();
      return;
    }
    if (this.grantExpired()) {
      // Fail closed locally: no new streams at/after the grant expiry, even
      // in the window before the expiry timer's stop() lands. The wire code
      // stays policy_denied — the grant (the policy) no longer authorizes
      // new streams.
      this.log({
        event: "egress.manager.connect_expired",
        sessionId: this.grant.sessionId,
      });
      this.rejectConnect(sock, "policy_denied");
      return;
    }
    // Pause immediately: no byte may flow to the target before the policy
    // dial completes; head (coalesced after the CONNECT headers) is flushed
    // exactly once the pipe is attached.
    sock.pause();
    const parsed = parseConnectAuthority(req.url ?? "");
    if (parsed === null) {
      this.log({
        event: "egress.manager.bad_authority",
        sessionId: this.grant.sessionId,
      });
      this.rejectConnect(sock, "bad_authority");
      return;
    }
    // This connection is no longer available for the pool; refill now
    // (debounced), not when the stream ends. claimForStream is a no-op
    // unless the entry is currently available.
    this.registry.claimForStream(entry);
    this.scheduleRefill(REFILL_DEBOUNCE_MS);
    // Fire-and-forget WITH a caught rejection — same rationale as
    // openConnection above: a throw past the first await must not become
    // an unhandled rejection that kills the stdio process.
    void this.serveConnect(sock, head, parsed.host, parsed.port).catch((error) => {
      this.log({
        event: "egress.manager.serve_connect_error",
        sessionId: this.grant.sessionId,
        error: messageOf(error),
      });
      try {
        sock.destroy();
      } catch {
        // Best-effort: the socket is already broken.
      }
    });
  }

  /** Write a standard error status with X-Muzzle-Error, then end+destroy. */
  private rejectConnect(
    sock: tls.TLSSocket,
    code: "bad_authority" | "policy_denied" | "dial_failed",
  ): void {
    const status = EGRESS_CONNECT_ERROR_STATUS[code];
    sock.end(
      `HTTP/1.1 ${status} ${reasonPhrase(status)}\r\n` +
        `${EGRESS_HEADER_ERROR}: ${code}\r\n` +
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
      () => sock.destroy(),
    );
    const fallback = setTimeout(() => sock.destroy(), 500);
    fallback.unref?.();
  }

  /** Serve one CONNECT: policy dial, 200/error status, then raw pipe. */
  private async serveConnect(
    sock: tls.TLSSocket,
    head: Buffer,
    host: string,
    port: number,
  ): Promise<void> {
    let target: net.Socket;
    try {
      // Check-only gate first so a denied port never reaches DNS.
      checkHostPort(this.dialerOpts, port);
      target = await dialTarget(this.dialerOpts, host, port);
    } catch (err) {
      const policyCode = err instanceof PolicyError ? err.code : "dial_failed";
      this.log({
        event: "egress.manager.connect_denied",
        sessionId: this.grant.sessionId,
        host,
        port,
        code: policyCode,
      });
      const wireCode =
        err instanceof PolicyError && (policyCode === "bad_port" || policyCode === "dns_denied")
          ? "policy_denied"
          : "dial_failed";
      this.rejectConnect(sock, wireCode);
      return;
    }
    this.targets.add(target);
    target.once("close", () => this.targets.delete(target));
    // A dial that completes after stop(), after the grant expiry, or after
    // the navigator closed the tunnel socket during a slow dial must not
    // leak the target socket.
    if (this.stopped || this.grantExpired() || sock.destroyed) {
      target.destroy();
      sock.destroy();
      return;
    }
    this.log({
      event: "egress.manager.connect",
      sessionId: this.grant.sessionId,
      host,
      port,
      remote: `${target.remoteAddress ?? "?"}:${target.remotePort ?? "?"}`,
    });
    sock.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    // Coalesced bytes that arrived with the CONNECT headers go to the
    // target exactly once, before the pipe attaches.
    if (head.length > 0) target.write(head);

    // Raw pipe with explicit half-close propagation and backpressure.
    sock.on("data", (c: Buffer) => {
      if (!target.write(c)) sock.pause();
    });
    target.on("drain", () => sock.resume());
    target.on("data", (c: Buffer) => {
      if (!sock.write(c)) target.pause();
    });
    sock.on("drain", () => target.resume());
    sock.on("end", () => target.end());
    target.on("end", () => sock.end());
    sock.on("close", () => target.destroy());
    target.on("close", () => sock.destroy());
    sock.on("error", () => target.destroy());
    target.on("error", () => sock.destroy());
    sock.resume();
    target.resume();
  }
}

// ---------------------------------------------------------------------------
// Env options (AGENTS.md: env parsing goes through @muzzle/validator DTOs)
// ---------------------------------------------------------------------------

class PoolSizeEnvDto extends Validator {
  @Max(MAX_POOL_SIZE)
  @Min(MIN_POOL_SIZE)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class ReadyTimeoutEnvDto extends Validator {
  @Max(600_000)
  @Min(1_000)
  @IsInt()
  @CoerceNumber()
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: number;
}

class AllowPrivateEnvDto extends Validator {
  // TC39 decorators apply bottom-up: @IsString (bottom) runs first, then
  // @Trim, then @IsBlankAsAbsent, then @IsIn — the same order as the numeric
  // DTOs above. @IsString stays below the transforms so the type check runs
  // first and a non-string value fails validation instead of throwing.
  @IsIn(["0", "1"])
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

/** NODE_ENV value; only the exact string "production" is the production signal. */
class NodeEnvDto extends Validator {
  @IsString()
  @IsOptional()
  value?: string;
}

/** The explicit dev/test harness allowance flag (MUZZLE_ALLOW_INSECURE_KNOBS). */
class HarnessAllowanceEnvDto extends Validator {
  @IsIn(["0", "1"])
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

export interface EgressEnvOptions {
  poolSize: number;
  readyTimeoutMs: number;
  /**
   * Test-only knob; false unless explicitly set to "1". REFUSED at startup
   * under NODE_ENV=production without the explicit harness allowance
   * (MUZZLE_ALLOW_INSECURE_KNOBS=1) — see @muzzle/protocol/insecure-knobs.
   */
  allowPrivateTargets: boolean;
}

/**
 * Egress knobs from the process env. MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS is
 * a TEST-ONLY escape hatch (the e2e harness sets it because its target
 * resolves to a private compose address); production never sets it and the
 * default denies every non-public answer. The shared production gate
 * (@muzzle/protocol/insecure-knobs) REFUSES the knob at startup under
 * NODE_ENV=production unless the explicit dev/test harness allowance
 * (MUZZLE_ALLOW_INSECURE_KNOBS=1) is set — throwing here fails the client
 * fast, before any pool dial.
 */
export function egressOptionsFromEnv(env: NodeJS.ProcessEnv = process.env): EgressEnvOptions {
  const pool = PoolSizeEnvDto.validate({ value: env.MUZZLE_EGRESS_POOL_SIZE });
  const ready = ReadyTimeoutEnvDto.validate({ value: env.MUZZLE_EGRESS_READY_TIMEOUT_MS });
  const priv = AllowPrivateEnvDto.validate({ value: env.MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS });
  const allowPrivateTargets = priv.ok && priv.value.value === "1";
  const nodeEnv = NodeEnvDto.validate({ value: env.NODE_ENV });
  const allowance = HarnessAllowanceEnvDto.validate({
    value: env[INSECURE_KNOB_ALLOWANCE_ENV],
  });
  const refusal = insecureKnobRefusal({
    knob: "MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS",
    enabled: allowPrivateTargets,
    production: nodeEnv.ok && nodeEnv.value.value === "production",
    allowance: allowance.ok && allowance.value.value === "1",
  });
  if (refusal !== null) {
    throw new Error(refusal);
  }
  return {
    poolSize: pool.ok && pool.value.value !== undefined ? pool.value.value : DEFAULT_POOL_SIZE,
    readyTimeoutMs:
      ready.ok && ready.value.value !== undefined ? ready.value.value : READY_TIMEOUT_MS,
    allowPrivateTargets,
  };
}
