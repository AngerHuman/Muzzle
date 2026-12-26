/**
 * Media handler: the header-only GET /media/artifacts/:id binary artifact
 * download path of the navigator egress ingress (split out of
 * navigator/src/egress-ingress.ts, ticket fd6e5).
 *
 * Serves one artifact download per request, authenticated by the same grant
 * as phase 1 (parseReadyHeaders + IngressSessionPool.authenticateGrant
 * reused verbatim: DTO-validated headers, timing-safe token, tombstones
 * 410, grantExpiresAt, hubBootId). Enforces the media-stream cap
 * (MAX_ACTIVE_MEDIA_STREAMS_PER_SESSION, deliberate separate from the
 * CONNECT stream cap) and the media-only retention window; tracks every
 * in-flight download in the session's activeMediaStreams so
 * revokeSession / grant expiry / session close destroy it synchronously.
 *
 * The 200/206 response streams the raw bytes with Content-Length,
 * Content-Type, X-Content-Type-Options: nosniff and no caching; single
 * Range requests answer 206 with Content-Range (never multipart).
 */
import type http from "node:http";
import type tls from "node:tls";
import { MediaRangeHeaderDto } from "@muzzle/protocol/egress-dto";
import {
  downloadContentDisposition,
  MEDIA_ARTIFACT_ID_RE,
  MEDIA_ARTIFACTS_PATH_PREFIX,
  mediaContentRange,
  mediaUnsatisfiableContentRange,
  resolveMediaRange,
} from "@muzzle/protocol/egress-policy";
import { IsString, Matches, Validator } from "@muzzle/validator";
import { hasRequestBody, type TerminalRejectContext, terminalReject } from "./acceptor";
import type { IngressConnRegistry } from "./conn-registry";
import {
  type ArtifactLookup,
  type IngressSessionPool,
  parseReadyHeaders,
  type SessionState,
} from "./session-pool";

/**
 * Fallback that destroys a media-download socket whose response was sent but
 * whose peer never closed (a wedged client must not hold a media slot).
 */
const MEDIA_STREAM_DESTROY_FALLBACK_MS = 10_000;

/**
 * Media path segment DTO: /media/artifacts/<artifactId> where the id is a
 * 128-bit random hex string (AGENTS.md: DTO-validated, not handwritten).
 */
class MediaArtifactIdDto extends Validator {
  @Matches(MEDIA_ARTIFACT_ID_RE)
  @IsString()
  artifactId: string;
}

export interface MediaHandlerOptions {
  /** Canonical connection-book registry (book lookup + phase transitions). */
  registry: IngressConnRegistry<SessionState>;
  /** Session pool: grant authentication + the activeMediaStreams cap set. */
  pool: IngressSessionPool;
  maxActiveMediaStreamsPerSession: number;
  /** Artifact store serving GET /media/artifacts/:id (wired by the facade). */
  artifacts: ArtifactLookup | null;
  /** Structured log sink; event names + ids only, never tokens. */
  log: (fields: Record<string, unknown>) => void;
}

export class MediaHandler {
  private readonly registry: IngressConnRegistry<SessionState>;
  private readonly pool: IngressSessionPool;
  private readonly rejectCtx: TerminalRejectContext;
  private readonly maxActiveMediaStreamsPerSession: number;
  private artifacts: ArtifactLookup | null;
  private readonly log: (fields: Record<string, unknown>) => void;

  constructor(opts: MediaHandlerOptions) {
    this.registry = opts.registry;
    this.pool = opts.pool;
    this.rejectCtx = { registry: opts.registry, log: opts.log };
    this.maxActiveMediaStreamsPerSession = opts.maxActiveMediaStreamsPerSession;
    this.artifacts = opts.artifacts;
    this.log = opts.log;
  }

  /** Wire the artifact store that serves GET /media/artifacts/:id. */
  setArtifacts(artifacts: ArtifactLookup | null): void {
    this.artifacts = artifacts;
  }

  /**
   * Serve one artifact download. Header-only GET authenticated by the same
   * grant as phase 1 (reused verbatim: EgressReadyHeadersDto, timing-safe
   * tokenOk, tombstones 410, grantExpiresAt, hubBootId). Rejects non-GET
   * (routed away before this), Transfer-Encoding, any non-zero or malformed
   * Content-Length (a request body is a smuggling vector), malformed path
   * ids and grant headers. The 200 response streams the raw bytes with
   * Content-Length, Content-Type, X-Content-Type-Options: nosniff and no
   * caching; the socket is tracked in the session's activeMediaStreams
   * (bounded, separate from the CONNECT cap) so revokeSession / grant expiry
   * / session close destroy it synchronously.
   */
  async onMediaRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const sock = req.socket as tls.TLSSocket;
    const book = this.registry.lookup(sock);
    if (book === undefined || book.phase !== "pre-auth") {
      // Not a live pre-auth connection (e.g. a pipelined second request on a
      // media socket): nothing to answer, just destroy.
      sock.destroy();
      return;
    }
    // Body framing: phase-1 rules verbatim via the shared hasRequestBody
    // helper — a zero Content-Length is a genuinely empty body (Bun's client
    // auto-appends it), anything else — Transfer-Encoding, non-zero or
    // malformed Content-Length — is rejected.
    if (hasRequestBody(req.headers)) {
      this.log({ event: "egress.ingress.media_body_rejected" });
      terminalReject(this.rejectCtx, sock, book, "bad_request");
      return;
    }
    // Path: /media/artifacts/<artifactId> with the id DTO-validated.
    const segment = (req.url ?? "").slice(MEDIA_ARTIFACTS_PATH_PREFIX.length);
    const parsedId = MediaArtifactIdDto.validate({ artifactId: segment });
    if (!parsedId.ok || segment.includes("/")) {
      this.log({ event: "egress.ingress.media_bad_path" });
      terminalReject(this.rejectCtx, sock, book, "bad_request");
      return;
    }
    const artifactId = parsedId.value.artifactId;
    const headers = parseReadyHeaders(req.headers);
    if (headers === null) {
      terminalReject(this.rejectCtx, sock, book, "bad_request");
      return;
    }
    const authed = this.pool.authenticateGrant(headers);
    if (!authed.ok) {
      terminalReject(this.rejectCtx, sock, book, authed.code);
      return;
    }
    const session = authed.session;
    // The artifact must exist AND be bound to this (session, exclave, boot).
    const artifact = this.artifacts?.get(
      headers.sessionId,
      artifactId,
      headers.exclaveId,
      headers.hubBootId,
    );
    if (artifact === null || artifact === undefined) {
      this.log({ event: "egress.ingress.media_not_found", sessionId: headers.sessionId });
      terminalReject(this.rejectCtx, sock, book, "not_found");
      return;
    }
    // A media-retention (closed recording) session whose window has lapsed is
    // dead — the retention timer revokes it; this is the in-path re-check.
    if (session.mediaOnly && Date.now() >= session.mediaOnlyUntil) {
      terminalReject(this.rejectCtx, sock, book, "revoked");
      return;
    }
    if (session.activeMediaStreams.size >= this.maxActiveMediaStreamsPerSession) {
      this.log({ event: "egress.ingress.media_cap", sessionId: headers.sessionId });
      terminalReject(this.rejectCtx, sock, book, "media_stream_cap");
      return;
    }
    // Range (RFC 9110, Phase 1): the header SHAPE is DTO-validated here; the
    // shared resolver classifies single/multi/satisfiable. Invalid syntax ->
    // 400 bad_request; multi-range or unsatisfiable -> 416 with
    // Content-Range: bytes */total (single ranges only, never multipart).
    const rangeParsed = MediaRangeHeaderDto.validate({ range: req.headers.range });
    if (!rangeParsed.ok) {
      this.log({ event: "egress.ingress.media_bad_range" });
      terminalReject(this.rejectCtx, sock, book, "bad_request");
      return;
    }
    const resolution = resolveMediaRange(rangeParsed.value.range, artifact.byteLength);
    if (resolution.kind === "syntax") {
      this.log({ event: "egress.ingress.media_bad_range" });
      terminalReject(this.rejectCtx, sock, book, "bad_request");
      return;
    }
    if (resolution.kind === "multi" || resolution.kind === "unsatisfiable") {
      this.log({ event: "egress.ingress.media_range_rejected", kind: resolution.kind });
      terminalReject(this.rejectCtx, sock, book, "range_not_satisfiable", {
        "Content-Range": mediaUnsatisfiableContentRange(artifact.byteLength),
        "Accept-Ranges": "bytes",
      });
      return;
    }
    // Authenticated: leave pre-auth (the phase transition releases the
    // pre-auth slot + phase-1 timer) exactly like the READY path, then
    // track the download.
    this.registry.transition(book, "media");
    book.authed = true;
    book.session = session;
    if (book.phase1Timer !== null) {
      clearTimeout(book.phase1Timer);
      book.phase1Timer = null;
    }
    session.activeMediaStreams.add(sock);
    // The bounded destroy fallback (a peer that never closes after the
    // response must not hold a media slot forever) is cleared on EVERY
    // release path — res.end completion and socket close/error — so no
    // timer is retained after a normal or aborted download (review fix).
    let fallback: ReturnType<typeof setTimeout> | null = null;
    const release = (): void => {
      if (fallback !== null) {
        clearTimeout(fallback);
        fallback = null;
      }
      session.activeMediaStreams.delete(sock);
    };
    sock.once("close", release);
    sock.once("error", () => {
      release();
      sock.destroy();
    });
    this.log({
      event: "egress.media.open",
      sessionId: headers.sessionId,
      artifactId,
      byteLength: artifact.byteLength,
      ...(resolution.kind === "range" ? { range: `${resolution.start}-${resolution.end}` } : {}),
    });
    // Raw bytes with the exact framing: Content-Length, Content-Type,
    // nosniff, no caching, Accept-Ranges: bytes. A download artifact (one
    // stored with a sanitized filename) additionally carries
    // Content-Disposition: attachment so the exclave's fetch saves it under
    // the downloaded file's name. The header value is always plain ASCII
    // (downloadContentDisposition emits an RFC 5987 filename* ext-value for
    // non-ASCII names), so writeHead can never throw ERR_INVALID_CHAR here.
    // A single Range answers 206 with
    // Content-Range and the exact slice length; no Range answers 200 with
    // the whole artifact. Connection: close — the socket is single-use.
    const baseHeaders = {
      "Content-Type": artifact.mimeType,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "no-store",
      "Accept-Ranges": "bytes",
      Connection: "close",
      ...(artifact.filename !== undefined
        ? { "Content-Disposition": downloadContentDisposition(artifact.filename) }
        : {}),
    } as const;
    if (resolution.kind === "range") {
      const { start, end } = resolution;
      const slice = artifact.data.subarray(start, end + 1); // view, no copy
      res.writeHead(206, {
        ...baseHeaders,
        "Content-Range": mediaContentRange(start, end, artifact.byteLength),
        "Content-Length": String(end - start + 1),
      });
      res.end(slice, () => {
        release();
        sock.destroy();
      });
    } else {
      res.writeHead(200, {
        ...baseHeaders,
        "Content-Length": String(artifact.byteLength),
      });
      res.end(artifact.data, () => {
        release();
        sock.destroy();
      });
    }
    // Arm the fallback only when the socket is still alive; release() clears it.
    if (!sock.destroyed) {
      fallback = setTimeout(() => {
        fallback = null;
        release();
        sock.destroy();
      }, MEDIA_STREAM_DESTROY_FALLBACK_MS);
      fallback.unref?.();
    }
  }
}
