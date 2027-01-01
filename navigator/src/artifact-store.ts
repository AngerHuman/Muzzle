import { createHash, randomBytes } from "node:crypto";
import { type NavigatorErrorCode } from "@muzzle/protocol/browser-dto";
import {
  DOWNLOAD_FILENAME_RE,
  MEDIA_ARTIFACT_MIME_TYPES,
  MEDIA_ARTIFACT_TTL_MS,
  MEDIA_MAX_ARTIFACT_BYTES,
  MEDIA_SESSION_QUOTA_BYTES,
  type MediaArtifactDescriptor,
  mediaMaxArtifactBytes,
} from "@muzzle/protocol/egress-policy";
import { ID_SEGMENT_RE, UUID_RE } from "@muzzle/protocol/wire-shapes";
import { IsIn, IsOptional, IsString, Matches, Validator } from "@muzzle/validator";

/**
 * Navigator ArtifactStore: the session-scoped RAM store for binary media
 * artifacts (captured screenshots, recordVideo .webm recordings and browser
 * file downloads, per-MIME caps — 2 MiB images / 20 MiB video / 20 MiB
 * downloads) — ticket
 * bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq.
 *
 * Properties (fail-closed):
 * - one store, many sessions; a HARD per-session byte quota (~25 MiB default)
 *   — a `put` that would exceed it is refused, never silently evicts another
 *   artifact;
 * - each artifact id is a random 128-bit value bound to
 *   (sessionId, exclaveId, hubBootId, expiresAt): a `get` that presents a
 *   different exclave id or Hub boot id misses even with a leaked id;
 * - short per-artifact expiry (default 5 min) with a timer per artifact plus
 *   a lazy check on read — an expired artifact is deleted, never served;
 * - `wipeSession` (session close / teardown / grant revoke / navigator
 *   teardown) destroys every artifact of the session synchronously;
 * - metadata only ever reaches logs: ids, sizes, mime types — never bytes,
 *   never base64, never secrets or page content.
 *
 * The store is pure RAM (the navigator container runs a read-only rootfs with
 * tmpfs overlays; the ~25 MiB per-session quota is sized against the
 * navigator's mem_limit in docs/design/navigator.md).
 */

/**
 * The artifact-store failure codes, typed against the shared protocol
 * NavigatorErrorCode vocabulary (CR22-01) so they cannot drift from the
 * navigator -> Hub error-code boundary; the narrow union keeps the store's
 * two refusal reasons explicit.
 */
type ArtifactErrorCode = Extract<
  NavigatorErrorCode,
  "artifact_too_large" | "artifact_quota_exceeded"
>;

export class ArtifactStoreError extends Error {
  constructor(
    readonly code: ArtifactErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "ArtifactStoreError";
  }
}

export interface ArtifactStoreOptions {
  /** Hard per-session byte quota. Default MEDIA_SESSION_QUOTA_BYTES (25 MiB). */
  sessionQuotaBytes?: number;
  /** Per-artifact time-to-live ms. Default MEDIA_ARTIFACT_TTL_MS (5 min). */
  artifactTtlMs?: number;
  /**
   * Hard per-artifact byte cap for still-image MIME types. Default
   * MEDIA_MAX_ARTIFACT_BYTES (2 MiB). The video and download caps always come
   * from the shared policy (mediaMaxArtifactBytes: 20 MiB each) — this option
   * overrides ONLY the image cap (test seam); see put().
   */
  maxArtifactBytes?: number;
  /** Clock seam for tests. */
  now?: () => number;
  /** Structured log sink; metadata only, never content. */
  log?: (fields: Record<string, unknown>) => void;
}

/** The lookup slice the egress ingress serves downloads from. */
export interface StoredArtifact {
  mimeType: string;
  byteLength: number;
  sha256: string;
  expiresAt: number;
  /**
   * Present on download artifacts: the sanitized basename (never a path) the
   * media surfaces echo as a `Content-Disposition: attachment` filename.
   */
  filename?: string;
  /** The raw payload bytes (RAM). Never logged, never serialized to JSON. */
  data: Buffer;
}

export interface ArtifactPutInput {
  sessionId: string;
  exclaveId: string;
  hubBootId: string;
  mimeType: string;
  /**
   * Optional sanitized download filename (must already match
   * DOWNLOAD_FILENAME_RE — producers run sanitizeDownloadFilename first).
   */
  filename?: string;
  data: Buffer;
}

interface Entry {
  descriptor: MediaArtifactDescriptor;
  /** The binding the artifact id is tied to (checked on every get). */
  exclaveId: string;
  hubBootId: string;
  data: Buffer;
  timer: ReturnType<typeof setTimeout>;
}

/**
 * Structured shape of one `put` call (AGENTS.md: validated with a
 * @muzzle/validator DTO, not handwritten checks). The payload itself is a
 * Buffer and is size-checked by the store, not the DTO.
 */
class ArtifactPutDto extends Validator {
  // Alnum-first (the shared ID_SEGMENT_RE wire shape): a leading dot would
  // make "."/".." valid ids. Minted ids (bs_<uuid>, ex_<hex>) start alphanumeric.
  @Matches(ID_SEGMENT_RE)
  @IsString()
  sessionId: string;

  @Matches(ID_SEGMENT_RE)
  @IsString()
  exclaveId: string;

  @Matches(UUID_RE)
  @IsString()
  hubBootId: string;

  @IsIn([...MEDIA_ARTIFACT_MIME_TYPES])
  @IsString()
  mimeType: string;

  /**
   * Download filename (download artifacts only): the ALREADY-SANITIZED
   * basename — the shared DOWNLOAD_FILENAME_RE wire shape (1-128 chars, no
   * leading dot, no path separators, no control chars, no quotes/semicolons).
   */
  @Matches(DOWNLOAD_FILENAME_RE)
  @IsString()
  @IsOptional()
  filename?: string;
}

export class ArtifactStore {
  private readonly bySession = new Map<string, Map<string, Entry>>();
  private readonly usageBytes = new Map<string, number>();
  private readonly sessionQuotaBytes: number;
  private readonly artifactTtlMs: number;
  private readonly maxArtifactBytes: number;
  private readonly now: () => number;
  private readonly log: (fields: Record<string, unknown>) => void;

  constructor(opts: ArtifactStoreOptions = {}) {
    this.sessionQuotaBytes = opts.sessionQuotaBytes ?? MEDIA_SESSION_QUOTA_BYTES;
    this.artifactTtlMs = opts.artifactTtlMs ?? MEDIA_ARTIFACT_TTL_MS;
    this.maxArtifactBytes = opts.maxArtifactBytes ?? MEDIA_MAX_ARTIFACT_BYTES;
    this.now = opts.now ?? (() => Date.now());
    this.log = opts.log ?? (() => {});
  }

  /**
   * Store one artifact and return its descriptor. The id is random 128-bit
   * hex; sha256/byteLength are computed from the bytes; expiresAt is
   * now + TTL. Refuses (never truncates) over-cap payloads and over-quota
   * sessions with a structured ArtifactStoreError.
   */
  put(input: ArtifactPutInput): MediaArtifactDescriptor {
    const parsed = ArtifactPutDto.validate({
      sessionId: input.sessionId,
      exclaveId: input.exclaveId,
      hubBootId: input.hubBootId,
      mimeType: input.mimeType,
      filename: input.filename,
    });
    if (!parsed.ok || !Buffer.isBuffer(input.data)) {
      throw new ArtifactStoreError("artifact_too_large", "malformed artifact payload");
    }
    const { sessionId, exclaveId, hubBootId, mimeType, filename } = parsed.value;
    const byteLength = input.data.length;
    // Per-MIME hard cap from the shared policy (mediaMaxArtifactBytes: still
    // images 2 MiB, video 20 MiB, downloads 20 MiB). The maxArtifactBytes
    // option overrides ONLY the still-image cap (its documented role and the
    // test seam) — the video and download caps always come from the shared
    // policy so every layer enforces the same numbers. Refuse, never truncate.
    const shared = mediaMaxArtifactBytes(mimeType);
    const cap = shared === MEDIA_MAX_ARTIFACT_BYTES ? this.maxArtifactBytes : shared;
    if (byteLength < 1 || byteLength > cap) {
      throw new ArtifactStoreError(
        "artifact_too_large",
        `artifact of ${byteLength} bytes exceeds the ${cap}-byte cap`,
      );
    }
    const used = this.usageBytes.get(sessionId) ?? 0;
    if (used + byteLength > this.sessionQuotaBytes) {
      throw new ArtifactStoreError(
        "artifact_quota_exceeded",
        `session artifact quota of ${this.sessionQuotaBytes} bytes would be exceeded`,
      );
    }
    const artifactId = randomBytes(16).toString("hex");
    const sha256 = createHash("sha256").update(input.data).digest("hex");
    const expiresAt = this.now() + this.artifactTtlMs;
    const descriptor: MediaArtifactDescriptor = {
      artifactId,
      mimeType,
      byteLength,
      sha256,
      expiresAt,
      ...(filename !== undefined ? { filename } : {}),
    };
    let sessionArtifacts = this.bySession.get(sessionId);
    if (sessionArtifacts === undefined) {
      sessionArtifacts = new Map();
      this.bySession.set(sessionId, sessionArtifacts);
    }
    const entry: Entry = {
      descriptor,
      exclaveId,
      hubBootId,
      data: input.data,
      timer: setTimeout(() => {
        // Expiry timer: delete the artifact and release its quota. The lazy
        // check in get() covers a mocked/missed clock too.
        this.evict(sessionId, artifactId, "expired");
      }, this.artifactTtlMs),
    };
    entry.timer.unref?.();
    sessionArtifacts.set(artifactId, entry);
    this.usageBytes.set(sessionId, used + byteLength);
    this.log({
      event: "artifact.stored",
      sessionId,
      artifactId,
      mimeType,
      byteLength,
      expiresAt,
      ...(filename !== undefined ? { filename } : {}),
    });
    return descriptor;
  }

  /**
   * Look up one artifact with its full binding: the caller must present the
   * same sessionId, exclaveId and hubBootId the artifact was stored under.
   * Returns null for unknown, mismatched, or expired artifacts (an expired
   * artifact is evicted on the spot). Never returns bytes for a wrong-bound
   * id — a leaked artifactId alone is not a capability.
   */
  get(
    sessionId: string,
    artifactId: string,
    exclaveId: string,
    hubBootId: string,
  ): StoredArtifact | null {
    const sessionArtifacts = this.bySession.get(sessionId);
    const entry = sessionArtifacts?.get(artifactId);
    if (entry === undefined) return null;
    if (entry.exclaveId !== exclaveId || entry.hubBootId !== hubBootId) return null;
    if (entry.descriptor.expiresAt <= this.now()) {
      this.evict(sessionId, artifactId, "expired");
      return null;
    }
    return {
      mimeType: entry.descriptor.mimeType,
      byteLength: entry.descriptor.byteLength,
      sha256: entry.descriptor.sha256,
      expiresAt: entry.descriptor.expiresAt,
      ...(entry.descriptor.filename !== undefined ? { filename: entry.descriptor.filename } : {}),
      data: entry.data,
    };
  }

  /** Delete one artifact (idempotent). Returns whether it existed. */
  delete(sessionId: string, artifactId: string): boolean {
    const sessionArtifacts = this.bySession.get(sessionId);
    if (sessionArtifacts === undefined || !sessionArtifacts.has(artifactId)) return false;
    this.evict(sessionId, artifactId, "deleted");
    return true;
  }

  /**
   * Wipe every artifact of one session synchronously (session close, teardown,
   * grant revoke, navigator teardown). Returns the number of artifacts wiped.
   * `exceptArtifactId` keeps one artifact (the closed-session recording under
   * its bounded media-retention window) — everything else of the session dies.
   */
  wipeSession(sessionId: string, exceptArtifactId?: string): number {
    const sessionArtifacts = this.bySession.get(sessionId);
    if (sessionArtifacts === undefined) return 0;
    let count = 0;
    for (const artifactId of [...sessionArtifacts.keys()]) {
      if (artifactId === exceptArtifactId) continue;
      this.evict(sessionId, artifactId, "session_wiped");
      count += 1;
    }
    return count;
  }

  /** Wipe every session (navigator teardown). Returns the total wiped count. */
  wipeAll(): number {
    let total = 0;
    for (const sessionId of [...this.bySession.keys()]) {
      total += this.wipeSession(sessionId);
    }
    return total;
  }

  /** Live session count (tests + introspection). */
  get sessionCount(): number {
    return this.bySession.size;
  }

  /** Artifact count of one session (tests + introspection). */
  artifactCount(sessionId: string): number {
    return this.bySession.get(sessionId)?.size ?? 0;
  }

  /** Bytes held for one session (tests + introspection). */
  usageOf(sessionId: string): number {
    return this.usageBytes.get(sessionId) ?? 0;
  }

  /** Total bytes held (tests + introspection). */
  get totalBytes(): number {
    let total = 0;
    for (const value of this.usageBytes.values()) total += value;
    return total;
  }

  /** Remove one entry, clear its timer and release its quota. */
  private evict(sessionId: string, artifactId: string, reason: string): void {
    const sessionArtifacts = this.bySession.get(sessionId);
    const entry = sessionArtifacts?.get(artifactId);
    if (entry === undefined) return;
    clearTimeout(entry.timer);
    sessionArtifacts?.delete(artifactId);
    if (sessionArtifacts !== undefined && sessionArtifacts.size === 0) {
      this.bySession.delete(sessionId);
    }
    const used = this.usageBytes.get(sessionId) ?? 0;
    const remaining = used - entry.descriptor.byteLength;
    if (remaining <= 0) this.usageBytes.delete(sessionId);
    else this.usageBytes.set(sessionId, remaining);
    this.log({ event: "artifact.evicted", sessionId, artifactId, reason });
  }
}
