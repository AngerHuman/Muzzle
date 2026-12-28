import { randomUUID } from "node:crypto";
import { linkSync, lstatSync, renameSync, rmSync, type Stats, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import {
  type DownloadArtifactDescriptor,
  type EgressGrant,
  MEDIA_MAX_ARTIFACT_BYTES,
  type MediaArtifactDescriptor,
} from "@muzzle/protocol/egress-policy";
import { EgressManager, egressOptionsFromEnv } from "../egress/manager";
import type {
  BrowserCloseResult,
  BrowserDownloadSaveParams,
  BrowserDownloadSaveResult,
  BrowserOpenResult,
} from ".";

// 0.9.18: the egress-identity provider contract is defined inside the
// self-contained egress tree (egress/egress-identity.ts); re-exported here so
// the api -> egress import edge stays concentrated in THIS module
// (architecture.test.ts: "the api -> egress edge lives only in
// tcp-egress-lifecycle.ts"). TcpApi.browserOpen consumes the provider through
// this re-export.
export type { EgressIdentityProvider, EgressIdentityValue } from "../egress/egress-identity";

import {
  readBrowserCloseResult,
  readBrowserDownloadsResult,
  readBrowserOpenResult,
} from "./tcp-browser-results";
import type { TcpOpsTransport } from "./tcp-ops-transport";

/**
 * The egress lifecycle of the exclave TCP client — the internal coordinator
 * behind `TcpApi`'s browser open/close/download methods.
 *
 * Owns the per-session `EgressManager` registry (one live tunnel per open
 * browser session), the metadata-only download-descriptor cache, the
 * browser.open grant validation + fail-closed tunnel startup, the
 * browser.close stop-on-sent coordination, and the artifact/download fetch
 * delegation over the direct :9444 media path.
 *
 * GRANT SECRECY: the egress grant arrives ONLY inside the internal
 * browser.open op result — never in MCP tool results, audit rows or logs.
 * It is validated here (the shared STRICT `@muzzle/protocol/egress-dto`
 * EgressGrantDto, SSOT F04, via `readBrowserOpenResult`) and never leaves
 * this module: the MCP-facing open result carries the sessionId plus the
 * profile echo only.
 */

/** The manager contract TcpApi relies on (EgressManager satisfies it). */
export interface EgressManagerLike {
  start(): void;
  waitReady(timeoutMs: number): Promise<boolean>;
  stop(reason?: string): void;
  /**
   * Download one media artifact over the direct :9444 ingress path
   * (Phase 0 binary streaming). Present on the real EgressManager; absent on
   * test doubles — a descriptor answer without it fails closed.
   */
  fetchArtifact?(artifact: MediaArtifactDescriptor, opts?: { maxBytes?: number }): Promise<Buffer>;
  /**
   * Download ONE single Range of a media artifact (Phase 1, RFC 9110) over
   * the direct :9444 path. Present on the real EgressManager.
   */
  fetchArtifactRange?(
    artifact: MediaArtifactDescriptor,
    range: { start?: number; end?: number; suffix?: number },
    opts?: { maxBytes?: number; timeoutMs?: number },
  ): Promise<{ data: Buffer; start: number; end: number; total: number }>;
}

/** The egress tunnel options of `TcpApiOptions.egress` (see egress/manager.ts). */
export interface TcpEgressCoordinatorOptions {
  poolSize?: number;
  readyTimeoutMs?: number;
  allowPrivateTargets?: boolean;
  /**
   * Test seam: the real EgressManager dials the navigator ingress over TLS.
   * Defaults read from the MUZZLE_EGRESS_* env.
   */
  createManager?: (grant: EgressGrant) => EgressManagerLike;
}

/**
 * Client-local error codes for browser_download_save (the save is purely
 * exclave-local — no Hub op exists for it). Exported so callers can match on
 * the code instead of parsing message strings.
 */
export const DOWNLOAD_SAVE_ERROR_CODES = {
  notFound: "download_not_found",
  exists: "download_exists",
  saveRefused: "download_save_refused",
} as const;

export class TcpEgressCoordinator {
  /** Live egress tunnel managers, one per open browser session. */
  private readonly egressManagers = new Map<string, EgressManagerLike>();
  /**
   * Per-session cache of download descriptors (navigator file download
   * support): sessionId -> (artifactId -> descriptor). Populated from the
   * `download` field of browser.navigate/browser.act results and from
   * browser.downloads answers; cleared on browser.close and when every
   * tunnel stops. Metadata only — the bytes are fetched over the direct
   * :9444 media path at save time.
   */
  private readonly downloadDescriptors = new Map<string, Map<string, DownloadArtifactDescriptor>>();
  private readonly egressPoolSize: number;
  private readonly egressReadyTimeoutMs: number;
  private readonly egressAllowPrivateTargets: boolean;
  private readonly createEgressManager: (grant: EgressGrant) => EgressManagerLike;

  constructor(
    private readonly transport: TcpOpsTransport,
    options: TcpEgressCoordinatorOptions = {},
  ) {
    const env = egressOptionsFromEnv();
    this.egressPoolSize = options.poolSize ?? env.poolSize;
    this.egressReadyTimeoutMs = options.readyTimeoutMs ?? env.readyTimeoutMs;
    this.egressAllowPrivateTargets = options.allowPrivateTargets ?? env.allowPrivateTargets;
    this.createEgressManager =
      options.createManager ??
      ((grant: EgressGrant) =>
        new EgressManager({
          grant,
          poolSize: this.egressPoolSize,
          allowPrivateTargets: this.egressAllowPrivateTargets,
          // A manager that stops itself (fatal phase-1 rejection, pin
          // mismatch) evicts itself from the registry so a later
          // browserClose/browserOpen cannot act on a dead manager.
          onStop: () => {
            this.egressManagers.delete(grant.sessionId);
          },
        }));
  }

  /**
   * The browser.open egress half: validate the outer op result (the nested
   * grant keeps the shared STRICT EgressGrantDto — SSOT F04), start the
   * session's egress tunnel and wait for the first READY before answering —
   * browser.open is fail-closed, the agent never gets a sessionId whose
   * egress path is not up.
   *
   * A duplicate sessionId (Hub re-issue) stops the prior manager first so
   * two pools never serve one session id. Every startup failure closes the
   * Hub-side session best-effort — no orphan browser context outlives a
   * tunnel that never came up. The returned result carries the sessionId
   * plus the profile echo — never the grant.
   */
  async open(
    result: Record<string, unknown>,
    configuredExclaveId: string,
  ): Promise<BrowserOpenResult> {
    const { sessionId, grant, profile, profileStatus } = readBrowserOpenResult(
      result,
      configuredExclaveId,
    );

    // The grant arrives ONLY inside this internal op result — never in MCP
    // tool results, audit rows or logs. Start the egress tunnel and wait for
    // the first READY before answering: browser.open is fail-closed, the
    // agent never gets a sessionId whose egress path is not up.
    // A duplicate sessionId (Hub re-issue) stops the prior manager first
    // so two pools never serve one session id.
    this.stopEgress(sessionId, "duplicate_session");
    let manager: EgressManagerLike;
    try {
      manager = this.createEgressManager(grant);
    } catch (error) {
      // The manager could not even be constructed from the grant: the
      // Hub-side session is already open, so close it best-effort — no
      // orphan browser context outlives a tunnel that never came up.
      void this.close(sessionId).catch(() => {});
      throw new Error(
        `muzzle: browser.open: egress tunnel failed to start (${
          error instanceof Error ? error.message : String(error)
        })`,
      );
    }
    this.egressManagers.set(sessionId, manager);
    try {
      manager.start();
    } catch (error) {
      // A manager whose start() throws synchronously (socket/bind failure
      // inside the dialer) must not stay registered: a later browserClose or
      // stopAllEgress would act on a half-started pool. Evict it, stop it
      // best-effort and fail the open cleanly — closing the Hub-side session
      // best-effort exactly like the ready-timeout path, so no orphan browser
      // context outlives a tunnel that never came up.
      this.egressManagers.delete(sessionId);
      try {
        manager.stop("start_failed");
      } catch {
        // Best-effort: the manager is already broken; nothing else to do.
      }
      void this.close(sessionId).catch(() => {});
      throw new Error(
        `muzzle: browser.open: egress tunnel failed to start (${
          error instanceof Error ? error.message : String(error)
        })`,
      );
    }
    const ready = await manager.waitReady(this.egressReadyTimeoutMs);
    if (!ready) {
      this.egressManagers.delete(sessionId);
      manager.stop("ready_timeout");
      // Best-effort close of the Hub-side session so no orphan browser
      // context outlives a tunnel that never came up.
      void this.close(sessionId).catch(() => {});
      throw new Error("muzzle: browser.open: egress tunnel did not become ready");
    }
    // The MCP-facing result carries the sessionId plus the profile echo —
    // never the grant.
    return {
      sessionId,
      ...(profile !== undefined ? { profile } : {}),
      ...(profileStatus !== undefined ? { profileStatus } : {}),
    };
  }

  /**
   * `browser.close` with the stop-on-sent coordination: the local tunnel
   * stops only once the close op actually left this client — a pre-send
   * local rejection (concurrency cap, capability deny, encode failure,
   * session down) never reached the Hub, so the session may still be alive
   * and its egress tunnel — and the media artifact path — must stay up.
   * Once sent, any outcome (ack, Hub error answer, timeout, transport loss)
   * may have taken effect Hub-side, so the tunnel stops and the egress
   * manager cannot leak. The session's download descriptors die with it too
   * (the artifact store is wiped Hub-side), so the cache must not outlive
   * the session.
   */
  async close(sessionId: string): Promise<BrowserCloseResult> {
    let sent = false;
    try {
      const result = await this.transport.request(
        "browser.close",
        { sessionId },
        {
          onSent: () => {
            sent = true;
          },
        },
      );
      return readBrowserCloseResult(result);
    } finally {
      if (sent) {
        // The Hub revoked the navigator session; the local tunnel dies with it.
        this.stopEgress(sessionId, "browser.close");
        this.downloadDescriptors.delete(sessionId);
      }
    }
  }

  /**
   * `browser.downloads` (navigator file download support): the session's
   * recent download descriptors, chronological oldest first (the Hub's
   * bounded per-session ring buffer). Metadata only — every descriptor is
   * cached locally so a later browser.download_save can fetch the bytes over
   * the direct :9444 media path without a re-list.
   */
  async downloads(sessionId: string): Promise<DownloadArtifactDescriptor[]> {
    const result = await this.transport.request("browser.downloads", { sessionId });
    const downloads = readBrowserDownloadsResult(result);
    for (const descriptor of downloads) {
      this.cacheDownloadDescriptor(sessionId, descriptor);
    }
    return downloads;
  }

  /**
   * `browser.download_save` (navigator file download support; client-local,
   * no Hub op): look up the cached descriptor, fetch the bytes over the
   * direct :9444 media path via the session's egress manager (sha256-
   * verified, per-MIME 20 MiB cap enforced inside fetchArtifact) and write
   * them atomically to the validated absolute destination path.
   */
  async downloadSave(params: BrowserDownloadSaveParams): Promise<BrowserDownloadSaveResult> {
    const descriptor = this.downloadDescriptors.get(params.sessionId)?.get(params.artifactId);
    if (descriptor === undefined) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.notFound}: no download descriptor cached for artifactId "${params.artifactId}" ` +
          `in session "${params.sessionId}" (list them with browser_downloads first)`,
      );
    }
    const manager = this.egressManagers.get(params.sessionId);
    if (manager === undefined || manager.fetchArtifact === undefined) {
      throw new Error(
        "muzzle: browser.download_save: no egress tunnel available for the download artifact",
      );
    }
    // The strict MediaArtifactDescriptorDto behind fetchArtifact does not
    // carry the download-only `filename` key, so the media descriptor is
    // rebuilt field-by-field (the same pattern as readBrowserOpenResult).
    const bytes = await manager.fetchArtifact({
      artifactId: descriptor.artifactId,
      mimeType: descriptor.mimeType,
      byteLength: descriptor.byteLength,
      sha256: descriptor.sha256,
      expiresAt: descriptor.expiresAt,
    });
    const path = writeDownloadFile(params.destPath, bytes, params.overwrite === true);
    return { path, byteLength: bytes.length, sha256: descriptor.sha256 };
  }

  /**
   * The browser.screenshot descriptor-answer fetch: the raw bytes come over
   * the direct :9444 media path via the session's egress manager (validated
   * against the descriptor inside fetchArtifact) and are base64'd locally
   * for the native MCP image block — no base64 ever rode the ops frame. A
   * descriptor answer without a live manager fails closed.
   */
  async fetchScreenshotArtifact(
    sessionId: string,
    artifact: MediaArtifactDescriptor,
  ): Promise<Buffer> {
    const manager = this.egressManagers.get(sessionId);
    if (manager === undefined || manager.fetchArtifact === undefined) {
      throw new Error(
        "muzzle: browser.screenshot: no egress tunnel available for the media artifact",
      );
    }
    return manager.fetchArtifact(artifact, { maxBytes: MEDIA_MAX_ARTIFACT_BYTES });
  }

  /** Cache one download descriptor under its session (metadata only). */
  cacheDownloadDescriptor(sessionId: string, descriptor: DownloadArtifactDescriptor): void {
    let perSession = this.downloadDescriptors.get(sessionId);
    if (perSession === undefined) {
      perSession = new Map<string, DownloadArtifactDescriptor>();
      this.downloadDescriptors.set(sessionId, perSession);
    }
    perSession.set(descriptor.artifactId, descriptor);
  }

  /**
   * Stop every egress tunnel. Called on session terminal/closed (state
   * listener), on exit and before a self-update exec.
   */
  stopAll(reason = "stop"): void {
    for (const [sessionId, manager] of [...this.egressManagers]) {
      this.egressManagers.delete(sessionId);
      manager.stop(reason);
    }
    // Every browser session bound to the tunnel is gone, so no cached
    // download descriptor can ever be fetched again — drop them all.
    this.downloadDescriptors.clear();
  }

  /** Stop one session's egress tunnel (idempotent). */
  private stopEgress(sessionId: string, reason: string): void {
    const manager = this.egressManagers.get(sessionId);
    if (manager === undefined) return;
    this.egressManagers.delete(sessionId);
    manager.stop(reason);
  }
}

/**
 * Atomic local write of one downloaded file (navigator file download
 * support). This is filesystem-state domain logic, not DTO shape validation
 * (AGENTS.md documented exception: live filesystem state cannot be declared
 * in a DTO) — the destPath SHAPE (absolute, `..`-free, no control chars) is
 * validated by the tool's params DTO before this runs.
 *
 * - a symbolic-link destination is refused ALWAYS, even with overwrite
 *   (lstat, never stat, so a link is seen as a link; the temp+rename below
 *   would replace the link itself rather than follow it, and this check
 *   makes the refusal explicit);
 * - an existing destination is refused unless overwrite is true, and must
 *   be a regular file;
 * - the bytes go to a unique temp file in the SAME directory (same
 *   filesystem, so the rename is atomic) which is then renamed over the
 *   destination; the temp file is removed on any failure.
 */
function writeDownloadFile(destPath: string, bytes: Buffer, overwrite: boolean): string {
  let existing: Stats | undefined;
  try {
    existing = lstatSync(destPath);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  if (existing !== undefined) {
    if (existing.isSymbolicLink()) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.saveRefused}: destination "${destPath}" is a symbolic link`,
      );
    }
    if (!existing.isFile()) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.saveRefused}: destination "${destPath}" is not a regular file`,
      );
    }
    if (!overwrite) {
      throw new Error(
        `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.exists}: destination "${destPath}" already exists ` +
          "(pass overwrite: true to replace it)",
      );
    }
  }
  const tempPath = join(dirname(destPath), `.muzzle-download-${randomUUID()}.tmp`);
  try {
    writeFileSync(tempPath, bytes, { mode: 0o600, flag: "wx" });
    if (overwrite) {
      // Atomic replace. rename(2) over a symlink replaces the LINK itself
      // (never the target), so the symlink refusal above cannot be bypassed
      // by a link planted between the lstat and the rename.
      renameSync(tempPath, destPath);
    } else {
      // Atomic no-clobber: link(2) fails with EEXIST if destPath appeared
      // between the lstat above and now — as a file OR a symlink — so the
      // OS enforces the refusal and the check-then-act race is closed. The
      // temp file is the same inode, so the mode (0600) is preserved.
      try {
        linkSync(tempPath, destPath);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST") {
          throw new Error(
            `muzzle: ${DOWNLOAD_SAVE_ERROR_CODES.exists}: destination "${destPath}" already exists ` +
              "(pass overwrite: true to replace it)",
          );
        }
        throw error;
      }
      rmSync(tempPath, { force: true });
    }
  } catch (error) {
    try {
      rmSync(tempPath, { force: true });
    } catch {
      // Best-effort: the temp file may never have been created.
    }
    throw error;
  }
  return destPath;
}
