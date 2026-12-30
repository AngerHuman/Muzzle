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
import {
  assertDownloadDestAllowed,
  assertDownloadDestFilesystem,
  DOWNLOAD_SAVE_ERROR_CODES,
  downloadRootFromEnv,
  writeDownloadFile,
} from "./download-root";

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
  waitReady(timeoutMs: number, signal?: AbortSignal): Promise<boolean>;
  stop(reason?: string): void;
  /**
   * Download one media artifact over the direct :9444 ingress path
   * (Phase 0 binary streaming). Present on the real EgressManager; absent on
   * test doubles — a descriptor answer without it fails closed. `signal`
   * (T21) aborts the dial and the in-flight fetch.
   */
  fetchArtifact?(
    artifact: MediaArtifactDescriptor,
    opts?: { maxBytes?: number; timeoutMs?: number; signal?: AbortSignal },
  ): Promise<Buffer>;
  /**
   * Download ONE single Range of a media artifact (Phase 1, RFC 9110) over
   * the direct :9444 path. Present on the real EgressManager.
   */
  fetchArtifactRange?(
    artifact: MediaArtifactDescriptor,
    range: { start?: number; end?: number; suffix?: number },
    opts?: { maxBytes?: number; timeoutMs?: number; signal?: AbortSignal },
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
 * exclave-local — no Hub op exists for it). Defined in ./download-root
 * (the confinement owner) and re-exported here so the api -> tcp.ts
 * re-export path stays stable.
 */
export { DOWNLOAD_SAVE_ERROR_CODES } from "./download-root";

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
    signal?: AbortSignal,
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
    // T21: the caller signal covers the ready wait too — an aborted open
    // tears the half-started tunnel down and closes the Hub-side session
    // best-effort, exactly like the ready-timeout path.
    const ready = await manager.waitReady(this.egressReadyTimeoutMs, signal);
    if (!ready) {
      this.egressManagers.delete(sessionId);
      const aborted = signal?.aborted === true;
      manager.stop(aborted ? "aborted" : "ready_timeout");
      // Best-effort close of the Hub-side session so no orphan browser
      // context outlives a tunnel that never came up.
      void this.close(sessionId).catch(() => {});
      throw new Error(
        aborted
          ? "muzzle: browser.open aborted while the egress tunnel was starting"
          : "muzzle: browser.open: egress tunnel did not become ready",
      );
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
  async close(sessionId: string, signal?: AbortSignal): Promise<BrowserCloseResult> {
    let sent = false;
    try {
      const result = await this.transport.request(
        "browser.close",
        { sessionId },
        {
          onSent: () => {
            sent = true;
          },
          signal,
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
  async downloads(sessionId: string, signal?: AbortSignal): Promise<DownloadArtifactDescriptor[]> {
    const result = await this.transport.request("browser.downloads", { sessionId }, { signal });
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
   * them atomically to the destination, confined to the safe download root
   * (0.10.4 T26a — ./download-root: MUZZLE_DOWNLOAD_DIR or the
   * workspace-scoped <cwd>/muzzle-downloads; dotfiles, muzzle-internal
   * files, forbidden data trees, escaping symlinks and executable targets
   * are refused).
   */
  async downloadSave(
    params: BrowserDownloadSaveParams,
    signal?: AbortSignal,
  ): Promise<BrowserDownloadSaveResult> {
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
    // 0.10.4 T26a: fail fast on the download-root confinement BEFORE the
    // bytes move — a destination outside the safe root is refused without
    // fetching anything. writeDownloadFile re-checks at write time (the
    // check-then-act race stays closed by the atomic link/rename below).
    const rootOptions = downloadRootFromEnv();
    assertDownloadDestAllowed(params.destPath, rootOptions);
    assertDownloadDestFilesystem(params.destPath, rootOptions);
    // The strict MediaArtifactDescriptorDto behind fetchArtifact does not
    // carry the download-only `filename` key, so the media descriptor is
    // rebuilt field-by-field (the same pattern as readBrowserOpenResult).
    const bytes = await manager.fetchArtifact(
      {
        artifactId: descriptor.artifactId,
        mimeType: descriptor.mimeType,
        byteLength: descriptor.byteLength,
        sha256: descriptor.sha256,
        expiresAt: descriptor.expiresAt,
      },
      { signal },
    );
    // The write itself is confined to the safe download root
    // (MUZZLE_DOWNLOAD_DIR, default <cwd>/muzzle-downloads) — see
    // ./download-root for the full confinement contract.
    const path = writeDownloadFile(params.destPath, bytes, params.overwrite === true, rootOptions);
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
    signal?: AbortSignal,
  ): Promise<Buffer> {
    const manager = this.egressManagers.get(sessionId);
    if (manager === undefined || manager.fetchArtifact === undefined) {
      throw new Error(
        "muzzle: browser.screenshot: no egress tunnel available for the media artifact",
      );
    }
    return manager.fetchArtifact(artifact, { maxBytes: MEDIA_MAX_ARTIFACT_BYTES, signal });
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
